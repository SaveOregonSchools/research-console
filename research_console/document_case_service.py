"""Private document-to-case protocol, served by the case process.

A client may request only its authorized picker, review one document, confirm
one pending receipt or cancel it. Never send a case body, note, financial row,
database path, session cookie or caller-selected owner/workspace on this socket.
"""

import hmac
from pathlib import PurePosixPath
import re
import secrets
from time import monotonic

from . import document_worker as channel
from .case_reference import DIGEST, DOCUMENTS, SOURCES, TOKEN, decode, encode
from .finance_wire import APPS, CONSOLE, actor_ok, require


_REQUIRED = frozenset({CONSOLE, *APPS.values()})
_ACTIONS = {"choices": 0, "review": 5, "confirm": 5, "cancel": 3}
_CASE = re.compile("[a-f0-9]{32}")
_LIMIT = 128 * 1024
_REQUEST = 4096


def _secret(key):
    require(type(key) is str and TOKEN.fullmatch(key))
    return hmac.digest(key.encode(), b"rc-private-case-bridge-v1", "sha256")


def eligible(actors):
    return type(actors) is dict and _REQUIRED.issubset(actors) and any(s in actors for s in DOCUMENTS)


def checked_actors(actors):
    """Normalize both the in-process and private transport grant sets."""
    require(eligible(actors) and actors.keys() <= _REQUIRED.union(SOURCES)
            and all(type(v) in (tuple, list) and actor_ok(list(v)) for v in actors.values())
            and len({v[0] for v in actors.values()}) == 1
            and len({v[2] for v in actors.values()}) == len(actors))
    return {k: list(v) for k, v in actors.items()}


def _validate(op, args, actors):
    require(type(op) is str and op in _ACTIONS and type(args) is list and len(args) == _ACTIONS[op]
            and all(type(v) is str for v in args))
    if op == "choices":
        return
    require(_CASE.fullmatch(args[0]) and DIGEST.fullmatch(args[1]))
    if op == "review":
        require(args[2] in DOCUMENTS and args[2] in actors and re.fullmatch("[a-f0-9]{8}[.][a-f0-9]{8}", args[3])
                and DIGEST.fullmatch(args[4]))
    else:
        require(TOKEN.fullmatch(args[2]))
        if op == "confirm":
            require(args[3] in DOCUMENTS and args[3] in actors and DIGEST.fullmatch(args[4]))


def _dispatch(factory, claim):
    require(type(claim) is list and len(claim) == 4)
    actors, binding, op, args = claim
    actors = checked_actors(actors)
    require(type(binding) is str and DIGEST.fullmatch(binding))
    _validate(op, args, actors)
    vault = factory(actors, bytes.fromhex(binding))
    if op == "choices":
        return vault.choices()
    if op == "review":
        token, item = vault.review(*args)
        return [token, encode(item)]
    if op == "confirm":
        return vault.confirm(*args)
    vault.cancel(*args)
    return None


def serve_cases(sock, factory, key):
    """One authenticated connection, one operation, no retries or exception details."""
    try:
        deadline = monotonic() + 3
        nonce = channel._read(sock, 32, deadline)
        challenge = secrets.token_bytes(32)
        session = hmac.digest(_secret(key), nonce + challenge, "sha256")
        channel._timeout(sock, deadline)
        sock.sendall(challenge + hmac.digest(session, b"cases", "sha256"))
        kind, payload = channel._receive(sock, session, _REQUEST, deadline)
        require(kind == b"Q")
        try:
            answer = channel._pack(_dispatch(factory, channel._unpack(payload)))
            status = b"S"
        except (PermissionError, ValueError, TypeError, LookupError):
            status, answer = b"D", b""
        except Exception:
            status, answer = b"U", b""
        channel._send(sock, session, status, answer, _LIMIT, monotonic() + 3)
    except Exception:
        return


def remote_factory(path, key):
    """Configure the private endpoint once, never from request fields."""
    endpoint = PurePosixPath(path)
    require(endpoint.anchor == "/" and len(endpoint.parts) > 1 and ".." not in endpoint.parts
            and "\0" not in str(endpoint) and len(str(endpoint).encode()) <= 107)
    secret = _secret(key)

    def open_cases(actors, binding):
        if not eligible(actors):
            return None
        return _Client(str(endpoint), secret, actors, binding)
    return open_cases


class _Client:
    def __init__(self, path, secret, actors, binding):
        self._path, self._secret = path, secret
        require(type(binding) is bytes and len(binding) == 32)
        self._actors = checked_actors(actors)
        self._binding = binding.hex()

    def _call(self, op, *args):
        _validate(op, list(args), self._actors)
        claim = channel._pack([self._actors, self._binding, op, args])
        start = monotonic()
        try:
            with channel._connect(self._path, start + 3) as sock:
                nonce = secrets.token_bytes(32)
                sock.sendall(nonce)
                challenge = channel._read(sock, 32, start + 3)
                session = hmac.digest(self._secret, nonce + challenge, "sha256")
                require(hmac.compare_digest(channel._read(sock, 32, start + 3), hmac.digest(session, b"cases", "sha256")))
                channel._send(sock, session, b"Q", claim, _REQUEST, start + 3)
                status, payload = channel._receive(sock, session, _LIMIT, start + 15)
                if status == b"U":
                    raise RuntimeError
                require(status == b"S")
                return channel._unpack(payload)
        except PermissionError:
            raise PermissionError("Case unavailable") from None
        except Exception:
            raise RuntimeError("Case service unavailable") from None

    def choices(self):
        rows = self._call("choices")
        require(type(rows) is list and len(rows) <= 100)
        for row in rows:
            require(type(row) is dict and set(row) == {"id", "title", "revision"}
                    and all(type(v) is str for v in row.values())
                    and _CASE.fullmatch(row["id"]) and DIGEST.fullmatch(row["revision"])
                    and 1 <= len(row["title"]) <= 256 and "\0" not in row["title"])
        require(len({r["id"] for r in rows}) == len(rows))
        return rows

    def review(self, case_id, revision, source, document_id, expected_digest):
        reply = self._call("review", case_id, revision, source, document_id, expected_digest)
        require(type(reply) is list and len(reply) == 2 and type(reply[0]) is str and TOKEN.fullmatch(reply[0]))
        item = decode(reply[1])
        require(item.source == source and item.scope == "public" and item.title == "Document " + document_id
                and item.locator.startswith(f"{source} · Document {document_id} · Bytes 0–")
                and hmac.compare_digest(item.digest, expected_digest))
        return reply[0], item

    def confirm(self, case_id, revision, receipt, source, expected_digest):
        require(self._call("confirm", case_id, revision, receipt, source, expected_digest) == case_id)
        return case_id

    def cancel(self, case_id, revision, receipt):
        require(self._call("cancel", case_id, revision, receipt) is None)
