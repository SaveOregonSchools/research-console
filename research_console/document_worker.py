"""One private connection per operation on one fixed document collection.

The caller provisions a private Unix socket and a distinct key per worker.
Only that worker needs its relay and User Manager recheck credential. Authenticate
the selected endpoint before sending it the actor, words or file identifier.
No browser cookies, upstream URLs, raw DSL or case data cross this boundary.
"""

from hashlib import sha256
import hmac
import json
from pathlib import Path, PurePosixPath
import re
import secrets
import socket
import stat
import struct
from time import monotonic
from types import SimpleNamespace

from .access import Login
from .case_reference import DIGEST, DOCUMENTS, TOKEN, decode, encode
from .document_reference import _admission, _LIMIT, _require, attest, probe
from .document_search import _DOCUMENT, Hit, Index, MAX_OFFSET, PAGE_SIZE, Page, Query
from .finance_wire import actor_ok


_REQUEST = 8192
_PAGE = 65536
_HEADER = struct.Struct("!cI")


def _secret(source, key):
    _require(source in DOCUMENTS and type(key) is str and TOKEN.fullmatch(key))
    return hmac.digest(key.encode(), b"rc-document-worker-v1:" + source.encode(), "sha256")


def _timeout(sock, deadline):
    remaining = deadline - monotonic()
    _require(remaining > 0)
    sock.settimeout(remaining)


def _read(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        _timeout(sock, deadline)
        block = sock.recv(min(size - len(data), 65536))
        _require(block)
        data.extend(block)
    return bytes(data)


def _send(sock, secret, kind, data, limit, deadline):
    _require(len(data) <= limit)
    header = _HEADER.pack(kind, len(data))
    signature = hmac.new(secret, header, "sha256")
    signature.update(data)
    _timeout(sock, deadline)
    sock.sendall(header + signature.digest())
    if data:
        _timeout(sock, deadline)
        sock.sendall(data)
    sock.shutdown(socket.SHUT_WR)


def _receive(sock, secret, limit, deadline):
    header = _read(sock, _HEADER.size, deadline)
    kind, size = _HEADER.unpack(header)
    _require(size <= limit)
    tag = _read(sock, 32, deadline)
    data = _read(sock, size, deadline)
    signature = hmac.new(secret, header, "sha256")
    signature.update(data)
    _require(hmac.compare_digest(signature.digest(), tag))
    _timeout(sock, deadline)
    _require(sock.recv(1) == b"")
    return kind, data


def _pack(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False, ensure_ascii=False).encode()


def _unpack(data):
    value = json.loads(data.decode())
    _require(_pack(value) == data)
    return value


def _stamp(source, value):
    _require(type(value) is list and len(value) == 5)
    generation, sid, count, epoch, boot = value
    return _admission(SimpleNamespace(app=source, generation=generation, sid=sid, count=count,
                                      epoch=epoch, boot=boot), source)


def _fields(hit):
    return [hit.identifier, hit.title, hit.snippet, hit.year, hit.size, hit.mime]


def _hit(source, stamp, fields):
    _require(type(fields) is list and len(fields) == 6)
    uid, title, snippet, year, size, mime = fields
    _require(type(uid) is str and _DOCUMENT.fullmatch(uid) and uid.startswith(f"{stamp[1]:08x}.")
             and type(title) is str and 0 < len(title) <= 577 and title.isprintable()
             and title not in (".", "..") and "/" not in title and "\\" not in title
             and type(snippet) is str and len(snippet) <= 400 and snippet.isprintable()
             and type(year) is str and re.fullmatch("[1-9][0-9]{0,3}", year)
             and type(size) is int and 0 <= size < 2**63
             and type(mime) is str and len(mime) <= 128 and mime.isprintable())
    return Hit(source, stamp, *fields)


def _dispatch(index, claim):
    _require(type(claim) is list and len(claim) == 4)
    source, actor, op, args = claim
    _require(source == index.source and actor_ok(actor) and type(args) is list)
    if op == "search":
        _require(len(args) == 4)
        page = index.search(actor, Query(*args))
        return _pack([page.stamp, page.more, [_fields(row) for row in page.hits]])
    if op == "check":
        index.check(actor, _stamp(source, args))
        return b""
    if op == "original":
        _require(len(args) == 5)
        stamp, uid, size, mime, digest = args
        admitted = _stamp(source, stamp)
        _require(type(uid) is str and _DOCUMENT.fullmatch(uid) and uid.startswith(f"{admitted[1]:08x}.")
                 and type(size) is int and 0 < size <= _LIMIT and mime in ("text/plain", "application/pdf")
                 and (digest is None or type(digest) is str and DIGEST.fullmatch(digest)))
        title = "document.txt" if mime == "text/plain" else "document.pdf"
        return index.original(actor, Hit(source, admitted, uid, title, "", "", size, mime), digest)
    _require(op == "evidence" and len(args) == 1 and type(args[0]) is str)
    login = Login(actor[0], source, actor[1], actor[2])
    if not args[0]:
        return _pack([probe(index._delivery, login), ""])
    _require(_DOCUMENT.fullmatch(args[0]))
    item, epoch = attest(index._delivery, login, args[0])
    return _pack([epoch, encode(item)])


def serve_one(sock, index, key):
    """Serve one connected private stream. The supervisor closes it on return."""
    try:
        _require(type(index) is Index and index._delivery.target.app == index.source)
        secret = _secret(index.source, key)
        start = monotonic()
        nonce = _read(sock, 32, start + 3)
        challenge = secrets.token_bytes(32)
        session = hmac.digest(secret, nonce + challenge, "sha256")
        _timeout(sock, start + 3)
        sock.sendall(challenge + hmac.digest(session, b"worker", "sha256"))
        kind, request = _receive(sock, session, _REQUEST, start + 3)
        _require(kind == b"Q")
        try:
            answer = _dispatch(index, _unpack(request))
            status = b"S"
        except (PermissionError, ValueError, TypeError, LookupError):
            status, answer = b"D", b""
        except Exception:
            status, answer = b"U", b""
        _send(sock, session, status, answer, _LIMIT, start + 15)
    except Exception:
        # A malformed frame, broken connection or timeout has no response.
        # Never send or log an exception carrying a handle, query or file.
        return


def _connect(path, deadline):
    endpoint = Path(path)
    info = endpoint.lstat()
    _require(endpoint.resolve(strict=True) == endpoint and stat.S_ISSOCK(info.st_mode)
             and not info.st_mode & 0o002)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        _timeout(sock, deadline)
        sock.connect(path)
        return sock
    except BaseException:
        sock.close()
        raise


class RemoteIndex(Index):
    """Console-side adapter. Configure the source, socket and key at startup."""

    def __init__(self, source, path, key):
        endpoint = PurePosixPath(path)
        _require(endpoint.anchor == "/" and len(endpoint.parts) > 1 and ".." not in endpoint.parts
                 and "\0" not in str(endpoint) and len(str(endpoint).encode()) <= 107)
        self.source = source
        self._path = str(endpoint)
        self._secret = _secret(source, key)

    def _call(self, actor, op, args, limit):
        _require(type(actor) in (tuple, list) and actor_ok(list(actor)))
        start = monotonic()
        try:
            with _connect(self._path, start + 3) as sock:
                nonce = secrets.token_bytes(32)
                sock.sendall(nonce)
                challenge = _read(sock, 32, start + 3)
                session = hmac.digest(self._secret, nonce + challenge, "sha256")
                _require(hmac.compare_digest(_read(sock, 32, start + 3), hmac.digest(session, b"worker", "sha256")))
                _send(sock, session, b"Q", _pack([self.source, actor, op, args]), _REQUEST, start + 3)
                status, answer = _receive(sock, session, limit, start + 15)
                if status == b"U":
                    raise RuntimeError()
                _require(status == b"S")
                return answer
        except PermissionError:
            raise PermissionError("Document unavailable") from None
        except Exception:
            raise RuntimeError("Document unavailable") from None

    def check(self, actor, stamp):
        _require(type(stamp) is tuple)
        self._call(actor, "check", stamp, 0)

    def search(self, actor, query):
        _require(type(query) is Query)
        args = [query.words, query.year, query.exact, query.offset]
        page = _unpack(self._call(actor, "search", args, _PAGE))
        _require(type(page) is list and len(page) == 3)
        raw, more, rows = page
        stamp = _stamp(self.source, raw)
        _require(type(more) is bool and type(rows) is list
                 and len(rows) <= min(PAGE_SIZE, max(0, stamp[2] - query.offset))
                 and (not more or len(rows) == PAGE_SIZE and query.offset < MAX_OFFSET
                      and query.offset + PAGE_SIZE < stamp[2]))
        hits = tuple(_hit(self.source, stamp, fields) for fields in rows)
        _require(len({row.identifier for row in hits}) == len(hits)
                 and (not query.year or all(row.year == query.year for row in hits)))
        return Page(hits, more, stamp)

    def original(self, actor, hit, expected=None):
        _require(type(hit) is Hit and hit.source == self.source and hit.available
                 and (expected is None or type(expected) is str and DIGEST.fullmatch(expected)))
        args = [hit.stamp, hit.identifier, hit.size, hit.mime, expected]
        data = self._call(actor, "original", args, hit.size)
        _require(len(data) == hit.size and (expected is None or sha256(data).hexdigest() == expected))
        return data

    def evidence(self, actor, doc=""):
        _require(type(doc) is str and (not doc or _DOCUMENT.fullmatch(doc)))
        result = _unpack(self._call(actor, "evidence", [doc], _REQUEST))
        _require(type(result) is list and len(result) == 2)
        epoch, encoded = result
        _require(type(epoch) is str and re.fullmatch("[a-f0-9]{32}", epoch)
                 and type(encoded) is str and bool(doc) == bool(encoded))
        item = decode(encoded) if encoded else None
        if item is not None:
            _require(item.source == self.source and item.scope == "public" and item.title == f"Document {doc}"
                     and item.locator.startswith(f"{self.source} · Document {doc} · Bytes 0–"))
        return "public", epoch, item
