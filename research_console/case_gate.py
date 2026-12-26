"""One source, one socket request, no durable session or case state.

Run each service under its own source identity. Only the Console case
worker can connect. No browser credentials, arbitrary paths, SQL or file
contents cross the socket. The source verifies its own User Manager handle.
"""

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import sys
import time
from uuid import UUID

from .case_reference import SOURCES, DOCUMENTS, TOKEN, decode, encode, osint_scope


def _require(ok):
    if not ok:
        raise PermissionError("Reference unavailable")


def _read(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        _require(part)
        data.extend(part)
    return bytes(data)


def _send(sock, key, label, obj):
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
    _require(0 < len(data) <= 8192)
    tag = hmac.digest(key, label + data, "sha256")
    sock.sendall(struct.pack("!I", len(data)) + tag + data)


def _receive(sock, key, label, maximum):
    size, = struct.unpack("!I", _read(sock, 4))
    _require(0 < size <= maximum)
    tag, data = _read(sock, 32), _read(sock, size)
    _require(hmac.compare_digest(tag, hmac.digest(key, label + data, "sha256")))
    return json.loads(data.decode())


def _valid(source, actor, document):
    _require(source in SOURCES and type(actor) is list and len(actor) == 3
             and all(type(x) is str for x in actor)
             and str(UUID(actor[0])) == actor[0] and UUID(actor[0]).int
             and actor[1] in ("User", "Admin") and TOKEN.fullmatch(actor[2]))
    _require(type(document) is str and (not document or
             source in DOCUMENTS and re.fullmatch(r"[0-9a-f]{8}[.][0-9a-f]{8}", document)))


def _transport(key):
    _require(type(key) is str and TOKEN.fullmatch(key))
    return hmac.digest(key.encode(), b"rc-case-source-socket-v1", "sha256")


def exchange(sock, key, source, actor, document=""):
    _valid(source, actor, document)
    secret = _transport(key)
    challenge, nonce = _read(sock, 32), secrets.token_bytes(32)
    _send(sock, secret, b"select" + challenge, [nonce.hex(), source, actor, document, int(time.time())])
    result = _receive(sock, secret, b"reply" + challenge + nonce, 8192)
    _require(type(result) is list and len(result) == 3)
    scope, epoch, data = result
    _require(type(scope) is str and type(epoch) is str and type(data) is str
             and (scope == "public" if source != "osint" else re.fullmatch("[0-9a-f]{64}", scope))
             and (re.fullmatch("[0-9a-f]{32}", epoch) if source in DOCUMENTS else epoch == "")
             and bool(data) == bool(document))
    ref = decode(data) if data else None
    if ref is not None:
        _require(ref.source == source and ref.scope == scope and ref.title == f"Document {document}"
                 and ref.locator.startswith(f"{source} · Document {document} · Bytes 0–"))
    return scope, epoch, ref


def request(key, source, actor, document=""):
    _valid(source, actor, document)
    path = Path(f"/run/rc-cite-{source}.sock")
    st = path.lstat()
    _require(st.st_uid == 0 and st.st_gid == os.getegid() and st.st_mode == stat.S_IFSOCK | 0o660)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(15 if document else 5)
        sock.connect(str(path))
        return exchange(sock, key, source, actor, document)


def serve(sock, key, source, authorize):
    secret = _transport(key)
    challenge = secrets.token_bytes(32)
    sock.sendall(challenge)
    claim = _receive(sock, secret, b"select" + challenge, 600)
    _require(type(claim) is list and len(claim) == 5)
    nonce, app, actor, document, issued = claim
    _require(app == source and type(nonce) is str and re.fullmatch("[a-f0-9]{64}", nonce)
             and type(issued) is int and 0 <= time.time() - issued < 5)
    _valid(source, actor, document)
    scope, epoch, ref = authorize(actor, document)
    _require(0 <= time.time() - issued < (15 if document else 5))
    _send(sock, secret, b"reply" + challenge + bytes.fromhex(nonce),
          [scope, epoch, encode(ref) if ref is not None else ""])


def _credential(name):
    base = Path(os.environ["CREDENTIALS_DIRECTORY"])
    p = base / name
    st = p.lstat()
    _require(p.is_absolute() and p.resolve(strict=True) == p and stat.S_ISREG(st.st_mode)
             and st.st_uid in (0, os.geteuid()) and st.st_nlink == 1 and st.st_size == 43
             and not st.st_mode & 0o227)
    return p.read_text(encoding="ascii")


def _authorize(source):
    # The service package contains only the reviewed User Manager client and
    # the required source-specific checks. No writable Python import paths.
    from usermgr_client import Revalidator, SessionIdentity
    origin = os.environ["RC_MANAGER_ORIGIN"]
    _require(re.fullmatch("https://[a-z0-9.-]+", origin))
    checker = Revalidator(origin, source, _credential("recheck"))

    def check(actor, document):
        uid, role, handle = actor
        identity = SessionIdentity(uid, role, source, handle)
        _require(checker.is_active(identity) is True)
        if source in DOCUMENTS:
            from delivery import Delivery, TARGETS
            from .document_reference import probe, attest
            target = TARGETS[source]
            service = Delivery(target, f"{origin[8:]}:{target.port}", checker)
            if document:
                item, epoch = attest(service, identity, document)
                return "public", epoch, item
            return "public", probe(service, identity), None
        if source == "osint":
            # Only existing, unsealed, owner-bound workspaces qualify. Both
            # approved providers are available to both roles at this revision.
            for name, digest in (
                ("workspaces.py", "7e6bd6652d10c73865f579e08400f845754e5e85f41f7d18c5686d0d3945d867"),
                ("access.py", "e3021d001a6d2c5b4f2637564efa05d2df8a37584d4cf408b53aa63a5bf4290d"),
            ):
                path = Path("/opt/rc-intelligence-worker-m107/source/osint") / name
                _require(path.resolve(strict=True) == path and path.stat().st_uid == 0
                         and hashlib.sha256(path.read_bytes()).hexdigest() == digest)
            import workspaces
            _require(Path(workspaces.__file__).resolve(strict=True) ==
                     Path(__file__).resolve().parents[1] / "workspaces.py")
            _require(hashlib.sha256(Path(workspaces.__file__).read_bytes()).hexdigest() ==
                     "7e6bd6652d10c73865f579e08400f845754e5e85f41f7d18c5686d0d3945d867")
            directory = workspaces.lookup(Path("/var/lib/osint/workspaces"), uid)
            scope = osint_scope(uid, directory)
            _require(checker.is_active(identity) is True)
            return scope, "", None
        return "public", "", None
    return check


def main():
    import pwd
    source = os.environ["RC_CASE_SOURCE"]
    _require(source in SOURCES and os.geteuid() != 0 and sys.flags.isolated)
    with socket.socket(fileno=0) as sock:
        sock.settimeout(4)
        _require(sock.family == socket.AF_UNIX and sock.getsockname() == f"/run/rc-cite-{source}.sock")
        _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        _require(uid == pwd.getpwnam("research-console").pw_uid)
        try:
            serve(sock, _credential("rc-case"), source, _authorize(source))
        except (PermissionError, TimeoutError, ConnectionError):
            # Denial is an expected result. EOF cannot pass reply verification.
            return
