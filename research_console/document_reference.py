"""Bounded file observations inside one independently authorized search worker.

The caller supplies the installed delivery and its trusted actor. The process
supervisor must also bound blocking calls in the existing verifier and checker.
No search, filesystem path, redirect, preview or partial response is accepted.
"""

from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
import re
import socket
from time import monotonic
from uuid import UUID

from .case_reference import Reference


_LIMIT = 16 * 1024 * 1024
_BLOCK = 65536
_SECONDS = 10
_PROBE_SECONDS = 3
_IO_SECONDS = 2
# Review a changed upstream deployment before allowing it to issue citations.
_TARGETS = {
    "filestore": ("/sist2-api", 8444, None, None, None, None),
    "legiview-search": ("/legiview-search", 8445, None, None, None, None),
}
_HEX = re.compile(r"[a-f0-9]{32}")
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def _require(ok):
    if not ok:
        raise PermissionError("Unavailable")


def _remaining(deadline):
    left = deadline - monotonic()
    _require(left > 0)
    return min(left, _IO_SECONDS)


def _identity(delivery, actor):
    t = delivery.target
    _require(type(t.app) is str and t.app in _TARGETS and type(t.port) is int
             and (t.prefix, t.port, t.host, t.index, t.root, t.label) == _TARGETS[t.app])
    host, _, port = delivery.host.rpartition(":")
    _require(type(delivery.host) is str and len(host) <= 253 and port == str(t.port)
             and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split(".")))
    _require(type(actor.app_id) is str and actor.app_id == t.app
             and type(actor.role) is str and actor.role in ("User", "Admin")
             and type(actor.session_id) is str and re.fullmatch(r"[A-Za-z0-9_-]{32,128}", actor.session_id)
             and type(actor.user_id) is str and len(actor.user_id) == 36)
    account = UUID(actor.user_id)
    _require(account.int and str(account) == actor.user_id)
    return t.app, delivery.host, actor.user_id, actor.session_id, actor.role


def _admission(selected, app):
    # The installed selection() also checks receipt ownership, boot and canonical encoding.
    _require(type(selected.app) is str and selected.app == app and type(selected.sid) is int
             and 0 <= selected.sid < 2**32 and type(selected.count) is int and 0 < selected.count < 2**63
             and type(selected.generation) is str
             and re.fullmatch(r"auto-[a-f0-9]{32}|[0-9]{8}-[0-9]{6}", selected.generation)
             and all(type(s) is str and _HEX.fullmatch(s) for s in (selected.epoch, selected.boot)))
    return selected.generation, selected.sid, selected.count, selected.epoch, selected.boot


def _length(response):
    _require(response.status == 200 and response.version in (10, 11)
             and not response.chunked and not response.headers.defects)
    fields = {}
    for name, value in response.getheaders():
        key = name.lower()
        _require(_TOKEN.fullmatch(name) and key not in fields and re.fullmatch(r"[ -~\x80-\xff]*", value))
        fields[key] = value
    _require(not fields.keys() & {"transfer-encoding", "content-transfer-encoding", "trailer", "content-range",
                                  "location", "content-location", "refresh", "upgrade", "set-cookie"}
             and fields.get("connection", "close").lower() == "close"
             and fields.get("content-encoding", "identity").lower() == "identity")
    # Reject viewer fallbacks and multipart or error wrappers. Never use a
    # Content-Disposition filename, a MIME description or an ETag as evidence.
    major, subtype = fields["content-type"].partition(";")[0].strip().lower().split("/")
    _require(_TOKEN.fullmatch(major) and _TOKEN.fullmatch(subtype) and major != "multipart"
             and (major, subtype) not in {("text", "html"), ("application", "xhtml+xml"),
                                          ("application", "problem+json"), ("application", "problem+xml")})
    size = fields["content-length"]
    _require(re.fullmatch(r"[1-9][0-9]{0,7}", size) and int(size) == response.length <= _LIMIT)
    return int(size)


class _Observation:
    def __init__(self, delivery, actor, expected_epoch="", document_id=None):
        self.deadline = monotonic() + (_PROBE_SECONDS if document_id is None else _SECONDS)
        if document_id is not None:
            _require(type(document_id) is str and re.fullmatch(r"[0-9a-f]{8}[.][0-9a-f]{8}", document_id))
        self.document_id = document_id
        self.delivery, self.actor = delivery, actor
        self.identity = _identity(delivery, actor)
        self.app = self.identity[0]
        self._grant()
        self.selected = delivery.selection()
        self.stamp = _admission(self.selected, self.app)
        self.epoch = self.selected.epoch
        _require(type(expected_epoch) is str and expected_epoch in ("", self.epoch))
        if document_id is not None:
            _require(document_id[:8] == f"{self.selected.sid:08x}")
        self.verify()

    def _grant(self):
        _remaining(self.deadline)
        _require(_identity(self.delivery, self.actor) == self.identity
                 and self.delivery.checker.is_active(self.actor) is True
                 and _identity(self.delivery, self.actor) == self.identity)
        _remaining(self.deadline)

    def recheck(self):
        self._grant()
        _require(_admission(self.delivery.selection(), self.app) == self.stamp)
        _remaining(self.deadline)

    def verify(self):
        _remaining(self.deadline)
        _require(self.delivery.verify(self.selected) is None)
        self.recheck()

    def read(self):
        _require(self.document_id is not None)
        headers = {"Host": self.identity[1], "X-Forwarded-Prefix": self.delivery.target.prefix,
                   "X-Forwarded-Proto": "https", "Accept-Encoding": "identity", "Connection": "close"}
        digest = sha256()
        with closing(self.delivery.connect()) as conn:
            conn.timeout = _remaining(self.deadline)
            conn.request("GET", "/f/" + self.document_id, headers=headers)
            # HTTPConnection can detach its socket on a Connection: close reply.
            sock = conn.sock
            sock.settimeout(_remaining(self.deadline))
            with closing(conn.getresponse()) as response:
                size = left = _length(response)
                self.recheck()
                # HTTPResponse.read() stops at Content-Length, which can hide
                # a longer original. The parser has verified the headers. On
                # this dedicated close-only identity connection, also require
                # the buffered body to end exactly at the declared length.
                stream = response.fp
                while left:
                    sock.settimeout(_remaining(self.deadline))
                    length = min(left, _BLOCK)
                    part = stream.read1(length)
                    _require(type(part) is bytes and 0 < len(part) <= length)
                    self.recheck()
                    digest.update(part)
                    left -= len(part)
                    del part
                sock.settimeout(_remaining(self.deadline))
                if not response.will_close:
                    # SIST2 can leave an HTTP/1.1 file response open even
                    # after Connection: close. Signal no further requests
                    # only after the declared body. Keep receiving so an
                    # overlong body, a reset or a missing EOF still fails.
                    sock.shutdown(socket.SHUT_WR)
                _require(stream.read1(1) == b"")
        self.verify()
        return size, digest.hexdigest()


def probe(delivery, actor) -> str:
    """Return the current admission epoch only after a verified same-app check."""
    try:
        return _Observation(delivery, actor).epoch
    except Exception:
        # Never propagate wire fragments, account identifiers or server messages.
        pass
    raise PermissionError("Unavailable")


def attest(delivery, actor, document_id: str, *, expected_epoch="") -> tuple[Reference, str]:
    """Hash one complete file-route response for an explicit, current identifier."""
    try:
        _require(document_id is not None)
        observation = _Observation(delivery, actor, expected_epoch, document_id)
        size, digest = observation.read()
        generation, sid = observation.stamp[:2]
        ref = Reference(
            observation.app, "public", f"Document {document_id}",
            f"{observation.app} · Document {document_id} · Bytes 0–{size - 1} inclusive",
            f"Generation {generation} · Scan {sid:08x}", digest,
            datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            f"SHA-256 of all {size:,} bytes served by the file route at observation time. "
            "No file copy is retained. This does not prove authorship, publication date or future availability.",
        )
        _remaining(observation.deadline)
        return ref, observation.epoch
    except Exception:
        pass
    raise PermissionError("Unavailable")
