"""Runtime admission for the Console document reader, separate from native viewer availability."""

from contextlib import closing
import json
import socket
from threading import Timer
from time import monotonic

from .document_reference import _PROBE_SECONDS, _TARGETS, _admission, _length, _remaining, _require
from .document_search import Index, _distinct


# Add an exact combination only after rehearsing its index, hits, files and citations.
# Metadata detects incompatible deployments. It cannot establish binary provenance.
REHEARSED = frozenset({("4.2.3", "elasticsearch", "8.19.17")})
_MAX_INFO = 65536


def _stop(sock):
    # A per-read timeout alone would allow indefinitely trickling response headers.
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _info(delivery, deadline):
    with closing(delivery.connect()) as conn:
        conn.timeout = _remaining(deadline)
        conn.request("GET", "/i", headers={"Accept-Encoding": "identity", "Connection": "close"})
        sock = conn.sock
        sock.settimeout(_remaining(deadline))
        timer = Timer(max(0, deadline - monotonic()), _stop, (sock,))
        timer.daemon = True
        timer.start()
        try:
            with closing(conn.getresponse()) as response:
                left = _length(response)
                _require(left <= _MAX_INFO and response.headers.get_content_type() == "application/json")
                raw = bytearray()
                while left:
                    sock.settimeout(_remaining(deadline))
                    chunk = response.fp.read1(left)
                    _require(type(chunk) is bytes and 0 < len(chunk) <= left)
                    raw.extend(chunk)
                    left -= len(chunk)
                sock.settimeout(_remaining(deadline))
                if not response.will_close:
                    sock.shutdown(socket.SHUT_WR)
                _require(response.fp.read1(1) == b"")
        finally:
            timer.cancel()
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_distinct, parse_constant=lambda _: _require(False))


def verify_engine(delivery, selected=None):
    """Check one fixed worker's current publication and engine. No input comes from the browser.

    Use at startup and as the document worker's verify(selected) callback. Keep
    grant checks and deployment artifact pins in place independently.
    """
    try:
        deadline = monotonic() + _PROBE_SECONDS
        target = delivery.target
        source = target.app
        _require(type(target.port) is int and (target.prefix, target.port, target.host, target.index,
                                              target.root, target.label) == _TARGETS[source])
        stamp = _admission(delivery.selection(), source)
        _require(selected is None or _admission(selected, source) == stamp)
        info = _info(delivery, deadline)
        _require((info["version"], info["searchBackend"], info["esVersion"]) in REHEARSED
                 and info["esIndex"] == target.index and type(info["indices"]) is list)
        item, = info["indices"]
        _require(type(item["id"]) is int and item["id"] == stamp[1]
                 and item["root"] == target.root and item["name"] == target.label)
        _require(_admission(delivery.selection(), source) == stamp)
        _remaining(deadline)
    except Exception:
        raise PermissionError("Document engine unavailable") from None


class _Reader:
    """Require the reviewed engine contract on every read, leaving native delivery unchanged."""

    def __init__(self, delivery):
        self.target, self.host, self.checker = delivery.target, delivery.host, delivery.checker
        self.connect, self.selection = delivery.connect, delivery.selection

    def verify(self, selected):
        verify_engine(self, selected)


def compatible_index(source, delivery):
    return Index(source, _Reader(delivery))
