"""Request-local source checks and bounded, one-use case review receipts."""

from dataclasses import dataclass, replace
import re
import secrets
from threading import Lock, Timer
import time

from .case_gate import request
from .case_reference import DOCUMENTS, LABELS, PANELS, SOURCES, SPECIALISTS, TOKEN, Reference, encode, redeem


def _require(ok):
    if not ok:
        raise PermissionError("Evidence unavailable")


def _document(manager, source, text):
    _require(source in DOCUMENTS and type(text) is str and len(text) < 400)
    base = manager + (":8444/sist2-api/" if source == "filestore" else ":8445/legiview-search/")
    # Never request the supplied URL. Only the validated identifier below is sent.
    for prefix in ("f/", "p/"):
        if text.startswith(base + prefix):
            text = text[len(base + prefix):]
            break
    _require(re.fullmatch(r"[0-9a-f]{8}[.][0-9a-f]{8}", text))
    return text


@dataclass(frozen=True)
class _Selection:
    binding: bytes
    stamp: str
    item: Reference
    document: str
    epoch: str
    expires: float


class Evidence:
    """One worker. Restart, expiry or eviction simply requires a fresh review."""

    def __init__(self, keys, transport=request, clock=time.time):
        _require(set(keys) == set(SOURCES) and all(TOKEN.fullmatch(k) for k in keys.values())
                 and len(set(keys.values())) == len(keys))
        self.keys = dict(keys)
        self.transport = transport
        self.clock = clock
        self._lock = Lock()
        self._pending = {}
        self._claimed = {}
        self._scheduled = False

    def session(self, actors, binding):
        return Access(self, actors, binding)

    def _schedule(self):
        if (self._pending or self._claimed) and not self._scheduled:
            timer = Timer(5, self._cleanup)
            timer.daemon = True
            timer.start()
            self._scheduled = True

    def _cleanup(self):
        with self._lock:
            self._scheduled = False
            self._expire()
            self._schedule()

    def _expire(self):
        now = self.clock()
        for key, item in list(self._pending.items()):
            if item.expires <= now:
                del self._pending[key]
        for key, expiry in list(self._claimed.items()):
            if expiry <= now:
                del self._claimed[key]

    def stage(self, selection, *, claim=None, until=None):
        with self._lock:
            self._expire()
            _require(self.clock() < selection.expires)
            if claim is not None:
                _require(claim not in self._claimed and len(self._claimed) < 4096)
                self._claimed[claim] = until
            mine = [k for k, v in self._pending.items() if v.binding == selection.binding]
            if len(mine) >= 4:
                del self._pending[mine[0]]
            if len(self._pending) >= 128:
                del self._pending[next(iter(self._pending))]
            receipt = secrets.token_urlsafe(32)
            self._pending[receipt] = selection
            self._schedule()
            return receipt

    def consume(self, receipt, binding, stamp):
        _require(TOKEN.fullmatch(receipt))
        with self._lock:
            self._expire()
            value = self._pending.get(receipt)
            _require(value is not None and value.binding == binding and value.stamp == stamp)
            return self._pending.pop(receipt)


class Access:
    def __init__(self, broker, actors, binding):
        self.broker, self.actors, self.binding = broker, actors, binding
        self.panels = tuple(LABELS[k] for k in PANELS if k in actors)
        self.documents = {k: LABELS[k] for k in DOCUMENTS if k in actors}
        self.labels = LABELS
        self._checks = {}
        self._expires = None

    def _ask(self, source, document=""):
        _require(source in SOURCES and source in self.actors)
        return self.broker.transport(self.broker.keys[source], source, self.actors[source], document)

    def permits(self, source, scope):
        if source in SPECIALISTS:
            # The web gate verifies BOTH financial grants and their current
            # scopes before opening the vault, before commit and on delivery.
            return scope == "public" and all(app in self.actors for app in SPECIALISTS)
        if source not in SOURCES or source not in self.actors:
            return False
        if source not in self._checks:
            try:
                current, epoch, _ = self._ask(source)
                self._checks[source] = current, epoch
            except Exception:
                self._checks[source] = None
        result = self._checks[source]
        return result is not None and result[0] == scope

    def recheck(self):
        for source, expected in self._checks.items():
            if expected is not None:
                _require(self._ask(source)[:2] == expected)
        if self._expires is not None:
            _require(self.broker.clock() < self._expires)

    def _observe(self, source, document):
        _require(self.permits(source, "public"))
        scope, epoch, item = self._ask(source, document)
        _require((scope, epoch) == self._checks[source] and item.source == source and item.scope == scope)
        encode(item)
        return item

    def preview(self, stamp, manager, form):
        document = ""
        expiry = self.broker.clock() + 60
        if "reference" in form:
            code = form["reference"].strip()
            source = code.partition(".")[2].partition(".")[0]
            _require(source in PANELS and source in self.actors)
            item, until = redeem(code, source, self.actors[source], self.broker.keys[source])
            expiry = min(expiry, until)
            _require(self.permits(source, item.scope))
        else:
            source = form["collection"]
            document = _document(manager, source, form["document"].strip())
            item = self._observe(source, document)
        epoch = self._checks[source][1]
        token = self.broker.stage(_Selection(self.binding, stamp, item, document, epoch, expiry))
        return dict(receipt=token, item=item)

    def confirm(self, stamp, receipt):
        value = self.broker.consume(receipt, self.binding, stamp)
        item = value.item
        if item.source in SPECIALISTS:
            _require(stamp.startswith("result:") and self.permits(item.source, item.scope))
            self._expires = value.expires
            self.recheck()
            return item
        _require(self.permits(item.source, item.scope) and self._checks[item.source][1] == value.epoch)
        if value.document:
            current = self._observe(item.source, value.document)
            _require(replace(current, observed=item.observed) == item)
        self._expires = value.expires
        self.recheck()
        return item

    def stage_result(self, item, stamp, claim, until):
        _require(stamp.startswith("result:") and item.source in SPECIALISTS
                 and self.permits(item.source, item.scope))
        expiry = min(self.broker.clock() + 180, until)
        self._expires = expiry
        return self.broker.stage(_Selection(self.binding, stamp, item, "", "", expiry),
                                 claim=claim, until=until)
