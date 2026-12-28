"""A bounded, read-only SIST2 client for one admitted collection.

Use only with an operator-selected delivery. No request supplies an endpoint,
an index name, a path, an Elasticsearch expression, a role or a login.
"""
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
import socket
import unicodedata

from .access import Login
from .case_reference import DOCUMENTS
from .document_reference import _BLOCK, _LIMIT, _Observation, _length, _remaining, _require

PAGE_SIZE = 10
MAX_OFFSET = 990
_MAX_JSON = 256 * 1024
_MAX_TEXT = 8000
_DOCUMENT = re.compile(r"[0-9a-f]{8}[.][0-9a-f]{8}")


@dataclass(frozen=True, repr=False)
class Query:
    words: str
    year: str = ""
    exact: bool = False
    offset: int = 0

    def __post_init__(self):
        _require(type(self.words) is str and 1 <= len(self.words) <= 120
                 and self.words.isprintable() and self.words == self.words.strip()
                 and any(c.isalnum() for c in self.words)
                 and type(self.year) is str and (self.year == "" or
                     re.fullmatch("[0-9]{4}", self.year) and 1970 <= int(self.year) <= 2100)
                 and type(self.exact) is bool and type(self.offset) is int
                 and 0 <= self.offset <= MAX_OFFSET and self.offset % PAGE_SIZE == 0)

    def payload(self, sid):
        _require(type(sid) is int and 0 <= sid < 2**32)
        filters = [{"term": {"index": str(sid)}}]
        if self.year:
            def start(year):
                return int(datetime(year, 1, 1, tzinfo=timezone.utc).timestamp())
            year = int(self.year)
            filters.append({"range": {"mtime": {"gte": start(year), "lt": start(year + 1),
                                                "format": "epoch_second"}}})
        match = {"query": self.words, "fields": ["name", "content"]}
        if self.exact:
            match["type"] = "phrase"
        else:
            match["operator"] = "and"
        return {"query": {"bool": {"filter": filters, "must": [{"multi_match": match}]}},
                "size": PAGE_SIZE + 1, "from": self.offset, "timeout": "1500ms", "sort": ["_score", "_doc"],
                "_source": ["index", "name", "extension", "mtime", "mime", "size"],
                "highlight": {"pre_tags": [""], "post_tags": [""],
                              "fields": {"content": {"fragment_size": 200, "number_of_fragments": 1}}}}


@dataclass(frozen=True, repr=False)
class Hit:
    source: str
    stamp: tuple
    identifier: str
    title: str
    snippet: str
    year: str
    size: int
    mime: str

    @property
    def available(self):
        return (0 < self.size <= _LIMIT and
                (self.mime, self.title.rpartition(".")[2].lower()) in
                {("text/plain", "txt"), ("application/pdf", "pdf")})


@dataclass(frozen=True, repr=False)
class Page:
    hits: tuple
    more: bool
    stamp: tuple


def _distinct(pairs):
    value = dict(pairs)
    _require(len(value) == len(pairs))
    return value


def _clean(text, maximum):
    _require(type(text) is str and len(text) <= maximum)
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def _hit(row, index, source, stamp):
    _require(type(row) is dict and row["_index"] == index)
    uid, obj = row["_id"], row["_source"]
    _require(type(uid) is str and _DOCUMENT.fullmatch(uid) and uid.startswith(f"{stamp[1]:08x}.")
             and type(obj) is dict and type(obj["index"]) is int and obj["index"] == stamp[1])
    name = _clean(obj["name"], 512)
    ext = _clean(obj.get("extension", ""), 64)
    _require(name and not any(c in name + ext for c in ("/", "\\"))
             and name not in (".", "..") and "." not in ext)
    title = name + ("." + ext if ext else "")
    size, modified = obj["size"], obj["mtime"]
    _require(type(size) is int and 0 <= size < 2**63 and type(modified) is int
             and -62135596800 <= modified <= 253402300799)
    year = str(datetime.fromtimestamp(modified, tz=timezone.utc).year)
    mime = _clean(obj.get("mime") or "", 128)
    fragments = row.get("highlight", {}).get("content", [])
    _require(type(fragments) is list and len(fragments) <= 1)
    snippet = _clean(fragments[0], 16384)[:400] if fragments else ""
    return Hit(source, stamp, uid, title, snippet, year, size, mime)


def _decode(raw, index, source, stamp, query):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_distinct, parse_constant=lambda x: _require(False))
    shards = data["_shards"]
    _require(data["timed_out"] is False and data.get("terminated_early", False) is False and "error" not in data
             and all(type(shards[k]) is int for k in ("failed", "total", "successful"))
             and shards["failed"] == 0 and shards["total"] == shards["successful"] > 0)
    rows = data["hits"]["hits"]
    _require(type(rows) is list and len(rows) <= min(PAGE_SIZE + 1, max(0, stamp[2] - query.offset)))
    hits = tuple(_hit(r, index, source, stamp) for r in rows)
    _require(len({hit.identifier for hit in hits}) == len(hits))
    _require(not query.year or all(hit.year == query.year for hit in hits))
    return Page(hits[:PAGE_SIZE], len(hits) > PAGE_SIZE and query.offset < MAX_OFFSET, stamp)


def _receive(guard, payload=None):
    """Buffer a complete fixed route before releasing anything to the web tier."""
    search = payload is not None
    _require(search == (guard.document_id is None))
    headers = {"Host": guard.identity[1], "X-Forwarded-Prefix": guard.delivery.target.prefix,
               "X-Forwarded-Proto": "https", "Accept-Encoding": "identity", "Connection": "close"}
    if search:
        headers["Content-Type"] = "application/json"
    output = bytearray()
    with closing(guard.delivery.connect()) as conn:
        conn.timeout = _remaining(guard.deadline)
        if search:
            conn.request("POST", "/es", body=json.dumps(payload).encode("ascii"), headers=headers)
        else:
            conn.request("GET", "/f/" + guard.document_id, headers=headers)
        sock = conn.sock
        sock.settimeout(_remaining(guard.deadline))
        with closing(conn.getresponse()) as response:
            left = _length(response)
            if search:
                _require(left <= _MAX_JSON and response.headers.get_content_type() == "application/json")
            guard.recheck()
            stream = response.fp
            while left:
                sock.settimeout(_remaining(guard.deadline))
                block = stream.read1(min(_BLOCK, left))
                _require(type(block) is bytes and 0 < len(block) <= min(_BLOCK, left))
                guard.recheck()
                output.extend(block)
                left -= len(block)
            sock.settimeout(_remaining(guard.deadline))
            if not response.will_close:
                sock.shutdown(socket.SHUT_WR)
            _require(stream.read1(1) == b"")
    guard.verify()
    return bytes(output)


class Index:
    """Server-configured binding. Recheck the source and admission around each read."""

    def __init__(self, source, delivery):
        _require(source in DOCUMENTS and delivery.target.app == source)
        self.source = source
        self._delivery = delivery

    def _guard(self, actor, stamp=None, item=None):
        uid, role, session = actor
        _require(self._delivery.target.app == self.source)
        guard = _Observation(self._delivery, Login(uid, self.source, role, session), document_id=item)
        _require(stamp is None or guard.stamp == stamp)
        return guard

    def check(self, actor, stamp):
        self._guard(actor, stamp)

    def search(self, actor, query):
        _require(type(query) is Query)
        try:
            guard = self._guard(actor)
            raw = _receive(guard, query.payload(guard.selected.sid))
            return _decode(raw, guard.delivery.target.index, self.source, guard.stamp, query)
        except PermissionError:
            raise PermissionError("Search unavailable") from None
        except Exception:
            raise RuntimeError("Search unavailable") from None

    def original(self, actor, hit, expected=None):
        _require(type(hit) is Hit and hit.source == self.source and hit.available)
        try:
            guard = self._guard(actor, hit.stamp, hit.identifier)
            data = _receive(guard)
            _require(len(data) == hit.size and (expected is None or sha256(data).hexdigest() == expected))
            if hit.mime == "application/pdf":
                _require(data.startswith(b"%PDF-"))
            else:
                _require(b"\0" not in data)
                data.decode("utf-8-sig")
            return data
        except PermissionError:
            raise PermissionError("Original unavailable") from None
        except Exception:
            raise RuntimeError("Original unavailable") from None


def extract(hit, data, page):
    """Only explicit form-feed breaks in original text establish page boundaries."""
    _require(type(page) is int and 1 <= page <= 500)
    if hit.mime == "application/pdf":
        _require(page == 1)
        return dict(text=hit.snippet, page=None, pages=None, previous=False, next=False, truncated=True)
    text = data.decode("utf-8-sig")
    count = text.count("\f") + 1
    _require(page <= min(count, 500))
    start = 0
    for _ in range(page - 1):
        start = text.index("\f", start) + 1
    stop = text.find("\f", start)
    stop = len(text) if stop < 0 else stop
    plain = "".join(c if c in "\t\n" or unicodedata.category(c)[0] != "C" else " "
                    for c in text[start:min(start + _MAX_TEXT, stop)])
    return dict(text=plain, page=page if count > 1 else None, pages=count if count > 1 else None,
                previous=page > 1, next=page < min(count, 500), truncated=stop - start > _MAX_TEXT or count > 500)
