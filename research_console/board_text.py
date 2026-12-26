"""Literal search over independently reviewed text from a small set of public agenda PDFs."""

from hashlib import sha256
import json
from pathlib import Path
import re
from unicodedata import normalize

from .education_files import BoardFiles, _IDS, _read, version_request
from .module_api import checked_batch
from .module_bundles import EDSCANNER
from .module_edscanner import _PATH


_MAX_CATALOG = 16 * 1024
_MAX_TEXT = 512 * 1024
_NAME = re.compile(r"or-([0-9]{7})/agenda-([0-9]{4}-[0-9]{2}-[0-9]{2})\.pdf")
_FIELDS = {*_IDS, "size_bytes", "file_sha256"}


def _require(ok):
    if not ok:
        raise ValueError("Board text unavailable")


def _unique(items):
    result = dict(items)
    _require(len(result) == len(items))
    return result


def _entries(body, files):
    entries = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
    _require(type(entries) is list and 1 <= len(entries) <= 4)
    names, versions = set(), set()
    for item in entries:
        _require(type(item) is dict and item.keys() == {"file", "record", "text_sha256"})
        name, record, digest = item["file"], item["record"], item["text_sha256"]
        _require(type(name) is str and _NAME.fullmatch(name) and name not in names
                 and type(digest) is str and re.fullmatch("[a-f0-9]{64}", digest)
                 and type(record) is dict and record.keys() == _FIELDS
                 and all(type(v) is str for v in record.values()) and record["version_id"] not in versions)
        request = version_request(record.keys(), record.values())
        _require(request and files.supports(request, name=name))
        names.add(name)
        versions.add(record["version_id"])
    return entries


def _published(adapter, item):
    """Check the same visible pages that an investigator can follow from the report."""
    record = item["record"]
    nces, date = _NAME.fullmatch(item["file"]).groups()

    def row(tool, params, key):
        batch = checked_batch(adapter.run(tool, params), EDSCANNER, tool)
        index = batch.columns.index(key)
        match, = [r for r in batch.rows if r[index] == record[key]]
        result = dict(zip(batch.columns, match, strict=True))
        _require(all(result[k] == record[k] for k in _FIELDS.intersection(result)))
        return result

    district = {"district_id": record["district_id"]}
    directory = row("districts", {"state": "OR", "agency_id_nces": nces}, "district_id")
    _require(directory["state"] == "OR" and directory["agency_id_nces"] == nces)
    source = row("board_sources", district, "board_source_id")
    _require(source["source_status"] in ("manual_review", "working"))
    meeting = row("board_meetings", dict(district, year=date[:4]), "meeting_id")
    _require(meeting["status"] == "published" and meeting["meeting_date"] == date)
    doc = row("board_documents", {"meeting_id": record["meeting_id"]}, "document_id")
    _require(doc["document_type"] == "agenda" and doc["text_extraction_status"] == "extracted"
             and doc["file_sha256"] == record["file_sha256"] and doc["size_bytes"] == record["size_bytes"])
    version = row("document_versions", {"document_id": record["document_id"]}, "version_id")
    _require(version.items() >= record.items() and version["text_extraction_status"] == "extracted")
    return dict({k: version[k] for k in _IDS}, agency_name=version["agency_name"], meeting_date=date)


def _text(path, digest):
    body = _read(path, _MAX_TEXT)
    _require(sha256(body).hexdigest() == digest)
    text = normalize("NFKC", body.decode("utf-8"))
    _require(all(c.isprintable() or c in "\t\r\n\f" for c in text)
             and not re.search(r"<\s*[a-zA-Z/!?]", text))
    # Omit links, paths and contact addresses before matching. A phrase cannot
    # accidentally span an omission, even if the omitted word is only punctuation.
    words = ["\0" if "/" in w or "@" in w or _PATH.search(w) else w for w in text.split()]
    _require(any(word != "\0" for word in words))
    return " ".join(words)


def _excerpt(text, folded, start, length):
    # A case-folded string can be longer than the original (e.g. ß → ss).
    if len(text) != len(folded):
        offset = 0
        for index, char in enumerate(text):
            offset += len(char.casefold())
            if offset > start:
                start = index
                break
    left, right = max(0, start - 70), start + length + 70
    return (("…" if left else "") + text[left:right].replace("\0", "…")
            + ("…" if right < len(text) else ""))


class BoardText:
    """Only operator-supplied paths. Search never reads native jobs, HTML, PDFs or private stores."""

    def __init__(self, catalog: Path, files: BoardFiles):
        _require(isinstance(catalog, Path) and catalog.is_absolute() and ".." not in catalog.parts
                 and not catalog.anchor.startswith(("//", "\\\\")) and ":" not in catalog.name)
        self._catalog = catalog
        self._body = _read(catalog, _MAX_CATALOG)
        self._files = files
        self.size = len(_entries(self._body, files))

    def search(self, adapter, query):
        if type(query) is not str or not 2 <= len(query) <= 100:
            raise ValueError("Invalid board search")
        query = normalize("NFKC", query)
        phrase = " ".join(query.split())
        needle = phrase.casefold()
        if not query.isprintable() or len(phrase) < 2 or len(needle) > 100:
            raise ValueError("Invalid board search")
        try:
            release = adapter.release()
            _require(_read(self._catalog, _MAX_CATALOG) == self._body)
            hits = []
            # Verify every entry, even one without a match. Partial results
            # could otherwise be mistaken for a complete search of this set.
            for item in _entries(self._body, self._files):
                record = _published(adapter, item)
                path = (self._catalog.parent / item["file"]).with_suffix(".txt")
                text = _text(path, item["text_sha256"])
                folded = text.casefold()
                start = folded.find(needle)
                if start >= 0:
                    hits.append(dict(record, count=folded.count(needle),
                                     excerpt=_excerpt(text, folded, start, len(needle))))
            _require(adapter.release() == release and _read(self._catalog, _MAX_CATALOG) == self._body)
            return tuple(sorted(hits, key=lambda hit: hit["meeting_date"], reverse=True))
        except (OSError, ValueError, LookupError, TypeError, RuntimeError):
            raise RuntimeError("Board text unavailable") from None
