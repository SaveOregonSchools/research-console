"""Bounded citations from one already authorized EdScanner meeting template.

The native request owns authentication and loads these five arguments. This
module opens no archive, resolves no files and has no state between calls.
The native SELECTs are separate observations. A digest match says nothing
about the present availability of a file or the date of its last download.
"""

from dataclasses import dataclass, fields
from datetime import datetime
from html import unescape
import re
from sqlite3 import Row
from urllib.parse import urlsplit


class EducationUnavailable(ValueError):
    """The supplied records cannot safely produce a bounded supplement."""


MAX_ITEMS = 250
MAX_LEVELS = 16
MAX_DOCUMENTS = 150
MAX_MEETING_VERSIONS = 50
MAX_DOCUMENT_VERSIONS = 300
MAX_TEXT_BYTES = 1_048_576
_EXTRACTION = {"pending", "failed", "too_large", "unsupported", "no_text", "extracted"}


@dataclass(frozen=True, slots=True)
class Meeting:
    id: int
    district_id: int
    board_source_id: int
    agency_name: str | None
    state: str | None
    platform: str
    external_meeting_id: str | None
    title: str | None
    meeting_date: str | None
    meeting_datetime_text: str | None
    first_seen_at: str
    last_seen_at: str
    last_checked_at: str | None
    content_hash: str | None
    source_url: str | None
    revision_detected: bool
    status: str
    citation: str


@dataclass(frozen=True, slots=True)
class AgendaItem:
    id: int
    board_meeting_id: int
    parent_item_id: int | None
    external_item_id: str | None
    depth: int
    display_number: str | None
    title: str | None
    motion_text: str | None
    vote_text: str | None
    result_text: str | None
    content_hash: str
    updated_at: str
    source_url: str | None
    citation: str


@dataclass(frozen=True, slots=True)
class Document:
    id: int
    district_id: int
    board_meeting_id: int
    agenda_item_id: int | None
    external_document_id: str | None
    title: str | None
    document_type: str
    sha256: str | None
    text_extraction_status: str
    size_bytes: int | None
    source_url: str | None
    retrieved_at: str | None
    first_seen_at: str
    last_seen_at: str
    citation: str


@dataclass(frozen=True, slots=True)
class MeetingVersion:
    id: int
    board_meeting_id: int
    version_number: int
    content_hash: str
    first_seen_at: str
    last_seen_at: str
    retrieved_at: str | None
    matches_current_hash: bool | None
    citation: str


@dataclass(frozen=True, slots=True)
class DocumentVersion:
    id: int
    board_document_id: int
    version_number: int
    sha256: str
    size_bytes: int | None
    text_extraction_status: str | None
    first_seen_at: str
    matches_current_hash: bool | None
    citation: str


@dataclass(frozen=True, slots=True)
class EducationSnapshot:
    meeting: Meeting
    items: tuple[AgendaItem, ...]
    documents: tuple[Document, ...]
    meeting_versions: tuple[MeetingVersion, ...]
    document_versions: tuple[DocumentVersion, ...]
    warnings: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DocumentComparison:
    """Two archived versions in selection order. B need not be newer than A."""

    document_id: int
    first: DocumentVersion
    second: DocumentVersion
    size_change: int | None
    extraction_changed: bool | None


def _require(value):
    if not value:
        raise ValueError


def _rows(value, maximum):
    _require(type(value) is list and len(value) <= maximum)
    return value


def _row(value, kind):
    _require(type(value) is kind and len(value) <= 128)
    names = value.keys()
    _require(all(type(k) is str and len(k) <= 80 and k.isascii() and k == k.lower() for k in names))
    _require(len(set(names)) == len(value))


def _id(value):
    _require(type(value) is int and 0 < value < 2**63)
    return value


def _bytes(value):
    _require(value is None or (type(value) is int and 0 <= value < 2**63))
    return value


def _digest(value, *, optional=False):
    if optional and value is None:
        return None
    _require(type(value) is str and re.fullmatch("[a-fA-F0-9]{64}", value))
    return value.lower()


def _match(current, historical):
    return None if current is None else current == historical


def _time(value, *, optional=False):
    if optional and value is None:
        return None
    _require(type(value) is str and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[T ][0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:[.][0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})?)?", value))
    datetime.fromisoformat(value.replace("Z", "+00:00"))
    return value


def _token(value):
    _require(type(value) is str and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_ .:-]{0,191}", value))
    return value


def _external(value):
    # Provider values can be DOM IDs, URL parameters, filenames or generated
    # keys. They never establish an association between the native records.
    _require(value is None or type(value) is str)
    if value and len(value) <= 192 and re.fullmatch(
            r"(?:derived:[0-9a-f]{32}|[a-zA-Z0-9_][a-zA-Z0-9_.-]*)", value):
        return value
    return None


def _extraction(value, *, optional=False):
    if optional and value is None:
        return None
    _require(type(value) is str and value in _EXTRACTION)
    return value


def _url(value):
    # Omit an unsafe link in full. Dropping its query can point to a different meeting.
    if not re.fullmatch(r"https://[a-zA-Z0-9.-]+(?:/[a-zA-Z0-9_./~-]*)?", value):
        return None
    parts = urlsplit(value)
    host = parts.hostname
    if (not host or len(host) > 253 or "." not in host
            or not re.fullmatch("[a-z]{2,63}", host.split(".")[-1])
            or host.endswith((".localhost", ".local", ".internal", ".lan"))
            or not all(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in host.split("."))
            or "//" in parts.path or set(parts.path.split("/")) & {".", ".."}):
        return None
    return value


class _Text:
    """Bound public labels, exact motion fields and optional source links."""

    def __init__(self):
        self.remaining = MAX_TEXT_BYTES
        self.withheld = False

    def __call__(self, value, limit=1024, *, url=False):
        if value is None:
            return None
        _require(type(value) is str)
        if url and (len(value) > limit or _url(value) is None):
            self.withheld = True
            return None
        _require(len(value) <= limit)
        self.remaining -= len(value.encode("utf-8"))
        _require(self.remaining >= 0)
        if url:
            return value
        if not value.strip():
            return None
        decoded = unescape(value)
        unsafe = (any(not c.isprintable() and c not in "\t\r\n" for c in decoded)
                  or re.search(r"[<>\\]|://|(?:^|[\s(])(?:~?/|\.\.?/)|\b[a-z]:/|[?&]\S+=", decoded, re.I))
        if not unsafe:
            return value
        self.withheld = True
        return None


def _cite(*parts):
    return " · ".join(p for p in parts if p)


def _meeting(row, text):
    _row(row, Row)
    meeting = _id(row["id"])
    district = _id(row["district_id"])
    source = _id(row["board_source_id"])
    _require(type(row["revision_detected"]) is int and row["revision_detected"] in (0, 1))
    reported = _time(row["meeting_date"], optional=True)
    checked = _time(row["last_checked_at"], optional=True)
    digest = _digest(row["content_hash"], optional=True)
    scope = _cite("EdScanner", f"District {district}", f"Board source {source}", f"Meeting {meeting}")
    record = Meeting(
        meeting, district, source, text(row["agency_name"]), text(row["state"], 64),
        _token(row["platform"]), _external(row["external_meeting_id"]), text(row["title"]),
        reported, text(row["meeting_datetime_text"]), _time(row["first_seen_at"]),
        _time(row["last_seen_at"]), checked, digest, text(row["source_url"], 2048, url=True),
        bool(row["revision_detected"]), _token(row["status"]),
        _cite(scope, reported and f"Reported meeting date {reported}", checked and f"Checked {checked}",
              digest and f"Normalized meeting SHA-256 {digest}"),
    )
    return record, scope


def _agenda(tree, meeting, scope, text):
    items, external_ids = {}, set()

    def visit(nodes, parent=None, depth=0):
        for row in _rows(nodes, MAX_ITEMS - len(items)):
            _require(depth < MAX_LEVELS and len(items) < MAX_ITEMS)
            _row(row, dict)
            key = _id(row["id"])
            external = _external(row["external_item_id"])
            _require(key not in items and (external is None or external not in external_ids))
            _require(_id(row["board_meeting_id"]) == meeting.id)
            _require(row["parent_item_id"] is None if parent is None else _id(row["parent_item_id"]) == parent)
            digest = _digest(row["content_hash"])
            updated = _time(row["updated_at"])
            motion = text(row["motion_text"], 8192)
            items[key] = AgendaItem(
                key, meeting.id, parent, external, depth, text(row["display_number"], 128), text(row["title"]),
                motion, text(row["vote_text"], 4096), text(row["result_text"], 4096),
                digest, updated, text(row["source_url"], 2048, url=True),
                _cite(scope, f"Agenda item {key}", "Recorded motion" if motion else "",
                      f"Item updated {updated}", f"Normalized item SHA-256 {digest}"),
            )
            if external is not None:
                external_ids.add(external)
            visit(row["children"], key, depth + 1)

    visit(tree)
    return items


def _documents(rows, meeting, scope, text, items):
    documents = {}
    for row in _rows(rows, MAX_DOCUMENTS):
        _row(row, dict)
        key = _id(row["id"])
        item = row["agenda_item_id"]
        _require(key not in documents and _id(row["board_meeting_id"]) == meeting.id)
        _require(_id(row["district_id"]) == meeting.district_id and (item is None or _id(item) in items))
        digest = _digest(row["sha256"], optional=True)
        retrieved = _time(row["retrieved_at"], optional=True)
        last = _time(row["last_seen_at"])
        documents[key] = Document(
            key, meeting.district_id, meeting.id, item, _external(row["external_document_id"]),
            text(row["title"]), _token(row["document_type"]), digest,
            _extraction(row["text_extraction_status"]), _bytes(row["size_bytes"]),
            text(row["source_url"], 2048, url=True), retrieved, _time(row["first_seen_at"]), last,
            _cite(scope, f"Document {key}", f"Last seen {last}",
                  retrieved and f"Retrieval attempt {retrieved}", digest and f"Recorded file SHA-256 {digest}"),
        )
    return documents


def _versions(rows, scope, meeting, documents=None):
    # The native document history SELECT appends today's bd.title. Never read
    # that alias or attach the present URL, extraction, agenda or retrieval time.
    files = documents is not None
    seen_ids, numbers, hashes = set(), set(), set()
    for row in _rows(rows, MAX_DOCUMENT_VERSIONS if files else MAX_MEETING_VERSIONS):
        _row(row, Row)
        key, number = _id(row["id"]), _id(row["version_number"])
        parent = _id(row["board_document_id" if files else "board_meeting_id"])
        _require(parent in documents if files else parent == meeting.id)
        digest = _digest(row["sha256" if files else "content_hash"])
        _require(key not in seen_ids and (parent, number) not in numbers and (parent, digest) not in hashes)
        seen_ids.add(key)
        numbers.add((parent, number))
        hashes.add((parent, digest))
        observed = _time(row["first_seen_at"])
        if files:
            yield DocumentVersion(
                key, parent, number, digest, _bytes(row["size_bytes"]),
                _extraction(row["text_extraction_status"], optional=True),
                observed, _match(documents[parent].sha256, digest),
                _cite(scope, f"Document {parent}", f"File version {number} (ID {key})",
                      f"First seen {observed}", f"File SHA-256 {digest}"),
            )
        else:
            retrieved = _time(row["retrieved_at"], optional=True)
            yield MeetingVersion(
                key, parent, number, digest, observed, _time(row["last_seen_at"]), retrieved,
                _match(meeting.content_hash, digest),
                _cite(scope, f"Meeting version {number} (ID {key})", f"First seen {observed}",
                      retrieved and f"Retrieved {retrieved}", f"Normalized meeting SHA-256 {digest}"),
            )


def snapshot(meeting: Row, agenda_tree: list[dict], documents: list[dict],
             meeting_versions: list[Row], document_versions: list[Row]) -> EducationSnapshot:
    """Project only the five native arguments into a complete immutable view."""
    try:
        text = _Text()
        record, scope = _meeting(meeting, text)
        items = _agenda(agenda_tree, record, scope, text)
        docs = _documents(documents, record, scope, text, items)
        history = tuple(_versions(meeting_versions, scope, record))
        files = tuple(_versions(document_versions, scope, record, docs))
        # Also bound repeated IDs, dates, digests and generated citations.
        projected = (record, *items.values(), *docs.values(), *history, *files)
        _require(sum(len(value.encode("utf-8")) for entry in projected for field in fields(entry)
                     if type(value := getattr(entry, field.name)) is str) <= MAX_TEXT_BYTES)
    except (ValueError, LookupError, TypeError, OverflowError):
        raise EducationUnavailable("Meeting citations unavailable") from None
    warnings = ["This meeting alone cannot establish coverage for a district or date range."]
    if items:
        warnings.append("Agenda items and motions describe the current record. Earlier versions can differ.")
    else:
        warnings.append("No structured agenda items were supplied.")
    if record.content_hash is None:
        warnings.append("The current meeting hash is unavailable.")
    elif not any(v.matches_current_hash for v in history):
        warnings.append("No supplied version matches the current meeting hash.")
    if not docs:
        warnings.append("No documents were supplied for this meeting.")
    else:
        warnings.append("A retrieval attempt can leave an older file in place. File availability was not checked.")
        if any(d.text_extraction_status != "extracted" for d in docs.values()):
            warnings.append("Text extraction is incomplete. Scanned or unsupported files may be absent from search.")
        elif any(v.text_extraction_status != "extracted" for v in files):
            warnings.append("Some archived file versions lack a confirmed text extraction.")
        matching = {v.board_document_id for v in files if v.matches_current_hash}
        if set(docs) != matching:
            warnings.append("Some documents lack a matching file version.")
    if text.withheld:
        warnings.append("Some source links or text were withheld.")
    return EducationSnapshot(record, tuple(items.values()), tuple(docs.values()), history, files, tuple(warnings))


def compare_document(record: EducationSnapshot, document_id: int, first_id: int,
                     second_id: int) -> DocumentComparison:
    """Select two exact file IDs within one validated meeting projection.

    Use no inferred version numbers, current file substitute or fresh reads.
    A missing current hash leaves the individual match indicators unknown.
    """
    try:
        _require(type(record) is EducationSnapshot and type(record.meeting) is Meeting)
        _require(type(record.documents) is tuple and len(record.documents) <= MAX_DOCUMENTS)
        _require(type(record.document_versions) is tuple and len(record.document_versions) <= MAX_DOCUMENT_VERSIONS)
        _id(document_id)
        _require(_id(first_id) != _id(second_id))
        document, = (d for d in record.documents if type(d) is Document and _id(d.id) == document_id)
        _require(_id(document.board_meeting_id) == _id(record.meeting.id)
                 and _id(document.district_id) == _id(record.meeting.district_id))
        current = _digest(document.sha256, optional=True)
        selected, identities, numbers, digests = {}, set(), set(), set()
        for file in record.document_versions:
            _require(type(file) is DocumentVersion and _id(file.id) not in identities)
            identities.add(file.id)
            if _id(file.board_document_id) != document_id:
                continue
            digest = _digest(file.sha256)
            _require(digest not in digests and _id(file.version_number) not in numbers)
            _require(file.matches_current_hash is _match(current, digest))
            digests.add(digest)
            numbers.add(file.version_number)
            if file.id in (first_id, second_id):
                _time(file.first_seen_at)
                _bytes(file.size_bytes)
                _extraction(file.text_extraction_status, optional=True)
                selected[file.id] = file
        first, second = selected[first_id], selected[second_id]
        delta = changed = None
        if first.size_bytes is not None and second.size_bytes is not None:
            delta = second.size_bytes - first.size_bytes
        if first.text_extraction_status is not None and second.text_extraction_status is not None:
            changed = first.text_extraction_status != second.text_extraction_status
        return DocumentComparison(document_id, first, second, delta, changed)
    except (ValueError, LookupError, TypeError, OverflowError):
        raise EducationUnavailable("Document comparison unavailable") from None
