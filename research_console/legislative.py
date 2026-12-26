"""RC-25 experiment for one measure in a protected LegiView request.

No route, credentials, file opener, or document search. The trusted caller must
bind the current request's guarded Database and a fresh, latched access check
for the same actor. Each page is one WAL snapshot. Separate pages can change.
"""

from collections.abc import Callable
from contextlib import closing, contextmanager
from dataclasses import dataclass, fields
import re
import sqlite3
import threading
import time
from typing import Protocol


class ProtectedArchive(Protocol):
    """connect() must return a fresh connection with guard_query installed."""

    guard_query: Callable[[sqlite3.Connection], None] | None

    def connect(self) -> sqlite3.Connection: ...


class LegislativeUnavailable(RuntimeError):
    """The archive could not safely answer this exact question."""


PAGE_SIZE = 25
MAX_PAGES = 4
_READ_SECONDS = 2.0
_MEASURE = re.compile(r"([HS](?:B|JR|CR|R|JM|M)) *-? *([0-9]{1,6})")


def _text(value, limit):
    if type(value) is not str or len(value) > limit or (value and not value.isprintable()):
        raise ValueError("Invalid legislative filter")
    return value.strip()


def _term(value):
    term = _text(value, 120)
    if value and (len(term) < 2 or not any(c.isalnum() for c in term)):
        raise ValueError("Enter a specific search term")
    return term


def _filters(position, page):
    if type(page) is not int or not 1 <= page <= MAX_PAGES:
        raise ValueError("Invalid legislative page")
    if type(position) is not str or position not in ("", "Neutral", "Oppose", "Support"):
        raise ValueError("Invalid testimony position")


@dataclass(frozen=True, slots=True)
class LegislativeQuery:
    session_key: str
    measure: str
    submitter: str = ""
    position: str = ""
    page: int = 1
    organization: str = ""

    def __post_init__(self):
        session = _text(self.session_key, 20).replace(" ", "")
        measure = _text(self.measure, 20)
        match = _MEASURE.fullmatch(measure.upper())
        if (not session.isascii() or not re.fullmatch(r"20[0-9]{2}[A-Z][A-Z0-9]{0,4}", session.upper())
                or not measure.isascii() or not match or not int(match[2])):
            raise ValueError("An exact session and measure are required")
        _filters(self.position, self.page)
        object.__setattr__(self, "session_key", session.upper())
        object.__setattr__(self, "measure", match[1] + str(int(match[2])))
        object.__setattr__(self, "submitter", _term(self.submitter))
        object.__setattr__(self, "organization", _term(self.organization))


@dataclass(frozen=True, slots=True)
class Coverage:
    """Unknown inventory or display coverage stays unknown, even for zero hits."""

    session_key: str
    begin_date: str
    end_date: str | None
    inventory_status: str | None
    last_inventory_completed_at: str | None
    last_successful_inventory_run_id: int | None
    last_successful_inventory_at: str | None
    last_download_completed_at: str | None
    display_reconciliation_status: str | None
    last_testimony_reconciled_at: str | None
    source_anomaly_count: int | None
    material_anomaly_count: int | None


@dataclass(frozen=True, slots=True)
class Measure:
    id: int
    session_key: str
    bill_id_compact: str
    bill_id_display: str
    measure_id: str | None
    measure_type: str
    bill_chamber: str
    bill_title: str | None
    title_source_field: str | None
    catchline: str | None
    at_the_request_of: str | None
    current_version: str | None
    effective_date: str | None
    source_presence: str
    source_created_at: str | None
    source_modified_at: str | None
    first_collected_at: str
    last_seen_at: str
    last_synced_at: str


@dataclass(frozen=True, slots=True)
class DocumentVersion:
    """Archive payload observation, independent of current document metadata."""

    id: int
    document_id: int
    version_number: int
    observed_at: str
    source_modified_at: str | None
    status: str
    validation_status: str
    completed_at: str | None
    downloaded_bytes: int | None
    sha256: str | None


@dataclass(frozen=True, slots=True)
class Testimony:
    """Meeting date is an event date. No submission date or identity is inferred."""

    id: int
    session_key: str
    bill_id_compact: str
    source_entity_type: str
    source_id: str
    source_section: str
    title: str | None
    submitter: str | None
    on_behalf_of: str | None
    city_organization: str | None
    testimony_position: str | None
    committee_code: str | None
    committee_name: str | None
    meeting_date: str | None
    source_created_at: str | None
    source_modified_at: str | None
    first_seen_at: str
    last_seen_at: str
    source_presence: str
    displayed_in_olis: int | None
    display_reconciled_at: str | None
    download_status: str
    version: DocumentVersion | None
    matched_fields: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class LegislativePage:
    query: LegislativeQuery
    coverage: Coverage
    measure: Measure | None
    testimony: tuple[Testimony, ...]
    next_page: int | None
    truncated: bool


# Fixed projections. Only the values in bound parameters vary across requests.
_IDENTITY = "SELECT session_key, bill_id_compact FROM main.bills WHERE id = :bill_id LIMIT 2"

_COVERAGE = """
SELECT s.session_key, s.begin_date, s.end_date,
       a.inventory_status, a.last_inventory_completed_at,
       a.last_successful_inventory_run_id, r.finished_at AS last_successful_inventory_at,
       a.last_download_completed_at, a.display_reconciliation_status,
       a.last_testimony_reconciled_at, a.source_anomaly_count, a.material_anomaly_count
FROM main.sessions s
JOIN main.sessions boundary ON boundary.session_key = '2014R1'
LEFT JOIN main.session_archive_state a ON a.session_key = s.session_key
LEFT JOIN main.collection_runs r ON r.id = a.last_successful_inventory_run_id
WHERE s.session_key = :session AND julianday(s.begin_date) >= julianday(boundary.begin_date)
LIMIT 2
"""

_BILL = """
SELECT id, session_key, bill_id_compact, bill_id_display, measure_id, measure_type,
       bill_chamber, bill_title, title_source_field, catchline, at_the_request_of,
       current_version, effective_date, source_presence, source_created_at,
       source_modified_at, first_collected_at, last_seen_at, last_synced_at
FROM main.bills INDEXED BY idx_bills_session_compact
WHERE session_key = :session AND bill_id_compact = :measure
LIMIT 2
"""

# Seek into one bill/kind in event order. A literal substring can require
# walking that range, but cannot expand to a session-wide or global scan.
_TESTIMONY = """
SELECT d.id, d.session_key, d.bill_id_compact, d.source_entity_type, d.source_id,
       d.source_section, d.title, d.submitter, d.on_behalf_of, d.city_organization,
       d.testimony_position, d.committee_code, d.committee_name, d.meeting_date,
       d.source_created_at, d.source_modified_at, d.first_seen_at, d.last_seen_at,
       d.source_presence, d.displayed_in_olis, d.display_reconciled_at,
       d.download_status, d.current_version_id,
       d.city_organization LIKE :org ESCAPE '!' AS city_match,
       d.on_behalf_of LIKE :org ESCAPE '!' AS behalf_match,
       v.id AS v_id, v.document_id AS v_document_id, v.version_number AS v_version_number,
       v.observed_at AS v_observed_at, v.source_modified_at AS v_source_modified_at,
       v.status AS v_status, v.validation_status AS v_validation_status,
       v.completed_at AS v_completed_at, v.downloaded_bytes AS v_downloaded_bytes,
       v.sha256 AS v_sha256
FROM main.documents d INDEXED BY idx_documents_bill_kind
LEFT JOIN main.document_versions v ON v.id = d.current_version_id AND v.document_id = d.id
WHERE d.bill_id = :bill_id AND d.document_kind = 'public_testimony'
  AND d.session_key = :session AND d.bill_id_compact = :measure
  AND d.source_entity_type = 'CommitteePublicTestimony'
  AND (:submitter IS NULL OR d.submitter LIKE :submitter ESCAPE '!')
  AND (:org IS NULL OR d.city_organization LIKE :org ESCAPE '!' OR d.on_behalf_of LIKE :org ESCAPE '!')
  AND (:position IS NULL OR d.testimony_position = :position)
ORDER BY d.meeting_date, d.id LIMIT :take OFFSET :skip
"""

_COLUMNS = {
    "sessions": {"session_key", "begin_date", "end_date"},
    "session_archive_state": {
        "session_key", "inventory_status", "last_inventory_completed_at",
        "last_successful_inventory_run_id", "last_download_completed_at",
        "display_reconciliation_status", "last_testimony_reconciled_at",
        "source_anomaly_count", "material_anomaly_count",
    },
    "collection_runs": {"id", "finished_at"},
    "bills": {f.name for f in fields(Measure)},
    "documents": {f.name for f in fields(Testimony) if f.name not in ("version", "matched_fields")}
                 | {"bill_id", "document_kind", "current_version_id"},
    "document_versions": {f.name for f in fields(DocumentVersion)},
}


def _permit(code, table, column, database, origin):
    if origin is None and (
        code == sqlite3.SQLITE_SELECT
        or (code == sqlite3.SQLITE_FUNCTION and column in ("like", "julianday"))
        or (code == sqlite3.SQLITE_READ and database == "main" and column in _COLUMNS.get(table, ()))
    ):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _pattern(term):
    if not term:
        return None
    return "%" + term.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"


def _record(kind, row, prefix="", **values):
    for field in fields(kind):
        if field.name in values:
            continue
        value = row[prefix + field.name]
        if not isinstance(value, field.type) or (isinstance(value, str) and len(value) > 16_384):
            raise ValueError
        values[field.name] = value
    return kind(**values)


def _testimony(row, query):
    version = None
    if row["current_version_id"] is not None:
        version = _record(DocumentVersion, row, "v_")
        if (version.id != row["current_version_id"] or version.document_id != row["id"]
                or min(version.id, version.version_number) <= 0
                or (version.sha256 is not None and not re.fullmatch("[0-9a-fA-F]{64}", version.sha256))):
            raise ValueError
    matches = tuple(name for name, match in (
        ("submitter", query.submitter), ("city_organization", row["city_match"]),
        ("on_behalf_of", row["behalf_match"]), ("testimony_position", query.position),
    ) if match)
    result = _record(Testimony, row, version=version, matched_fields=matches)
    if (result.id <= 0 or result.displayed_in_olis not in (None, 0, 1)
            or result.session_key != query.session_key or result.bill_id_compact != query.measure
            or result.source_entity_type != "CommitteePublicTestimony"
            or not re.fullmatch("[0-9]{1,20}", result.source_id)):
        raise ValueError
    return result


@contextmanager
def _bounded_snapshot(db):
    if db.in_transaction:
        raise ValueError
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout=250")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON")
    if db.execute("PRAGMA query_only").fetchone()[0] != 1:
        raise ValueError
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1_000_000)
    db.execute("BEGIN DEFERRED")
    db.set_authorizer(_permit)
    # SQLite has one progress slot. Leave the native revocation guard in it.
    # interrupt() is thread-safe. Join before releasing the private connection.
    deadline = time.monotonic() + _READ_SECONDS
    finished = threading.Event()

    def interrupt_overdue():
        # An interrupt between statements is a no-op. Retry until rollback.
        remaining = max(0, deadline - time.monotonic())
        while not finished.wait(remaining):
            db.interrupt()
            remaining = 0.025

    watchdog = threading.Thread(target=interrupt_overdue, daemon=True)
    watchdog.start()
    try:
        yield
        if time.monotonic() >= deadline:
            raise TimeoutError
    finally:
        finished.set()
        watchdog.join()
        db.set_authorizer(None)
        db.rollback()


def _read(db, query):
    params = {"session": query.session_key, "measure": query.measure}
    coverage, = db.execute(_COVERAGE, params)
    coverage = _record(Coverage, coverage)
    if coverage.session_key != query.session_key:
        raise ValueError
    bills = db.execute(_BILL, params).fetchall()
    if not bills:
        return LegislativePage(query, coverage, None, (), None, False)
    bill, = bills
    measure = _record(Measure, bill)
    if (measure.id <= 0 or measure.session_key != query.session_key
            or measure.bill_id_compact != query.measure):
        raise ValueError
    rows = db.execute(_TESTIMONY, {
        **params, "bill_id": measure.id, "submitter": _pattern(query.submitter),
        "position": query.position or None, "org": _pattern(query.organization),
        "take": PAGE_SIZE + 1, "skip": (query.page - 1) * PAGE_SIZE,
    }).fetchall()
    testimony = tuple(_testimony(row, query) for row in rows[:PAGE_SIZE])
    more = len(rows) > PAGE_SIZE
    next_page = query.page + 1 if more and query.page < MAX_PAGES else None
    return LegislativePage(query, coverage, measure, testimony, next_page, more and next_page is None)


def _require(authorize):
    try:
        if authorize() is True:
            return
    except Exception:
        pass
    raise PermissionError("Legislative access required")


def _lookup(database, authorize, *, request=None, bill_id=None, position="", page=1):
    _require(authorize)
    if not callable(getattr(database, "guard_query", None)):
        raise PermissionError("Protected archive required")
    try:
        with closing(database.connect()) as db, _bounded_snapshot(db):
            if bill_id is not None:
                identity, = db.execute(_IDENTITY, {"bill_id": bill_id})
                request = LegislativeQuery(*identity, position=position, page=page)
            result = _read(db, request)
            if bill_id is not None and (result.measure is None or result.measure.id != bill_id):
                raise ValueError
    except (sqlite3.Error, ValueError, TypeError, LookupError, OSError, RuntimeError):
        _require(authorize)
        raise LegislativeUnavailable("Legislative archive unavailable") from None
    _require(authorize)
    return result


def lookup(database: ProtectedArchive, request: LegislativeQuery, *,
           authorize: Callable[[], bool]) -> LegislativePage:
    """Return a buffered page only after closing the reader and rechecking access."""
    if type(request) is not LegislativeQuery:
        raise ValueError("An exact legislative query is required")
    return _lookup(database, authorize, request=request)


def lookup_bill(database: ProtectedArchive, bill_id: int, *,
                authorize: Callable[[], bool], position: str = "", page: int = 1) -> LegislativePage:
    """Resolve the native measure ID in the same snapshot as its testimony."""
    if type(bill_id) is not int or not 0 < bill_id < 2**63:
        raise ValueError("A native measure ID is required")
    _filters(position, page)
    return _lookup(database, authorize, bill_id=bill_id, position=position, page=page)
