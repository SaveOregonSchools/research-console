"""Bounded name lookups on the native CFOR public reporting tables.

The source worker owns the connection, read transaction, progress budget and
authorization checks. No workspace, saved finding or investigation is read.
The name indexes use different normalizations in CFOR's two importers.
"""

from contextlib import ExitStack, closing
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from hashlib import sha256
from heapq import merge
from itertools import islice, zip_longest
import json
from operator import itemgetter
import re
import sqlite3

from . import cfor_matching
from .records import Record


TABLES = frozenset({"transactions_all", "committee_statement_people", "committee_statements"})
ROLES = ("", "contributor", "payee", "employer", "statement")
# Reviewed source spellings. An unfiltered statement search still covers
# every recorded role, including titles not offered as individual filters.
STATEMENT_TITLES = ("Treasurer", "Committee Director", "Campaign Account Signer")
_BOOKS = {
    "Individual": "person",
    "Business Entity": "business",
    "Labor Organization": "business",
    "Committee": "business",
    "Political Committee": "business",
    "Political Party Committee": "business",
    "Unregistered Committee": "business",
}
_CONTRIBUTIONS = ("Cash Contribution", "In-Kind Contribution")
_FILTERS = {
    "": ("", ()),
    "contributor": ("AND transaction_direction = ? AND subtype IN (?, ?)",
                    ("money_in", *_CONTRIBUTIONS)),
    "payee": ("AND transaction_direction = ? AND subtype = ?", ("money_out", "Cash Expenditure")),
    "employer": ("", ()),
}

# The default native transaction view contains complete, current, non-deleted
# versions. Apply the same predicate on the indexed underlying table. Explicit
# indexes prevent an older or incomplete installation falling back to a scan.
_TRANSACTIONS = """
    SELECT source_record_id, tran_id, original_id, tran_status, filer_id, filer, contributor_payee,
           book_type, subtype, transaction_direction, emp_name, city, state, zip5,
           amount, amount_num, has_amount_issue, tran_date, tran_date_iso,
           tran_date_source_iso, tran_date_quality, tran_date_correction_method,
           tran_date_correction_confidence, filed_date_iso, source_process_status,
           source_transaction_history_id, version_count, chain_integrity_flags,
           source_filename, source_line_number, source_line_end_number
    FROM transactions_all INDEXED BY {index}
    WHERE {column} {comparison}
      AND is_default_visible = 1 AND is_active_current = 1 AND is_complete = 1
      AND is_deleted = 0 AND version_rank = 1
      AND (source_nondisclosure_rsn IS NULL OR source_nondisclosure_rsn = '')
      {role_filter}
      {year_filter}
    ORDER BY {column}, source_record_id
    LIMIT ?
"""
_STATEMENTS = """
    SELECT p.statement_person_id, p.person_name, p.role, p.source_occurrences,
           p.source_first_row_number AS person_row, s.statement_id,
           s.committee_id, s.committee_name, s.status, s.statement_type,
           s.effective_at, s.expiration_at, s.source_filename,
           s.source_first_row_number AS statement_row
    FROM committee_statement_people AS p INDEXED BY idx_statement_people_person
    CROSS JOIN committee_statements AS s ON s.statement_id = p.statement_id
    WHERE p.person_name_norm >= ? AND p.person_name_norm < ?
      {title_filter}
      {year_filter}
    ORDER BY p.person_name_norm, p.role, p.statement_id, p.statement_person_id
    LIMIT ?
"""
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}"
                    r"(?::[0-9]{2}(?:\.[0-9]+)?)?(?:Z|[+-][0-9]{2}:[0-5][0-9])?")


def valid_campaign_date(value, year, *, statement):
    """Use the reported day, without shifting a statement timestamp to UTC."""
    if type(value) is not str:
        return False
    try:
        if statement and _STAMP.fullmatch(value):
            return datetime.fromisoformat(value).year == year
        day = date.fromisoformat(value)
        return day.isoformat() == value and day.year == year
    except ValueError:
        return False


def _prefixes(term, family):
    """Keep the entered spelling first and accept surname-first reports."""
    raw = " ".join(term.lower().split())
    if family == "employer":
        return (cfor_matching.text(raw),)
    names = [raw]
    if "," in raw:
        last, first = (x.strip() for x in raw.split(",", 1))
    else:
        first, _, last = raw.rpartition(" ")
    if first and last:
        names.extend((f"{first} {last}", f"{last}, {first}", f"{last} {first}"))
    if family == "party":
        names = [cfor_matching.person(name) or cfor_matching.text(name) for name in names]
    # Prefixes that overlap would return the same occurrence twice.
    unique = dict.fromkeys(names)
    return tuple(n for n in unique if n and not any(n != p and n.startswith(p) for p in unique if p))


def _interleave(streams):
    for group in zip_longest(*streams):
        yield from (item for item in group if item is not None)


def _exact_parties(streams, term):
    # Each equality probe is ordered by the integer primary key. At most one
    # row per probe has that ID, so the first offset + limit from each suffice.
    last = None
    for row in merge(*streams, key=itemgetter("source_record_id")):
        source_id = row["source_record_id"]
        if type(source_id) is not int:
            raise ValueError("Invalid campaign source ID")
        if source_id == last:
            continue
        last = source_id
        name = row["contributor_payee"]
        if type(name) is not str or not cfor_matching.match_party(
                term, cfor_matching.text(name), cfor_matching.person(name), "exact", "auto"):
            raise ValueError("Inconsistent campaign party")
        yield row


@dataclass(frozen=True)
class _ReportFilters:
    """Installed reports only. Each value is bound to a fixed SQL predicate."""
    start: str = ""
    stop: str = ""
    committee: str = ""
    statement_type: str = ""
    open_only: bool = False
    subtype: str = ""
    state: str = ""
    minimum: float | None = None
    maximum: float | None = None

    def single_day(self):
        # The upper endpoint is exclusive. Keep both predicates even when a
        # year is also present, including Dec 31 and leap-day boundaries.
        return bool(self.start and self.stop and
                    (date.fromisoformat(self.stop) - date.fromisoformat(self.start)).days == 1)

    def predicates(self, statement):
        column = "s.effective_at" if statement else "tran_date_iso"
        where = [(column + ">=?", self.start), (column + "<?", self.stop)]
        if statement:
            where.extend((("s.committee_id=?", self.committee), ("s.statement_type=?", self.statement_type)))
        else:
            where.extend((("filer_id=?", self.committee), ("subtype=?", self.subtype),
                          ("state=? COLLATE NOCASE", self.state), ("amount_num>=?", self.minimum),
                          ("amount_num<=?", self.maximum)))
        active = [(sql, v) for sql, v in where if v is not None and v != ""]
        clause = "".join(" AND " + sql for sql, _ in active)
        if statement and self.open_only:
            clause += " AND s.expiration_at IS NULL"
        return clause, tuple(v for _, v in active)


def _rows(stack, db, family, role, term, bound, year, statement_title, *, filters: _ReportFilters | None = None):
    # The effective transaction date may differ from its raw and filed
    # dates. A committee role is scoped to its statement, never its tenure.
    statement = family == "statement"
    exact = family == "exact"
    bounds = () if year is None else (f"{year}-01-01", f"{year + 1}-01-01")
    extra, args_extra = filters.predicates(statement) if filters else ("", ())
    streams = []
    if statement:
        # SQLite can remove a constant role from ORDER BY and then sort the
        # remaining terms in a temporary B-tree. Unary + keeps this text
        # equality a filter on the ordered person-index range.
        title = "AND +p.role COLLATE BINARY = ?" if statement_title else ""
        params = (statement_title,) if statement_title else ()
        period = "AND s.effective_at >= ? AND s.effective_at < ?" if bounds else ""
        sql = _STATEMENTS.format(title_filter=title, year_filter=period + extra)
        for prefix in _prefixes(term, family):
            args = (prefix, prefix + "\U0010ffff", *params, *bounds, *args_extra, bound)
            streams.append(stack.enter_context(closing(db.execute(sql, args))))
    else:
        clause, params = _FILTERS[role]
        period = "AND tran_date_iso >= ? AND tran_date_iso < ?" if bounds else ""
        name_index = ("contributor_payee_name_norm", "idx_contributor_name_norm")
        if exact:
            text = cfor_matching.text(term)
            probes = (("contributor_payee_norm", "idx_contributor_norm", text),
                      (*name_index, cfor_matching.person(text) or text))
        else:
            target = ("emp_name_norm", "idx_emp_name_norm") if family == "employer" else name_index
            probes = ((*target, value) for value in _prefixes(term, family))
        for column, index, value in probes:
            # The native columns use BINARY collation. Neither mode uses LIKE.
            comparison = "= ?" if exact else f">= ? AND {column} < ?"
            keys = (value,) if exact else (value, value + "\U0010ffff")
            args = (*keys, *params, *bounds, *args_extra, bound)
            # A common prefix can visit years of filings before applying a
            # one-day filter. Drive this bounded lookup from the date index.
            # Keep the same normalized range, tie-breaker and visibility rules.
            by_day = not exact and filters is not None and filters.single_day()
            sql = _TRANSACTIONS.format(column=column, comparison=comparison,
                                       index="idx_tran_date" if by_day else index,
                                       role_filter=clause, year_filter=period + extra)
            try:
                cursor = db.execute(sql, args)
            except sqlite3.OperationalError as exc:
                # Older installations with only the original name indexes
                # can still use their pinned plan. Never retry timeouts.
                if not by_day or str(exc) != "no such index: idx_tran_date":
                    raise
                cursor = db.execute(_TRANSACTIONS.format(
                    column=column, comparison=comparison, index=index,
                    role_filter=clause, year_filter=period + extra), args)
            streams.append(stack.enter_context(closing(cursor)))
    rows = _exact_parties(streams, term) if exact else _interleave(streams)
    for row in rows:
        # A lexicographic range can admit malformed source dates. Fail the
        # scoped query rather than quietly discarding a row after LIMIT.
        if bounds or filters and (filters.start or filters.stop):
            day = row["effective_at" if statement else "tran_date_iso"]
            if not valid_campaign_date(day, year if bounds else int(day[:4]), statement=statement):
                raise ValueError("Invalid campaign date")
        yield family, row


def _cents(row):
    """Never round a sub-cent, flagged or inconsistent imported value."""
    if row["has_amount_issue"] or row["chain_integrity_flags"] or row["amount_num"] is None:
        return None
    raw = (row["amount"] or "").strip().replace(",", "").replace("$", "")
    try:
        value = Decimal(raw)
        if (not value.is_finite() or value != Decimal(str(row["amount_num"]))
                or value != value.quantize(Decimal("0.01"))):
            return None
        return int(value * 100)
    except InvalidOperation:
        return None


def _fields(row, pairs):
    return tuple((title, str(row[col])) for title, col in pairs if row[col] not in (None, ""))


def _transaction(row, release, employer):
    tran, filer = row["tran_id"], row["filer_id"]
    filename, start, end = row["source_filename"], row["source_line_number"], row["source_line_end_number"]
    if not tran or not filer or not filename or not start or not end or end < start:
        raise ValueError("Missing CFOR transaction citation")
    tran, filer = str(tran), str(filer)
    event = str(row["original_id"] or tran)
    line = str(start) if start == end else f"{start}-{end}"
    name = row["emp_name" if employer else "contributor_payee"]
    if not name:
        raise ValueError("Missing CFOR lead name")
    details = (
        ("Filer ID", filer), ("Original ID", str(row["original_id"] or "Unreported")),
        ("Effective transaction ID", tran), ("Version count", str(row["version_count"])),
        ("Source file", filename), ("Source line", line),
    ) + _fields(row, (
        ("Predecessor ID", "source_transaction_history_id"),
        ("Transaction status", "tran_status"), ("Processing", "source_process_status"),
        ("Chain flags", "chain_integrity_flags"), ("Source subtype", "subtype"),
        ("Source direction", "transaction_direction"), ("Filed date", "filed_date_iso"),
        ("Original date text", "tran_date"), ("Source date", "tran_date_source_iso"),
        ("Date quality", "tran_date_quality"), ("Correction method", "tran_date_correction_method"),
        ("Correction confidence", "tran_date_correction_confidence"),
    ))
    where = f"CFOR / {filename} / line {line} / transaction {tran}"
    if employer:
        kind, role, key, event = "business", "employer", "E" + tran, "E" + event
        location, amount = "Unreported", None
        details += (("Contributor/payee", row["contributor_payee"] or "Unreported"),
                    ("Scope", "Employer mention only. No payment is attributed to the employer."))
        where += " / employer"
    else:
        kind, key = _BOOKS.get(row["book_type"], "unknown"), tran
        if row["transaction_direction"] == "money_in" and row["subtype"] in _CONTRIBUTIONS:
            role = "contributor"
        elif row["transaction_direction"] == "money_out" and row["subtype"] == "Cash Expenditure":
            role = "payee"
        else:
            role = "other transaction"
        location = ", ".join(str(row[c]) for c in ("city", "state", "zip5") if row[c]) or "Unreported"
        amount = _cents(row)
        details += _fields(row, (("Book type", "book_type"), ("Reported employer", "emp_name"),
                                 ("Original amount text", "amount")))
        if amount is None:
            details += (("Amount review", "Missing, flagged or inconsistent. Check the original filing."),)
    return Record("cfor", release, key, role, kind, name, location, row["filer"] or "Unreported",
                  row["tran_date_iso"] or "Unknown", "Transaction date", amount, event, where, details)


def _statement(row, release):
    filename, line, committee = row["source_filename"], row["person_row"], row["committee_id"]
    start = row["effective_at"]
    if not filename or not line or not committee or not start or not row["role"] or not row["person_name"]:
        raise ValueError("Missing CFOR statement citation")
    committee = str(committee)
    identity = (filename, line, committee, start, row["role"], row["person_name"])
    key = "S" + sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
    details = (
        ("Committee ID", committee), ("Recorded role", row["role"]), ("Status", row["status"]),
        ("Statement type", row["statement_type"]), ("Effective at", start),
        ("Expiration", row["expiration_at"] or "No recorded expiration"),
        ("Source file", filename), ("Statement first row", str(row["statement_row"])),
        ("First source row", str(line)), ("Source occurrences", str(row["source_occurrences"])),
        ("Scope", "This statement records a role at a point in time. It does not establish tenure."),
    )
    return Record("cfor", release, key, row["role"].lower(), "person", row["person_name"],
                  "Unreported", row["committee_name"], start[:10], "Statement effective date",
                  None, key, f"CFOR / {filename} / row {line} / committee {committee}", details)


def search(db: sqlite3.Connection, term: str, release: str, *, limit: int = 25,
           offset: int = 0, role: str = "", year: int | None = None,
           exact: bool = False, statement_title: str = "") -> tuple[Record, ...]:
    """Return candidates in stable index order, alternating source families.

    Transaction party prefixes follow CFOR's name normalization (middle initials
    and suffixes may differ). Employer prefixes use text normalization. Role
    snapshots use the original lowercased name spelling and include expired
    entries. An optional title selects only that exact recorded statement role.
    Exact mode accepts one transaction party in the entered order. Either
    imported normalization can match. This does not establish identity.
    """
    if (type(term) is not str or len(term) > 160 or len(term.strip()) < 2
            or not term.isprintable() or not cfor_matching.text(term)
            or type(release) is not str or not release.strip() or role not in ROLES
            or type(exact) is not bool
            or exact and (role not in ("", "contributor", "payee") or ";" in term or "|" in term)
            or type(statement_title) is not str
            or statement_title and (role != "statement" or statement_title not in STATEMENT_TITLES)
            or year is not None and (type(year) is not int or not 1900 <= year <= 2099)
            or type(limit) is not int or not 1 <= limit <= 26
            or type(offset) is not int or not 0 <= offset <= 500):
        raise ValueError("Invalid CFOR search")
    families = ("party", "statement", "employer") if not role else (
        role if role in ("statement", "employer") else "party",)
    if exact:
        families = ("exact",)
    end = offset + limit
    with ExitStack() as stack:
        streams = [_rows(stack, db, f, role, term, end, year, statement_title) for f in families]
        return tuple(_statement(row, release) if f == "statement" else
                     _transaction(row, release, f == "employer")
                     for f, row in islice(_interleave(streams), offset, end))
