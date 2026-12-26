"""CFOR adapter for the two in-memory Oregon campaign finance releases."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from hashlib import sha256
import json
import sqlite3

from . import cfor_fixture, cfor_matching
from .records import Record


TRANSACTION_ROLES = ("contributor", "payee", "employer", "other transaction")
STATEMENT_ROLES = (
    "treasurer", "campaign account signer", "committee director", "candidate",
    "controlling candidate", "chief petitioner", "alternate transaction filer",
    "correspondence recipient",
)
DIRECTIONS = {"money_in": "Money in", "money_out": "Money out",
              "adjustment": "Adjustment", "other": "Other"}

# Only these original field sets may use the shorter, already saved P1
# projection. A source position or additional field change gets a new digest.
_P1_FIELDS = {
    "101": "1fa272b1b6cf5175ce3f37acfb30947d945733b46e739534eedc00c965d51eb3",
    "102": "07fde6341fc75b0c7388f756bb4ec8751c51341689bd6cb7310c666d01b1ec5a",
    "103": "42d8e522822351936a0d49e89ebb1146bc74ae407fdf3ebef759a42dbfe19aff",
    "104": "1c848606fbbad60192ed4acc404d2ddd5cf0e97638524067e839f379970a5151",
    "105": "c31596c2adcaef1528c6ace8058cb556dbdcd91c492c5a2bee98a96f0ee73e2c",
    "106": "4f3bc8c87a12bff49cf201730d8d526a227a1dd5a5a8d3e712b87350a7040f06",
    "S1": "0a16cbc2d2d9a15600deb9aec241ef586caa3ddfb3dc588f46a02234eb49115f",
}


def _legacy(key, fields):
    data = json.dumps(fields, separators=(",", ":")).encode()
    return _P1_FIELDS.get(key) == sha256(data).hexdigest()


@dataclass(frozen=True)
class Occurrence:
    record: Record
    fields: tuple[tuple[str, str], ...]
    normalized_text: str
    normalized_name: str = ""
    non_deleted: bool = False
    expiration: str | None = None

    def match(self, term, query):
        role = self.record.role
        if role in STATEMENT_ROLES:
            if query.current_statements and self.expiration is not None:
                return ""
            if term.strip().lower() in self.normalized_text:
                return f"Statement name contains the search text and role is {dict(self.record.details)['Recorded role']}"
            return ""
        if query.scope == "default" and not self.record.active:
            return ""
        if query.scope == "non_deleted" and not self.non_deleted:
            return ""
        if role == "employer":
            if cfor_matching.text(term) in self.normalized_text:
                return "Employer contains the normalized search text. No payment is attributed to the employer."
            return ""
        return cfor_matching.match_party(term, self.normalized_text, self.normalized_name,
                                         query.mode, query.name_mode)


@dataclass(frozen=True)
class Snapshot:
    rows: tuple[Occurrence, ...]
    incomplete: bool


def _money(row):
    """Require agreement with the original decimal string before using cents."""
    raw = row["tran_amt"]
    if row["has_amount_issue"] or row["raw_id"] is None:
        raise ValueError("Missing or flagged raw transaction")
    if raw in (None, "") and row["amount_num"] is None:
        return None
    value = Decimal(raw)
    if (not value.is_finite() or value != value.quantize(Decimal("0.01"))
            or value != Decimal(str(row["amount_num"]))):
        raise ValueError("Inconsistent currency values")
    return int(value * 100)


def _provenance(row, correction):
    day = row["tran_date_iso"]
    if date.fromisoformat(day).isoformat() != day:
        raise ValueError("Invalid effective date")
    fields = [
        ("Source file", row["source_filename"]), ("Source line", str(row["source_line_number"])),
        ("Transaction status", row["tran_status"]), ("Book type", row["book_type"]),
        ("Source subtype", row["subtype"]), ("Source direction", row["transaction_direction"]),
        ("Original date text", row["tran_date"]), ("Source date", row["tran_date_source_iso"] or "Unknown"),
        ("Effective date", day), ("Date quality", row["tran_date_quality"]),
        ("Original amount text", row["tran_amt"] or "Unknown"),
    ]
    if row["source_transaction_history_id"]:
        fields.append(("Predecessor ID", row["source_transaction_history_id"]))
    for label, field in (("Other committee ID", "contributor_payee_committee_id"),
                         ("Reported employer", "emp_name"), ("Occupation", "occptn_txt"),
                         ("Purpose codes", "purpose_codes")):
        if row[field]:
            fields.append((label, row[field]))
    if row["tran_date_was_corrected"] == 1:
        pairs = (("tran_id", "tran_id"), ("original_id", "original_id"),
                 ("source_filename", "source_filename"), ("source_line_number", "source_line_number"),
                 ("original_value", "tran_date"), ("original_iso", "tran_date_source_iso"),
                 ("effective_iso", "tran_date_iso"), ("method", "tran_date_correction_method"),
                 ("confidence", "tran_date_correction_confidence"), ("note", "tran_date_correction_note"))
        if (row["tran_date_quality"] != "corrected" or not correction or correction["correction_applied"] != 1
                or not correction["method"] or not correction["confidence"]
                or any(correction[key] != row[field] for key, field in pairs)):
            raise ValueError("Incomplete date correction")
        fields.extend((("Correction method", correction["method"]),
                       ("Correction confidence", correction["confidence"]),
                       ("Correction evidence ID", correction["evidence_tran_id"] or "Unknown"),
                       ("Correction note", correction["note"])))
    elif (row["tran_date_was_corrected"] != 0 or row["tran_date_source_iso"] != day
          or row["tran_date_quality"] != "source" or correction or row["tran_date_correction_method"]
          or row["tran_date_correction_confidence"] or row["tran_date_correction_note"]):
        raise ValueError("Unexplained date change")
    return tuple(fields)


def _validate_chain(chain, ids, positions, visible, non_deleted):
    """Audit the declared ranks and links before applying any search filter."""
    first = chain[0]
    previous = None
    for index, row in enumerate(chain):
        key, original = row["tran_id"], row["original_id"]
        current = index == len(chain) - 1
        deleted = row["tran_status"] == "Deleted"
        complete = row["source_process_status"] == "Complete"
        active = current and not deleted
        default = active and complete
        if (not key or not key.isascii() or not key.isdigit() or ids[key] != 1
                or not row["source_filename"] or row["source_line_number"] < 2
                or positions[row["source_filename"], row["source_line_number"]] != 1
                or not original or first["tran_id"] != original
                or not row["filer_id"] or row["filer_id"] != first["filer_id"]
                or (row["source_transaction_history_id"] or None) != previous
                or row["chain_integrity_flags"]
                or row["version_count"] != len(chain) or row["version_rank"] != len(chain) - index
                or row["tran_status"] not in ("Deleted", "Amended" if previous else "Original")
                or (deleted and not current)
                or row["is_current_version"] != current or row["is_superseded"] != (not current)
                or row["is_deleted"] != deleted or row["is_complete"] != complete
                or row["is_active_current"] != active or row["is_default_visible"] != default
                or (row["source_record_id"] in visible) != default
                or (row["source_record_id"] in non_deleted) != active):
            raise ValueError("Ambiguous transaction history")
        previous = key


def _transaction(row, release, effective_id, correction):
    key, event = row["tran_id"], row["original_id"]
    subtype, direction = row["subtype"], row["transaction_direction"]
    role = "other transaction"
    if subtype in ("Cash Contribution", "In-Kind Contribution") and direction == "money_in":
        role = "contributor"
    elif subtype == "Cash Expenditure" and direction == "money_out":
        role = "payee"
    kind = {"Individual": "person", "Business Entity": "business",
            "Committee": "business"}.get(row["book_type"])
    if not kind or not row["contributor_payee"] or direction not in DIRECTIONS:
        raise ValueError("Unrecognized transaction party or direction")
    if (cfor_matching.text(row["contributor_payee"]) != row["contributor_payee_norm"]
            or cfor_matching.person(row["contributor_payee"]) != row["contributor_payee_name_norm"]
            or cfor_matching.text(row["emp_name"]) != (row["emp_name_norm"] or "")):
        raise ValueError("Inconsistent name index")
    cents = _money(row)
    provenance = _provenance(row, correction)
    status = (("Source record ID", str(row["source_record_id"])),
              ("Effective transaction ID", effective_id),
              ("Version count", str(row["version_count"])))
    location = ", ".join(row[k] for k in ("addr_line1", "addr_line2", "city", "state", "zip5")
                         if row[k]) or "Unreported"
    # Preserve the original A1/A2 evidence bytes. Additional source fields on
    # those six records are exposed by the authorized original detail view.
    label = {"Cash Contribution": "Cash contribution", "Cash Expenditure": "Cash expenditure"}
    details = (
        ("Filer ID", row["filer_id"]), ("Original ID", event), ("Transaction ID", key),
        ("Subtype", label.get(subtype, subtype)), ("Committee direction", DIRECTIONS[direction]),
        ("Filed date", row["filed_date_iso"] or "Unknown"),
        ("Processing", row["source_process_status"] or "Unknown"), ("Currency", "USD"),
    )
    if row["purp_desc"]:
        details += (("Purpose", row["purp_desc"]),)
    if not _legacy(key, provenance):
        details += provenance
    where = f"Transactions / transaction {key} / original {event}"
    record = Record("cfor", release, key, role, kind, row["contributor_payee"], location,
                    row["filer"], row["tran_date_iso"], "Transaction date", cents,
                    event, where, details, bool(row["is_default_visible"]))
    yield Occurrence(record, provenance + status, row["contributor_payee_norm"],
                     row["contributor_payee_name_norm"], bool(row["is_active_current"]))
    if row["emp_name_norm"]:
        employer = Record(
            "cfor", release, "E" + key, "employer", "business", row["emp_name"], "Unreported",
            row["filer"], record.date, record.date_kind, None, "E" + event, where + " / employer",
            (("Transaction ID", key), ("Original ID", event), ("Filer ID", row["filer_id"]),
             ("Contributor/payee", record.name), ("Processing", dict(details)["Processing"]),
             ("Scope", "Employer mention only. The transaction amount belongs to the reported party."))
            + tuple(item for item in provenance if item[0] != "Original amount text"),
            record.active,
        )
        yield Occurrence(employer, status, row["emp_name_norm"], non_deleted=bool(row["is_active_current"]))


def _transactions(db, release):
    history = list(db.execute("""
        SELECT t.*, raw.source_record_id AS raw_id, raw.tran_amt
        FROM transactions_all t LEFT JOIN transactions_raw raw USING(source_record_id)
        ORDER BY t.original_id, t.version_rank DESC
    """))
    visible = {r[0] for r in db.execute("SELECT source_record_id FROM transactions")}
    non_deleted = {r[0] for r in db.execute("SELECT source_record_id FROM transactions_non_deleted")}
    corrections = {r["source_record_id"]: r for r in db.execute("SELECT * FROM transaction_date_corrections")}
    ids = Counter(row["tran_id"] for row in history)
    positions = Counter((row["source_filename"], row["source_line_number"]) for row in history)
    chains = defaultdict(list)
    for row in history:
        chains[row["original_id"]].append(row)
    rows = []
    # Include the source field so SQLite checks the named column as well as
    # its integer key. The authorizer rejects implicit rowid-only scans.
    raw_ids = {r[0] for r in db.execute("SELECT source_record_id, tran_amt FROM transactions_raw")}
    projected = {r["source_record_id"] for r in history}
    incomplete = not history or raw_ids != projected or not corrections.keys() <= projected
    for chain in chains.values():
        try:
            _validate_chain(chain, ids, positions, visible, non_deleted)
            effective = chain[-1]["tran_id"]
            selected = [item for row in chain for item in
                        _transaction(row, release, effective, corrections.get(row["source_record_id"]))]
            rows.extend(selected)
        except (InvalidOperation, TypeError, ValueError):
            incomplete = True
    return Snapshot(tuple(rows), incomplete)


def _statements(db, release):
    history = list(db.execute("""
        SELECT h.*, p.statement_person_id, p.source_first_row_number AS line
        FROM v_committee_statement_history h
        JOIN committee_statement_people p USING (statement_id, person_name, role)
        ORDER BY h.effective_at, h.committee_id, h.role, h.person_name
    """))
    positions = Counter((r["source_filename"], r["line"]) for r in history)
    rows = []
    people = {r[0] for r in db.execute("SELECT statement_person_id, statement_id FROM committee_statement_people")}
    incomplete = not history or people != {r["statement_person_id"] for r in history}
    for row in history:
        role = row["role"].lower()
        filename, line = row["source_filename"], row["line"]
        start, end = row["effective_at"], row["expiration_at"]
        try:
            if end is not None and datetime.fromisoformat(end) < datetime.fromisoformat(start):
                raise ValueError("Invalid statement interval")
            day = datetime.fromisoformat(start).date().isoformat()
        except (ValueError, TypeError):
            incomplete = True
            continue
        if (role not in STATEMENT_ROLES or not filename or line < 2 or positions[filename, line] != 1
                or not row["person_name"] or not row["committee_id"] or row["source_occurrences"] < 1):
            incomplete = True
            continue
        identity = (filename, line, row["committee_id"], start, row["role"], row["person_name"])
        legacy = identity == ("statements.csv", 2, "77", "2024-06-01 00:00", "Treasurer", "Casey R Vale Jr")
        key = "S1" if legacy else "S" + sha256(repr(identity).encode()).hexdigest()
        fields = (("Source file", filename), ("First source row", str(line)),
                  ("Source occurrences", str(row["source_occurrences"])),
                  ("Statement type", row["statement_type"]), ("Effective at", start),
                  ("Expiration", end or "No recorded expiration"), ("Status", row["status"]))
        details = (("Committee ID", row["committee_id"]), ("Recorded role", row["role"]),
                   ("Scope", "This statement date does not establish tenure."))
        if not _legacy(key, fields):
            details += fields
        where = "Statements / S1 / role row 1" if legacy else f"Statements / {filename} / row {line}"
        record = Record("cfor", release, key, role, "person", row["person_name"], "Unreported",
                        row["committee_name"], day, "Statement effective date", None, key, where, details)
        ids = (("Statement ID (this build)", str(row["statement_id"])),
               ("Role ID (this build)", str(row["statement_person_id"])))
        rows.append(Occurrence(record, fields + ids, row["person_name"].lower(), expiration=end))
    return Snapshot(tuple(rows), incomplete)


def read(release, *, role=""):
    """Only consult the requested family. A missing family cannot prove zero."""
    if role and role not in TRANSACTION_ROLES + STATEMENT_ROLES:
        raise ValueError("Unknown CFOR role")
    rows = []
    incomplete = False
    with cfor_fixture.open_fixture(release) as db:
        for roles, reader in ((TRANSACTION_ROLES, _transactions), (STATEMENT_ROLES, _statements)):
            if role and role not in roles:
                continue
            try:
                result = reader(db, release)
            except (sqlite3.Error, IndexError):
                incomplete = True
                continue
            rows.extend(result.rows)
            incomplete |= result.incomplete
    return Snapshot(tuple(rows), incomplete)
