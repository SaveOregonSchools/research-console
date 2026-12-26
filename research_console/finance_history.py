"""Trace a CFOR party transaction through exact predecessors.

Requires the same authorized, pinned, read-only connection and SQLite progress
budget as a CFOR name search. For a live hit, compare the returned anchor to
that hit before disclosure. For a saved citation, derive all three keys from
the authorized snapshot and require that version in the newly verified chain.
Never infer parentage from a name, date or rank.
"""

from collections.abc import Sequence
from dataclasses import asdict, replace
import json
import re
import sqlite3

from .finance_cfor import _CONTRIBUTIONS, _transaction
from .records import Record


MAX_VERSIONS = 25
_MAX_RECORD = 16_384
_ID = re.compile(r"[0-9]{1,32}")
_LINE = re.compile(r"[1-9][0-9]{0,18}(?:-[1-9][0-9]{0,18})?")
_COUNTS = frozenset(map(str, range(2, MAX_VERSIONS + 1)))
_REVISIT_COUNTS = _COUNTS | {"1"}
_SCOPE = "Superseded version. Exclude from current totals."

# Check global uniqueness before projecting any identifying fields. The native
# indexes are not unique. An extra record must invalidate the whole comparison,
# even if it has a different filer, original ID or visibility.
_IDENTITY = """
    SELECT source_record_id FROM main.transactions_all INDEXED BY idx_tran_id
    WHERE tran_id = ? LIMIT 2
"""
_MEMBERS = """
    SELECT source_record_id FROM main.transactions_all INDEXED BY idx_original_id
    WHERE original_id = ? LIMIT ?
"""
# Bound the entire original-ID group before filtering. Searching only for
# visible rows with LIMIT 2 could still walk an unbounded group of hidden rows.
_REVISIT = """
    SELECT CASE WHEN filer_id = ? AND is_complete = 1 AND is_deleted = 0
                AND (source_nondisclosure_rsn IS NULL OR source_nondisclosure_rsn = '')
                AND (chain_integrity_flags IS NULL OR chain_integrity_flags = '')
                THEN tran_id END AS eligible_id,
           is_default_visible, is_active_current
    FROM main.transactions_all INDEXED BY idx_original_id
    WHERE original_id = ? LIMIT ?
"""
_VERSION = """
    SELECT tran_id, original_id, tran_status, filer_id, filer, contributor_payee,
           book_type, subtype, transaction_direction, emp_name, city, state, zip5,
           amount, amount_num, has_amount_issue, tran_date, tran_date_iso, tran_date_source_iso,
           tran_date_quality, tran_date_correction_method, tran_date_correction_confidence,
           filed_date_iso, source_process_status, source_transaction_history_id,
           version_count, version_rank, chain_integrity_flags, source_filename,
           source_line_number, source_line_end_number
    FROM main.transactions_all INDEXED BY idx_tran_id
    WHERE source_record_id = ? AND tran_id = ? AND original_id = ? AND filer_id = ?
      AND is_complete = 1 AND is_deleted = 0
      AND (source_nondisclosure_rsn IS NULL OR source_nondisclosure_rsn = '')
      AND (chain_integrity_flags IS NULL OR chain_integrity_flags = '')
      AND is_default_visible = ? AND is_active_current = ?
    LIMIT 1
"""
_COMPARE = (
    ("reported name", ("contributor_payee",)),
    ("filer name", ("filer",)),
    ("book type", ("book_type",)),
    ("transaction type", ("subtype", "transaction_direction")),
    ("reported employer", ("emp_name",)),
    ("location", ("city", "state", "zip5")),
    ("reported amount", ("amount",)),
    ("amount quality", ("has_amount_issue",)),
    ("source date", ("tran_date", "tran_date_source_iso")),
    ("transaction date", ("tran_date_iso",)),
    ("date quality", ("tran_date_quality", "tran_date_correction_method", "tran_date_correction_confidence")),
    ("filing date", ("filed_date_iso",)),
    ("transaction status", ("tran_status",)),
)


def valid_reference(transaction_id: str, original_id: str, filer_id: str) -> bool:
    """Native keys are strings. Preserve leading zeroes and reject lists or aliases."""
    return all(type(value) is str and _ID.fullmatch(value)
               for value in (transaction_id, original_id, filer_id))


def _fits(record):
    try:
        return len(json.dumps(asdict(record), ensure_ascii=True)) <= _MAX_RECORD
    except ValueError:
        # An oversized integer can exceed the runtime's JSON conversion limit.
        return False


def _details(record, *, counts=_COUNTS):
    """Validate the fields common to both a live party hit and a previous version."""
    if (type(record) is not Record or record.source != "cfor"
            or record.role not in ("contributor", "payee", "other transaction")
            or record.date_kind != "Transaction date" or record.kind not in ("person", "business", "unknown")
            or type(record.release) is not str or not record.release.strip() or len(record.release) > 160
            or not all(type(value) is str for value in (
                record.name, record.location, record.counterparty, record.date, record.locator))
            or not record.name.strip()
            or type(record.amount_cents) not in (int, type(None)) or type(record.active) is not bool
            or type(record.details) is not tuple
            or not all(type(p) is tuple and len(p) == 2 and all(type(v) is str for v in p)
                       for p in record.details)):
        return {}
    fields = dict(record.details)
    filename, line = fields.get("Source file", ""), fields.get("Source line", "")
    if (len(fields) != len(record.details) or "Chain flags" in fields
            or not valid_reference(record.key, record.event, fields.get("Filer ID"))
            or fields.get("Original ID") != record.event or fields.get("Version count") not in counts
            or fields.get("Processing", "").strip().casefold() != "complete"
            or fields.get("Processing as reported", "Complete").strip().casefold() != "complete"
            or fields.get("Transaction status", "").strip().casefold() in ("", "deleted")
            or not filename.strip() or not filename.isprintable() or any(c in filename for c in "/\\:")
            or not _LINE.fullmatch(line)
            or record.locator != f"CFOR / {filename} / line {line} / transaction {record.key}"):
        return {}
    start, _, end = line.partition("-")
    if (end and int(start) >= int(end)) or not _fits(record):
        return {}
    return fields


def can_compare(record: Record) -> bool:
    """A current transaction can offer comparison. Only the source can verify its chain."""
    fields = _details(record)
    parent = fields.get("Predecessor ID", "")
    return bool(fields and record.active is True and fields.get("Effective transaction ID") == record.key
                and not {"Scope", "Version transaction ID", "Superseded by"}.intersection(fields)
                and record.key != record.event and _ID.fullmatch(parent) and parent != record.key
                and (parent == record.event) == (fields["Version count"] == "2"))


def can_revisit(record: Record) -> bool:
    """Check a saved party citation without treating it as a current grant or hit."""
    fields = _details(record, counts=_REVISIT_COUNTS)
    if not fields:
        return False
    original = record.key == record.event
    status = fields["Transaction status"].strip().casefold()
    if status != ("original" if original else "amended"):
        return False
    direction, subtype = fields.get("Source direction"), fields.get("Source subtype")
    if direction == "money_in" and subtype in _CONTRIBUTIONS:
        role = "contributor"
    elif direction == "money_out" and subtype == "Cash Expenditure":
        role = "payee"
    else:
        role = "other transaction"
    if role != record.role or {"Committee ID", "Recorded role", "Contributor/payee"}.intersection(fields):
        return False

    count = int(fields["Version count"])
    effective = fields.get("Effective transaction ID", "")
    if record.active:
        if {"Scope", "Version", "Version transaction ID", "Superseded by",
                "Changes in next version", "Processing as reported"}.intersection(fields):
            return False
        if count == 1:
            return original and effective == record.key and "Predecessor ID" not in fields
        return can_compare(record)

    successor = fields.get("Superseded by", "")
    if (count < 2 or record.visibility != "Superseded" or fields.get("Scope") != _SCOPE
            or fields.get("Version transaction ID") != record.key
            or fields.get("Version") != ("Original" if original else "Amendment")
            or not fields.get("Changes in next version", "").strip()
            or not _ID.fullmatch(effective) or not _ID.fullmatch(successor)
            or {record.key, record.event}.intersection((effective, successor))):
        return False
    if original:
        return "Predecessor ID" not in fields and (successor == effective) == (count == 2)
    parent = fields.get("Predecessor ID", "")
    if not _ID.fullmatch(parent) or parent in (record.key, successor, effective):
        return False
    # An intermediate amendment has at least the IDs below. If both links
    # reach the endpoints directly, there is no room for another version.
    if parent == record.event and successor == effective:
        return count == 3
    return count >= len({record.event, parent, record.key, successor, effective})


def valid_chain(anchor: Record, records: Sequence[Record]) -> bool:
    """Check the entire returned chain against the exact live hit, before rendering."""
    if (not can_compare(anchor) or not records or records[0] != anchor
            or len(records) != int(dict(anchor.details)["Version count"])):
        return False
    filer = dict(anchor.details)["Filer ID"]
    seen = {anchor.key}
    for newer, older in zip(records, records[1:]):
        fields = _details(older)
        if (not fields or older.active is not False or older.visibility != "Superseded"
                or older.release != anchor.release or older.event != anchor.event
                or older.key in seen or older.key != dict(newer.details).get("Predecessor ID")
                or fields["Filer ID"] != filer or fields["Version count"] != str(len(records))
                or fields.get("Effective transaction ID") != anchor.key
                or fields.get("Version transaction ID") != older.key
                or fields.get("Superseded by") != newer.key or fields.get("Scope") != _SCOPE
                or fields.get("Version") != ("Original" if older.key == anchor.event else "Amendment")
                or not fields.get("Changes in next version")):
            return False
        seen.add(older.key)
    return records[-1].key == anchor.event and "Predecessor ID" not in dict(records[-1].details)


def valid_revisit(transaction_id: str, original_id: str, filer_id: str,
                  records: Sequence[Record]) -> bool:
    """Validate a nonempty response against the submitted keys, never a prior name or amount."""
    if (not valid_reference(transaction_id, original_id, filer_id)
            or type(records) not in (tuple, list) or not 1 <= len(records) <= MAX_VERSIONS
            or not all(map(can_revisit, records))):
        return False
    anchor = records[0]
    fields = dict(anchor.details)
    if (not anchor.active or anchor.event != original_id or fields["Filer ID"] != filer_id
            or fields["Version count"] != str(len(records))
            or not any(row.key == transaction_id for row in records)):
        return False
    return len(records) == 1 or valid_chain(anchor, records)


def _version(db, key, original, filer, current):
    matches = db.execute(_IDENTITY, (key,)).fetchall()
    if len(matches) != 1:
        return None
    row_id = matches[0][0]
    row = db.execute(_VERSION, (row_id, key, original, filer, current, current)).fetchone()
    if row is None:
        return None
    if any(type(value) is bytes or (type(value) is str and len(value) > _MAX_RECORD) for value in row):
        return None
    # The builder derives the status flags from these text fields. Treat a
    # contradiction, invalid source locator or malformed reference as unavailable.
    status = row["tran_status"]
    filename = row["source_filename"]
    start, end = row["source_line_number"], row["source_line_end_number"]
    if (not isinstance(status, str) or not status.strip() or status.strip().casefold() == "deleted"
            or str(row["source_process_status"]).strip().casefold() != "complete"
            or row["has_amount_issue"] not in (0, 1)
            or type(row["version_count"]) is not int or type(row["version_rank"]) is not int
            or (row["version_rank"] == 1) != current
            or type(start) is not int or type(end) is not int or not 0 < start <= end
            or not isinstance(filename, str) or not filename.strip() or not filename.isprintable()
            or any(c in filename for c in "/\\:") or not str(row["contributor_payee"] or "").strip()):
        return None
    return row_id, row


def _historical(row, successor, anchor, release):
    citation = _transaction(row, release, employer=False)
    differences = [label for label, fields in _COMPARE
                   if any(row[field] != successor[field] for field in fields)]
    # Keep the observed version and the active ID distinct even in an exported
    # standalone citation. Do not assign a reason or intent to a reported change.
    # Record.visibility expects the canonical processing label. Preserve an
    # alternate spelling separately, after verifying it against is_complete.
    canonical = {"Effective transaction ID": anchor, "Processing": "Complete"}
    details = tuple((label, canonical.get(label, value)) for label, value in citation.details) + (
        ("Version transaction ID", citation.key),
        ("Version", "Original" if citation.event == citation.key else "Amendment"),
        ("Superseded by", successor["tran_id"]),
        ("Changes in next version", ", ".join(differences) or "No difference in the compared fields"),
        ("Scope", _SCOPE),
    )
    if row["source_process_status"] != "Complete":
        details += (("Processing as reported", row["source_process_status"]),)
    return replace(citation, active=False, details=details)


def history(db: sqlite3.Connection, transaction_id: str, original_id: str, release: str,
            *, filer_id: str) -> tuple[Record, ...]:
    """Return the current hit followed by linked older versions, newest link first.

    An empty result means unavailable. Never return a partial chain or expose
    why it was withheld. One row means a verified current record with no prior
    version. Missing indexes and SQLite failures propagate as service errors.
    """
    if (not valid_reference(transaction_id, original_id, filer_id)
            or type(release) is not str or not release.strip() or len(release) > 160):
        raise ValueError("Invalid CFOR history reference")

    rows = []
    members = set()
    ranks = set()
    key = transaction_id
    for position in range(MAX_VERSIONS):
        version = _version(db, key, original_id, filer_id, position == 0)
        if not version:
            return ()
        row_id, row = version
        if not rows:
            count = row["version_count"]
            if not 1 <= count <= MAX_VERSIONS:
                return ()
            members = {m[0] for m in db.execute(_MEMBERS, (original_id, count + 1))}
            if len(members) != count:
                return ()
        if (row_id not in members or row["version_count"] != count
                or not 1 <= row["version_rank"] <= count or row["version_rank"] in ranks):
            return ()
        members.remove(row_id)
        ranks.add(row["version_rank"])
        rows.append(row)
        previous = row["source_transaction_history_id"]
        if key == original_id:
            if members or previous not in (None, ""):
                return ()
            break
        if not members or type(previous) is not str or not _ID.fullmatch(previous):
            return ()
        key = previous
    else:
        return ()

    current = _transaction(rows[0], release, employer=False)
    records = (current, *(_historical(old, new, transaction_id, release)
                          for old, new in zip(rows[1:], rows)))
    # Even a full comparison fits in one signed response, including framing.
    if not all(map(_fits, records)):
        return ()
    return records


def revisit(db: sqlite3.Connection, transaction_id: str, original_id: str, release: str,
            *, filer_id: str) -> tuple[Record, ...]:
    """Read the newly pinned chain only if it still contains the exact saved version.

    As for history(), an empty result means unavailable. The worker supplies
    the read-only connection, CFOR authorizer, timeout and release pin.
    """
    if (not valid_reference(transaction_id, original_id, filer_id)
            or type(release) is not str or not release.strip() or len(release) > 160):
        raise ValueError("Invalid CFOR revisit reference")
    seen = set()
    current = None
    for key, visible, active in db.execute(_REVISIT, (filer_id, original_id, MAX_VERSIONS + 1)):
        if (len(seen) == MAX_VERSIONS or type(key) is not str or not _ID.fullmatch(key) or key in seen
                or visible != active or active not in (0, 1)):
            return ()
        seen.add(key)
        if active:
            if current is not None:
                return ()
            current = key
    if current is None or transaction_id not in seen or original_id not in seen:
        return ()
    records = history(db, current, original_id, release, filer_id=filer_id)
    return records if valid_revisit(transaction_id, original_id, filer_id, records) else ()
