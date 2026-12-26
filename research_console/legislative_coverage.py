"""One session or measure's document coverage on the existing read-only projection."""

from dataclasses import dataclass

from . import module_legiview as lv


_MAX_DOCUMENTS = 250_000
_INVENTORY = {
    None: "No inventory status recorded",
    "not_started": "Inventory not started",
    "inventory_running": "Inventory in progress",
    "inventory_complete": "Inventory complete",
    "inventory_complete_with_errors": "Inventory completed with errors",
    "inventory_incomplete": "Inventory incomplete",
    "inventory_failed": "Inventory failed",
    "interrupted": "Inventory interrupted",
}

# Traverse only matching measures and their documents. As in _TESTIMONY_SQL,
# +b.id preserves the projected index on the untyped bill_id. The current
# version must belong to this document. Historical versions never multiply it.
# No aggregate functions or extra authorizer permissions are required.
_LINKED = """
    SELECT CASE
             WHEN d.download_status='not_applicable' THEN 0
             WHEN d.download_status='downloaded' AND v.status='downloaded'
               AND v.validation_status='valid' AND v.id>0
               AND v.version_number BETWEEN 1 AND 9223372036854775807
               AND v.downloaded_bytes BETWEEN 1 AND 9223372036854775807 THEN 1
             WHEN d.download_status='failed_retryable' THEN 2
             WHEN d.download_status='failed_terminal' THEN 3
             WHEN d.download_status='missing_local' THEN 4
             ELSE 5
           END,
           CASE WHEN d.source_presence='missing' THEN 1 ELSE 0 END
    FROM bills b INDEXED BY idx_bills_session_compact
    CROSS JOIN documents d INDEXED BY idx_documents_bill_kind
        ON d.bill_id=+b.id AND d.session_key=b.session_key AND d.bill_id_compact=b.bill_id_compact
    LEFT JOIN document_versions v ON v.id=d.current_version_id AND v.document_id=d.id
    WHERE b.session_key=:session
"""
_DOCUMENTS = _LINKED + " LIMIT :limit"
_MEASURE_DOCUMENTS = _LINKED + " AND b.bill_id_compact=:measure AND b.id=:bill_id LIMIT :limit"


@dataclass(frozen=True, slots=True)
class _Downloads:
    excluded: int
    downloaded: int
    retryable: int
    terminal: int
    missing: int
    unresolved: int
    missing_from_source: int

    @property
    def failed(self):
        return self.retryable + self.terminal

    @property
    def eligible(self):
        return self.downloaded + self.failed + self.missing + self.unresolved

    @property
    def total(self):
        return self.eligible + self.excluded


@dataclass(frozen=True, slots=True)
class Coverage(_Downloads):
    session: str
    inventory: str
    source_anomalies: int | None
    material_anomalies: int | None


@dataclass(frozen=True, slots=True)
class MeasureCoverage(_Downloads):
    session: str
    measure: str


def _counts(db, sql, args):
    counts = [0] * 6
    missing_from_source = 0
    records = db.execute(sql, dict(args, limit=_MAX_DOCUMENTS + 1))
    for index, (status, absent) in enumerate(records):
        lv._require(index < _MAX_DOCUMENTS)
        counts[status] += 1
        missing_from_source += absent
    return (*counts, missing_from_source)


def measure_summary(reader: lv.LegiViewReports, session: str, measure: str) -> MeasureCoverage:
    """Require the same unique bill as the report, even if no document is linked."""
    args = lv._filters(lv.BILLS, {"session": session, "measure": measure})
    if not args.get("measure"):
        raise ValueError("Choose one legislative measure")
    with reader.snapshot.open(lv._TABLES[lv.DOCUMENTS], columns=lv._COLUMNS, functions=("julianday",)) as db:
        bills = lv._read(db, lv.BILLS, args, 1)
        lv._require(len(bills) == 1 and lv._measure_key(bills[0]) == (args["session"], args["measure"]))
        bill_id = bills[0]["id"]
        lv._require(type(bill_id) is int and bill_id > 0)
        counts = _counts(db, _MEASURE_DOCUMENTS, dict(args, bill_id=bill_id))
    return MeasureCoverage(*counts, session=args["session"], measure=args["measure"])


def summary(reader: lv.LegiViewReports, session: str) -> Coverage:
    """The host checks authorization. Never describe a partial sample as a session total."""
    args = lv._filters(lv.SESSIONS, {"session": session})
    if not args["session"]:
        raise ValueError("Choose one legislative session")
    snapshot = reader.snapshot
    # Use the same session boundary check and two existing table scopes.
    # Snapshot.open rechecks the immutable release on both sides of each read.
    with snapshot.open(lv._TABLES[lv.SESSIONS], columns=lv._COLUMNS, functions=("julianday",)) as db:
        rows = lv._read(db, lv.SESSIONS, args, 1).fetchall()
        lv._require(len(rows) == 1 and rows[0]["session_key"] == args["session"])
        row = rows[0]
        inventory = _INVENTORY.get(row["inventory_status"], "Unknown inventory status")
        source, material = row["source_anomaly_count"], row["material_anomaly_count"]
        lv._require(all(n is None or type(n) is int and 0 <= n < 2**31 for n in (source, material)))
        lv._require(source is None or material is None or material <= source)

    with snapshot.open(lv._TABLES[lv.DOCUMENTS], columns=lv._COLUMNS) as db:
        counts = _counts(db, _DOCUMENTS, args)
    return Coverage(*counts, session=args["session"], inventory=inventory,
                    source_anomalies=source, material_anomalies=material)
