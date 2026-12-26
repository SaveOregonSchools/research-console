"""Fictional OLMS reports. The database is supplied by the isolated test harness."""

from dataclasses import asdict
from hashlib import sha256
import json
import sqlite3
import unittest
from unittest.mock import patch

from research_console import finance_olms as olms
from research_console.finance_wire import MAX_REPLY, unpack


PARTY = "cp_" + "a" * 24
OTHER = "cp_" + "b" * 24
RELEASE = "fictional-labor-A"
SCHEMA = """
CREATE TABLE organizations (f_num INTEGER PRIMARY KEY, display_name TEXT);
CREATE TABLE filings (
    row_id INTEGER PRIMARY KEY, rpt_id INTEGER, f_num INTEGER,
    pd_covered_from TEXT, pd_covered_to TEXT, form_type TEXT, amendment INTEGER,
    receive_date TEXT, union_name TEXT, unit_name TEXT, aff_abbr TEXT, city TEXT, state TEXT,
    _source_year INTEGER, _source_file TEXT, _source_row INTEGER, _import_run_id INTEGER, _raw_hash TEXT
);
CREATE UNIQUE INDEX uq_olms_filings_key ON filings(rpt_id);
CREATE TABLE filing_periods (
    f_num INTEGER, period_start, period_end, original_rpt_id, latest_rpt_id,
    initial_receive_date, latest_receive_date, original_observed, amendment_count
);
CREATE INDEX idx_olms_period_fnum_end ON filing_periods(f_num,period_end);
CREATE INDEX idx_olms_period_latest_rpt ON filing_periods(latest_rpt_id);
CREATE TABLE payer_payee (
    row_id INTEGER PRIMARY KEY, rpt_id INTEGER, payer_payee_id INTEGER, payer_payee_type INTEGER,
    rcpt_disb_type INTEGER, name TEXT, city TEXT, state TEXT, zip TEXT, type_or_class TEXT,
    itemized INTEGER, non_itemized INTEGER, total INTEGER,
    _source_year INTEGER, _source_file TEXT, _source_row INTEGER, _import_run_id INTEGER, _raw_hash TEXT
);
CREATE UNIQUE INDEX uq_olms_payer_payee_key ON payer_payee(rpt_id,payer_payee_id);
CREATE INDEX idx_olms_payer_payee_name ON payer_payee(name);
CREATE TABLE counterparty_assignments (payer_payee_row_id INTEGER PRIMARY KEY, counterparty_id TEXT);
CREATE INDEX idx_olms_counterparty_assignment ON counterparty_assignments(counterparty_id);
CREATE TABLE counterparties (counterparty_id TEXT PRIMARY KEY, identity_strength TEXT, matched_ein TEXT);
CREATE TABLE erds_codes (code_type TEXT, code INTEGER, code_description TEXT, code_name TEXT);
CREATE UNIQUE INDEX uq_olms_erds_codes_key ON erds_codes(code_type, code);
CREATE TABLE disbursements_general (rpt_id INTEGER, payer_payee_id INTEGER, amount INTEGER);
CREATE TABLE import_errors (raw_record TEXT);
"""


def _provenance(file, line, values):
    digest = sha256(json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    return (2026, file, line, 17, digest)


def _payee(db, row_id, report, party_id, name, *, category=504, kind=1002,
           total=700, itemized=600, other=100, cp=PARTY):
    values = (report, party_id, kind, category, name, "Test City", "OR", "97000", "Consulting",
              itemized, other, total)
    db.execute("INSERT INTO payer_payee VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (row_id, *values, *_provenance("ar_payer_payee_data_2026.txt", row_id + 20, values)))
    if cp:
        db.execute("INSERT INTO counterparty_assignments VALUES (?,?)", (row_id, cp))


def seed(db):
    """Create the native column and index subset in a new disposable SQLite file or in memory."""
    db.executescript("BEGIN;\n" + SCHEMA)
    db.executemany("INSERT INTO organizations VALUES (?,?)", (
        (123456, "Current name only"), (2468, "Second organization"),
    ))
    for report, fnum, year, amendment, received, unit in (
        (80, 123456, 2024, 0, "2024-08-30", "Prior Unit"),
        (81, 123456, 2025, 0, "2025-07-01", "North Unit"),
        (82, 123456, 2025, 1, "2025-10-01", "North Unit"),
        (83, 2468, 2025, 1, "2025-11-02", "South Unit"),
    ):
        values = (report, fnum, f"{year-1}-07-01", f"{year}-06-30", "LM-2", amendment,
                  received, "Sample Local", unit, "ABC", "Test City", "OR")
        db.execute("INSERT INTO filings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (report, *values, *_provenance("lm_data_data_2026.txt", report + 100, values)))
    db.executemany("INSERT INTO filing_periods VALUES (?,?,?,?,?,?,?,?,?)", (
        (123456, "2023-07-01", "2024-06-30", 80, 80, "2024-08-30", "2024-08-30", 1, 0),
        (123456, "2024-07-01", "2025-06-30", 81, 82, "2025-07-01", "2025-10-01", 1, 1),
        (2468, "2024-07-01", "2025-06-30", 83, 83, "2025-11-02", "2025-11-02", 0, 1),
    ))
    db.executemany("INSERT INTO counterparties VALUES (?,?,?)", (
        (PARTY, "NAME_ONLY", "suppressed"), (OTHER, "EXACT_NAME_ZIP5", None),
    ))
    db.execute("INSERT INTO erds_codes VALUES ('DISBURSEMENT_CODE',504,'General overhead','Overhead')")
    _payee(db, 1, 81, 7, "Example Superseded", total=88888)
    _payee(db, 2, 82, 7, "Example Studio")
    _payee(db, 3, 82, 8, "Example Grant", category=503)
    _payee(db, 4, 82, 9, "Example Payer", kind=1001)
    _payee(db, 5, 82, 10, "Unassigned Studio", total=None, cp=None)
    _payee(db, 6, 83, 7, "Example Studio", total=-700, itemized=-600, other=-100)
    _payee(db, 7, 83, 8, "Example Studio", cp=OTHER, total=0, itemized=0, other=0)
    _payee(db, 8, 84, 9, "Example Orphan")
    db.executemany("INSERT INTO disbursements_general VALUES (82,7,?)", [(200,), (400,)])
    db.commit()


class LaborAdapter(unittest.TestCase):
    def source(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        seed(self.db)

    def setUp(self):
        self.source()

    def lock(self):
        self.db.commit()
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.execute("PRAGMA query_only=ON")
        self.queries = []
        self.db.set_trace_callback(self.queries.append)

    def run_query(self, mode="union", term="123-456", **kwargs):
        return olms.search(self.db, term, RELEASE, mode=mode, **kwargs)

    def test_union_report_to_disbursement_to_counterparty_to_second_union(self):
        self.lock()
        current, older = self.run_query()
        self.assertEqual(current.role, "union report")
        self.assertEqual(current.name, "North Unit")
        self.assertEqual(older.name, "Prior Unit")
        self.assertIsNone(current.amount_cents)
        self.assertEqual((current.date, current.date_kind), ("2025-06-30", "Reporting period end"))
        info = dict(current.details)
        self.assertEqual((info["F_NUM"], info["Report ID"], info["Form"]), ("123456", "82", "LM-2"))
        self.assertEqual(info["Latest organization label"], "Current name only")
        self.assertEqual(info["Period start"], "2024-07-01")
        self.assertEqual(info["Original observed"], "Yes")
        self.assertEqual(info["Original report ID"], "81")
        self.assertEqual(info["Original received"], "2025-07-01")
        self.assertEqual(info["Report received"], "2025-10-01")
        self.assertEqual(info["Amendment count"], "1")
        self.assertEqual(info["Reported amendment indicator"], "1")
        self.assertIn("2026/lm_data_data_2026.txt, starting line 182", current.locator)
        self.assertRegex(info["Report parsed row SHA-256"], "^[0-9a-f]{64}$")
        first, unassigned = self.run_query("report", info["Report ID"])
        self.assertEqual((first.name, first.counterparty), ("Example Studio", "North Unit"))
        self.assertEqual(first.role, "union payee")
        self.assertEqual(first.date, current.date)
        self.assertEqual(first.amount_cents, 70000)
        fields = dict(first.details)
        self.assertEqual(fields["Payee ID"], "7")
        self.assertEqual(fields["Disbursement code"], "504")
        self.assertEqual(fields["Category"], "General overhead")
        self.assertEqual(fields["Reported annual total (USD)"], "700")
        self.assertEqual(fields["Itemized component (USD)"], "600")
        self.assertEqual(fields["Non-itemized component (USD)"], "100")
        self.assertIn("2026/ar_payer_payee_data_2026.txt, starting line 22", first.locator)
        self.assertRegex(fields["Payee parsed row SHA-256"], "^[0-9a-f]{64}$")
        self.assertEqual(fields["Report parsed row SHA-256"], info["Report parsed row SHA-256"])
        self.assertIn("Name only", fields["Identity review"])
        self.assertIsNone(unassigned.amount_cents)
        self.assertIn("No annual total", dict(unassigned.details)["Amount review"])
        self.assertNotIn("Counterparty ID", dict(unassigned.details))

        same, second = self.run_query("counterparty", fields["Counterparty ID"])
        self.assertEqual(first, same)
        self.assertEqual(second.amount_cents, -70000)
        self.assertNotEqual(first.key, second.key)
        self.assertEqual(dict(second.details)["Payee ID"], fields["Payee ID"])
        union, = self.run_query("union", dict(second.details)["F_NUM"])
        self.assertEqual(self.run_query("union", "002-468"), (union,))
        self.assertEqual(union.name, "South Unit")
        self.assertEqual(dict(union.details)["Original observed"], "No")
        self.assertNotIn("Original report ID", dict(union.details))
        self.assertNotIn("Original received", dict(union.details))
        for record in (current, older, first, second, union, unassigned):
            self.assertTrue(record.active)
            self.assertEqual(unpack(json.loads(json.dumps(asdict(record))), "olms", RELEASE), record)
            self.assertNotIn("suppressed", repr(record))

    def test_no_grant_rows_or_payers_or_superseded_payees_across_all_routes(self):
        _payee(self.db, 9, 82, 11, "Example Unknown", category=999)
        self.lock()
        self.assertEqual(self.run_query("report", "81"), ())
        self.assertEqual(self.run_query("report", "84"), ())
        names = self.run_query("payee", "Example")
        self.assertEqual([r.name for r in names], ["Example Studio"] * 3)
        self.assertEqual([r.amount_cents for r in names], [70000, -70000, 0])
        self.assertEqual(names[:2], self.run_query("counterparty", PARTY))
        self.assertEqual(names[2:], self.run_query("counterparty", OTHER))
        self.assertEqual(len(self.run_query("report", "82")), 2)
        self.assertEqual(len({r.key for r in names}), 3)
        self.assertFalse(any("disbursements_general" in q for q in self.queries))

    def test_timestamps_survive_and_unobserved_period_does_not_get_a_guessed_date(self):
        received = "2025-10-01 11:22:33.0"
        self.db.execute("UPDATE filings SET receive_date=? WHERE rpt_id=82", (received,))
        self.db.execute("UPDATE filing_periods SET latest_receive_date=? WHERE latest_rpt_id=82", (received,))
        self.db.execute("UPDATE filings SET pd_covered_to=NULL WHERE rpt_id=83")
        self.db.execute("UPDATE filing_periods SET period_end=NULL WHERE latest_rpt_id=83")
        self.lock()
        first, other = self.run_query("counterparty", PARTY)
        self.assertEqual(dict(first.details)["Report received"], received)
        self.assertEqual(first.date, "2025-06-30")
        self.assertEqual(other.date, "Unreported")
        self.assertNotIn("Original received", dict(other.details))

    def test_exact_punctuation_case_stable_paging_and_non_additive_amounts(self):
        for number in range(10, 41):
            _payee(self.db, number, 82, number + 10, "O'Brien 5%_LLC", total=500)
        _payee(self.db, 41, 82, 51, "O'Brien 50 LLC", category=505)
        self.lock()
        query = ("payee", "O'Brien 5%_")
        page = self.run_query(*query, limit=26)
        final = self.run_query(*query, offset=25)
        self.assertEqual(len(page), 26)
        self.assertEqual(len(final), 6)
        self.assertEqual(page[-1], final[0])
        self.assertEqual(len({r.key for r in page + final}), 31)
        self.assertTrue(all(r.amount_cents == 50000 for r in page))
        self.assertIn("Amount review", dict(page[0].details))
        self.assertLess(len(json.dumps([asdict(r) for r in page])), MAX_REPLY)
        self.assertEqual(self.run_query("payee", "o'brien"), ())
        self.assertEqual(self.run_query("payee", "%' OR 1=1 --"), ())

    def test_strict_inputs_are_rejected_before_sql(self):
        self.lock()
        for mode, term in (("union", "0"), ("union", "123 456"), ("union", "12-34"),
                           ("union", "1234567"), ("union", "１"), ("union", "123456,2468"),
                           ("report", 82), ("report", "0"), ("report", "82 "), ("report", "-82"),
                           ("report", "1" * 11), ("counterparty", PARTY.upper()), ("counterparty", "x"),
                           ("payee", "a"), ("payee", "%_"), ("payee", "x" * 121), ("payee", "\nExample"),
                           ("sql", "SELECT"), ("report", True), (None, "1234")):
            with self.subTest(mode=mode, term=term), self.assertRaises(ValueError):
                self.run_query(mode, term)
        for bad in (dict(limit=0), dict(limit=27), dict(limit=True),
                    dict(offset=False), dict(offset=-1), dict(offset=501)):
            with self.assertRaises(ValueError):
                self.run_query(**bad)
        self.assertEqual(self.queries, [])

    def test_no_attachment_mutation_unreviewed_column_function_or_unbounded_plan(self):
        self.db.execute("CREATE VIEW wrapper AS SELECT name FROM payer_payee")
        self.db.execute("ATTACH ':memory:' AS other")
        self.db.execute("CREATE TABLE other.filings (f_num INTEGER)")
        self.lock()
        for mode, term in zip(olms.MODES, ("123456", "82", "Example", PARTY), strict=True):
            self.assertTrue(self.run_query(mode, term))
        for sql in tuple(self.queries):
            self.assertIn("LIMIT ", sql)
            plan = [r[3] for r in self.db.execute("EXPLAIN QUERY PLAN " + sql)]
            self.assertTrue(plan and all("SEARCH" in item for item in plan), plan)
        for sql in ("SELECT * FROM sqlite_schema", "SELECT total FROM payer_payee WHERE upper(name)='A'",
                    "SELECT matched_ein FROM counterparties", "SELECT * FROM import_errors",
                    "SELECT amount FROM disbursements_general", "SELECT * FROM wrapper",
                    "SELECT f_num FROM other.filings", "PRAGMA query_only=OFF",
                    "UPDATE filings SET f_num=1", "ATTACH ':memory:' AS more"):
            with self.subTest(sql=sql), self.assertRaises(sqlite3.DatabaseError):
                self.db.execute(sql)

    def test_malformed_source_and_ambiguous_period_never_return_partial_rows(self):
        for bad in ("INSERT INTO filing_periods SELECT * FROM filing_periods WHERE latest_rpt_id=82",
                    "UPDATE filings SET f_num=2468 WHERE rpt_id=81",
                    "UPDATE filings SET pd_covered_to='2026-06-30' WHERE rpt_id=82",
                    "UPDATE filings SET _source_file='../private.txt' WHERE rpt_id=82",
                    "UPDATE payer_payee SET _source_row=0 WHERE row_id=5",
                    "UPDATE payer_payee SET _raw_hash='wrong' WHERE row_id=5",
                    "UPDATE payer_payee SET total=0.5 WHERE row_id=2",
                    "UPDATE counterparty_assignments SET counterparty_id='absent' WHERE payer_payee_row_id=2"):
            with self.subTest(sql=bad):
                self.source()
                self.db.execute(bad)
                self.lock()
                with self.assertRaises(ValueError):
                    self.run_query("report", "82")

    def test_missing_indexes_and_budget_expiry_never_fall_back(self):
        self.db.execute("DROP INDEX idx_olms_payer_payee_name")
        self.lock()
        with self.assertRaises(sqlite3.OperationalError):
            self.run_query("payee", "Example")
        with patch.object(olms.time, "monotonic", side_effect=[10, 12.5]), self.assertRaises(TimeoutError):
            self.run_query("union", "123456")

    def test_deadline_also_interrupts_long_sqlite_filter_loops(self):
        for n in range(100, 1100):
            _payee(self.db, n, 82, n, "Common filtered name", category=503, cp=None)
        self.lock()
        with patch.object(olms.time, "monotonic", side_effect=[0, 3]):
            with self.assertRaisesRegex(sqlite3.OperationalError, "interrupted"):
                self.run_query("payee", "Common")
