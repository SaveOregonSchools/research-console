"""Native CFOR column types and indexes, with fictional records only."""

import sqlite3
import unittest

from research_console import cfor_matching
from research_console.finance_cfor import search, TABLES


_SCHEMA = """
    CREATE TABLE transactions_all (
        source_record_id INTEGER PRIMARY KEY, source_filename TEXT NOT NULL,
        source_line_number INTEGER NOT NULL, source_line_end_number INTEGER NOT NULL,
        tran_id TEXT, original_id TEXT, tran_status TEXT, filer_id TEXT, filer TEXT,
        contributor_payee TEXT, contributor_payee_norm TEXT, contributor_payee_name_norm TEXT, book_type TEXT,
        subtype TEXT, transaction_direction TEXT, emp_name TEXT, emp_name_norm TEXT,
        city TEXT, state TEXT, zip5 TEXT, amount TEXT, amount_num REAL,
        has_amount_issue INTEGER, tran_date TEXT, tran_date_iso TEXT, tran_date_source_iso TEXT,
        tran_date_quality TEXT, tran_date_correction_method TEXT,
        tran_date_correction_confidence TEXT, filed_date_iso TEXT, source_process_status TEXT,
        source_transaction_history_id TEXT, version_count INTEGER, version_rank INTEGER,
        chain_integrity_flags TEXT, is_default_visible INTEGER, is_active_current INTEGER,
        is_complete INTEGER, is_deleted INTEGER, source_nondisclosure_rsn TEXT
    );
    CREATE INDEX idx_contributor_norm ON transactions_all(contributor_payee_norm);
    CREATE INDEX idx_contributor_name_norm ON transactions_all(contributor_payee_name_norm);
    CREATE INDEX idx_emp_name_norm ON transactions_all(emp_name_norm);
    CREATE INDEX idx_record_visibility ON transactions_all(is_default_visible,is_deleted,is_complete);
    CREATE TABLE committee_statements (
        statement_id INTEGER PRIMARY KEY, committee_id TEXT NOT NULL, committee_name TEXT NOT NULL,
        status TEXT NOT NULL, statement_type TEXT NOT NULL, effective_at TEXT NOT NULL,
        expiration_at TEXT, source_filename TEXT NOT NULL, source_first_row_number INTEGER NOT NULL
    );
    CREATE TABLE committee_statement_people (
        statement_person_id INTEGER PRIMARY KEY, statement_id INTEGER NOT NULL,
        person_name TEXT NOT NULL, person_name_norm TEXT NOT NULL, role TEXT NOT NULL,
        source_first_row_number INTEGER NOT NULL, source_occurrences INTEGER NOT NULL
    );
    CREATE INDEX idx_statement_people_person
        ON committee_statement_people(person_name_norm,role,statement_id);
"""


def _transaction(db, number, **changes):
    values = dict(
        source_record_id=number + 4000, source_filename="fictional.tsv",
        source_line_number=number + 1, source_line_end_number=number + 1,
        tran_id=str(number), original_id=str(number), tran_status="Original",
        filer_id="0031", filer="Example Committee", contributor_payee="Casey R. Vale Jr.",
        book_type="Individual",
        subtype="Cash Contribution", transaction_direction="money_in",
        city="Salem", state="OR", zip5="97301", amount="$1,234.05", amount_num=1234.05,
        has_amount_issue=0, tran_date="5/16/2024", tran_date_iso="2024-05-16",
        tran_date_source_iso="2024-05-16", tran_date_quality="source",
        filed_date_iso="2024-06-03", source_process_status="Complete",
        version_count=1, version_rank=1, is_default_visible=1, is_active_current=1,
        is_complete=1, is_deleted=0, source_nondisclosure_rsn="",
    )
    values.update(changes)
    values.setdefault("contributor_payee_norm", cfor_matching.text(values["contributor_payee"]) or None)
    values.setdefault("contributor_payee_name_norm", cfor_matching.person(values["contributor_payee"]) or None)
    cols = ", ".join(values)
    params = ", ".join(":" + k for k in values)
    db.execute(f"INSERT INTO transactions_all ({cols}) VALUES ({params})", values)


def _statement(db):
    db.execute("""INSERT INTO committee_statements VALUES
        (8,'0031','Example Committee','Approved','Amendment','2023-05-01 14:25',
        '2024-04-30 17:00','fictional.csv',10)""")
    db.execute("""INSERT INTO committee_statement_people VALUES
        (35,8,'Vale, Casey','vale, casey','Treasurer',12,2)""")


class CFORAdapter(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(_SCHEMA)
        self.queries = []

    def lock(self):
        self.db.commit()
        self.db.execute("PRAGMA query_only=ON")

        def guard(action, table, column, database, context):
            if action == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_READ and database == "main" and table in TABLES:
                return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY

        self.db.set_authorizer(guard)
        self.db.set_trace_callback(self.queries.append)

    def query(self, term="Casey Vale", **kw):
        return search(self.db, term, "test-release-2", **kw)

    def test_forward_and_reverse_roles_with_current_amendment(self):
        _transaction(self.db, 41, is_default_visible=0, is_active_current=0, version_rank=2)
        _transaction(self.db, 42, original_id="41", source_transaction_history_id="41",
                     version_count=2, tran_status="Amended", source_line_end_number=44,
                     tran_date_quality="corrected", tran_date_iso="2024-05-21",
                     tran_date_correction_method="reviewed_row_context",
                     tran_date_correction_confidence="high")
        _transaction(self.db, 43, contributor_payee="Vale, Casey", contributor_payee_name_norm="vale casey",
                     subtype="Cash Expenditure", transaction_direction="money_out")
        _transaction(self.db, 44, contributor_payee="Other person", contributor_payee_name_norm="other person",
                     emp_name="Casey Vale LLC", emp_name_norm="casey vale llc")
        _statement(self.db)
        self.lock()
        hits = self.query()
        self.assertEqual([r.role for r in hits], ["contributor", "treasurer", "employer", "payee"])
        donor, treasurer, employer, payee = hits
        self.assertEqual((donor.key, donor.event, donor.amount_cents), ("42", "41", 123405))
        self.assertEqual(donor.location, "Salem, OR, 97301")
        self.assertEqual(donor.date, "2024-05-21")
        fields = dict(donor.details)
        self.assertEqual(fields["Filed date"], "2024-06-03")
        self.assertEqual(fields["Source date"], "2024-05-16")
        self.assertEqual(fields["Correction confidence"], "high")
        self.assertEqual(fields["Predecessor ID"], "41")
        self.assertEqual(fields["Version count"], "2")
        self.assertEqual(fields["Filer ID"], "0031")
        self.assertIn("fictional.tsv / line 43-44", donor.locator)
        self.assertEqual(treasurer.visibility, "Expired statement")
        self.assertEqual(treasurer.date, "2023-05-01")
        self.assertIsNone(treasurer.amount_cents)
        self.assertEqual(dict(treasurer.details)["Source occurrences"], "2")
        self.assertIn("fictional.csv / row 12", treasurer.locator)
        self.assertEqual((employer.key, employer.name), ("E44", "Casey Vale LLC"))
        self.assertIsNone(employer.amount_cents)
        self.assertNotIn("Original amount text", dict(employer.details))
        self.assertEqual(employer.location, "Unreported")
        self.assertEqual(self.query("Casey Q Vale Jr", role="contributor"), (donor,))
        self.assertEqual(self.query("Vale, Casey", role="contributor"), (donor,))
        self.assertEqual(self.query("Vale, Casey", role="payee"), (payee,))
        self.assertEqual(self.query("Casey Vale", role="statement"), (treasurer,))
        self.assertEqual(self.query("Casey Vale", role="employer"), (employer,))
        self.assertEqual(self.query("Vale, Casey", role="employer"), ())
        self.assertTrue(all(r.source == "cfor" and r.release == "test-release-2" for r in hits))
        self.assertTrue(all(len(r.digest) == 64 for r in hits))
        self.assertTrue(all(isinstance(k, str) and isinstance(v, str) for r in hits for k, v in r.details))

    def test_only_current_public_records_and_unambiguous_money_roles(self):
        _transaction(self.db, 1, is_default_visible=0)
        _transaction(self.db, 2, is_deleted=1)
        _transaction(self.db, 3, is_complete=0)
        _transaction(self.db, 4, version_rank=2)
        _transaction(self.db, 5, is_active_current=0)
        _transaction(self.db, 6, source_nondisclosure_rsn="Protected", emp_name="Casey Vale",
                     emp_name_norm="casey vale")
        _transaction(self.db, 7, subtype="Return or Refund of Contribution")
        _transaction(self.db, 8, subtype="Cash Expenditure", transaction_direction="money_in")
        _transaction(self.db, 9, subtype="In-Kind Contribution", source_nondisclosure_rsn=None,
                     contributor_payee="Casey Vale LLC", contributor_payee_name_norm="casey vale llc",
                     book_type="Business Entity")
        self.lock()
        hits = self.query()
        self.assertEqual([r.key for r in hits], ["7", "8", "9"])
        self.assertEqual([r.role for r in hits], ["other transaction", "other transaction", "contributor"])
        self.assertEqual(hits[-1].kind, "business")
        self.assertEqual(self.query(role="contributor"), (hits[-1],))
        self.assertEqual(self.query(role="payee"), ())

    def test_unknown_and_flagged_amounts_not_zero_or_rounded(self):
        _transaction(self.db, 1, amount="0", amount_num=0, has_amount_issue=1)
        _transaction(self.db, 2, amount=None, amount_num=None)
        _transaction(self.db, 3, amount="10.002", amount_num=10.002)
        _transaction(self.db, 4, amount="99", amount_num=98.95)
        _transaction(self.db, 5, amount="invalid")
        _transaction(self.db, 6, chain_integrity_flags="orphan_history_reference")
        self.lock()
        rows = self.query()
        self.assertEqual(len(rows), 6)
        for row in rows:
            self.assertIsNone(row.amount_cents)
            self.assertIn("Amount review", dict(row.details))

    def test_stable_paging_interleaves_disjoint_order_variants_and_families(self):
        for i in range(1, 540):
            _transaction(self.db, i)
        _statement(self.db)
        self.lock()
        first = self.query(limit=26)
        self.assertEqual(len(first), 26)
        self.assertEqual(first[1].role, "treasurer")
        self.assertEqual(self.query(offset=25)[0], first[-1])
        self.assertEqual(self.query(offset=500, limit=1)[0].key, "500")
        self.assertEqual(len(set(r.key for r in self.query("Casey Casey", limit=26))), 0)
        self.assertFalse(self.db.in_transaction)

    def test_parameter_and_authorizer_boundaries_and_query_plans(self):
        _transaction(self.db, 1)
        _statement(self.db)
        self.lock()
        self.assertEqual(self.query("missing%_' OR 1=1 --"), ())
        self.assertEqual(len(self.query()), 2)
        statements = tuple(self.queries)
        self.assertTrue(statements)
        for sql in statements:
            self.assertIn("LIMIT 25", sql)
            plan = [r[3] for r in self.db.execute("EXPLAIN QUERY PLAN " + sql)]
            self.assertTrue(all("SEARCH" in p for p in plan), plan)
        with self.assertRaises(sqlite3.DatabaseError):
            self.db.execute("SELECT * FROM sqlite_schema")
        for kwargs in ({"role": "untrusted"}, {"limit": 27}, {"offset": 501},
                       {"limit": True}, {"offset": -1}, {"term": "%"}, {"term": "a" * 257}):
            with self.assertRaises(ValueError):
                self.query(**kwargs)

    def test_missing_index_is_an_error_not_zero_results_or_a_full_scan(self):
        self.db.execute("DROP INDEX idx_statement_people_person")
        self.lock()
        with self.assertRaises(sqlite3.OperationalError):
            self.query()
        self.assertEqual(self.query(role="payee"), ())
