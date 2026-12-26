"""Exact CFOR predecessors on locally generated, read-only reporting fixtures."""

from dataclasses import asdict
import json
import sqlite3
import unittest

from research_console import finance_cfor
from research_console.finance_history import MAX_VERSIONS, history, valid_reference
from research_console.finance_reader import authorizer
from research_console.finance_wire import MAX_REPLY, unpack
from test_finance_live_cfor import _SCHEMA, _transaction


_INDEXES = """
    CREATE INDEX idx_tran_id ON transactions_all(tran_id);
    CREATE INDEX idx_original_id ON transactions_all(original_id);
"""
_RELEASE = "sample-A"


def _seed(db):
    # The oldest record has rank 2 and the middle record has rank 3. The
    # builder puts the leaf first, then ranks non-leaves by numeric ID.
    common = dict(original_id="900", version_count=3)
    _transaction(db, 900, **common, version_rank=2, is_active_current=0, is_default_visible=0,
                 amount="$100", amount_num=100, source_nondisclosure_rsn=None,
                 contributor_payee="C. Vale", filed_date_iso="2024-05-17")
    _transaction(db, 8, **common, version_rank=3, is_active_current=0, is_default_visible=0,
                 tran_status="Amended", source_transaction_history_id="900",
                 amount="$125", amount_num=125, filed_date_iso="2024-05-20",
                 source_filename="changes.tsv", source_line_end_number=12,
                 tran_date_iso="2024-05-18", tran_date_quality="corrected",
                 tran_date_correction_method="manual", tran_date_correction_confidence="high")
    _transaction(db, 55, **common, source_transaction_history_id="8", tran_status="Amended",
                 amount="$125", amount_num=125, filed_date_iso="2024-06-01",
                 transaction_direction="money_out", subtype="Cash Expenditure")


def _read(db, key="55", original="900", filer="0031", release=_RELEASE):
    return history(db, key, original, release, filer_id=filer)


class FinanceHistory(unittest.TestCase):
    def source(self, *, seed=True):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        db.executescript(_SCHEMA + _INDEXES)
        if seed:
            _seed(db)
        return db

    def lock(self, db):
        db.commit()
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.set_authorizer(authorizer("cfor"))
        self.queries = []
        db.set_trace_callback(self.queries.append)
        return db

    def test_exact_links_preserve_active_record_and_older_citations(self):
        db = self.lock(self.source())
        anchor, = finance_cfor.search(db, "Casey Vale", _RELEASE)
        current, middle, original = _read(db)
        self.assertEqual(current, anchor)
        self.assertEqual([r.key for r in (current, middle, original)], ["55", "8", "900"])
        self.assertEqual([r.amount_cents for r in (current, middle, original)], [12500, 12500, 10000])
        self.assertEqual([r.role for r in (current, middle, original)], ["payee", "contributor", "contributor"])
        self.assertTrue(all(r.event == "900" for r in (current, middle, original)))
        self.assertEqual([r.visibility for r in (current, middle, original)],
                         ["Current", "Superseded", "Superseded"])
        fields = dict(middle.details)
        self.assertEqual(fields["Version"], "Amendment")
        self.assertEqual(fields["Version transaction ID"], "8")
        self.assertEqual(fields["Original ID"], "900")
        self.assertEqual(fields["Predecessor ID"], "900")
        self.assertEqual(fields["Effective transaction ID"], "55")
        self.assertEqual(fields["Superseded by"], "55")
        self.assertEqual(fields["Source file"], "changes.tsv")
        self.assertEqual(fields["Source line"], "9-12")
        self.assertEqual(fields["Source date"], "2024-05-16")
        self.assertEqual(fields["Filed date"], "2024-05-20")
        self.assertEqual(middle.date, "2024-05-18")
        self.assertEqual(fields["Correction method"], "manual")
        self.assertEqual(fields["Correction confidence"], "high")
        self.assertIn("transaction type", fields["Changes in next version"])
        self.assertIn("transaction date", fields["Changes in next version"])
        self.assertNotIn("reported amount", fields["Changes in next version"])
        first = dict(original.details)
        self.assertEqual(first["Version"], "Original")
        self.assertEqual(first["Superseded by"], "8")
        self.assertIn("reported name", first["Changes in next version"])
        self.assertIn("reported amount", first["Changes in next version"])
        self.assertEqual(first["Processing"], "Complete")
        self.assertEqual(first["Transaction status"], "Original")
        self.assertNotIn("Predecessor ID", first)
        self.assertEqual(sum(r.amount_cents for r in (current, middle, original) if r.active), 12500)
        for citation in (current, middle, original):
            encoded = json.loads(json.dumps(asdict(citation)))
            self.assertEqual(unpack(encoded, "cfor", _RELEASE), citation)

    def test_flagged_amount_is_source_text_only(self):
        db = self.source()
        db.execute("UPDATE transactions_all SET has_amount_issue=1, source_process_status='COMPLETE' WHERE tran_id='8'")
        db.execute("UPDATE transactions_all SET amount_num=0.019 WHERE tran_id='900'")
        current, middle, original = _read(self.lock(db))
        self.assertEqual(current.amount_cents, 12500)
        self.assertIsNone(middle.amount_cents)
        self.assertIsNone(original.amount_cents)
        self.assertEqual(middle.visibility, "Superseded")
        self.assertEqual(dict(middle.details)["Processing as reported"], "COMPLETE")
        self.assertIn("Amount review", dict(middle.details))
        self.assertEqual(dict(middle.details)["Original amount text"], "$125")
        self.assertIn("amount quality", dict(middle.details)["Changes in next version"])

    def test_singleton_requires_exact_original_filer_and_current_key(self):
        db = self.source()
        _transaction(db, 101, tran_id="00101", original_id="00101")
        self.lock(db)
        single, = _read(db, "00101", "00101")
        self.assertEqual(single.key, "00101")
        self.assertTrue(single.active)
        for key, original, filer in (("101", "00101", "0031"), ("55", "55", "0031"),
                                     ("8", "900", "0031"), ("900", "900", "0031"),
                                     ("55", "900", "31"), ("55", "101", "0031")):
            self.assertEqual(_read(db, key, original, filer), ())

    def test_malformed_references_rejected_before_sql(self):
        db = self.lock(self.source())
        for invalid in (True, 1, ["1"], None, "", "1 ", "0.5", "S91", "E42", "-17", "1,2",
                        "1' OR 1", "１２", "6" * 33, "5\n"):
            for field in ("key", "original", "filer"):
                with self.subTest(field=field, value=invalid), self.assertRaises(ValueError):
                    _read(db, **{field: invalid})
            self.assertFalse(valid_reference(invalid, "1", "1"))
        for release in (False, "", "  ", "v" * 161):
            with self.assertRaises(ValueError):
                _read(db, release=release)
        self.assertEqual(self.queries, [])

    def test_no_partial_history_or_identity_projection_if_protected(self):
        for key in ("55", "8", "900"):
            for condition in ("source_nondisclosure_rsn='Protected'", "source_nondisclosure_rsn=' '",
                              "is_deleted=1", "is_complete=0", "chain_integrity_flags='orphan_history_reference'"):
                with self.subTest(key=key, condition=condition):
                    db = self.source()
                    db.execute(f"UPDATE transactions_all SET contributor_payee='Withheld', {condition} WHERE tran_id=?",
                               (key,))
                    self.lock(db)
                    projected = []

                    def read(cursor, values):
                        projected.extend(values)
                        return sqlite3.Row(cursor, values)

                    db.row_factory = read
                    self.assertEqual(_read(db), ())
                    self.assertNotIn("Withheld", projected)

    def test_broken_or_contradictory_rows_fail_closed(self):
        for key, change in (
            ("55", "is_default_visible=0"), ("55", "is_active_current=0"),
            ("8", "is_default_visible=1"), ("8", "is_active_current=1"),
            ("8", "source_process_status='Pending'"), ("900", "tran_status='Deleted'"),
            ("8", "filer_id='31'"), ("900", "original_id='777'"),
            ("8", "source_transaction_history_id='55'"), ("900", "source_transaction_history_id='8'"),
            ("8", "source_transaction_history_id='9999'"), ("55", "source_transaction_history_id=NULL"),
            ("55", "source_transaction_history_id='900'"), ("55", "source_transaction_history_id='8,900'"),
            ("55", "version_count=2"), ("8", "version_count=1"),
            ("900", "version_rank=3"), ("55", "version_rank=2"),
            ("8", "source_line_number=0"), ("900", "source_filename='../wrong.tsv'"),
            ("55", "contributor_payee=''"), ("8", "has_amount_issue=NULL"),
        ):
            with self.subTest(key=key, change=change):
                db = self.source()
                db.execute(f"UPDATE transactions_all SET {change} WHERE tran_id=?", (key,))
                self.assertEqual(_read(self.lock(db)), ())

    def test_ambiguous_ids_branched_members_and_oversized_data(self):
        for extra in (dict(tran_id="8", filer_id="33", source_nondisclosure_rsn="Y"),
                      dict(tran_id="55", original_id="555"), dict(original_id="900")):
            with self.subTest(extra=extra):
                db = self.source()
                _transaction(db, 71, **extra)
                self.assertEqual(_read(self.lock(db)), ())
        db = self.source()
        db.execute("UPDATE transactions_all SET emp_name=? WHERE tran_id='8'", ("x" * 16_385,))
        self.assertEqual(_read(self.lock(db)), ())

    def test_worst_case_bounded_indexed_queries_and_no_writes(self):
        db = self.source(seed=False)
        for count, base in ((MAX_VERSIONS, 100), (MAX_VERSIONS + 1, 200)):
            for position in range(count):
                n = base + position
                active = int(position == count - 1)
                _transaction(db, n, original_id=str(base), version_rank=count - position,
                             version_count=count, source_transaction_history_id=str(n - 1) if position else None,
                             is_active_current=active, is_default_visible=active)
        self.lock(db)
        before = db.total_changes
        self.assertEqual(_read(db, str(200 + MAX_VERSIONS), "200"), ())
        self.assertEqual(len(self.queries), 2)
        self.queries.clear()
        full = _read(db, str(100 + MAX_VERSIONS - 1), "100")
        self.assertEqual(len(full), MAX_VERSIONS)
        self.assertLess(len(json.dumps([asdict(r) for r in full])), MAX_REPLY)
        self.assertEqual(len(self.queries), 2 * MAX_VERSIONS + 1)
        for sql in tuple(self.queries):
            self.assertIn("LIMIT ", sql)
            plan = [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + sql)]
            self.assertTrue(all("SEARCH" in entry for entry in plan), plan)
        self.assertEqual(db.total_changes, before)
        with self.assertRaises(sqlite3.DatabaseError):
            db.execute("SELECT * FROM sqlite_schema")

    def test_missing_indexes_never_fall_back_to_a_scan(self):
        for index in ("idx_tran_id", "idx_original_id"):
            with self.subTest(index=index):
                db = self.source()
                db.execute("DROP INDEX " + index)
                with self.assertRaises(sqlite3.OperationalError):
                    _read(self.lock(db))
