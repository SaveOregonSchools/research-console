"""Bounded publication checks on portable synthetic fixtures only."""
from contextlib import closing, redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import sqlite3
import tempfile
from unittest import TestCase
from unittest.mock import patch

from deploy.console_install import onboarding as data, prepare as op
from deploy.single_host import profile
from onboarding_fixture import build


class PublicationTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.acl = self.enterContext(patch.object(profile, "private_acl"))

    def test_minimal_publications_with_fixed_partial_coverage_advice(self):
        self.assertEqual(data.COLUMNS.keys(), profile.SOURCES.keys())
        for key in profile.SOURCES:
            path = build(key, self.root / f"copy #{key} - 20%.db")
            with self.subTest(key=key):
                messages = data.check(key, path, "demo")
                self.assertIsInstance(messages, tuple)
                if key == "cfor":
                    self.assertTrue(any("Outside money" in message for message in messages))
                if key == "irs":
                    self.assertTrue(any("Schedule R" in message for message in messages))
                if key == "osint":
                    self.assertTrue(any("owner mappings" in message for message in messages))
                    self.acl.assert_called_with([path, path / "users", path / "owners.sqlite", path / ".osint-release"])

    def test_independent_reader_contracts(self):
        from research_console import finance_olms, module_edscanner, module_legiview, module_osint_store
        from test_finance_history import _INDEXES
        from test_finance_live_cfor import _SCHEMA

        for key, projection in (("edscanner", module_edscanner._COLUMNS), ("legiview", module_legiview._COLUMNS),
                                ("osint", module_osint_store._REGISTRY)):
            self.assertEqual({name: set(cols.split()) for name, cols in data.COLUMNS[key].items()}, projection)
        for table, cols in finance_olms.COLUMNS.items():
            self.assertLessEqual(cols - {"rowid"}, set(data.COLUMNS["union"][table].split()))
        path = self.root / "history.db"
        with closing(sqlite3.connect(path)) as db:
            db.executescript(_SCHEMA + _INDEXES)
        self.assertTrue(data.check("cfor", path, "demo"))

    def test_native_campaign_headers_and_index_keys_match_reader_case_rules(self):
        path = build("cfor", self.root / "campaign.db")
        expected = data.check("cfor", path, "demo")
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                ALTER TABLE transactions_all RENAME COLUMN tran_id TO TRAN_ID;
                ALTER TABLE transactions_all RENAME COLUMN original_id TO ORIGINAL_ID;
                ALTER TABLE transactions_all RENAME COLUMN filer_id TO FILER_ID;
                ALTER TABLE transactions_all RENAME COLUMN amount TO AMOUNT;
            """)
        self.assertEqual(data.check("cfor", path, "demo"), expected)
        with closing(sqlite3.connect(path)) as db:
            db.execute("ALTER TABLE transactions_all RENAME COLUMN TRAN_ID TO Tran_ID")
        with self.assertRaisesRegex(op.Refused, "tran_id"):
            data.check("cfor", path, "demo")
        with closing(sqlite3.connect(path)) as db:
            db.execute("ALTER TABLE transactions_all RENAME COLUMN Tran_ID TO TRAN_ID")
            # The Kelvin sign folds to k under Unicode case folding, unlike SQLite.
            db.execute("ALTER TABLE transactions_all RENAME COLUMN book_type TO boo\u212a_type")
        with self.assertRaisesRegex(op.Refused, "book_type"):
            data.check("cfor", path, "demo")

    def test_wrong_source_missing_tables_and_columns_fail_without_values(self):
        path = build("edscanner", self.root / "secret-example.db")
        with self.assertRaisesRegex(op.Refused, "sessions"):
            data.check("legiview", path, "demo")
        with closing(sqlite3.connect(path)) as db:
            db.execute("ALTER TABLE districts RENAME COLUMN state TO secret_example")
        with self.assertRaisesRegex(op.Refused, "districts.state") as refused:
            data.check("edscanner", path, "demo")
        self.assertNotIn("secret", str(refused.exception))

    def test_no_view_or_virtual_table_substitution(self):
        path = build("legiview", self.root / "leg.db")
        with closing(sqlite3.connect(path)) as db:
            db.executescript("ALTER TABLE sessions RENAME TO hidden; CREATE VIEW sessions AS SELECT * FROM hidden")
        with self.assertRaisesRegex(op.Refused, "sessions"):
            data.check("legiview", path, "demo")
        with closing(sqlite3.connect(path)) as db:
            if db.execute("SELECT sqlite_compileoption_used('ENABLE_FTS5')").fetchone()[0]:
                db.executescript("DROP VIEW sessions; CREATE VIRTUAL TABLE sessions USING fts5(session_key)")
                with self.assertRaises(op.Refused):
                    data.check("legiview", path, "demo")

    def test_named_indexes_are_on_the_expected_table_complete_and_ordered(self):
        path = build("union", self.root / "union.db")
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""DROP INDEX uq_olms_filings_key;
                              CREATE INDEX uq_olms_filings_key ON filings(rpt_id)""")
        with self.assertRaisesRegex(op.Refused, "uq_olms_filings_key"):
            data.check("union", path, "demo")
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""DROP INDEX uq_olms_filings_key;
                              CREATE UNIQUE INDEX uq_olms_filings_key ON filings(rpt_id)""")
        for declaration in ("", "organizations(f_num)", "filing_periods(period_end,f_num)",
                            "filing_periods(f_num, period_end) WHERE f_num=42"):
            with closing(sqlite3.connect(path)) as db:
                db.execute("DROP INDEX IF EXISTS idx_olms_period_fnum_end")
                if declaration:
                    db.execute("CREATE INDEX idx_olms_period_fnum_end ON " + declaration)
            with self.assertRaisesRegex(op.Refused, "idx_olms_period_fnum_end"):
                data.check("union", path, "demo")
        path = build("irs", self.root / "irs.db")
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""DROP INDEX idx_officers_person_upper;
                              CREATE INDEX idx_officers_person_upper ON officers(lower(person_name))""")
        with self.assertRaisesRegex(op.Refused, "idx_officers_person_upper"):
            data.check("irs", path, "demo")

    def test_no_database_creation_training_mixup_or_sidecars(self):
        path = self.root / "missing.db"
        for key, item, label in (("cfor", path, "demo"), ("vendor", path, "demo"),
                                 ("irs", path, "../file"), ("edscanner", Path("local"), "demo")):
            with self.assertRaises(op.Refused):
                data.check(key, item, label)
        self.assertEqual(list(self.root.iterdir()), [])
        build("cfor", path)
        for suffix in ("-wal", "-journal", "-shm", ".schedule-r.db"):
            other = Path(str(path) + suffix)
            other.touch()
            with self.assertRaises(op.Refused):
                data.check("cfor", path, "demo")
            other.unlink()
        (path.parent / "fictional.json").touch()
        with self.assertRaisesRegex(op.Refused, "training"):
            data.check("cfor", path, "demo")

    def test_version_change_or_timeout_blocks_admission(self):
        path = build("edscanner", self.root / "copy.db")
        with patch.object(data.time, "monotonic", side_effect=[0] + [3]*100), self.assertRaises(op.Refused):
            data.check("edscanner", path, "demo")
        with patch.object(data, "_stamp", side_effect=[1, 2]), self.assertRaisesRegex(op.Refused, "changed"):
            data.check("edscanner", path, "demo")

    def test_registry_marker_alone_or_bad_private_store_is_insufficient(self):
        path = build("osint", self.root / "published")
        with self.assertRaises(op.Refused):
            data.check("osint", path, "other")
        users = path / "users"
        (users / "unknown-owner").mkdir(mode=0o700)
        with patch.object(Path, "iterdir", side_effect=AssertionError("enumerated private users")):
            data.check("osint", path, "demo")
        self.acl.side_effect = ValueError
        with self.assertRaises(op.Refused):
            data.check("osint", path, "demo")
        self.acl.side_effect = None
        if os.name == "posix":
            (path / "owners.sqlite").chmod(0o400)
            with self.assertRaises(op.Refused):
                data.check("osint", path, "demo")
            (path / "owners.sqlite").chmod(0o600)
        for sidecar in ("osint_cache.db", ".osint-offline", "owners.sqlite-wal"):
            extra = path / sidecar
            extra.touch()
            with self.assertRaises(op.Refused):
                data.check("osint", path, "demo")
            extra.unlink()
        (path / "owners.sqlite").unlink()
        with self.assertRaises(op.Refused):
            data.check("osint", path, "demo")

    def test_metadata_connection_denies_rows_attachments_and_writes(self):
        with closing(sqlite3.connect(":memory:")) as db:
            for table, columns in data.COLUMNS["edscanner"].items():
                db.execute(f"CREATE TABLE {table} ({', '.join(columns.split())})")
            data._catalog(db, "edscanner")
            for statement in ("SELECT id FROM districts", "SELECT count(*) FROM districts",
                              "PRAGMA main.table_info(unknown)", "ATTACH ':memory:' AS extra",
                              "CREATE TEMP TABLE scratch(id)", "DELETE FROM districts", "PRAGMA query_only=OFF"):
                with self.subTest(statement=statement), self.assertRaises(sqlite3.DatabaseError):
                    db.execute(statement)

    def test_cli_describes_requirements_and_never_prints_private_values_or_sql_errors(self):
        path = build("cfor", self.root / "secret-path.db")
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("INSERT INTO transactions_all(filer) VALUES('secret record')")
        old = path.read_bytes()
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            with patch.object(data.sqlite3, "connect", side_effect=AssertionError("unexpected database open")):
                self.assertEqual(data.main(["irs", "--requirements"]), 0)
            self.assertEqual(data.main(["cfor", str(path), "secret-label"]), 0)
            self.assertEqual(data.main(["union", str(path), "secret-label"]), 1)
            self.assertEqual(path.read_bytes(), old)
            path.write_bytes(old[:100])
            self.assertEqual(data.main(["cfor", str(path), "secret-label"]), 1)
        self.assertIn("idx_contractor_filing_id", out.getvalue())
        self.assertIn("HOLD", err.getvalue())
        self.assertNotIn("secret", out.getvalue() + err.getvalue())
        self.assertEqual(list(self.root.iterdir()), [path])
