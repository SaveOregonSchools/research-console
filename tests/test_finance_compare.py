"""Authorized, synthetic case snapshots with different clocks and amount semantics."""

from contextlib import closing
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from research_console import finance_cfor, finance_irs, finance_olms
from research_console.finance_cases import Cases
from research_console.finance_compare import case_view
from research_console.records import Record
from test_finance_history import _INDEXES, _read, _seed
from test_finance_irs import production_shape
from test_finance_live_cfor import _SCHEMA, _statement
from test_finance_olms import seed


def mixed_records():
    contractor = Record(
        "irs", "fictional-990", "F1", "contractor", "person", "Casey Vale", "12 Sample St, Example, OR",
        "Example Foundation", "2024", "Tax year", 12500000, "F1", "Form 990 / F1 / Part VII B / "
        "irs990_contractor_compensation_grp / id=41", (
            ("Filer EIN", "000000001"), ("Filing ID", "F1"), ("Filing", "Canonical"),
            ("Reporting period end", "2024-06-30"), ("Return timestamp", "2024-10-03T10:15:00-07:00"),
            ("Source position", "Database row only. Original XML position unverified."),
            ("Import row in this release", "41"), ("Services", "Consulting"), ("Compensation period", "Unknown"),
        ))
    payee = Record(
        "cfor", "fictional-oregon", "22", "payee", "person", "Casey R. Vale", "Example, OR",
        "Example Committee", "2024-05-21", "Transaction date", 60000, "19", "CFOR / test.tsv / line 4", (
            ("Filer ID", "310"), ("Original ID", "19"), ("Effective transaction ID", "22"),
            ("Predecessor ID", "19"), ("Transaction status", "Amended"), ("Processing", "Complete"),
            ("Source date", "2024-05-16"), ("Date quality", "corrected"),
            ("Correction method", "manual"), ("Filed date", "2024-06-03"),
        ))
    prior = replace(payee, key="19", amount_cents=45000, date="2024-05-16", active=False,
                    locator="CFOR / test.tsv / line 2", details=(
                        ("Filer ID", "310"), ("Original ID", "19"), ("Effective transaction ID", "22"),
                        ("Version transaction ID", "19"), ("Transaction status", "Original"),
                        ("Superseded by", "22"), ("Changes in next version", "reported amount, transaction date"),
                        ("Filed date", "2024-05-18"), ("Scope", "Superseded version. Exclude from current totals."),
                    ))
    statement = Record(
        "cfor", "fictional-oregon", "S1", "treasurer", "person", "Vale, Casey", "Unreported",
        "Example Committee", "2024-04-01", "Statement effective date", None, "S1", "Statement / row 8", (
            ("Committee ID", "310"), ("Recorded role", "Treasurer"), ("Status", "Active"),
            ("Effective at", "2024-04-01 09:30:00"), ("Expiration", "2024-11-30 17:00:00"),
        ))
    union = Record(
        "olms", "fictional-labor", "L1", "union payee", "unknown", "Vale Studio", "Example, OR", "North Unit",
        "2025-06-30", "Reporting period end", 85000, "L1", "OLMS / report 82 / payee 7", (
            ("F_NUM", "123456"), ("Report ID", "82"), ("Form", "LM-2"), ("Payee ID", "7"),
            ("Period start", "2024-07-01"), ("Period end", "2025-06-30"),
            ("Original observed", "Yes"), ("Original report ID", "81"), ("Original received", "2025-07-01"),
            ("Report received", "2025-10-01 11:22:33.0"), ("Amendment count", "1"),
            ("Disbursement code", "504"), ("Category", "General overhead"), ("Identity strength", "NAME_ONLY"),
            ("Identity review", "Name only. Verify identity independently."),
        ))
    return contractor, payee, prior, statement, union


def mixed_case(vault):
    case_id = vault.create("Vale research")
    for record in mixed_records():
        vault.save(case_id, record)
    return vault.get(case_id)


def _compare(case, a=0, b=1):
    return case_view(case, case["items"][a]["ref"], case["items"][b]["ref"])


class ComparingCitations(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.vault = Cases(root, str(uuid4()), str(uuid4()), "f" * 64)

    def case(self, *records):
        key = self.vault.create("Example")
        for record in records:
            self.vault.save(key, record)
        return self.vault.get(key)

    def test_adapter_shapes_compare_without_reopening_source_connections(self):
        with closing(production_shape()) as db:
            contractor, officer = finance_irs.search(db, "Casey R Vale", "sample-IRS")
        with closing(sqlite3.connect(":memory:")) as db:
            db.row_factory = sqlite3.Row
            db.executescript(_SCHEMA + _INDEXES)
            _seed(db)
            _statement(db)
            current, middle, original = _read(db)
            statement, = finance_cfor.search(db, "Casey Vale", "sample-A", role="statement")
        with closing(sqlite3.connect(":memory:")) as db:
            seed(db)
            report, = finance_olms.search(db, "123456", "sample-labor", mode="union", limit=1)
            payee, = finance_olms.search(db, "82", "sample-labor", mode="report", limit=1)
        case = self.case(contractor, officer, current, middle, original, statement, report, payee)
        with patch("sqlite3.connect", side_effect=AssertionError("Unexpected database access")):
            model = _compare(case, 7, 3)
            self.assertEqual(len(model.choices), 8)
            self.assertIn("Superseded", model.right.label)
            self.assertEqual({e.citation.number for e in model.years}, {1, 2})
            self.assertTrue({3, 4, 5, 6, 7, 8} <= {e.citation.number for e in model.timeline})
            rows = {r.label: r for r in model.rows}
            self.assertIn("Reported annual total (USD) 700", rows["Reported amount details"].left)
            self.assertEqual(rows["Reported amount details"].right, "$125")
            self.assertIn("Name only", rows["Review flags"].left)
            self.assertIn("transaction date", rows["Changes"].right)

    def test_case_chronology_keeps_time_semantics_separate(self):
        case = mixed_case(self.vault)
        model = case_view(case)
        self.assertEqual([c.number for c in model.choices], [1, 2, 3, 4, 5])
        self.assertIsNone(model.left)
        self.assertIsNone(model.right)
        self.assertEqual(model.rows, ())
        self.assertEqual(model.undated, ())
        self.assertEqual([(e.kind, e.when, e.precision) for e in model.years], [("Tax year", "2024", "year")])
        self.assertEqual([(e.citation.number, e.kind, e.when) for e in model.timeline], [
            (4, "Statement effective date", "2024-04-01 09:30:00"),
            (3, "Transaction date", "2024-05-16"),
            (3, "Transaction filed", "2024-05-18"),
            (2, "Transaction date", "2024-05-21"),
            (2, "Transaction filed", "2024-06-03"),
            (1, "Reporting period end", "2024-06-30"),
            (5, "Reporting period start", "2024-07-01"),
            (1, "Return timestamp", "2024-10-03T10:15:00-07:00"),
            (4, "Statement expiration", "2024-11-30 17:00:00"),
            (5, "Reporting period end", "2025-06-30"),
            (5, "Original report received", "2025-07-01"),
            (5, "Report received", "2025-10-01 11:22:33.0"),
        ])
        self.assertIn("length of service", model.timeline[0].note)
        self.assertIn("Superseded", model.timeline[1].citation.status)
        self.assertIn("corrected", model.timeline[3].note)
        self.assertIn("2024-05-16", model.timeline[3].note)
        self.assertTrue(all(e.precision == ("timestamp" if len(e.when) > 10 else "day")
                            for e in model.timeline))
        self.assertEqual(_compare(case, 2, 4).timeline, model.timeline)

    def test_compares_filed_values_and_preserves_selection_order(self):
        case = mixed_case(self.vault)
        view = _compare(case)
        self.assertEqual((view.left, view.right), view.choices[:2])
        rows = {r.label: r for r in view.rows}
        self.assertEqual(rows["Filed name"].left, "Casey Vale")
        self.assertEqual(rows["Filed name"].right, "Casey R. Vale")
        self.assertTrue(rows["Filed name"].different)
        self.assertEqual(rows["Role"].left, "contractor")
        self.assertEqual(rows["Role"].right, "payee")
        self.assertEqual(rows["Reported address or place"].left, "12 Sample St, Example, OR")
        self.assertEqual(rows["Organization or file"].right, "Example Committee")
        self.assertEqual(rows["Amount"].left, "$125,000.00")
        self.assertEqual(rows["Amount"].right, "$600.00")
        self.assertIn("Filer EIN 000000001", rows["Filing identifiers"].left)
        self.assertIn("Effective transaction ID 22", rows["Payment identifiers"].right)
        self.assertIn("unverified", rows["Review flags"].left)
        self.assertIn("Unknown", rows["Covered period"].left)
        self.assertFalse(rows["Case decision"].different)
        other = _compare(case, 1, 0)
        self.assertEqual(other.rows, tuple(replace(row, left=row.right, right=row.left) for row in view.rows))

        labor = {r.label: r for r in _compare(case, 4, 3).rows}
        self.assertIn("F_NUM 123456", labor["Filing identifiers"].left)
        self.assertIn("Payee ID 7", labor["Payment identifiers"].left)
        self.assertIn("Annual payee total", labor["Amount meaning"].left)
        self.assertIn("Name only", labor["Review flags"].left)
        self.assertEqual(labor["Amount"].right, "—")
        self.assertFalse(labor["Amount"].different)

    def test_current_superseded_cancelled_and_excluded_remain_distinct(self):
        _, current, old, *_ = mixed_records()
        canceled = replace(current, key="gone", active=False, date="2024-06-03", amount_cents=-125,
                           details=(("Transaction status", "Cancelled"),))
        case = self.case(current, old, canceled)
        self.vault.review(case["id"], case["items"][2]["ref"], "excluded", "Personal notes", 1)
        view = _compare(self.vault.get(case["id"]), 1, 2)
        rows = {r.label: r for r in view.rows}
        self.assertIn("Superseded", rows["Status"].left)
        self.assertEqual(rows["Status"].right, "Cancelled")
        self.assertIn("reported amount", rows["Changes"].left)
        self.assertEqual((rows["Amount"].left, rows["Amount"].right), ("$450.00", "-$1.25"))
        self.assertEqual(view.right.decision, "excluded")
        self.assertEqual([e.citation.number for e in view.timeline if e.when == "2024-06-03"], [1, 3])
        self.assertNotIn("Personal notes", repr(view))

    def test_no_payment_attribution_or_assumed_identity(self):
        _, current, _, statement, _ = mixed_records()
        employer = replace(current, role="employer", name=statement.name, amount_cents=1000000)
        snapshot = replace(statement, amount_cents=2000000)
        view = _compare(self.case(employer, snapshot))
        rows = {r.label: r for r in view.rows}
        self.assertFalse(rows["Filed name"].different)
        self.assertEqual(rows["Case decision"].left, "unresolved")
        self.assertEqual((rows["Amount"].left, rows["Amount"].right), ("—", "—"))
        self.assertIn("Employer mention only", next(e.note for e in view.timeline if e.citation.number == 1))
        zero = replace(current, amount_cents=0)
        missing = replace(current, amount_cents=None, key="unpriced")
        row = next(r for r in _compare(self.case(zero, missing)).rows if r.label == "Amount")
        self.assertEqual((row.left, row.right, row.different), ("$0.00", "—", False))

    def test_no_guessed_dates_or_duplicate_original_receipts(self):
        irs, payment, _, statement, union = mixed_records()
        records = [
            replace(irs, date="2024", details=()),
            replace(payment, date="2024-02-30", details=()),
            replace(statement, date="04/05/2024", details=(("Expiration", "No recorded expiration"),)),
            replace(union, details=(("Original observed", "No"), ("Original report ID", "42"),
                                    ("Original received", "2026-02-01"))),
            replace(union, key="unamended", details=(("Original observed", "Yes"), ("Report ID", "82"),
                                                      ("Original report ID", "82"),
                                                      ("Original received", "2025-09-30"),
                                                      ("Report received", "2025-09-30"))),
        ]
        view = case_view(self.case(*records))
        self.assertEqual([e.when for e in view.timeline], ["2025-06-30", "2025-06-30", "2025-09-30"])
        self.assertEqual([e.when for e in view.years], ["2024"])
        self.assertEqual([e.when for e in view.undated], ["2024-02-30", "04/05/2024"])
        self.assertTrue(all(e.precision == "unknown" for e in view.undated))

    def test_only_distinct_same_case_references(self):
        case, other = mixed_case(self.vault), mixed_case(self.vault)
        left, right = (v["ref"] for v in case["items"][:2])
        with self.assertRaises(LookupError):
            case_view(case, left, other["items"][1]["ref"])
        for pair in ((left, left), ("", right), (None, right), (left, None), ([], right),
                     ("F1", right), ("a" * 31, right), ("f" * 33, right)):
            with self.subTest(pair=pair), self.assertRaises(ValueError):
                case_view(case, *pair)
        self.assertEqual(case_view(self.case()).choices, ())
        for change in ({"ref": left}, {"name": "changed"}, {"digest": "bad"}, {"amount_cents": True}):
            bad = deepcopy(case)
            bad["items"][1].update(change)
            with self.assertRaises(ValueError):
                case_view(bad)

    def test_read_only_deterministic_and_no_workspace_metadata_or_extra_fields(self):
        case = mixed_case(self.vault)
        case["owner"] = "secret owner"
        case["items"][0]["account"] = "secret account"
        case["items"][1]["note"] = "secret commentary"
        original = deepcopy(case)
        with patch("sqlite3.connect", side_effect=AssertionError("View unexpectedly queried a database")):
            view = _compare(case)
            self.assertEqual(view, _compare(original))
        self.assertEqual(case, original)
        self.assertNotIn("secret", repr(view))
        self.assertNotIn(case["id"], repr(view))
