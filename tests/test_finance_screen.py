"""RC-32. Disposable name screening and a hand-labelled fictional sample."""

from collections import Counter
from contextlib import closing
from dataclasses import FrozenInstanceError, replace
import sqlite3
import unittest
from unittest.mock import Mock, patch

from research_console import cfor_matching, finance_cfor, finance_irs, finance_screen
from research_console.finance_reader import authorizer
from research_console.finance_screen import screen
from test_finance_compare import mixed_records
from test_finance_history import _INDEXES, _seed
from test_finance_irs import production_shape
from test_finance_live_cfor import _SCHEMA, _statement, _transaction


IRS, _PAYEE, OLD, STATEMENT, UNION = mixed_records()
PAYEE = replace(_PAYEE, details=_PAYEE.details + (
    ("Source direction", "money_out"), ("Source subtype", "Cash Expenditure")))
OUT = dict(transaction_direction="money_out", subtype="Cash Expenditure")


def _screen(rows, callback):
    return screen(rows, callback, irs_release=IRS.release, cfor_release=PAYEE.release)


def _fields(record, **changes):
    return replace(record, details=tuple({**dict(record.details), **changes}.items()))


def _contractor(number, name, kind="person"):
    key = f"row-{number}"
    row = replace(IRS, key=key, name=name, kind=kind, event=key)
    return _fields(row, **{"Filing ID": f"F{number}"})


def _expense(number):
    key = str(number)
    details = tuple((label, value) for label, value in PAYEE.details if label not in
                    ("Transaction status", "Effective transaction ID", "Original ID", "Predecessor ID"))
    return replace(PAYEE, key=key, event=key, details=details + (
        ("Transaction status", "Original"), ("Effective transaction ID", key), ("Original ID", key)))


def _database():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript(_SCHEMA + _INDEXES)
    return db


def _lookup(db):
    db.commit()
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON")
    db.set_authorizer(authorizer("cfor"))

    def lookup(options):
        return finance_cfor.search(db, release=PAYEE.release, limit=26, **options)
    return lookup


class PageScreen(unittest.TestCase):
    def test_live_adapter_shapes_all_years_and_type_cautions(self):
        with closing(production_shape()) as db:
            contractor, officer = finance_irs.search(db, "Casey R Vale Jr", IRS.release)
        with closing(_database()) as db:
            _seed(db)
            _statement(db)
            _transaction(db, 101, **OUT, contributor_payee="Casey Vale LLC", book_type="Business Entity",
                         contributor_payee_name_norm="casey vale llc", tran_date_iso="2021-05-15")
            _transaction(db, 102, **OUT, book_type="Unclassified", tran_date_iso=None)
            _transaction(db, 103)  # contribution
            _transaction(db, 104, **OUT, source_nondisclosure_rsn="Restricted")
            _transaction(db, 105, **OUT, is_deleted=1)
            _transaction(db, 106, **OUT, is_complete=0)
            lookup = Mock(wraps=_lookup(db))
            model = _screen([officer, contractor], lookup)
        lookup.assert_called_once_with({"term": contractor.name, "role": "payee", "offset": 0})
        self.assertEqual(model.skipped, (("Other Form 990 role", 1),))
        self.assertEqual((model.displayed, model.eligible, model.screened, model.queries), (2, 1, 1, 1))
        self.assertTrue(model.complete)
        self.assertEqual((model.distinct_events, model.ambiguous), (3, 2))
        owner, = model.rows
        self.assertEqual(owner.number, 2)
        self.assertIs(owner.record, contractor)
        self.assertEqual((owner.name, owner.kind, owner.year, owner.filer, owner.filing),
                         (contractor.name, "person", "2024", contractor.counterparty, "F1"))
        leads = {lead.record.key: lead for lead in owner.leads}
        self.assertEqual(set(leads), {"55", "101", "102"})
        self.assertEqual((leads["55"].filer_id, leads["55"].original_id), ("0031", "900"))
        self.assertIn("prefix search", leads["55"].reason)
        self.assertEqual(leads["101"].record.date, "2021-05-15")
        self.assertIn("business", leads["101"].caution)
        self.assertEqual(leads["102"].record.date, "Unknown")
        self.assertIn("undetermined", leads["102"].caution)
        self.assertEqual(leads["55"].caution, "")
        self.assertEqual(model.excluded, ())
        self.assertFalse(hasattr(model, "amount_cents"))
        with self.assertRaises(FrozenInstanceError):
            owner.status = "verified"

    def test_page_and_query_limits_preserve_distinct_contractors_with_one_lookup(self):
        rows = [_contractor(i, f"Example {i}") for i in range(26)]
        rows[5] = _contractor(5, "EXAMPLE   0", "business")
        rows[7] = rows[0]
        rows[25] = _contractor(25, "Never process this sentinel")
        lookup = Mock(return_value=[_expense(i) for i in range(1, 27)])
        result = _screen(rows, lookup)
        self.assertEqual([c.args[0]["term"] for c in lookup.call_args_list],
                         ["Example 0", "Example 1", "Example 2"])
        self.assertEqual((result.queries, result.displayed, result.eligible, result.screened), (3, 25, 24, 4))
        self.assertEqual(result.deferred, 20)
        self.assertEqual(result.skipped, (("Repeated contractor occurrence", 1),))
        self.assertTrue(result.more_irs and result.truncated)
        self.assertFalse(result.budget_exhausted or result.complete)
        self.assertEqual((result.distinct_events, result.duplicates), (25, 50))
        self.assertEqual(result.rows[5].term, "EXAMPLE 0")
        self.assertEqual(result.rows[5].number, 6)
        self.assertEqual(result.rows[5].status, "screened")
        self.assertEqual(result.ambiguous, 25)
        self.assertEqual(result.rows[4].status, "deferred")
        self.assertFalse(result.rows[4].leads)
        self.assertNotIn("Never process", repr(result))
        for row in result.rows:
            self.assertEqual(len(row.leads), 25 if row.status == "screened" else 0)
            self.assertNotIn("26", [lead.record.key for lead in row.leads])

    def test_identical_retrievals_and_distinct_filers_are_not_additional_evidence(self):
        other = _fields(_expense(310), **{"Filer ID": "0310"})
        lookup = Mock(return_value=[PAYEE, PAYEE, other])
        rows = (IRS, _contractor(2, "Casey R Vale Jr"), _contractor(3, IRS.name, "unknown"))
        result = _screen(rows, lookup)
        self.assertEqual((result.queries, result.screened, result.distinct_events, result.duplicates),
                         (2, 3, 2, 4))
        self.assertEqual([row.omitted for row in result.rows], [1, 1, 1])
        self.assertEqual([lead.filer_id for lead in result.rows[0].leads], ["310", "0310"])
        self.assertEqual(result.ambiguous, 2)
        self.assertTrue(result.complete)

    def test_conflicting_active_versions_withheld_from_every_returned_page(self):
        newer = _fields(replace(PAYEE, key="23"), **{"Effective transaction ID": "23",
                                                     "Predecessor ID": "22"})
        lookup = Mock(side_effect=[[PAYEE, _expense(100)], [newer]])
        result = _screen([IRS, _contractor(2, "Another name")], lookup)
        self.assertEqual((result.distinct_events, result.duplicates), (1, 0))
        self.assertEqual(result.excluded, (("Conflicting current transaction versions", 2),))
        self.assertEqual([len(row.leads) for row in result.rows], [1, 0])
        self.assertEqual(result.rows[0].leads[0].record.key, "100")
        self.assertFalse(result.complete)

    def test_colliding_native_ids_across_filers_are_ambiguous(self):
        for second in (_fields(PAYEE, **{"Filer ID": "0310"}), _expense(19), _expense(22)):
            with self.subTest(second=second):
                result = _screen([IRS], lambda opts: (PAYEE, second))
                self.assertEqual((result.distinct_events, result.duplicates), (0, 0))
                self.assertEqual(result.rows[0].leads, ())
                self.assertEqual(result.excluded, (("Conflicting current transaction versions", 2),))
                self.assertFalse(result.complete)

    def test_unsupported_anchors_do_not_start_searches(self):
        rows = [
            replace(IRS, role="officer"), replace(IRS, active=False), _fields(IRS, Filing="Noncanonical"),
            _fields(IRS, **{"Name interpretation": "Both names appear."}),
            _fields(IRS, **{"Filer EIN": "missing"}), _fields(IRS, **{"Filing ID": "Unreported"}),
            replace(IRS, event="other"), replace(IRS, name="Unreported"), replace(IRS, locator=""),
            replace(IRS, name="x" * 121), replace(IRS, name="---"), replace(IRS, name="東西"),
            replace(IRS, details=IRS.details + (("Filing", "Canonical"),)),
        ]
        lookup = Mock(side_effect=AssertionError("Unexpected query"))
        result = _screen(rows, lookup)
        self.assertEqual(sum(dict(result.skipped).values()), len(rows))
        self.assertEqual((result.eligible, result.queries, result.rows), (0, 0, ()))
        self.assertEqual(_screen([], lookup).displayed, 0)
        lookup.assert_not_called()

    def test_malformed_or_historical_payees_excluded_with_reasons(self):
        bad = [
            OLD, STATEMENT, replace(PAYEE, role="contributor"), replace(PAYEE, role="employer"),
            replace(PAYEE, active=False), replace(PAYEE, name="Unreported"),
            _fields(PAYEE, Processing="Pending"), _fields(PAYEE, **{"Source direction": "money_in"}),
            _fields(PAYEE, **{"Chain flags": "collision"}), _fields(PAYEE, **{"Filer ID": "000"}),
            _fields(PAYEE, **{"Effective transaction ID": "444"}), _fields(PAYEE, **{"Original ID": "999"}),
            _fields(PAYEE, **{"Predecessor ID": "22"}), _fields(PAYEE, **{"Superseded by": "999"}),
            _fields(PAYEE, **{"Source subtype": "Refund"}), _fields(PAYEE, **{"Transaction status": "Deleted"}),
            replace(PAYEE, details=PAYEE.details + (("Filer ID", "0012"),)),
        ]
        result = _screen([IRS], lambda query: [*bad, PAYEE])
        self.assertEqual(result.rows[0].leads[0].record, PAYEE)
        self.assertEqual((result.distinct_events, result.rows[0].omitted), (1, len(bad)))
        self.assertEqual(sum(dict(result.excluded).values()), len(bad))
        self.assertFalse(result.complete)

    def test_no_quiet_empty_result_on_stale_release_failed_check_or_timeout(self):
        rows = [IRS, _contractor(2, "Second name")]
        for error in (PermissionError, TimeoutError, OSError):
            with self.subTest(error=error), self.assertRaises(error):
                _screen(rows, Mock(side_effect=[[PAYEE], error("unavailable")]))
        for wrong in ([UNION], [replace(IRS, release="changed")], [IRS] * 25 + [UNION]):
            with self.assertRaises(PermissionError):
                _screen(wrong, Mock(side_effect=AssertionError("Stale input")))
        for wrong in ([IRS], [replace(PAYEE, release="changed")], [PAYEE] * 25 + [UNION]):
            with self.assertRaises(PermissionError):
                _screen(rows, Mock(return_value=wrong))
        for invalid in (None, iter([IRS]), [IRS] * 27):
            with self.assertRaises(ValueError):
                _screen(invalid, Mock())
        with self.assertRaises(ValueError):
            _screen(rows, Mock(return_value=[PAYEE] * 27))
        with self.assertRaises(ValueError):
            _screen([IRS, replace(IRS, name="Conflicting anchor")], Mock())
        with self.assertRaises(ValueError):
            screen(rows, Mock(), irs_release=IRS.release, cfor_release="")

    def test_soft_deadline_marks_unsearched_terms_and_keeps_clean_empty_distinct(self):
        rows = [IRS, _contractor(2, "Second name"), _contractor(3, IRS.name)]
        lookup = Mock(return_value=())
        with patch.object(finance_screen, "monotonic", side_effect=[10, 10.01, 15]):
            result = _screen(rows, lookup)
        self.assertEqual(lookup.call_count, 1)
        self.assertTrue(result.budget_exhausted)
        self.assertEqual([r.status for r in result.rows], ["screened", "deferred", "screened"])
        self.assertEqual(result.deferred, 1)
        self.assertFalse(result.complete)
        self.assertTrue(_screen(rows, lookup).complete)


def fictional_review():
    """Compare each known contractor/payee pair to the lead rule on invented labels.

    Each of the ten rows represents a separate independently labelled pair.
    The two changed names belong to the same fictional entities as before.
    The similar Vale names are different people. No source contains the labels.
    """
    pairs = (
        ("Alex Lake", "Alex Lake", "person", True),
        ("River Tools LLC", "River Tools LLC", "business", True),
        ("Sky R Pine Jr", "Sky Pine", "person", True),
        ("Dana West", "Dana East", "person", True),
        ("Grove Medical LLC", "Grove Medical Inc", "business", True),
        ("Casey R Vale Jr", "Casey T Vale Sr", "person", False),
        ("Mary Dell", "Mia Dell", "person", False),
        ("Hill Press LLC", "Field Press LLC", "business", False),
        ("Line Trail", "Lane Trail", "person", False),
        ("Oak Road Studio", "Pine Tree Studio", "business", False),
    )
    with closing(_database()) as db:
        anchors = []
        for n, (contractor, payee, kind, _) in enumerate(pairs, 1):
            anchors.append(_contractor(n, contractor, kind))
            _transaction(db, n, **OUT, contributor_payee=payee,
                         contributor_payee_name_norm=cfor_matching.person(payee),
                         book_type="Individual" if kind == "person" else "Business Entity")
        lookup = _lookup(db)
        counts = Counter()
        for start in range(0, len(anchors), finance_screen.MAX_QUERIES):
            report = _screen(anchors[start:start + finance_screen.MAX_QUERIES], lookup)
            if not report.complete or report.screened != min(finance_screen.MAX_QUERIES, len(pairs) - start):
                raise AssertionError("Incomplete fictional evaluation")
            for row in report.rows:
                index = start + row.number - 1
                truth = pairs[index][3]
                if any(lead.original_id != str(index + 1) for lead in row.leads):
                    raise AssertionError("Unexpected unlabelled pair")
                if truth:
                    counts["tp" if row.leads else "fn"] += 1
                else:
                    counts["fp" if row.leads else "tn"] += 1
        return counts


class LabelledPairs(unittest.TestCase):
    def test_positive_and_negative_sample(self):
        # These rates describe deliberately selected toy pairs only. Prefixes
        # can flag a namesake and miss aliases or a changed legal name.
        counts = fictional_review()
        self.assertEqual(counts, {"tp": 3, "fn": 2, "fp": 1, "tn": 4})
        positives = counts["tp"] + counts["fn"]
        negatives = counts["tn"] + counts["fp"]
        self.assertEqual(counts["tp"] / positives, 0.60)
        self.assertEqual(counts["fn"] / positives, 0.40)
        self.assertEqual(counts["fp"] / negatives, 0.20)
        self.assertEqual(counts["tn"] / negatives, 0.80)
