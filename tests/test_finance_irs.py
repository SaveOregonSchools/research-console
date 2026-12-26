"""RC-21. Filing positions are independent of CSV and import order."""

from contextlib import closing
from dataclasses import asdict
import json
import sqlite3
import unittest

from finance_irs import BUSINESS, PERSON, _populate, citations, contractor_positions
from test_irs_roles import section_a
from research_console import finance_irs
from research_console.sources import Query, search


class NativeContractorPositions(unittest.TestCase):
    def test_reimport_and_filing_variants(self):
        a, b = (citations(release) for release in "AB")
        for snapshot in (a, b):
            self.assertEqual({p: r.amount_cents for p, r in snapshot.items()}, {
                ("F1", 1): 12_500_000, ("F2", 1): None, ("G1", 1): 12_000_000,
                ("G2", 2): 15_000_007, ("G2", 3): 21_000_000, ("G2", 4): 19_000_000,
            })
        self.assertEqual({p: r.digest for p, r in a.items()}, {p: r.digest for p, r in b.items()})
        self.assertFalse(a["G1", 1].active)
        self.assertNotIn(("G2", 1), a)  # blank XML group
        self.assertEqual(a["G2", 2].amount_cents, 15_000_007)
        self.assertEqual(a["G2", 3].name, BUSINESS)
        self.assertEqual(dict(a["G2", 4].details)["XML group"],
                         "/Return/ReturnData/IRS990/ContractorCompensationGrp[4]")
        self.assertEqual(dict(a["G2", 4].details)["Amended indicator"], "X")

    def test_reordered_row_and_ambiguous_or_damaged_reports(self):
        records = citations("A")
        position = ("G2", 4)
        indexed = {position: records[position], ("G1", 1): records["G1", 1]}
        row = dict(filing_id="G2", tax_year="2024", filer_ein="000000003",
                   filer_org_name="Example Ridge Fund", contractor_name=PERSON,
                   services_desc="Audit", compensation_amt="190000.00")
        self.assertEqual(contractor_positions(indexed, [row]), [position])
        for bad in ([], [row, row], [dict(row, compensation_amt="190000.01")],
                    [dict(row, filing_id="G1")]):
            with self.assertRaises(ValueError):
                contractor_positions(indexed, bad)
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            contractor_positions({**indexed, ("G2", 5): records[position]}, [row])


def production_shape(*, filing_source=None):
    """Same independent RC-21 records with the native deployment's additional columns and indexes."""
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    _populate(db, "A")
    db.executescript(r"""
        ALTER TABLE irs990_contractor_compensation_grp ADD COLUMN address_line1_txt TEXT;
        ALTER TABLE irs990_contractor_compensation_grp ADD COLUMN address_line2_txt TEXT;
        ALTER TABLE irs990_contractor_compensation_grp ADD COLUMN city_nm TEXT;
        ALTER TABLE irs990_contractor_compensation_grp ADD COLUMN province_or_state_nm TEXT;
        ALTER TABLE irs990_contractor_compensation_grp ADD COLUMN foreign_postal_cd TEXT;
        CREATE INDEX idx_contractor_person ON irs990_contractor_compensation_grp(person_nm);
        CREATE INDEX idx_contractor_orgname ON irs990_contractor_compensation_grp(business_name_line1_txt);
        CREATE INDEX idx_contractor_filing_id ON irs990_contractor_compensation_grp(filing_id);
        CREATE INDEX idx_officers_person_upper ON officers(UPPER(person_name));
        CREATE INDEX idx_officers_filing ON officers(filing_id);
        UPDATE returns SET period_end='2024-06-30', return_ts='2024-10-01T12:00:00',
            source_file='C:\archives\private\north.xml' WHERE filing_id='F1';
        INSERT INTO officers (filing_id,person_name,title_txt,is_officer,is_director)
            VALUES ('F2','Casey R Vale Jr','Director','0','X');
        INSERT INTO irs990_contractor_compensation_grp
            (filing_id,business_name_line1_txt,business_name_line2_txt,person_nm,compensation_amt)
            VALUES ('F1','Trial Example','Trial Example','Trial Example',NULL),
                   ('F1','Trial Example','Trial Example','Trial Example',0),
                   ('F1','Trial 50%','Works',NULL,-1.25),
                   ('F1','Trial 501','Works',NULL,11);
        PRAGMA trusted_schema=OFF;
    """)
    if filing_source is not None:
        filing, filename = filing_source
        db.execute("UPDATE returns SET filing_id=?,source_file=? WHERE filing_id='F1'", (filing, filename))
        db.execute("UPDATE canonical_by_ein_year SET filing_id=? WHERE filing_id='F1'", (filing,))
        db.execute("UPDATE irs990_contractor_compensation_grp SET filing_id=? WHERE filing_id='F1'", (filing,))
    db.execute("PRAGMA query_only=ON")
    return db


class IndexedIRS(unittest.TestCase):
    def setUp(self):
        self.db = production_shape()
        self.addCleanup(self.db.close)

    def search(self, term, **kwargs):
        return finance_irs.search(self.db, term, "R1", **kwargs)

    def test_canonical_ein_and_reverse_history(self):
        canonical = self.search("00-0000003")
        self.assertEqual(len(canonical), 3)
        self.assertEqual({r.amount_cents for r in canonical}, {15_000_007, 19_000_000, 21_000_000})
        self.assertTrue(all(r.active and dict(r.details)["Filing ID"] == "G2" for r in canonical))
        matches = self.search("Sage, Taylor Example")
        self.assertEqual(len(matches), 3)
        self.assertEqual({r.key for r in matches if r.active},
                         {r.key for r in canonical if r.name == PERSON})
        older, = [r for r in matches if not r.active]
        self.assertEqual(older.visibility, "Noncanonical")
        self.assertEqual(dict(older.details)["Filing ID"], "G1")
        self.assertEqual(self.search(BUSINESS), self.search("research-wor"))
        self.assertEqual(self.search(BUSINESS)[0].kind, "business")

    def test_reverse_pivot_from_reported_cfor_name_keeps_initial_and_suffix(self):
        expected = self.search("Casey R Vale Jr")
        self.assertEqual(len(expected), 2)
        for name in ("Casey R. Vale Jr.", "Casey R. Vale Jr", "Casey R Vale Jr."):
            self.assertEqual(self.search(name), expected)
        self.assertEqual(self.search("Casey T. Vale Jr."), ())
        self.assertEqual(self.search("Casey R. Vale Sr."), ())
        self.assertEqual(self.search("Casey Vale Jr."), ())
        self.assertEqual([r.name for r in expected], ["Casey R Vale Jr"] * 2)

    def test_roles_locator_and_no_host_information(self):
        contractor, officer = self.search("casey r vale")
        self.assertEqual((contractor.role, contractor.amount_cents), ("contractor", 12_500_000))
        self.assertEqual((officer.role, officer.amount_cents), ("officer", None))
        self.assertEqual(self.search("000000002"), (officer,))
        self.assertEqual(contractor.location, "Address P, Portland, OR")
        self.assertEqual((contractor.date, contractor.date_kind), ("2024", "Tax year"))
        info = dict(contractor.details)
        self.assertEqual(info["Filer EIN"], "000000001")
        self.assertEqual(info["Reporting period end"], "2024-06-30")
        self.assertEqual(info["Compensation period"], "Unknown")
        self.assertEqual(info["Source file"], "north.xml")
        self.assertNotIn("private", repr(contractor))
        self.assertIn("F1 / Part VII B / irs990_contractor_compensation_grp / id=41", contractor.locator)
        self.assertNotIn("XML group", info)
        other = finance_irs.search(self.db, "casey r vale", "R2")[0]
        self.assertNotEqual(contractor.key, other.key)

    def test_live_and_saved_views_leave_legacy_citations_byte_compatible(self):
        contractor, officer = self.search("casey r vale")
        expected = (
            (contractor, "B", "Independent contractor", "41",
             "766b8930680c9cd17da99d954b62f13c2f4fba674ff299e9c8581e20678078ab"),
            (officer, "A", "Officer", "13",
             "7f4ba334e98e3194a855f31120fbe3e9016f8d78bdd0b067f91be0efceedcd8b"),
        )
        for record, section, title, row, digest in expected:
            before = json.dumps(asdict(record))
            saved = json.loads(before)
            view = finance_irs.filing_citation(record)
            self.assertEqual(view, finance_irs.filing_citation(saved))
            self.assertIn(f"Form 990, Part VII, Section {section} · {title}", view.locator)
            self.assertIn(f"Import row {row} in this release", view.locator)
            self.assertNotIn("XML group", view.locator)
            self.assertIn("Original XML position unverified", dict(record.details)["Source position"])
            self.assertIn("Unverified", dict(view.details)["IRS object ID"])
            self.assertEqual(before, json.dumps(saved))
            self.assertEqual(record.digest, digest)

    def test_object_id_is_qualified_only_with_two_matching_native_identifiers(self):
        number = "000000000000000043"
        for suffix, path in (
            ("_public", "C:\\private\\archive\\" + number + "_public.xml"),
            ("_private", "/private/archive/" + number + ".xml"),
            ("", "relative/archive/" + number + "_public.XML"),
        ):
            filing = number + suffix
            with self.subTest(suffix=suffix), closing(production_shape(filing_source=(filing, path))) as db:
                record = finance_irs.search(db, "casey r vale", "R1")[0]
                db.set_authorizer(lambda *_: sqlite3.SQLITE_DENY)
                view = finance_irs.filing_citation(record)
                self.assertEqual(dict(view.details)["IRS object ID"], number)
                self.assertIn("Derived", dict(view.details)["Object ID basis"])
                self.assertEqual(dict(record.details)["Filing ID"], filing)
                self.assertIn("Filing " + filing, view.locator)
                self.assertNotIn("archive", repr((record, view)))
                self.assertNotIn("XML group", dict(record.details))

    def test_conflicting_filenames_malformed_ids_and_paths_do_not_supply_object_ids(self):
        number = "000000000000000043"
        for filing, filename in (
            (number, "000000000000000044_public.xml"),
            (number, ""), (number, number + ".xml?token=sensitive"),
            (number, "file:///sensitive/" + number + ".zip"),
            (number, "sensitive\t" + number + ".xml"),
            (number + "_draft", number + ".xml"), (number[1:], number[1:] + ".xml"),
            ("１" * 18, "１" * 18 + ".xml"), ("../sensitive/" + number, number + ".xml"),
        ):
            with self.subTest(filing=filing), closing(production_shape(filing_source=(filing, filename))) as db:
                record = finance_irs.search(db, "casey r vale", "R1")[0]
                view = finance_irs.filing_citation(record)
                self.assertNotIn("sensitive", repr((record, view)))
                if view:
                    self.assertIn("Unverified", dict(view.details)["IRS object ID"])
                    self.assertNotIn("Object ID basis", dict(view.details))
                else:
                    self.assertEqual(dict(record.details)["Filing ID"], "Unreported")

    def test_import_ids_and_skipped_groups_never_create_an_xml_position(self):
        records = [r for r in self.search(PERSON) if r.active]
        self.assertEqual(len(records), 2)
        for r in records:
            self.assertNotIn("XML group", finance_irs.filing_citation(r).locator)
        # Original bytes belong only to the independent in-memory XML fixture.
        for release in "AB":
            for (_, ordinal), record in citations(release).items():
                if "XML group" not in dict(record.details):
                    self.assertIsNone(finance_irs.filing_citation(record))
                    continue
                view = finance_irs.filing_citation(record)
                self.assertIn(f"Recorded XML group {ordinal}", view.locator)
                self.assertNotIn("Import row", view.locator)
                self.assertEqual(view, finance_irs.filing_citation(asdict(record)))

    def test_conflicting_role_position_or_digest_preserves_fallback_for_legacy_views(self):
        record = asdict(citations("A")["G2", 4])
        for changes in ({"role": "officer"}, {"source": "cfor"}, {"locator": "unverified"},
                        {"details": []}, {"details": record["details"] + (("Filing ID", "G1"),)}):
            self.assertIsNone(finance_irs.filing_citation(record | changes))
        for label, value in (("Artifact SHA-256", "bad"), ("Import row in this release", "4"),
                             ("XML group", "/Return/ReturnData/IRS990/ContractorCompensationGrp[3]"),
                             ("XML group", "/Return/ReturnData/IRS990/Form990PartVIISectionAGrp[4]")):
            fields = dict(record["details"]) | {label: value}
            self.assertIsNone(finance_irs.filing_citation(record | {"details": list(fields.items())}))

    def test_recorded_officer_group_uses_section_a_and_original_ordinal(self):
        with section_a("President", "X", None, None):
            hit, = search("irs", Query("Jordan Example", role="officer")).hits
        view = finance_irs.filing_citation(hit.record)
        self.assertIn("Part VII, Section A · Officer", view.locator)
        self.assertIn("Recorded XML group 2", view.locator)
        self.assertNotIn("Import row", view.locator)

    def test_multiple_fields_one_row_but_repeated_rows_survive(self):
        result = self.search("Trial Example")
        self.assertEqual([r.name for r in result], ["Trial Example"] * 2)
        self.assertEqual({r.amount_cents for r in result}, {None, 0})
        self.assertEqual(len({r.key for r in result}), 2)
        self.assertIn("Name interpretation", dict(result[0].details))
        self.assertEqual(self.search("Trial Example", limit=1), result[:1])
        self.assertEqual(self.search("Trial Example", limit=1, offset=1), result[1:])
        self.assertEqual(self.search("Trial Example", offset=2), ())

    def test_literal_prefix_and_controls(self):
        one, = self.search("Trial 50%")
        self.assertEqual((one.name, one.amount_cents), ("Trial 50% Works", -125))
        self.assertEqual(self.search(one.name), (one,))
        self.assertEqual(self.search("%' OR 1=1 --"), ())
        self.assertEqual(self.search("50% Works"), ())
        for term in ("", "x", "x\nterm", "y" * 161):
            with self.assertRaises(ValueError):
                self.search(term)
        for opts in (dict(limit=0), dict(limit=True), dict(limit=27), dict(offset=-1), dict(offset=501)):
            with self.assertRaises(ValueError):
                self.search("Trial", **opts)
        with self.assertRaises(ValueError):
            finance_irs._cents(1.005)

    def test_bounded_indexed_reads_only(self):
        for term in ("000000001", BUSINESS, "Sage, Taylor", "Casey R. Vale Jr."):
            for _, sql, params in finance_irs._queries(term):
                self.assertIn("LIMIT ?", sql)
                steps = list(self.db.execute("EXPLAIN QUERY PLAN " + sql, (*params, 26)))
                self.assertFalse(any("SCAN " in row[3] for row in steps), [r[3] for r in steps])
        def authorize(action, target, field, database, origin):
            if (action == sqlite3.SQLITE_SELECT or
                    action == sqlite3.SQLITE_FUNCTION and field in ("upper", "trim") or
                    action == sqlite3.SQLITE_READ and target in {
                        "returns", "canonical_by_ein_year", "officers", "irs990_contractor_compensation_grp"}):
                return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY
        self.db.set_authorizer(authorize)
        self.assertTrue(self.search("Trial 50% Works"))
        self.assertTrue(self.search("000000002"))
        self.assertTrue(self.search("casey"))
