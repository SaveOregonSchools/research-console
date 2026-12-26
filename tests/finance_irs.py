"""RC-21. Compare protected IRS990 CSV reports with synthetic XML citations."""

from contextlib import closing
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
import sqlite3
from unittest.mock import patch

from research_console import irs, irs_fixture, sources


CONTRACTORS = ("filer_ein filer_org_name filer_dba_name filer_city filer_state filer_zip "
               "tax_year return_type period_end filing_id contractor_name services_desc "
               "compensation_amt address1 address2 city region postal_code country is_us_address").split()
PEOPLE = "filing_id ein org_name tax_year found_in detail".split()
PERSON = "Taylor Example Sage"
BUSINESS = "Research-Works LLC"
_base_rows = irs_fixture._populate

# A separate EIN keeps the A1 and A2 names and filing aliases unchanged.
# The newer filing has a blank physical group, one two-line business name
# and two distinct payments to the same person. Amount order differs from XML.
_HEADER = b"""<Return xmlns="http://www.irs.gov/efile"><ReturnHeader>
<TaxYr>2024</TaxYr><ReturnTypeCd>990</ReturnTypeCd>
<Filer><EIN>000000003</EIN><BusinessName><BusinessNameLine1Txt>Example Ridge Fund</BusinessNameLine1Txt></BusinessName>
<USAddress><CityNm>Olympia</CityNm><StateAbbreviationCd>WA</StateAbbreviationCd></USAddress></Filer>
</ReturnHeader><ReturnData><IRS990>"""
_FOOTER = b"</IRS990></ReturnData></Return>"
_ORIGINAL = _HEADER + b"""
<ContractorCompensationGrp><PersonNm>Taylor Example Sage</PersonNm><ServicesDesc>Audit</ServicesDesc>
<CompensationAmt>120000</CompensationAmt></ContractorCompensationGrp>""" + _FOOTER
_AMENDED = _HEADER + b"""
<ContractorCompensationGrp/>
<ContractorCompensationGrp><PersonNm>Taylor Example Sage</PersonNm><ServicesDesc>Training</ServicesDesc>
<CompensationAmt>150000.07</CompensationAmt></ContractorCompensationGrp>
<ContractorCompensationGrp><BusinessName><BusinessNameLine1Txt>Research-</BusinessNameLine1Txt>
<BusinessNameLine2Txt>Works LLC</BusinessNameLine2Txt></BusinessName>
<ServicesDesc>Design</ServicesDesc><CompensationAmt>210000</CompensationAmt></ContractorCompensationGrp>
<ContractorCompensationGrp><PersonNm>Taylor Example Sage</PersonNm><ServicesDesc>Audit</ServicesDesc>
<CompensationAmt>190000</CompensationAmt></ContractorCompensationGrp>""" + _FOOTER


def _populate(db, release):
    originals = _base_rows(db, release)
    for filing, xml, amended in (("G1", _ORIGINAL, ""), ("G2", _AMENDED, "X")):
        filename = filing + ".xml"
        originals[filing] = irs_fixture.Artifact(filename, sha256(xml).hexdigest(), xml)
        db.execute("""INSERT INTO returns
                      (filing_id, source_file, ein, return_type, tax_year, org_name, city, state, amended_return_ind)
                      VALUES (?, ?, '000000003', '990', 2024, 'Example Ridge Fund', 'Olympia', 'WA', ?)""",
                   (filing, filename, amended))
    db.execute("""INSERT INTO canonical_by_ein_year (ein, tax_year, filing_id, return_type, amended_return_ind)
                  VALUES ('000000003', 2024, 'G2', '990', 'X')""")
    ids = (7, 4, 6, 5) if release == "A" else (940, 943, 941, 942)
    db.executemany("""INSERT INTO irs990_contractor_compensation_grp
                      (id, filing_id, person_nm, business_name_line1_txt, business_name_line2_txt,
                       services_desc, compensation_amt) VALUES (?, ?, ?, ?, ?, ?, ?)""", (
        (ids[0], "G1", PERSON, None, None, "Audit", 120000),
        (ids[1], "G2", PERSON, None, None, "Training", "150000.07"),
        (ids[2], "G2", None, "Research-", "Works LLC", "Design", 210000),
        (ids[3], "G2", PERSON, None, None, "Audit", 190000),
    ))
    return originals


def seed(path: Path, release: str):
    """Create a new file only inside the harness's private Linux workspace."""
    if (release not in ("A", "B") or not path.is_relative_to("/tmp")
            or path.resolve() != path or path.parent.stat().st_mode & 0o077):
        raise ValueError("Invalid IRS fixture destination or release")
    path.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db, db:
        _populate(db, release)
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    path.chmod(0o400)


def citations(release):
    """Build expectations using the Console's independent in-memory read boundary."""
    with patch.object(irs_fixture, "_populate", _populate):
        all_rows = irs.read(release)
        current = irs.read(release, role="contractor", canonical_only=True)
        assert not all_rows.incomplete and not current.incomplete
        assert len(all_rows.rows) == 6 and len(current.rows) == 4
        located = {}
        for row in all_rows.rows:
            record = sources.get_record("irs", row.key, release)
            fields = dict(record.details + sources.original_details(record))
            assert fields["Artifact SHA-256"] == row.locator.digest
            assert fields["XML group"] == row.locator.path
            assert record.active == row.filing.canonical
            located[(fields["Filing ID"], row.locator.ordinal)] = record
        assert len(located) == 6
        assert {r.key for r in current.rows} == {
            r.key for r in located.values() if r.active and r.role == "contractor"}
        return located


def contractor_positions(records, rows):
    """Reject a missing, ambiguous or repeated projection before comparing sort order."""
    expected = {}
    for position, record in records.items():
        if not record.active or record.role != "contractor":
            continue
        details = dict(record.details)
        fields = (position[0], record.date, details["Filer EIN"].replace("-", ""),
                  record.counterparty, record.name, details["Services"], record.amount_cents)
        if fields in expected:
            raise ValueError("Ambiguous original")
        expected[fields] = position
    positions = []
    for row in rows:
        fields = (row["filing_id"], row["tax_year"], row["filer_ein"], row["filer_org_name"],
                  row["contractor_name"], row["services_desc"], Decimal(row["compensation_amt"]) * 100)
        if fields not in expected:
            raise ValueError("Unmatched or repeated export row")
        positions.append(expected.pop(fields))
    if expected:
        raise ValueError("Missing export rows")
    return positions


def verify(lab, release, export):
    records = citations(release)
    original, officer = records["F1", 1], records["F2", 1]
    assert original.key == "F1" and original.amount_cents == 12_500_000
    assert officer.key == "F2" and officer.role == "officer" and officer.amount_cents is None
    assert not records["G1", 1].active and records["G2", 3].kind == "business"

    def report(browser, key, headers, **filters):
        form = {"qkey": key, "min_year": "2024", "max_year": "2024", **filters}
        actual, *rows = export(browser, "irs990", form)
        assert actual == headers, (key, actual)
        return [dict(zip(headers, row, strict=True)) for row in rows]

    def contractors(browser, **filters):
        return report(browser, "ngo_contractors_out", CONTRACTORS, **filters)

    def people(browser, name, **filters):
        return report(browser, "people_lookup_v2", PEOPLE, person_name=name,
                      **{"fuzzy_match": "false", **filters})

    for browser in (lab.first, lab.second):
        north, = contractors(browser, ein_list="00-0000001", state="OR")
        assert (north["filer_city"], north["city"], north["address1"]) == ("Salem", "Portland", "Address P")
        assert not contractors(browser, ein_list="000000001", state="WA")
        assert not contractors(browser, ein_list="000000001", min_year="2023", max_year="2023")
        # The native CSV omits XML ordinals. Recover each unique position first.
        rows = contractors(browser, return_all="on")
        assert rows[0] == north
        assert contractor_positions(records, rows) == [("F1", 1), ("G2", 3), ("G2", 4), ("G2", 2)]
        reverse = people(browser, sources.NAME.lower())
        assert [(r["filing_id"], r["found_in"]) for r in reverse] == [
            ("F1", "Contractor"), ("F2", "Officer/Director/Trustee")]
        assert reverse[0]["detail"].startswith(f"name={sources.NAME} | services=Consulting | comp=125000 |")
        assert reverse[1]["detail"].startswith(f"name={sources.NAME} | title=Officer |")
        assert people(browser, "Vale", fuzzy_match="on", state="OR") == reverse[:1]
        assert not people(browser, "Vale")
        assert [r["filing_id"] for r in people(browser, BUSINESS)] == ["G2"]
        # The reverse report retains the original as well as the amendment.
        variants = people(browser, PERSON)
        assert [r["filing_id"] for r in variants] == ["G1", "G2", "G2"]
        assert [r["detail"].split(" | ")[2] for r in variants] == ["comp=120000", "comp=190000", "comp=150000.07"]
    print("PASS RC-21", release, "protected contractor and people reports, canonical selection and XML positions")
