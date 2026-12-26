"""Two fictional Form 990 excerpts and independent, disposable import rows.

The import schema is a subset. Artifact metadata lives outside SQLite because
the contractor view has neither an original XML position nor an artifact hash.
"""

from contextlib import closing, contextmanager
from dataclasses import dataclass
import sqlite3


@dataclass(frozen=True)
class Artifact:
    source_file: str
    digest: str
    xml: bytes
    # Only an explicit additional source statement can supply this interval.
    compensation_period: str | None = None


# Keep the original bytes independent of the SQL rows. No path or URL is opened.
_NORTH = b"""<Return xmlns="http://www.irs.gov/efile">
<ReturnHeader><TaxYr>2024</TaxYr><ReturnTypeCd>990</ReturnTypeCd>
<Filer><EIN>000000001</EIN>
<BusinessName><BusinessNameLine1Txt>North Example Fund</BusinessNameLine1Txt></BusinessName>
<USAddress><CityNm>Salem</CityNm><StateAbbreviationCd>OR</StateAbbreviationCd></USAddress>
</Filer></ReturnHeader>
<ReturnData><IRS990><ContractorCompensationGrp>
<PersonNm>Casey R Vale Jr</PersonNm>
<USAddress><AddressLine1Txt>Address P</AddressLine1Txt><CityNm>Portland</CityNm>
<StateAbbreviationCd>OR</StateAbbreviationCd></USAddress>
<ServicesDesc>Consulting</ServicesDesc><CompensationAmt>125000</CompensationAmt>
</ContractorCompensationGrp></IRS990></ReturnData></Return>"""

_WEST = b"""<Return xmlns="http://www.irs.gov/efile">
<ReturnHeader><TaxYr>2024</TaxYr><ReturnTypeCd>990</ReturnTypeCd>
<Filer><EIN>000000002</EIN>
<BusinessName><BusinessNameLine1Txt>West Example Fund</BusinessNameLine1Txt></BusinessName>
</Filer></ReturnHeader>
<ReturnData><IRS990><Form990PartVIISectionAGrp>
<PersonNm>Casey R Vale Jr</PersonNm><TitleTxt>Officer</TitleTxt><OfficerInd>X</OfficerInd>
</Form990PartVIISectionAGrp></IRS990></ReturnData></Return>"""

ORIGINALS = {
    "F1": Artifact("north.xml", "90614ec321dce54cdabe40a55e529418cf6e109c5a6ff8726ef1e5a56258394c", _NORTH),
    "F2": Artifact("west.xml", "aeda2eaab1a0b6af6148a0263ff8fbe042266557fdfb27aa0245d3136b597d8d", _WEST),
}


_SCHEMA = """
CREATE TABLE returns (
    filing_id TEXT PRIMARY KEY, source_file TEXT, ein TEXT, return_type TEXT,
    tax_year INTEGER, period_end TEXT, schema_version TEXT, return_ts TEXT,
    amended_return_ind TEXT, org_name TEXT, dba_name TEXT, in_care_of_name TEXT,
    us_address_line1 TEXT, us_address_line2 TEXT, city TEXT, state TEXT, zip TEXT
);
CREATE TABLE canonical_by_ein_year (
    ein TEXT, tax_year INTEGER, filing_id TEXT, return_type TEXT,
    return_ts TEXT, amended_return_ind TEXT, period_end TEXT,
    PRIMARY KEY (ein, tax_year)
) WITHOUT ROWID;
CREATE TABLE irs990_contractor_compensation_grp (
    id INTEGER PRIMARY KEY AUTOINCREMENT, filing_id TEXT, business_name_line1_txt TEXT,
    business_name_line2_txt TEXT, person_nm TEXT, services_desc TEXT,
    compensation_amt NUMERIC, usaddress_address_line1_txt TEXT,
    usaddress_address_line2_txt TEXT, usaddress_city_nm TEXT,
    state_abbreviation_cd TEXT, zipcd TEXT, country_cd TEXT
);
CREATE INDEX contractor_filing ON irs990_contractor_compensation_grp(filing_id);
CREATE VIEW vw_contractors AS
    SELECT id, filing_id, coalesce(nullif(trim(business_name_line1_txt), ''),
                                  nullif(trim(person_nm), '')) AS contractor_name,
           business_name_line1_txt, business_name_line2_txt, person_nm, services_desc,
           compensation_amt, usaddress_address_line1_txt AS address1,
           usaddress_address_line2_txt AS address2, usaddress_city_nm AS city,
           state_abbreviation_cd AS region, zipcd AS postal_code,
           CASE WHEN country_cd IS NOT NULL THEN country_cd
                WHEN state_abbreviation_cd IS NOT NULL OR usaddress_address_line1_txt IS NOT NULL
                THEN 'US' END AS country,
           (state_abbreviation_cd IS NOT NULL OR usaddress_address_line1_txt IS NOT NULL)
                AS is_us_address
    FROM irs990_contractor_compensation_grp;
CREATE TABLE officers (
    id INTEGER PRIMARY KEY AUTOINCREMENT, filing_id TEXT, person_name TEXT, title_txt TEXT,
    avg_hours_week NUMERIC, comp_from_org NUMERIC, comp_from_related NUMERIC,
    other_compensation NUMERIC, is_officer TEXT, is_director TEXT, is_key_employee TEXT,
    is_former TEXT
);
CREATE INDEX officer_filing ON officers(filing_id);
"""


def _populate(db, release):
    db.executescript(_SCHEMA)
    db.executemany("""
        INSERT INTO returns (filing_id, source_file, ein, return_type, tax_year, org_name, city, state)
        VALUES (?, ?, ?, '990', 2024, ?, ?, ?)
    """, [
        ("F1", "north.xml", "000000001", "North Example Fund", "Salem", "OR"),
        ("F2", "west.xml", "000000002", "West Example Fund", None, None),
    ])
    db.execute("""
        INSERT INTO canonical_by_ein_year (ein, tax_year, filing_id, return_type)
        SELECT ein, tax_year, filing_id, return_type FROM returns
    """)
    # The same originals were imported in different orders in the two releases.
    db.execute("""
        INSERT INTO irs990_contractor_compensation_grp
        (id, filing_id, person_nm, services_desc, compensation_amt,
         usaddress_address_line1_txt, usaddress_city_nm, state_abbreviation_cd)
        VALUES (?, 'F1', 'Casey R Vale Jr', 'Consulting', 125000, 'Address P', 'Portland', 'OR')
    """, (41 if release == "A" else 803,))
    db.execute("""
        INSERT INTO officers (id, filing_id, person_name, title_txt, is_officer)
        VALUES (?, 'F2', 'Casey R Vale Jr', 'Officer', 'X')
    """, (13 if release == "A" else 504,))
    return ORIGINALS.copy()


def _authorize(action, arg1, arg2, database, origin):
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ and database == "main" and arg1 in {
        "returns", "canonical_by_ein_year", "officers", "vw_contractors",
        "irs990_contractor_compensation_grp",
    }:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and arg2 in {"trim", "coalesce", "nullif"}:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


@contextmanager
def open_fixture(release):
    """Construct in memory, then hand a locked reader to the adapter."""
    if release not in ("A", "B"):
        raise ValueError("Unknown synthetic release")
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        originals = _populate(db, release)
        db.commit()
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.set_authorizer(_authorize)
        yield db, originals
