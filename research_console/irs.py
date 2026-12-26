"""Read the reviewed Part VII subset of the synthetic Form 990 source.

An import ID identifies a row in one build only. Recover an original position
by a one-to-one comparison with the independently pinned filing excerpt.
"""

from collections import Counter
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from hashlib import sha256
import sqlite3
from xml.etree import ElementTree as ET

from . import irs_fixture


_CONTRACTORS = ("ContractorCompensationGrp", "IndependentContractorGrp", "IndCntrctRcpntGrp")
_OFFICERS = ("Form990PartVIISectionAGrp",)
_NAMESPACE = "{http://www.irs.gov/efile}"


@dataclass(frozen=True)
class Filer:
    ein: str
    name: str
    city: str
    state: str


@dataclass(frozen=True)
class Filing:
    filing_id: str
    source_file: str
    filer: Filer
    tax_year: int
    period_end: str
    return_ts: str
    amended: str
    canonical: bool
    compensation_period: str | None


@dataclass(frozen=True)
class Contractor:
    person: str
    business_line1: str
    business_line2: str
    services: str
    cents: int | None
    address1: str
    address2: str
    city: str
    region: str
    postal_code: str
    country: str

    @property
    def business(self):
        first, second = self.business_line1.strip(), self.business_line2.strip()
        if not first:
            return second
        if not second or first.casefold() == second.casefold():
            return first
        return first + ("" if first.endswith("-") else " ") + second


@dataclass(frozen=True)
class Officer:
    person: str
    title: str
    is_officer: bool
    is_director: bool
    is_key_employee: bool
    is_former: bool


@dataclass(frozen=True)
class Locator:
    digest: str
    group: str
    ordinal: int

    @property
    def path(self):
        return f"/Return/ReturnData/IRS990/{self.group}[{self.ordinal}]"


# These two existing citation aliases are reserved for their original positions.
_ALIASES = {
    ("F1", Locator(irs_fixture.ORIGINALS["F1"].digest, _CONTRACTORS[0], 1)): "F1",
    ("F2", Locator(irs_fixture.ORIGINALS["F2"].digest, _OFFICERS[0], 1)): "F2",
}


@dataclass(frozen=True)
class Occurrence:
    release: str
    filing: Filing
    locator: Locator
    import_id: int
    party: Contractor | Officer

    @property
    def key(self):
        reference = (self.filing.filing_id, self.locator)
        if reference in _ALIASES:
            return _ALIASES[reference]
        identity = f"{self.filing.filing_id}\0{self.locator.digest}\0{self.locator.path}"
        return sha256(identity.encode()).hexdigest()


@dataclass(frozen=True)
class Snapshot:
    rows: tuple[Occurrence, ...]
    incomplete: bool


def _cents(amount):
    if amount is None or amount == "":
        return None
    value = Decimal(str(amount))
    if not value.is_finite() or value != value.quantize(Decimal("0.01")):
        raise ValueError("Unrepresentable amount")
    return int(value * 100)


def _yes(value):
    return (value or "").strip().upper() in {"X", "1", "TRUE", "T", "YES", "Y"}


def _contractors(db, filing_id):
    for row in db.execute("""
        SELECT id, person_nm, business_name_line1_txt, business_name_line2_txt,
               services_desc, compensation_amt, address1, address2, city, region,
               postal_code, country
        FROM vw_contractors WHERE filing_id = ?
    """, (filing_id,)):
        yield row["id"], Contractor(
            row["person_nm"] or "", row["business_name_line1_txt"] or "",
            row["business_name_line2_txt"] or "", row["services_desc"] or "",
            _cents(row["compensation_amt"]), *(value or "" for value in row[6:]),
        )


def _officers(db, filing_id):
    for row in db.execute("""
        SELECT id, person_name, title_txt, is_officer, is_director, is_key_employee, is_former
        FROM officers WHERE filing_id = ?
    """, (filing_id,)):
        if _yes(row["is_officer"]):
            yield row["id"], Officer(row["person_name"] or "", row["title_txt"] or "",
                                     *map(_yes, row[3:]))


def _check_fields(element):
    # Fields within one header or one selected group are singletons in these
    # excerpts. Reject competing values before using ElementTree.findtext.
    for node in element.iter():
        if len(node) != len({child.tag for child in node}):
            raise ValueError("Repeated XML field")


def _document(artifact, filing):
    if (artifact.source_file != filing.source_file
            or sha256(artifact.xml).hexdigest() != artifact.digest):
        raise ValueError("Unverified artifact")
    # Only in-memory fixture bytes. The excerpts use a single e-file namespace.
    root = ET.fromstring(artifact.xml)
    for element in root.iter():
        element.tag = element.tag.removeprefix(_NAMESPACE)
    header = root.findall("ReturnHeader")
    forms = root.findall("ReturnData/IRS990")
    if (root.tag != "Return" or len(header) != 1 or len(forms) != 1
            or len(root.findall("ReturnData")) != 1):
        raise ValueError("Ambiguous Form 990")
    hdr = header[0]
    _check_fields(hdr)
    if (hdr.findtext("ReturnTypeCd") != "990" or hdr.findtext("TaxYr") != str(filing.tax_year)
            or hdr.findtext("TaxPeriodEndDt", "") != filing.period_end
            or hdr.findtext("Filer/EIN") != filing.filer.ein
            or hdr.findtext("Filer/BusinessName/BusinessNameLine1Txt") != filing.filer.name
            or hdr.findtext("Filer/USAddress/CityNm", "") != filing.filer.city
            or hdr.findtext("Filer/USAddress/StateAbbreviationCd", "") != filing.filer.state):
        raise ValueError("Filing mismatch")
    return forms[0]


def _originals(form, digest, groups):
    for tag in groups:
        # Count physical groups before ignoring unpopulated or out-of-role rows.
        for ordinal, group in enumerate(form.findall(tag), 1):
            _check_fields(group)
            locator = Locator(digest, tag, ordinal)
            person = group.findtext("PersonNm", "")
            if tag in _OFFICERS:
                if person and _yes(group.findtext("OfficerInd")):
                    yield locator, Officer(
                        person, group.findtext("TitleTxt", ""), True,
                        _yes(group.findtext("IndividualTrusteeOrDirectorInd"))
                        or _yes(group.findtext("InstitutionalTrusteeInd")),
                        _yes(group.findtext("KeyEmployeeInd")),
                        _yes(group.findtext("FormerOfcrDirectorTrusteeInd")),
                    )
                continue
            if not any(text.strip() for text in group.itertext()):
                continue
            address = group.findtext("USAddress/AddressLine1Txt", "")
            region = group.findtext("USAddress/StateAbbreviationCd", "")
            yield locator, Contractor(
                person, group.findtext("BusinessName/BusinessNameLine1Txt", ""),
                group.findtext("BusinessName/BusinessNameLine2Txt", ""),
                group.findtext("ServicesDesc", ""), _cents(group.findtext("CompensationAmt")),
                address, group.findtext("USAddress/AddressLine2Txt", ""),
                group.findtext("USAddress/CityNm", ""), region, group.findtext("USAddress/ZIPCd", ""),
                group.findtext("USAddress/CountryCd", "") or ("US" if address or region else ""),
            )


def _reconcile(release, filing, imported, originals):
    # Count on both sides before constructing a lookup. Two indistinguishable
    # groups cannot be paired by import order, even if their counts agree.
    native = list(imported)
    xml = list(originals)
    counts = Counter(party for _, party in native)
    positions = Counter(party for _, party in xml)
    unique = {party: locator for locator, party in xml if positions[party] == 1}
    rows = []
    for import_id, party in native:
        if (counts[party] == 1 and party in unique
                and (party.person.strip() or isinstance(party, Contractor) and party.business)):
            rows.append(Occurrence(release, filing, unique[party], import_id, party))
    return rows, len(rows) != len(native) or len(rows) != len(xml)


_FILINGS = """
    SELECT r.filing_id, r.source_file, r.ein, r.org_name, r.city, r.state, r.tax_year,
           r.period_end, r.return_ts, r.amended_return_ind, c.filing_id AS canonical_id
    FROM returns r
    LEFT JOIN canonical_by_ein_year c ON c.ein = r.ein AND c.tax_year = r.tax_year
    WHERE r.return_type = '990' AND r.tax_year = ?
    ORDER BY r.filing_id
"""

# A lookup by filing alone would silently skip imports with a missing parent.
_ROLES = {
    "contractor": (_CONTRACTORS, _contractors, """
        SELECT 1 FROM vw_contractors s LEFT JOIN returns r ON r.filing_id = s.filing_id
        WHERE r.filing_id IS NULL LIMIT 1
    """),
    "officer": (_OFFICERS, _officers, """
        SELECT 1 FROM officers s LEFT JOIN returns r ON r.filing_id = s.filing_id
        WHERE r.filing_id IS NULL LIMIT 1
    """),
}


def read(release, *, year=2024, role="", canonical_only=False):
    """Return eligible occurrences, flagging any gaps even on an empty result.

    The contractor report selects canonical filings. A reverse lookup can
    inspect all filings, with canonical status preserved for every occurrence.
    """
    if role and role not in _ROLES:
        raise ValueError("Unsupported role")
    rows = []
    incomplete = False
    with irs_fixture.open_fixture(release) as (db, artifacts):
        selected_roles = []
        for label, (groups, select, orphan_check) in _ROLES.items():
            if role and role != label:
                continue
            try:
                if db.execute(orphan_check).fetchone():
                    incomplete = True
                selected_roles.append((groups, select))
            except sqlite3.Error:
                incomplete = True
        filings = list(db.execute(_FILINGS, (year,)))
        keys = {(r["ein"], r["filing_id"]) for r in filings}
        digests = Counter(artifact.digest for artifact in artifacts.values())
        if not filings or {r["filing_id"] for r in filings} != set(artifacts):
            incomplete = True
        for row in filings:
            key = row["filing_id"]
            if (row["ein"], row["canonical_id"]) not in keys:
                incomplete = True
                continue
            canonical = key == row["canonical_id"]
            if canonical_only and not canonical:
                continue
            artifact = artifacts.get(key)
            if artifact is None or digests[artifact.digest] != 1:
                incomplete = True
                continue
            filer = Filer(row["ein"], row["org_name"], row["city"] or "", row["state"] or "")
            filing = Filing(key, row["source_file"], filer, year, row["period_end"] or "",
                            row["return_ts"] or "", row["amended_return_ind"] or "",
                            canonical, artifact.compensation_period)
            try:
                form = _document(artifact, filing)
            except (ET.ParseError, ValueError):
                incomplete = True
                continue
            for groups, select in selected_roles:
                try:
                    selected, gap = _reconcile(release, filing, select(db, key),
                                               _originals(form, artifact.digest, groups))
                    rows.extend(selected)
                    incomplete |= gap
                except (sqlite3.Error, InvalidOperation, ValueError):
                    incomplete = True
    return Snapshot(tuple(rows), incomplete)
