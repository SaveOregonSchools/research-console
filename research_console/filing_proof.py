"""Isolated reconciliation of a protected Form 990 citation with frozen evidence.

No artifact discovery, SQL, service or UI. The caller must supply an independent
trusted key and resolver for the complete imported table subset. Never build
that evidence from the candidate XML, a result page, a browser or a case.
None means "Original XML position unverified." The citation is never rewritten.
"""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, fields
from datetime import date, datetime
from decimal import Decimal
from hashlib import sha256
import math
import re
from uuid import UUID
from xml.etree.ElementTree import TreeBuilder
from xml.parsers import expat

from . import finance_irs
from .records import Record


MAX_BYTES = 2 * 1024 * 1024
MAX_ELEMENTS = 16_000
MAX_DEPTH = 48
MAX_GROUPS = 512
MAX_FIELD = 4096
_NS = "http://www.irs.gov/efile"
_HASH = re.compile("[0-9a-f]{64}")
_GROUPS = {
    "contractor": ("ContractorCompensationGrp", "IndependentContractorGrp", "IndCntrctRcpntGrp"),
    "officer": ("Form990PartVIISectionAGrp",),
}


@dataclass(frozen=True, slots=True)
class FilingKey:
    installation: str
    release: str
    dataset_sha256: str
    filing_id: str
    source_file: str  # Exact public basename, never a path.
    role: str


@dataclass(frozen=True, slots=True)
class Header:
    ein: str
    tax_year: int
    period_end: str
    org_name: str
    return_ts: str | None = None
    amended_return_ind: str | None = None
    city: str | None = None
    state: str | None = None
    schema_version: str | None = None
    return_type: str = "990"


@dataclass(frozen=True, slots=True)
class Contractor:
    person_nm: str | None = None
    business_name_line1_txt: str | None = None
    business_name_line2_txt: str | None = None
    services_desc: str | None = None
    compensation_amt: int | float | None = None
    address_line1_txt: str | None = None
    address_line2_txt: str | None = None
    city_nm: str | None = None
    country_cd: str | None = None
    foreign_postal_cd: str | None = None
    province_or_state_nm: str | None = None
    usaddress_address_line1_txt: str | None = None
    usaddress_address_line2_txt: str | None = None
    usaddress_city_nm: str | None = None
    state_abbreviation_cd: str | None = None
    zipcd: str | None = None


@dataclass(frozen=True, slots=True)
class Officer:
    person_name: str
    title_txt: str | None = None
    is_officer: str | None = None
    is_director: str | None = None
    is_key_employee: str | None = None
    is_former: str | None = None
    avg_hours_week: int | float | None = None
    comp_from_org: int | float | None = None
    comp_from_related: int | float | None = None
    other_compensation: int | float | None = None


@dataclass(frozen=True, slots=True)
class FrozenFiling:
    key: FilingKey
    xml_sha256: str
    header: Header
    canonical: bool
    rows: tuple[tuple[int, Contractor | Officer], ...]
    complete: bool = False


@dataclass(frozen=True, slots=True)
class Position:
    record_key: str
    xml_sha256: str
    group: str
    ordinal: int

    @property
    def path(self):
        return f"/Return/ReturnData/IRS990/{self.group}[{self.ordinal}]"


def _require(ok):
    if not ok:
        raise ValueError("Unverified position")


def _tree(xml):
    # A narrow UTF-8 subset. Disallow DTDs, entity declarations, foreign
    # encodings, CDATA, comments and processing instructions before expansion.
    _require(b"\0" not in xml and b"<!" not in xml)
    xml.decode("utf-8", "strict")  # Expat accepts an optional initial UTF-8 BOM.
    builder = TreeBuilder()
    parser = expat.ParserCreate(encoding="UTF-8", namespace_separator="}")
    namespace = None
    depth = total = 0

    def start(name, attrs):
        nonlocal depth, total, namespace
        depth += 1
        total += 1
        uri, _, local = name.rpartition("}")
        if namespace is None:
            namespace = uri
        _require(depth <= MAX_DEPTH and total <= MAX_ELEMENTS and len(local) <= 128)
        _require(uri == namespace and uri in ("", _NS) and len(attrs) <= 32)
        _require(all(len(k) <= 256 and len(v) <= MAX_FIELD for k, v in attrs.items()))
        builder.start(local, attrs)

    def end(name):
        nonlocal depth
        builder.end(name.rpartition("}")[2])
        depth -= 1

    def declaration(version, encoding, standalone):
        _require(version == "1.0" and (encoding or "utf-8").lower() == "utf-8")

    def namespace_declaration(prefix, uri):
        _require(len(prefix or "") <= 64 and uri in (_NS, "http://www.w3.org/2001/XMLSchema-instance"))

    parser.XmlDeclHandler = declaration
    parser.StartNamespaceDeclHandler = namespace_declaration
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = builder.data
    parser.ProcessingInstructionHandler = lambda *_: _require(False)
    parser.StartDoctypeDeclHandler = lambda *_: _require(False)
    parser.ExternalEntityRefHandler = lambda *_: 0
    parser.Parse(xml, True)
    root = builder.close()
    for node in root.iter():
        _require(len(node.text or "") <= MAX_FIELD and not (node.tail or "").strip())
        _require(not len(node) or not (node.text or "").strip())
    return root


def _single(root, *paths):
    nodes = [element for path in paths for element in root.findall(path)]
    _require(len(nodes) <= 1)
    if not nodes:
        return None
    _require(not len(nodes[0]) and not nodes[0].attrib)
    return (nodes[0].text or "").strip() or None


def _flag(text):
    if text is None:
        return None
    if text.upper() in ("X", "1", "TRUE", "T", "YES", "Y"):
        return "X"
    _require(text.upper() in ("0", "FALSE", "F", "NO", "N"))
    return "0"


def _header(root):
    _require(root.tag == "Return")
    header, = root.findall("ReturnHeader")
    data, = root.findall("ReturnData")
    form, = data.findall("IRS990")
    filer, = header.findall("Filer")
    for tag, node in (("Return", root), ("ReturnHeader", header), ("ReturnData", data), ("IRS990", form)):
        _require([n for n in root.iter() if n.tag.lower() == tag.lower()] == [node])
    _require(not any(n.tag.lower() in ("irs990ez", "irs990pf", "irs990t") for n in root.iter()))
    _require(len(filer.findall("BusinessName") + filer.findall("Name")) == 1)
    _require(len(filer.findall("USAddress")) <= 1)
    _require(_single(header, "ReturnTypeCd") == "990")
    year, ein = _single(header, "TaxYr", "TaxYear"), _single(filer, "EIN")
    _require(re.fullmatch("[1-9][0-9]{3}", year) and re.fullmatch("[0-9]{9}", ein) and ein != "000000000")
    name = _single(filer, "BusinessName/BusinessNameLine1Txt", "Name/BusinessNameLine1Txt")
    end = _single(header, "TaxPeriodEndDt")
    _require(name and date.fromisoformat(end).isoformat() == end)
    stamp = _single(header, "ReturnTs", "ReturnTimestamp", "ReceivedDt")
    if stamp is not None:
        _require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                              r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?)?", stamp))
        datetime.fromisoformat(stamp)
    amended = _single(root, "ReturnHeader/AmendedReturnInd", "ReturnData/IRS990/AmendedReturnInd")
    versions = [value for key, value in root.attrib.items() if key.lower().endswith("version")]
    _require(len(versions) <= 1)
    return form, Header(ein, int(year), end, name, stamp, _flag(amended), _single(filer, "USAddress/CityNm"),
                        _single(filer, "USAddress/StateAbbreviationCd"), next(iter(versions), None))


def _number(text, *, fallback=False):
    if text is None:
        return None
    _require(re.fullmatch(r"-?(?:[0-9]{1,12}|[0-9]{1,3}(?:,[0-9]{3}){1,3})(?:\.[0-9]{1,2})?", text))
    decimal = Decimal(text.replace(",", ""))
    # The pinned importer uses float(primary) or float(alternate) for two
    # fields. A primary zero can disappear. Never explain that loss as blank.
    _require(not fallback or decimal != 0)
    value = float(decimal)
    _require(Decimal(str(value)) == decimal)
    return int(value) if value.is_integer() else value


def _party(group, role):
    # The importer walks all descendants case-insensitively. Reject repeats
    # and competing aliases rather than choosing a convenient first value.
    values = {}
    used = set()
    _require(not (group.text or "").strip())
    parents = {child: parent for parent in group.iter() for child in parent}
    for node in group.iter():
        if node is group:
            continue
        name = node.tag.lower()
        _require(name not in values and not node.attrib)
        if len(node):
            _require(role == "contractor" and name in ("businessname", "contractorname", "usaddress",
                                                       "foreignaddress"))
            _require(parents[node] is group)
            used.add(name)
        elif parents[node] is not group:
            owner = parents[node].tag.lower()
            if owner in ("businessname", "contractorname"):
                _require(name in ("businessnameline1txt", "businessnameline2txt", "personnm"))
            else:
                _require(name in ("addressline1txt", "addressline2txt", "citynm", "zipcd", "countrycd",
                                  "foreignpostalcd", "provinceorstatenm", "stateabbreviationcd"))
        values[name] = node

    def read(*aliases):
        matches = [values[name.lower()] for name in aliases if name.lower() in values]
        _require(len(matches) <= 1)
        if not matches:
            return None
        node = matches[0]
        used.add(node.tag.lower())
        _require(not len(node))
        return (node.text or "").strip() or None

    person = read("PersonNm")
    if role == "officer":
        if not person:
            return None  # The importer skips unnamed Section A groups.
        hours = read("AverageHoursPerWeekRt", "AverageHoursPerWeekRltdOrgRt")
        row = Officer(person, read("TitleTxt"), _flag(read("OfficerInd")),
                      _flag(read("IndividualTrusteeOrDirectorInd", "InstitutionalTrusteeInd")),
                      _flag(read("KeyEmployeeInd")), _flag(read("FormerOfcrDirectorTrusteeInd")),
                      _number(hours, fallback="averagehoursperweekrt" in values),
                      _number(read("ReportableCompFromOrgAmt")), _number(read("ReportableCompFromRltdOrgAmt")),
                      _number(read("OtherCompensationAmt")))
        _require(values.keys() - used <= {"highestcompensatedemployeeind"})
        return row
    _require(not ("usaddress" in values and "foreignaddress" in values))
    line1, line2, city = read("AddressLine1Txt"), read("AddressLine2Txt"), read("CityNm")
    # This importer duplicates the first address components into both column
    # sets. Do not substitute the dashboard's joined location or infer country.
    row = Contractor(person, read("BusinessNameLine1Txt"), read("BusinessNameLine2Txt"),
                     read("ServicesDesc", "ServiceTypeTxt", "DescriptionTxt", "ServicesDescriptionTxt"),
                     _number(read("CompensationAmt", "Amount"), fallback="compensationamt" in values),
                     line1, line2, city, read("CountryCd"), read("ForeignPostalCd"),
                     read("ProvinceOrStateNm"), line1, line2, city, read("StateAbbreviationCd"), read("ZIPCd"))
    _require(values.keys() == used)
    return row if row != Contractor() else None


def _positions(root, form, role):
    tags = _GROUPS[role]
    watched = {name.lower() for names in _GROUPS.values() for name in names}
    watched.add("compensationofhghstpdcntrctgrp")  # PF, outside this subset.
    direct = set(form)
    found = {}
    physical = Counter()
    for group in root.iter():
        if group.tag.lower() not in watched:
            continue
        _require(group in direct and any(group.tag in names for names in _GROUPS.values()))
        if group.tag not in tags:
            continue
        physical[group.tag] += 1
        _require(physical.total() <= MAX_GROUPS)
        row = _party(group, role)
        if row is not None:
            _require(row not in found)
            found[row] = (group.tag, physical[group.tag])
    return found


def _columns(value):
    result = {}
    for field in fields(value):
        raw = getattr(value, field.name)
        _require(raw is None or type(raw) is str and len(raw) <= MAX_FIELD
                 or type(raw) is int or type(raw) is float and math.isfinite(raw) and not raw.is_integer())
        result[field.name] = raw
    return result


def _check(record, xml, key, lookup):
    _require(type(record) is Record and type(xml) is bytes and 0 < len(xml) <= MAX_BYTES)
    _require(type(key) is FilingKey and callable(lookup))
    _require(all(type(getattr(key, f.name)) is str and len(getattr(key, f.name)) <= 160 for f in fields(key)))
    _require(str(UUID(key.installation)) == key.installation and UUID(key.installation).int)
    _require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,159}", key.release)
             and not key.release.endswith(" ") and "  " not in key.release and _HASH.fullmatch(key.dataset_sha256))
    _require(re.fullmatch("[0-9]{18}(?:_public)?", key.filing_id) and key.filing_id[:18] != "0" * 18)
    _require(key.source_file in (key.filing_id + ".xml", key.filing_id + ".XML"))
    _require(record.source == "irs" and key.role in _GROUPS and record.role == key.role
             and record.release == key.release and type(record.active) is bool
             and (record.amount_cents is None or type(record.amount_cents) is int))
    frozen = lookup(key)
    _require(type(frozen) is FrozenFiling and frozen.key == key and frozen.complete is True)
    _require(type(frozen.canonical) is bool and type(frozen.header) is Header)
    _require(type(frozen.rows) is tuple and 0 < len(frozen.rows) <= MAX_GROUPS)
    _require(type(frozen.xml_sha256) is str and _HASH.fullmatch(frozen.xml_sha256)
             and sha256(xml).hexdigest() == frozen.xml_sha256)
    root = _tree(xml)
    form, header = _header(root)
    _require(_columns(header) == _columns(frozen.header) and type(frozen.header.tax_year) is int)
    positions = _positions(root, form, key.role)
    _require(len(positions) == len(frozen.rows))
    table = "officers" if key.role == "officer" else "irs990_contractor_compensation_grp"
    shape = Officer if key.role == "officer" else Contractor
    seen, identities = set(), set()
    result = None
    for item in frozen.rows:
        _require(type(item) is tuple and len(item) == 2)
        number, row = item
        _require(type(number) is int and 0 < number < 2**63 and number not in seen and type(row) is shape)
        seen.add(number)
        data = _columns(row)
        _require(row in positions)
        tag, ordinal = positions.pop(row)
        # Distinct unshown compensation or address columns cannot disambiguate
        # repeated party/amount observations for the person reading the report.
        identity = ((row.person_nm, row.business_name_line1_txt, row.business_name_line2_txt, row.compensation_amt)
                    if shape is Contractor else (row.person_name, row.title_txt, row.is_officer))
        _require(identity not in identities)
        identities.add(identity)
        data.update(_columns(header), id=number, filing_id=key.filing_id, source_file=key.source_file,
                    canonical_id=key.filing_id if frozen.canonical else None)
        expected = finance_irs._record(data, table, key.release)
        if expected.key == record.key:
            _require(expected == record and expected.kind != "unknown" and result is None)
            _require(shape is Contractor or row.is_officer == "X")
            result = Position(record.key, frozen.xml_sha256, tag, ordinal)
    _require(not positions)
    return result


def reconcile(record: Record, xml: bytes, *, key: FilingKey | None = None,
              lookup: Callable[[FilingKey], FrozenFiling | None] | None = None) -> Position | None:
    """Return one exact, physical same-tag ordinal or no evidence.

    Both key and lookup belong to the trusted caller. The candidate artifact
    cannot supply its own digest. No input or lookup errors are echoed.
    """
    try:
        return _check(record, xml, key, lookup)
    except Exception:
        return None
