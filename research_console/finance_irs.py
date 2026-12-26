"""Read an authorized, release-pinned IRS990 connection. No file access here.

An EIN selects canonical Form 990 filings for that filer. A reverse lookup
keeps earlier filings and reports the canonical indicator on every hit.
The binary contractor indexes support literal prefixes in selected spellings,
not arbitrary case-insensitive substrings. Officers use the native UPPER index.
An import row identifies a database occurrence in this release only. The
importer can skip XML groups, so an import row never denotes an XML ordinal.
"""

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from hashlib import sha256
import json
from pathlib import PureWindowsPath
import re
import sqlite3

from .records import Record


_CONTRACTOR = "irs990_contractor_compensation_grp"
_FILING = """
    r.filing_id, r.source_file, r.ein, r.org_name, r.city, r.state, r.tax_year,
    r.period_end, r.return_ts, r.amended_return_ind, c.filing_id AS canonical_id
"""
_COLUMNS = {
    _CONTRACTOR: """
        p.id, p.person_nm, p.business_name_line1_txt, p.business_name_line2_txt,
        p.services_desc, p.compensation_amt, p.usaddress_address_line1_txt,
        p.usaddress_address_line2_txt, p.usaddress_city_nm, p.state_abbreviation_cd,
        p.zipcd, p.address_line1_txt, p.address_line2_txt, p.city_nm,
        p.province_or_state_nm, p.foreign_postal_cd, p.country_cd
    """,
    "officers": """
        p.id, p.person_name, p.title_txt, p.is_officer, p.is_director,
        p.is_key_employee, p.is_former
    """,
}
_OFFICER = "AND upper(trim(p.is_officer)) IN ('X','1','TRUE','T','YES','Y')"
_REVERSE = """
    CROSS JOIN returns r ON r.filing_id=p.filing_id
    LEFT JOIN canonical_by_ein_year c ON c.ein=r.ein AND c.tax_year=r.tax_year
    WHERE r.return_type='990'
"""
_PROBES = (
    (_CONTRACTOR, "idx_contractor_person", "p.person_nm"),
    (_CONTRACTOR, "idx_contractor_orgname", "p.business_name_line1_txt"),
    ("officers", "idx_officers_person_upper", "upper(p.person_name)"),
)


@dataclass(frozen=True)
class FilingCitation:
    """Presentation only. Retain the original snapshot, locator and digest."""

    locator: str
    details: tuple[tuple[str, str], ...]


_SECTIONS = {
    "contractor": ("B", "Independent contractor", _CONTRACTOR),
    "officer": ("A", "Officer", "officers"),
}
_STEM = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
_OBJECT = re.compile(r"([0-9]{18})(?:_public|_private)?", re.IGNORECASE | re.ASCII)
_GROUPS = {
    "contractor": ("ContractorCompensationGrp", "IndependentContractorGrp", "IndCntrctRcpntGrp"),
    "officer": ("Form990PartVIISectionAGrp",),
}
_XML = re.compile(r"/Return/ReturnData/IRS990/([a-zA-Z0-9]+)\[([1-9][0-9]{0,8})\]")


def _object_details(filing, filename):
    # The native loader uses a filename stem for filing_id. Suffix aliases
    # identify one IRS object, but their XML files can have different content.
    stem, _, extension = filename.rpartition(".")
    left, right = _OBJECT.fullmatch(filing), _OBJECT.fullmatch(stem)
    if not (left and right and extension.lower() == "xml"):
        return (("IRS object ID", "Unverified. A matching filing ID and XML filename are required."),)
    if left[1] != right[1]:
        return (("IRS object ID", "Unverified. Filing ID and XML filename disagree."),)
    return (("IRS object ID", left[1]),
            ("Object ID basis", "Derived from the filing ID and matching XML filename. "
                                "This does not verify the file contents."))


def filing_citation(record: Record | dict) -> FilingCitation | None:
    """Explain a live or saved Form 990 citation without rebuilding its contents.

    These fields supplement the existing citation. No XML, database or network
    access occurs here. Never infer an original ordinal from row order or IDs.
    """
    if type(record) is Record:
        source, role, pairs, locator = record.source, record.role, record.details, record.locator
    elif type(record) is dict:
        source, role = record.get("source"), record.get("role")
        pairs, locator = record.get("details"), record.get("locator")
    else:
        return None
    if (source != "irs" or type(role) is not str or role not in _SECTIONS
            or type(pairs) not in (tuple, list) or not all(
                type(pair) in (tuple, list) and len(pair) == 2 and all(type(s) is str for s in pair)
                for pair in pairs)):
        return None
    fields = dict(pairs)
    filing = fields.get("Filing ID", "")
    if len(fields) != len(pairs) or not _STEM.fullmatch(filing) or filing == "Unreported":
        return None
    section, title, table = _SECTIONS[role]
    label = f"Form 990, Part VII, Section {section} · {title} · Filing {filing}"
    details = _object_details(filing, fields.get("Source file", ""))
    row = fields.get("Import row in this release", "")
    if (re.fullmatch("[1-9][0-9]{0,18}", row)
            and locator == f"Form 990 / {filing} / Part VII {section} / {table} / id={row}"):
        # The present IRS database stores only an auto-incremented row ID.
        position = f"Import row {row} in this release"
        if not fields.get("Source position"):
            details += (("Source position", "Original XML position unverified."),)
    else:
        # Older artifact-based snapshots may already carry a physical XML
        # group. Quote it only when the recorded role, path and ordinal agree.
        group = _XML.fullmatch(fields.get("XML group", ""))
        if (not group or group[1] not in _GROUPS[role] or row or "Source position" in fields
                or not re.fullmatch("[0-9a-f]{64}", fields.get("Artifact SHA-256", ""))
                or locator != f"{filing} / Part VII, Section {section} / {role} row {group[2]}"):
            return None
        position = f"Recorded XML group {group[2]}"
    return FilingCitation(f"{label} · {position}", details)


def _spellings(name):
    return tuple(dict.fromkeys((name, name.upper(), name.title(), name.lower())))


def _bounds(prefix):
    # SQLite BINARY order. A literal underscore, %, apostrophe or * stays literal.
    return prefix, prefix + "\U0010ffff"


def _person_prefixes(term):
    # Keep the original query first. Only vary punctuation on standalone
    # initials and Jr/Sr in multiword names. Never discard a name component.
    forms = [term]
    if term.count(",") == 1:
        last, first = (v.strip() for v in term.split(","))
        if first and last:
            forms.append(first + " " + last)
    for name in tuple(forms):
        if " " in name:
            token = r"(?<!\S)([a-zA-Z]|[JjSs][Rr])\.?(?=\s|$)"
            forms.extend(re.sub(token, replacement, name) for replacement in (r"\1", r"\1."))
    return tuple(dict.fromkeys(forms))


def valid_filed_name(term) -> bool:
    """Bound a literal name to three primary seeks and at most twelve line breaks."""
    return (type(term) is str and 2 <= len(term) <= 160 and term.isprintable()
            and term == term.strip() and term.count(" ") + term.count("-") <= 12
            and re.fullmatch(r"[0-9]{2}-?[0-9]{7}", term) is None)


def _filed_filters(index, term):
    """Match the name _record displays, before applying each indexed LIMIT.

    The primary column must be stored unpadded. A business on line 2 alone
    has no name index. Repeated lines differing in non-ASCII case can be
    missed because SQLite's upper() only folds ASCII. Never broaden to a
    prefix, alternate spelling or unindexed search to make up for these gaps.
    """
    if index == "idx_officers_person_upper":
        # Apply the same SQLite function on both sides, including for names
        # where Python's upper() would yield a different index key.
        yield "upper(p.person_name)=upper(?) AND p.person_name COLLATE BINARY=?", (term, term)
    elif index == "idx_contractor_person":
        # A reported business takes precedence over a simultaneous person.
        yield """
            p.person_nm COLLATE BINARY=?
            AND (p.business_name_line1_txt IS NULL OR trim(p.business_name_line1_txt)='')
            AND (p.business_name_line2_txt IS NULL OR trim(p.business_name_line2_txt)='')
        """, (term,)
    elif index == "idx_contractor_orgname":
        yield """
            p.business_name_line1_txt COLLATE BINARY=?
            AND (p.business_name_line2_txt IS NULL OR trim(p.business_name_line2_txt)=''
                 OR upper(trim(p.business_name_line2_txt))=upper(p.business_name_line1_txt))
        """, (term,)
        for split in re.finditer(r" |-(?=\S)", term):
            # The display joins two distinct lines with one space, unless
            # line 1 already ends in a hyphen, in which case it adds nothing.
            first = term[:split.end()] if split[0] == "-" else term[:split.start()]
            second = term[split.end():]
            if (first != first.strip() or second != second.strip()
                    or first.casefold() == second.casefold()
                    or split[0] == " " and first.endswith("-")):
                continue
            yield """
                p.business_name_line1_txt COLLATE BINARY=?
                AND trim(p.business_name_line2_txt) COLLATE BINARY=?
            """, (first, second)
    else:
        raise ValueError("Unsupported IRS name index")


def _queries(term, *, year=None, filed_name=False):
    """Bind the filing tax year before LIMIT on each independent name probe."""
    if year is not None and (type(year) is not int or not 1900 <= year <= 2099):
        raise ValueError("Invalid IRS tax year")
    if type(filed_name) is not bool or filed_name and not valid_filed_name(term):
        raise ValueError("Invalid filed name")
    years = () if year is None else (year,)
    if re.fullmatch(r"[0-9]{2}-?[0-9]{7}", term):
        for table, index in ((_CONTRACTOR, "idx_contractor_filing_id"),
                             ("officers", "idx_officers_filing")):
            yield table, f"""
                SELECT {_FILING}, {_COLUMNS[table]}
                FROM canonical_by_ein_year c
                CROSS JOIN returns r ON r.filing_id=c.filing_id
                    AND r.ein=c.ein AND r.tax_year=c.tax_year
                CROSS JOIN {table} p INDEXED BY {index} ON p.filing_id=c.filing_id
                WHERE c.ein=? AND r.return_type='990'
                    {"AND c.tax_year=?" if years else ""}
                    {_OFFICER if table == 'officers' else ''}
                ORDER BY c.tax_year DESC, p.id LIMIT ?
            """, (term.replace("-", ""), *years)
        return

    people = () if filed_name else _person_prefixes(term)
    # Name searches retain earlier or unclassified filings, even when
    # the optional canonical row on the left join is missing.
    period = "AND r.tax_year=?" if years else ""

    for table, index, column in _PROBES:
        if filed_name:
            for predicate, params in _filed_filters(index, term):
                yield table, f"""
                    SELECT {_FILING}, {_COLUMNS[table]}
                    FROM {table} p INDEXED BY {index} {_REVERSE}
                      AND {predicate}
                      {period}
                      {_OFFICER if table == 'officers' else ''}
                    ORDER BY p.id LIMIT ?
                """, (*params, *years)
            continue
        sql = f"""
            SELECT {_FILING}, {_COLUMNS[table]}
            FROM {table} p INDEXED BY {index} {_REVERSE}
              AND {column}>=? AND {column}<?
              {period}
              {_OFFICER if table == 'officers' else ''}
            ORDER BY {column}, p.id LIMIT ?
        """
        for name in ([term] if index == "idx_contractor_orgname" else people):
            if table == "officers":
                yield table, sql, (*_bounds(name.upper()), *years)
            else:
                for spelling in _spellings(name):
                    yield table, sql, (*_bounds(spelling), *years)

        if index == "idx_contractor_orgname":
            # Probe complete first lines as equalities. Joining the two lines
            # before searching would require scanning the entire contractor table.
            for split in re.finditer(r" |-(?=\S)", term):
                line1, line2 = term[:split.end()].rstrip(), term[split.end():]
                if not line2:
                    continue
                forms = _spellings(line1)
                slots = ",".join("?" for _ in forms)
                yield table, f"""
                    SELECT {_FILING}, {_COLUMNS[table]}
                    FROM {_CONTRACTOR} p INDEXED BY idx_contractor_orgname {_REVERSE}
                      AND p.business_name_line1_txt IN ({slots})
                      AND upper(trim(p.business_name_line2_txt))>=?
                      AND upper(trim(p.business_name_line2_txt))<?
                      AND upper(trim(p.business_name_line2_txt))<>upper(p.business_name_line1_txt)
                      {period}
                    ORDER BY p.business_name_line1_txt, p.id LIMIT ?
                """, (*forms, *_bounds(line2.upper()), *years)


def _cents(value):
    if value in (None, ""):
        return None
    try:
        amount = Decimal(str(value))
        if amount.is_finite() and amount == amount.quantize(Decimal("0.01")):
            return int(amount * 100)
    except InvalidOperation:
        pass
    raise ValueError("Invalid contractor compensation")


def _place(*items):
    return ", ".join(s.strip() for s in items if s and s.strip()) or "Unreported"


def _record(row, table, release):
    def text(field):
        return (row[field] or "").strip()

    filing = text("filing_id")
    active = filing == row["canonical_id"]
    year = str(row["tax_year"] or "Unreported")
    key = sha256(json.dumps([release, filing, table, row["id"]]).encode()).hexdigest()
    # Do not carry host paths or malformed source identifiers into a case.
    if not _STEM.fullmatch(filing):
        filing = "Unreported"
    filename = PureWindowsPath(text("source_file")).name
    if not _STEM.fullmatch(filename) or not filename.lower().endswith(".xml"):
        filename = "Unreported"
    details = [
        ("Filer EIN", text("ein")), ("Filing ID", filing),
        ("Filing", "Canonical" if active else "Noncanonical"),
        ("Filer location", _place(row["city"], row["state"])),
        ("Reporting period end", text("period_end") or "Unreported"),
        ("Return timestamp", text("return_ts") or "Unreported"),
        ("Amended indicator", text("amended_return_ind") or "Unmarked"),
        ("Source file", filename),
        ("Import row in this release", str(row["id"])),
        ("Source position", "Database row only. Original XML position unverified."),
    ]
    if table == _CONTRACTOR:
        role, section = "contractor", "B"
        first, second = text("business_name_line1_txt"), text("business_name_line2_txt")
        person = text("person_nm")
        business = first or second
        if first and second and first.casefold() != second.casefold():
            business = first + ("" if first.endswith("-") else " ") + second
        name = business or person
        kind = "business" if business else "person"
        location = _place(
            text("usaddress_address_line1_txt") or text("address_line1_txt"),
            text("usaddress_address_line2_txt") or text("address_line2_txt"),
            text("usaddress_city_nm") or text("city_nm"),
            text("state_abbreviation_cd") or text("province_or_state_nm"),
            text("zipcd") or text("foreign_postal_cd"), text("country_cd"),
        )
        cents = _cents(row["compensation_amt"])
        details.extend((
            ("Services", text("services_desc") or "Unreported"),
            ("Amount type", "Contractor compensation, USD"),
            ("Compensation period", "Unknown"),
            ("Person name", person or "Unreported"),
            ("Business name line 1", first or "Unreported"),
            ("Business name line 2", second or "Unreported"),
        ))
        if business and person:
            details.append(("Name interpretation", "Both names appear. Review the intended party."))
    else:
        role, section = "officer", "A"
        name, kind = text("person_name"), "person"
        location, cents = "Unreported", None
        details.extend((
            ("Position", text("title_txt") or "Unreported"),
            ("Officer", text("is_officer")),
            ("Director or trustee", text("is_director") or "Unmarked"),
            ("Key employee", text("is_key_employee") or "Unmarked"),
            ("Former", text("is_former") or "Unmarked"),
        ))
    locator = f"Form 990 / {filing} / Part VII {section} / {table} / id={row['id']}"
    return Record("irs", release, key, role, kind if name else "unknown", name or "Unreported",
                  location, text("org_name") or "Unreported", year, "Tax year",
                  cents, key, locator, tuple(details), active)


def search(db: sqlite3.Connection, term: str, release: str, *, limit: int = 25,
           offset: int = 0, year: int | None = None, filed_name: bool = False) -> tuple[Record, ...]:
    """Use a caller-authorized, deadline-bound snapshot. See _filed_filters for coverage."""
    if (type(term) is not str or len(term) > 160 or len(term.strip()) < 2
            or not term.isprintable() or type(release) is not str or not release
            or type(limit) is not int or not 1 <= limit <= 26
            or type(offset) is not int or not 0 <= offset <= 500):
        raise ValueError("Invalid IRS search")
    # A single party can match multiple spellings or both name fields.
    # Keep separate reported rows even where every projected field is equal.
    seen, records = set(), []
    stop = offset + limit
    name = term if filed_name is True else term.strip()
    for table, sql, params in _queries(name, year=year, filed_name=filed_name):
        for row in db.execute(sql, (*params, stop)):
            identity = (table, row["id"])
            if identity in seen:
                continue
            seen.add(identity)
            if len(seen) > offset:
                record = _record(row, table, release)
                if filed_name and record.name != term:
                    raise ValueError("Inconsistent filed name")
                records.append(record)
            if len(seen) == stop:
                return tuple(records)
    return tuple(records)
