"""Bound Form 990 reports over an explicitly selected, immutable IRS release."""

import os
from pathlib import Path
import re
import sqlite3

from . import specialist
from .module_api import Batch, Field, Report, observation
from .module_snapshot import Snapshot, _authorizer, _deny


TOOLS = ("filings_by_eins", "ngo_contractors_out", "ngo_related_orgs_sched_r")
_FIELDS = (
    Field("ein_list", "Filer EINs", "Up to 20 nine-digit EINs. Or leave blank to search by name or state.", False, 240),
    Field("min_year", "First tax year", "Optional. One year alone selects that year.", False, 4),
    Field("max_year", "Last tax year", "Optional. Both endpoints are included.", False, 4),
    Field("state", "Filer state", "Two-letter US code. Without EINs, choose one tax year.", False, 2),
    Field("org_prefix", "Filer name starts with", "At least three characters of the indexed name. "
          "Choose one tax year and leave EINs blank. Punctuation counts.", False, 120),
    Field("filing_scope", "Filing versions", "Supply EINs to see all versions. Amounts can repeat across filings.",
          False, 3, (("", "Canonical filing for each year"), ("all", "All versions for these EINs"))),
)
_LENGTHS = {f.name: f.maximum for f in _FIELDS}
_LIMIT = 25
_STATES = frozenset(("AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO "
                     "MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY").split())
_BASE = {"canonical_by_ein_year", "returns"}
_CONTRACTORS = "irs990_contractor_compensation_grp"
_NAMES = "grant_filer_name_source"
_FACTS = "grant_filer_identity_evidence"
_PARTS = {
    "irs990_schedule_r_id_related_tax_exempt_org_grp": ("Related Tax-Exempt Org", ""),
    "irs990_schedule_r_id_related_org_txbl_corp_tr_grp": (
        "Related Taxable Corporation/Trust", "related_organization_name_"),
    "irs990_schedule_r_id_related_org_txbl_partnership_grp": (
        "Related Taxable Partnership", "related_organization_name_"),
    "irs990_schedule_r_id_disregarded_entities_grp": ("Disregarded Entity", "disregarded_entity_name_"),
    "irs990_schedule_r_transactions_related_org_grp": ("Transactions with Related Org", ""),
}
_FUNCTIONS = ("trim", "nullif", "coalesce", "substr")


def _mode(values):
    if values.get("filing_scope") == "all":
        return "all"
    if values.get("org_prefix"):
        return "name"
    return "ein" if values["ein_list"].strip() else "state"


def _filters(values):
    if (type(values) is not dict
            or not {"ein_list", "min_year", "max_year"} <= values.keys() <= _LENGTHS.keys()
            or any(type(v) is not str or not v.isprintable() or len(v) > _LENGTHS[k] for k, v in values.items())
            or values.get("filing_scope", "") not in ("", "all")):
        raise ValueError("Invalid IRS filters")
    state = values.get("state", "")
    if state and (not state.isascii() or state.upper() not in _STATES):
        raise ValueError("Invalid filer state")
    prefix = values.get("org_prefix", "")
    raw = values["ein_list"].strip()
    chunks = re.split(r"[,; ]+", raw) if raw else []
    if len(chunks) > 20 or not all(re.fullmatch(r"[0-9]{2}-?[0-9]{7}", x) for x in chunks):
        raise ValueError("Invalid EIN list")
    params = list(dict.fromkeys(x.replace("-", "") for x in chunks))
    if "000000000" in params:
        raise ValueError("Invalid EIN")
    years = [values[k] for k in ("min_year", "max_year") if values[k]]
    mode = _mode(values)
    source = "c" if mode == "ein" else "r"
    clauses = []
    if params:
        if prefix:
            raise ValueError("Choose EINs or a name prefix")
        clauses.append(f"{source}.ein IN (" + ",".join("?" for _ in params) + ")")
    else:
        if mode == "all" or not (state or prefix) or len(set(years)) != 1:
            raise ValueError("Select a name or state and one tax year, or supply EINs")
        if prefix:
            if len(prefix) < 3 or prefix.strip() != prefix or not any(c.isalnum() for c in prefix):
                raise ValueError("Invalid organization prefix")
            # Use literal range bounds on the native NOCASE index. SQL wildcard
            # characters stay literal. Only ASCII case variants are equivalent.
            clauses.append("r.org_name COLLATE NOCASE >= ? AND r.org_name COLLATE NOCASE < ?")
            params.extend((prefix, prefix + "\U0010ffff"))
    if state:
        clauses.append("r.state = ?")
        params.append(state.upper())
    if years:
        if not all(re.fullmatch("(?:19|20)[0-9]{2}", y) for y in years):
            raise ValueError("Invalid tax year")
        clauses.append(f"{source}.tax_year BETWEEN ? AND ?")
        params.extend((int(min(years)), int(max(years))))
    return " AND ".join(clauses), params


def _schema(db, tables):
    # Only fixed report tables. Never interpolate a name returned by the database.
    metadata = _authorizer({"sqlite_master"}, (), {"sqlite_master": {"name", "type", "sql"}})

    def inspect(action, name, column, schema, origin):
        if (action == sqlite3.SQLITE_PRAGMA and name == "table_info" and column in tables
                and schema == "main" and not origin):
            return sqlite3.SQLITE_OK
        return metadata(action, name, column, schema, origin)

    db.set_authorizer(inspect)
    try:
        placeholders = ",".join("?" for _ in tables)
        sql = f"SELECT name, type, sql FROM main.sqlite_schema WHERE name IN ({placeholders}) AND type!='trigger'"
        schema = {}
        for name, kind, statement in db.execute(sql, tuple(tables)):
            if (kind != "table" or not statement or not statement.startswith("CREATE TABLE ")
                    or name not in tables):
                _deny()
            schema[name] = {r[1] for r in db.execute(f"PRAGMA main.table_info({name})")}
        return schema
    finally:
        db.set_authorizer(_authorizer(tables, _FUNCTIONS, None))


def _business(first, second):
    a, b = (f"trim(coalesce({c},''))" for c in (first, second))
    return f"""CASE WHEN {a}='' THEN {b} WHEN {b}='' OR {a}={b} COLLATE NOCASE THEN {a}
                    WHEN substr({a},-1)='-' THEN {a} || {b} ELSE {a} || ' ' || {b} END"""


def _source(mode, *, optional=False):
    # Force the driving native index on broader lookups. A missing index
    # must fail closed rather than scanning the full returns table.
    if mode == "all":
        return """FROM returns r INDEXED BY idx_returns_ein_year
                  LEFT JOIN canonical_by_ein_year c ON c.ein=r.ein AND c.tax_year=r.tax_year"""
    if mode in ("state", "name"):
        index = "idx_returns_state_year" if mode == "state" else "idx_returns_org_name_nocase"
        return f"""FROM returns r INDEXED BY {index}
                   CROSS JOIN canonical_by_ein_year c ON c.ein=r.ein AND c.tax_year=r.tax_year
                     AND c.filing_id=r.filing_id"""
    join = "LEFT JOIN" if optional else "CROSS JOIN"
    return f"FROM canonical_by_ein_year c {join} returns r ON c.filing_id=r.filing_id AND r.ein=c.ein"


_EXTRA = {
    "all": ("filing_status", """CASE WHEN c.filing_id IS NULL THEN 'No canonical filing'
                                  WHEN c.filing_id=r.filing_id THEN 'Canonical' ELSE 'Noncanonical' END"""),
    "name": ("indexed_filer_name", "r.org_name"),
}


def _projection(mode):
    filing = "r" if mode == "all" else "c"
    extra = ", " + _EXTRA[mode][1] if mode in _EXTRA else ""
    return filing, extra


def _filers(schema, mode, *, optional=False):
    # Stored filing corrections only. Never infer a continuation from a DBA or read XML.
    source = _source(mode, optional=optional)
    name, alias = "r.org_name", "r.dba_name"
    if _NAMES in schema:
        source += f" LEFT JOIN {_NAMES} n ON n.filing_id=r.filing_id AND n.ein=r.ein"
        name = """CASE WHEN r.org_name=r.dba_name COLLATE NOCASE
                           AND n.legal_name=(r.org_name || ' ' || r.dba_name) COLLATE NOCASE
                      THEN r.org_name ELSE coalesce(nullif(n.legal_name,''), r.org_name) END"""
        if _FACTS in schema:
            source += f" LEFT JOIN {_FACTS} v ON v.filing_id=r.filing_id AND v.ein=r.ein"
            alias = "CASE WHEN v.filing_id IS NOT NULL THEN coalesce(n.dba_name,r.dba_name) ELSE r.dba_name END"
        alias = f"CASE WHEN nullif(n.legal_name,'') IS NOT NULL THEN n.dba_name ELSE {alias} END"
    return source, name, alias


def _filings(db, where, mode="ein"):
    schema = _schema(db, _BASE | {_NAMES, _FACTS})
    source, name, _ = _filers(schema, mode, optional=True)
    filing, extra = _projection(mode)
    return f"""SELECT {filing}.ein, {name}, {filing}.tax_year, {filing}.return_type, {filing}.filing_id{extra}
               {source} WHERE {where} ORDER BY 1, 3 DESC, 5"""


def _contractors(db, where, mode="ein"):
    schema = _schema(db, _BASE | {_NAMES, _FACTS, _CONTRACTORS})
    source, name, alias = _filers(schema, mode)
    filing, extra = _projection(mode)
    business = _business("p.business_name_line1_txt", "p.business_name_line2_txt")
    # Inline the audited vw_contractors projection. Keep views and triggers denied.
    domestic = """nullif(trim(p.state_abbreviation_cd),'') IS NOT NULL
                  OR nullif(trim(p.usaddress_address_line1_txt),'') IS NOT NULL"""
    return f"""SELECT {filing}.ein, {name}, {alias}, r.city, r.state, r.zip, {filing}.tax_year,
                    {filing}.return_type, {filing}.period_end, {filing}.filing_id,
                    coalesce(nullif({business},''),nullif(trim(p.person_nm),'')) AS contractor_name,
                    p.services_desc, p.compensation_amt,
                    coalesce(nullif(trim(p.usaddress_address_line1_txt),''),nullif(trim(p.address_line1_txt),'')),
                    coalesce(nullif(trim(p.usaddress_address_line2_txt),''),nullif(trim(p.address_line2_txt),'')),
                    coalesce(nullif(trim(p.usaddress_city_nm),''),nullif(trim(p.city_nm),'')),
                    coalesce(nullif(trim(p.state_abbreviation_cd),''),nullif(trim(p.province_or_state_nm),'')),
                    coalesce(nullif(trim(p.zipcd),''),nullif(trim(p.foreign_postal_cd),'')),
                    coalesce(nullif(trim(p.country_cd),''),CASE WHEN {domestic} THEN 'US' END),
                    CASE WHEN {domestic} THEN 1 ELSE 0 END{extra}
                {source} CROSS JOIN {_CONTRACTORS} p ON p.filing_id={filing}.filing_id
                WHERE {where}
                ORDER BY 1, 7 DESC, p.compensation_amt DESC, contractor_name, p.id"""


def _part(table, columns, where, mode):
    # Match schedule_r.projection on older releases with missing optional fields.
    category, prefix = _PARTS[table]

    def value(col):
        return "p." + col if col in columns else "NULL"

    def line(n):
        col = f"business_name_line{n}_txt"
        fallback = "" if prefix else "disregarded_entity_name_"
        return f"coalesce(nullif({value(prefix + col)},''),{value(fallback + col)})"

    controller = _business(value("direct_controlling_entity_name_line1_txt"),
                           value("direct_controlling_entity_name_line2_txt"))
    state = value("state_abbreviation_cd")
    filing, extra = _projection(mode)
    fields = [
        f"{filing}.ein", f"{filing}.tax_year", f"'{category}'", value("ein"), _business(line(1), line(2)),
        value("primary_activities_txt"), f"coalesce(nullif({controller},''),{value('direct_controlling_nacd')})",
        *(value(c) for c in (
            "ownership_pct", "controlled_organization_ind", "total_income_amt", "end_of_year_assets_amt",
            "share_of_total_income_amt", "share_of_eoyassets_amt", "transaction_type_txt", "involved_amt",
            "method_of_amount_determination_txt", "exempt_code_section_txt", "public_charity_status_txt",
            "entity_type_txt", "general_or_managing_partner_ind", "disproportionate_allocations_ind",
            "all_partners_c3s_ind", "predominant_income_type_txt", "ubicode_vamt", "address_line1_txt",
            "address_line2_txt", "city_nm", "state_abbreviation_cd", "province_or_state_nm")),
        f"coalesce({value('zipcd')},{value('foreign_postal_cd')})",
        f"coalesce({value('country_cd')},CASE WHEN {state} IS NOT NULL THEN 'US' END)",
        value("legal_domicile_state_cd"), value("legal_domicile_foreign_country_cd"), f"{filing}.filing_id",
    ]
    return f"""SELECT {','.join(fields)}{extra} {_source(mode)}
               CROSS JOIN {table} p ON p.filing_id={filing}.filing_id WHERE {where}"""


def _related(db, where, mode="ein"):
    schema = _schema(db, _BASE | _PARTS.keys())
    if not _PARTS.keys() <= schema.keys():
        _deny()
    parts = (_part(t, schema[t], where, mode) for t in _PARTS)
    return "\nUNION ALL\n".join(parts) + "\nORDER BY 1, 2 DESC, 3, 5, 34"


_REPORTS = {
    TOOLS[0]: (specialist.FILING_HEADERS, _filings),
    TOOLS[1]: (specialist.CONTRACTOR_HEADERS, _contractors),
    TOOLS[2]: (specialist.SCHEDULE_R_HEADERS, _related),
}


class IRSReports:
    reports = (
        Report(TOOLS[0], "Filings by EIN", "Find returns by EIN, filer name or state. Snapshot names only.", _FIELDS),
        Report(TOOLS[1], "Contractors", "Review reported contractor compensation. "
               "The filing period does not identify the payment date.", _FIELDS),
        Report(TOOLS[2], "Related organizations", "Schedule R, Parts I–V. Part I amounts may already be "
               "included in filer totals. Requires a self-contained release.", _FIELDS),
    )

    def __init__(self, database: Path, release_id: str):
        self._snapshot = Snapshot(database, release_id)
        self._history = Path(str(database) + ".schedule-r.db")

    def release(self):
        return self._snapshot.release()

    def release_for(self, tool):
        if type(tool) is not str or tool not in _REPORTS:
            raise ValueError("Unsupported IRS report")
        # Native reports can opt into a corrected sibling. Until its independent
        # provenance is verified, never silently use the older main tables.
        if tool == TOOLS[2] and os.path.lexists(self._history):
            _deny()
        return self.release()

    def run(self, tool, values, *, limit=_LIMIT):
        if type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("Invalid IRS result limit")
        self.release_for(tool)
        columns, query = _REPORTS[tool]
        where, params = _filters(values)
        mode = _mode(values)
        if query is _related:
            params *= len(_PARTS)
        rows, shown, evidence = [], [], []
        size = 0
        partial = False
        with self._snapshot.open(set()) as db:
            sql = query(db, where, mode)
            for result in db.execute(sql + " LIMIT ?", (*params, limit + 1)):
                if len(rows) == limit:
                    partial = True
                    break
                if any(v is not None and type(v) not in (str, int, float) for v in result):
                    _deny()
                row = tuple("" if v is None else str(v) for v in result)
                size += sum(len(v.encode()) for v in row)
                if size > 16 * 1024 * 1024 or any(len(v) > 4096 or "\0" in v for v in row):
                    _deny()
                rows.append(tuple(result))
                shown.append(row)
        self.release_for(tool)

        for row in rows:
            selected = specialist.evidence("irs990", tool, columns, [row[:len(columns)]], 1)
            if selected and mode == "all":
                selected["version"] += " · " + row[-1]
                if tool == TOOLS[0]:
                    selected["detail"] = selected["detail"].removesuffix(
                        "Filing index selection. Earlier filings may exist."
                    ) + "Other versions of this filing may exist."
            evidence.append(observation("irs990", selected) if selected else None)
        if mode in _EXTRA:
            columns += (_EXTRA[mode][0],)
        return Batch(columns, tuple(shown), tuple(evidence), partial)
