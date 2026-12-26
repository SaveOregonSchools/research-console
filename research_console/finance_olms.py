"""Indexed, read-only OLMS filing and non-grant annual payee lookups.

The worker supplies a dedicated, grant-checked, pinned sidecar connection with
query_only ON and trusted_schema OFF. No attachments, paths, importer, crosswalk,
itemized transaction table or inferred legal relationship enters this report.
"""
from dataclasses import asdict
from datetime import date, datetime
from hashlib import sha256
import json
import re
import sqlite3
import time

from .records import Record


MODES = ("union", "report", "payee", "counterparty")
_PARTY = re.compile(r"cp_[0-9a-f]{24}")
_FNUM = re.compile(r"(?:[0-9]{1,6}|[0-9]{3}-[0-9]{3})")
_REPORT = re.compile(r"[0-9]{1,10}")
_PROVENANCE = "_source_year _source_file _source_row _import_run_id _raw_hash"
_ALLOWED = {
    "filings": ("rpt_id f_num pd_covered_from pd_covered_to form_type amendment receive_date "
                "union_name unit_name aff_abbr city state " + _PROVENANCE),
    "filing_periods": ("rowid f_num period_start period_end original_rpt_id latest_rpt_id "
                       "initial_receive_date latest_receive_date original_observed amendment_count"),
    "organizations": "f_num display_name",
    "payer_payee": ("row_id rpt_id payer_payee_id payer_payee_type rcpt_disb_type name city state zip "
                    "type_or_class itemized non_itemized total " + _PROVENANCE),
    "counterparty_assignments": "payer_payee_row_id counterparty_id",
    "counterparties": "counterparty_id identity_strength",
    "erds_codes": "code_type code code_description code_name",
}
COLUMNS = {table: frozenset(cols.split()) for table, cols in _ALLOWED.items()}


def authorizer(action, table, column, database, origin):
    if not origin and (
            action == sqlite3.SQLITE_SELECT or
            (action == sqlite3.SQLITE_READ and database == "main" and table in COLUMNS
             and column and column.lower() in COLUMNS[table])):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def validate(term, mode, *, limit=25, offset=0):
    """Accept one explicit selector. File numbers are never inferred from names or EINs."""
    if (type(term) is not str or type(mode) is not str or mode not in MODES
            or not 1 <= len(term) <= 120 or not term.isprintable() or term != term.strip()
            or type(limit) is not int or not 1 <= limit <= 26
            or type(offset) is not int or not 0 <= offset <= 500
            or mode == "union" and (not _FNUM.fullmatch(term) or not int(term.replace("-", "")))
            or mode == "report" and (not _REPORT.fullmatch(term) or not int(term))
            or mode == "counterparty" and not _PARTY.fullmatch(term)
            or mode == "payee" and (len(term) < 2 or not any(c.isalnum() for c in term))):
        raise ValueError("Invalid OLMS search")


_FILING = """
    p.f_num, p.period_start, p.period_end, p.original_rpt_id, p.latest_rpt_id,
    p.initial_receive_date, p.latest_receive_date, p.original_observed, p.amendment_count,
    f.rpt_id, f.f_num AS filed_number, f.pd_covered_from, f.pd_covered_to,
    f.form_type, f.amendment, f.receive_date, f.union_name, f.unit_name, f.aff_abbr,
    f.city AS union_city, f.state AS union_state, o.display_name AS latest_name,
    f._source_year AS f_year, f._source_file AS f_file, f._source_row AS f_line,
    f._import_run_id AS f_run, f._raw_hash AS f_hash,
    orig.f_num AS original_number, orig.amendment AS original_amendment,
    orig.pd_covered_from AS original_start, orig.pd_covered_to AS original_end,
    orig.receive_date AS original_received
"""
_FILINGS = """
    CROSS JOIN main.filings f INDEXED BY uq_olms_filings_key ON f.rpt_id=p.latest_rpt_id
    CROSS JOIN main.organizations o ON o.f_num=f.f_num
    LEFT JOIN main.filings orig INDEXED BY uq_olms_filings_key
      ON p.original_observed=1 AND orig.rpt_id=p.original_rpt_id
"""
_UNION = f"""
    SELECT {_FILING}
    FROM main.filing_periods p INDEXED BY idx_olms_period_fnum_end
    {_FILINGS}
    WHERE p.f_num=? ORDER BY p.period_end DESC,p.rowid DESC LIMIT ? OFFSET ?
"""
_PAYEE = """
    pp.payer_payee_id, pp.name, pp.city, pp.state, pp.zip, pp.type_or_class,
    pp.rcpt_disb_type, pp.itemized, pp.non_itemized, pp.total,
    pp._source_year AS pp_year, pp._source_file AS pp_file, pp._source_row AS pp_line,
    pp._import_run_id AS pp_run, pp._raw_hash AS pp_hash,
    ca.counterparty_id, cp.identity_strength, ec.code_description, ec.code_name
"""
_BY_REPORT = "FROM main.payer_payee pp INDEXED BY uq_olms_payer_payee_key"
_BY_NAME = "FROM main.payer_payee pp INDEXED BY idx_olms_payer_payee_name"
_BY_PARTY = """
    FROM main.counterparty_assignments ca INDEXED BY idx_olms_counterparty_assignment
    CROSS JOIN main.payer_payee pp ON pp.row_id=ca.payer_payee_row_id
"""
_ASSIGNMENTS = "LEFT JOIN main.counterparty_assignments ca ON ca.payer_payee_row_id=pp.row_id"


def _payments(source, predicate, order):
    # All fragments are constants below. Unary + matches the native lookup
    # against older, untyped filing_periods.latest_rpt_id columns.
    return f"""
        SELECT {_FILING}, {_PAYEE}
        {source}
        CROSS JOIN main.filing_periods p INDEXED BY idx_olms_period_latest_rpt
          ON p.latest_rpt_id=+pp.rpt_id
        {_FILINGS}
        {'' if source == _BY_PARTY else _ASSIGNMENTS}
        LEFT JOIN main.counterparties cp ON cp.counterparty_id=ca.counterparty_id
        LEFT JOIN main.erds_codes ec INDEXED BY uq_olms_erds_codes_key
          ON ec.code_type='DISBURSEMENT_CODE' AND ec.code=pp.rcpt_disb_type
        WHERE {predicate} AND pp.payer_payee_type=1002 AND pp.rcpt_disb_type IN (501,502,504,505,506)
        ORDER BY {order} LIMIT ? OFFSET ?
    """


_QUERIES = {
    "union": _UNION,
    "report": _payments(_BY_REPORT, "pp.rpt_id=?", "pp.payer_payee_id"),
    "payee": _payments(_BY_NAME, "pp.name>=? AND pp.name<?", "pp.name,pp.row_id"),
    "counterparty": _payments(_BY_PARTY, "ca.counterparty_id=?", "ca.payer_payee_row_id"),
}
_UNIQUE_PERIOD = """
    SELECT f_num FROM main.filing_periods INDEXED BY idx_olms_period_latest_rpt
    WHERE latest_rpt_id=? LIMIT 2
"""


def _check(value):
    if not value:
        raise ValueError("Inconsistent OLMS source")


def _positive(value):
    _check(type(value) is int and value > 0)
    return str(value)


def _money(value):
    _check(value is None or type(value) is int)
    return str(value) if value is not None else "Unreported"


def _text(value):
    if value is None:
        return ""
    _check(type(value) is str and len(value) <= 2048 and (not value or value.isprintable()))
    return value.strip()


def _date(value, *, received=False):
    if value in (None, ""):
        return "Unreported"
    text = _text(value)
    if received:
        datetime.fromisoformat(text)
    else:
        _check(date.fromisoformat(text).isoformat() == text)
    return text


def _source(row, prefix, label, details):
    year, file, line, run, digest = (row[prefix + "_" + name] for name in ("year", "file", "line", "run", "hash"))
    _check(type(file) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,160}", file)
           and type(year) is int and 1000 <= year <= 9999 and type(line) is int and line >= 2
           and type(digest) is str and re.fullmatch("[a-f0-9]{64}", digest))
    location = f"{year}/{file}, starting line {line}"
    details.extend(((label + " source", location), (label + " import run", _positive(run)),
                    (label + " parsed row SHA-256", digest)))
    return location


def _record(row, release, payment):
    number, report = _positive(row["f_num"]), _positive(row["rpt_id"])
    observed = row["original_observed"]
    _check(row["f_num"] == row["filed_number"] and row["latest_rpt_id"] == row["rpt_id"]
           and _FNUM.fullmatch(number) and _REPORT.fullmatch(report)
           and row["pd_covered_from"] == row["period_start"] and row["pd_covered_to"] == row["period_end"]
           and row["latest_receive_date"] == row["receive_date"] and observed in (0, 1)
           and (row["amendment"] is None or type(row["amendment"]) is int)
           and type(row["amendment_count"]) is int and row["amendment_count"] >= 0)
    start, end = _date(row["period_start"]), _date(row["period_end"])
    _check("Unreported" in (start, end) or start <= end)
    unit, union = _text(row["unit_name"]), _text(row["union_name"])
    organization = unit or union or "Unreported"
    details = [
        ("F_NUM", number), ("Report ID", report), ("Form", _text(row["form_type"]) or "Unreported"),
        ("Period start", start), ("Period end", end),
        ("Report received", _date(row["receive_date"], received=True)),
        ("Reported amendment indicator", str(row["amendment"]) if row["amendment"] is not None else "Unreported"),
        ("Amendment count", str(row["amendment_count"])), ("Original observed", "Yes" if observed else "No"),
        ("Union", union or "Unreported"), ("Unit", unit or "Unreported"),
        ("Latest organization label", _text(row["latest_name"]) or "Unreported"),
        ("Affiliation", _text(row["aff_abbr"]) or "Unreported"),
    ]
    if observed:
        _check(row["original_number"] == row["f_num"] and row["original_amendment"] == 0
               and row["original_start"] == row["period_start"] and row["original_end"] == row["period_end"]
               and row["original_received"] == row["initial_receive_date"])
        details.extend((("Original report ID", _positive(row["original_rpt_id"])),
                        ("Original received", _date(row["initial_receive_date"], received=True))))
    else:
        _check(row["amendment"] != 0)
        details.append(("Filing history", "No original observed. The first available report may be an amendment."))
    filed = _source(row, "f", "Report", details)
    where = f"OLMS · F_NUM {number} · report {report}"
    cents = None
    party = None
    if not payment:
        name, role, kind = organization, "union report", "business"
        counterparty = "OLMS file " + number
        location = ", ".join(filter(None, (_text(row["union_city"]), _text(row["union_state"]))))
        where += " · " + filed
        details.append(("Scope", "Latest report in this release for the covered period. "
                                 "The period end is not the date the report was received."))
    else:
        party = _positive(row["payer_payee_id"])
        name, role, kind = _text(row["name"]) or "Unreported", "union payee", "unknown"
        counterparty = organization
        location = ", ".join(filter(None, (_text(row["city"]), _text(row["state"]), _text(row["zip"]))))
        code = row["rcpt_disb_type"]
        _check(code in (501, 502, 504, 505, 506))
        details.extend((
            ("Payee ID", party), ("Disbursement code", str(code)),
            ("Category", _text(row["code_description"]) or _text(row["code_name"]) or "Unreported"),
            ("Type or class", _text(row["type_or_class"]) or "Unreported"),
            ("Reported annual total (USD)", _money(row["total"])),
            ("Itemized component (USD)", _money(row["itemized"])),
            ("Non-itemized component (USD)", _money(row["non_itemized"])),
        ))
        if row["total"] is not None:
            cents = row["total"] * 100
            if (row["itemized"] is not None and row["non_itemized"] is not None
                    and row["itemized"] + row["non_itemized"] != row["total"]):
                details.append(("Amount review", "Reported components differ from the total. Check the filing."))
        else:
            details.append(("Amount review", "No annual total reported. Check the filing for missing amounts."))
        if row["counterparty_id"] is not None:
            strength = row["identity_strength"]
            _check(type(row["counterparty_id"]) is str and _PARTY.fullmatch(row["counterparty_id"])
                   and strength in ("NAME_ONLY", "EXACT_NAME_ZIP5", "EXACT_NAME_CITY_STATE"))
            review = ("Name only. Verify identity independently." if strength == "NAME_ONLY"
                      else "Shared name and location are leads. Verify identity independently.")
            details.extend((("Counterparty ID", row["counterparty_id"]), ("Identity strength", strength),
                            ("Identity review", review)))
        where += f" · payee {party} · " + _source(row, "pp", "Payee", details)
        details.append(("Scope", "Annual payee total on the latest report. Do not add the components again. "
                                 "This does not establish a contract or an individual payment date."))
    key = sha256(json.dumps(["olms", release, report, party], separators=(",", ":")).encode()).hexdigest()
    return Record("olms", release, key, role, kind, name, location or "Unreported", counterparty,
                  end, "Reporting period end", cents, key, where, tuple(details))


def search(db: sqlite3.Connection, term: str, release: str, *, mode: str,
           limit: int = 25, offset: int = 0) -> tuple[Record, ...]:
    """One page in source index order. Name prefixes are literal and case-sensitive."""
    validate(term, mode, limit=limit, offset=offset)
    if type(release) is not str or not release.strip() or not release.isprintable() or len(release) > 160:
        raise ValueError("Invalid OLMS release")
    if mode in ("union", "report"):
        args = (int(term.replace("-", "")),)
    elif mode == "payee":
        args = (term, term + "\U0010ffff")
    else:
        args = (term,)
    db.row_factory = sqlite3.Row
    db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, min(2_000_000, db.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)))
    db.set_authorizer(authorizer)
    deadline = time.monotonic() + 2.5
    db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 4000)
    results = []
    checked = set()
    for row in db.execute(_QUERIES[mode], (*args, limit, offset)):
        if row["rpt_id"] not in checked:
            periods = db.execute(_UNIQUE_PERIOD, (row["rpt_id"],)).fetchall()
            _check(len(periods) == 1 and periods[0][0] == row["f_num"])
            checked.add(row["rpt_id"])
        record = _record(row, release, mode != "union")
        _check(len(json.dumps(asdict(record), ensure_ascii=True)) <= 16_384)
        results.append(record)
    if time.monotonic() >= deadline:
        raise TimeoutError("OLMS report unavailable")
    return tuple(results)
