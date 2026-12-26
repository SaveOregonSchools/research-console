"""Translate four public IRS result bookmarks and produce bounded legacy CSVs.

No URL is fetched. The caller must verify the current grant, login, module
activation, selected release and single-use form before and after export.
Historical tokens and native POST fields are never authentication inputs.
"""

import csv
from hashlib import sha256
from io import StringIO
import re
from unicodedata import normalize

from . import module_irs, module_union, specialist
from .module_api import Batch


FILINGS = "filings_by_eins"
RELATED = "ngo_related_orgs_sched_r"
CONTRACTORS = "ngo_contractors_out"
VENDORS = "olms_vendors_paid"
_HEADERS = {FILINGS: specialist.FILING_HEADERS, RELATED: specialist.SCHEDULE_R_HEADERS,
            CONTRACTORS: specialist.CONTRACTOR_HEADERS, VENDORS: specialist.VENDOR_HEADERS}
_PATHS = {"/irs990/query/" + tool + "/results": tool for tool in _HEADERS}
_EMPTY_VENDOR = frozenset("""type_class purpose union_name union_ein affiliation union_state
                           payee_name recipient_ein recipient_state""".split())
_YEARS = {"min_year", "max_year"}
_MAX_ROWS = 10000
_MAX_BYTES = 16 * 1024 ** 2


def _require(ok):
    if not ok:
        raise ValueError("Unsupported IRS result bookmark")


def _criteria(tool, values):
    """Check the same narrow selector again at export, before opening a reader."""
    _require(type(tool) is str and tool in _HEADERS and type(values) is dict
             and all(type(v) is str for v in values.values()))
    if tool in module_irs.TOOLS:
        _require(re.fullmatch("[0-9]{2}-?[0-9]{7}", values.get("ein_list", ""))
                 and not values.get("org_prefix") and not values.get("filing_scope"))
        if tool == FILINGS:
            # The original filing index accepts no year or state filters.
            _require(not any(values.get(k) for k in ("state", "min_year", "max_year")))
        module_irs._filters(values)
        first, last = values["min_year"], values["max_year"]
    else:
        _require(re.fullmatch("(?:[0-9]{1,6}|[0-9]{3}-[0-9]{3})", values.get("f_num", ""))
                 and not values.get("payee_name") and not values.get("type_class"))
        module_union._query(tool, values)
        first, last = values.get("year"), values.get("end_year")
    _require(not first or not last or first <= last)


def supported(tool, values):
    """Test integrated field semantics only. No source or grant lookup."""
    try:
        _criteria(tool, values)
    except ValueError:
        return False
    return True


def parse_bookmark(target):
    """Return (report key, Console fields) for a raw, mounted request target.

    The supported controls use only unreserved ASCII. Reject any encoded
    alias instead of decoding twice or flattening duplicate parameters.
    """
    _require(type(target) is str and len(target) <= 1900)
    path, _, raw = target.partition("?")
    _require(path in _PATHS and 1 <= len(raw) <= 1800)
    tool = _PATHS[path]
    pairs = {}
    for pair in raw.split("&"):
        name, sep, value = pair.partition("=")
        _require(sep and name not in pairs and re.fullmatch("[a-z_]+", name)
                 and re.fullmatch("[a-zA-Z0-9.-]{0,256}", value))
        pairs[name] = value
    # The native visible preview limit defaults to 500. Only migrate the
    # selection. The Console shows its own preview and complete export limit.
    _require(pairs.pop("_limit", "500") == "500")
    if tool in module_irs.TOOLS:
        _require(pairs.keys() <= ({"ein_list"} if tool == FILINGS else _YEARS | {"ein_list", "state"}))
        values = dict(ein_list=pairs.get("ein_list", ""), state=pairs.get("state", ""),
                      min_year=pairs.get("min_year", ""), max_year=pairs.get("max_year", ""),
                      org_prefix="", filing_scope="")
    else:
        # Omitted native scope defaults to education, which is narrower than
        # the integrated vendor report. Never turn that into an all-union run.
        _require(pairs.keys() <= _EMPTY_VENDOR | _YEARS | {"scope", "mode", "category", "min_amount", "f_nums"}
                 and not any(pairs.get(k) for k in _EMPTY_VENDOR)
                 and pairs.get("scope") == "all" and pairs.get("mode", "summary") == "summary")
        values = dict(f_num=pairs.get("f_nums", ""), year=pairs.get("min_year", ""),
                      end_year=pairs.get("max_year", ""), category=pairs.get("category", ""),
                      min_amount=pairs.get("min_amount", ""), payee_name="", type_class="")
    _criteria(tool, values)
    return tool, values


def revisit(tool, fields):
    """Prepare a new public lookup. Client-supplied IDs never authenticate a case or a row."""
    _require(set(fields) == {"identifier", "year", "record", "category"})
    number, year = fields["identifier"], fields["year"]
    record, category = fields["record"], fields["category"]
    _require(re.fullmatch(r"(19|20)[0-9]{2}", year))
    if tool in module_irs.TOOLS:
        _require(not category and re.fullmatch("[0-9]{9}", number) and int(number)
                 and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", record)
                 and record != "Unreported")
        # An older citation can refer to an amended or superseded return.
        return dict(ein_list=number, min_year=year, max_year=year, state="", org_prefix="", filing_scope="all")
    _require(tool in module_union.TOOLS and re.fullmatch("[0-9]{1,6}", number) and int(number)
             and re.fullmatch("[1-9][0-9]{0,9}", record))
    base = dict(f_num=number, year=year, end_year=year)
    if tool == VENDORS:
        _require(category in ("501", "502", "504", "505", "506"))
        return dict(base, payee_name="", type_class="", category=category, min_amount="")
    _require(not category)
    return dict(base, status="", min_days="")


def parent_rows(tool, record, batch):
    """Match only the displayed parent ID. Never infer identity from a name or amount."""
    column = ("rpt_id" if tool == VENDORS else "latest_rpt_id" if tool in module_union.TOOLS
              else "filing_id")
    index = batch.columns.index(column)
    return tuple(i for i, row in enumerate(batch.rows, 1) if row[index] == record)


def _cell(value):
    if type(value) is not str or "\0" in value:
        raise RuntimeError("Invalid export cell")
    if len(value) > 4096:
        raise ValueError("Export cell too large")
    # A native-format download must never change a reported value. Decline
    # risky cells instead of adding the ordinary Console CSV's apostrophe.
    text = normalize("NFKC", value).lstrip()
    if text.startswith(("=", "+", "-", "@", "\ufeff")) or value.startswith(("\t", "\r", "\n")):
        raise ValueError("Unsafe native-format spreadsheet cell")
    return value


def legacy_csv(tool, batch):
    """Write the native header order, UTF-8, CRLF, with spreadsheet protection."""
    if (type(tool) is not str or tool not in _HEADERS or type(batch) is not Batch
            or type(batch.partial) is not bool or batch.columns != _HEADERS[tool]
            or len(batch.evidence) != len(batch.rows)):
        raise RuntimeError("Incomplete native-format export")
    if batch.partial or len(batch.rows) > _MAX_ROWS:
        raise ValueError("Narrow the selection before exporting")
    output = bytearray()
    line = StringIO(newline="")
    writer = csv.writer(line, lineterminator="\r\n")
    for row in (batch.columns, *batch.rows):
        if type(row) is not tuple or len(row) != len(batch.columns):
            raise RuntimeError("Unexpected export columns")
        writer.writerow([_cell(v) for v in row])
        output.extend(line.getvalue().encode("utf-8"))
        if len(output) > _MAX_BYTES:
            raise ValueError("Export too large")
        line.seek(0)
        line.truncate()
    return bytes(output)


def _annual_query(values):
    """Read the eight additional native columns without granting view access."""
    from .query_union import _ACCEPTED, _CATEGORY, _MATCH_KEYS, _PAYEES

    allowed = module_union._columns(
        filings="rpt_id f_num pd_covered_from pd_covered_to",
        filing_periods="f_num period_start period_end latest_rpt_id latest_form_type",
        organizations="f_num display_name affiliation state",
        payer_payee="""row_id rpt_id payer_payee_id payer_payee_type rcpt_disb_type name city state zip
                       type_or_class itemized non_itemized total""",
        counterparty_assignments="payer_payee_row_id counterparty_id",
        counterparties="counterparty_id matched_ein",
        erds_codes="code_description code_name code_type code",
        irs_matches=_MATCH_KEYS,
    )
    clauses = ["p.f_num=?", "pp.rcpt_disb_type IN (501,502,504,505,506)"]
    params = [int(values["f_num"].replace("-", ""))]
    years = [values[k] for k in ("year", "end_year") if values.get(k)]
    if years:
        clauses.append("p.period_end>=? AND p.period_end<?")
        params.extend((years[0] + "-01-01", str(int(years[-1]) + 1) + "-01-01"))
    if category := values.get("category"):
        clauses.append("pp.rcpt_disb_type=?")
        params.append(int(category))
    if amount := values.get("min_amount"):
        clauses.append("coalesce(pp.total,0)>=?")
        params.append(float(amount))
    sql = f"""SELECT o.f_num,o.display_name AS union_name,um.candidate_ein AS matched_union_ein,
        o.affiliation,o.state AS union_state,p.period_start,p.period_end,p.latest_form_type AS form_type,
        pp.rpt_id,ca.counterparty_id,pp.name AS payee_name,cp.matched_ein AS matched_recipient_ein,
        trim(coalesce(pp.city,'') || CASE WHEN pp.city IS NOT NULL AND pp.state IS NOT NULL
             THEN ', ' ELSE '' END || coalesce(pp.state,'') || ' ' || coalesce(pp.zip,'')) AS recipient_location,
        pp.type_or_class,pp.rcpt_disb_type AS disbursement_code,{_CATEGORY} AS disbursement_category,
        pp.itemized AS itemized_amount,pp.non_itemized AS non_itemized_amount,pp.total AS total_amount
        FROM {_PAYEES}
        CROSS JOIN organizations o ON o.f_num=p.f_num {_ACCEPTED}
        LEFT JOIN counterparty_assignments ca ON ca.payer_payee_row_id=pp.row_id
        LEFT JOIN counterparties cp ON cp.counterparty_id=ca.counterparty_id
        LEFT JOIN erds_codes ec INDEXED BY uq_olms_erds_codes_key
            ON ec.code_type='DISBURSEMENT_CODE' AND ec.code=pp.rcpt_disb_type
        WHERE {" AND ".join(clauses)}
        ORDER BY p.period_end DESC,pp.total DESC,pp.name,f.rpt_id,pp.payer_payee_id LIMIT ?"""
    return sql, (*params, _MAX_ROWS + 1), allowed


def _annual(reader, values, complete):
    if complete.columns != module_union._VENDOR_OUTPUT:
        raise RuntimeError("Unexpected annual report columns")
    sql, params, allowed = _annual_query(values)
    rows, budget = [], _MAX_BYTES
    headers = specialist.VENDOR_HEADERS
    indexes = tuple(headers.index(column) for column in complete.columns)
    with reader.snapshot.open(allowed, columns=allowed, functions=("trim", "coalesce")) as db:
        result = db.execute(sql, params)
        if tuple(d[0] for d in result.description) != headers:
            raise RuntimeError("Unexpected annual export columns")
        for source in result:
            row = tuple(module_union._display(v) for v in source)
            budget -= sum(len(v.encode("utf-8")) for v in row)
            if budget < 0:
                raise ValueError("Export too large")
            if (len(rows) >= len(complete.rows)
                    or tuple(row[i] for i in indexes) != complete.rows[len(rows)]):
                raise RuntimeError("Annual report changed")
            rows.append(row)
    if len(rows) != len(complete.rows):
        raise RuntimeError("Incomplete annual report")
    return Batch(headers, tuple(rows), complete.evidence)


def legacy_export(adapter, tool, values, *, prefix):
    """Export the complete selection through the configured Nonprofits reader."""
    _criteria(tool, values)
    if type(prefix) is not bytes or len(prefix) != 32:
        raise RuntimeError("Invalid preview receipt")
    release = adapter.release_for(tool)
    complete = adapter.complete(tool, values)
    if complete.partial or len(complete.rows) > _MAX_ROWS:
        raise ValueError("Narrow the selection before exporting")
    if sha256(repr((complete.columns, complete.rows[:25])).encode()).digest() != prefix:
        raise RuntimeError("Preview changed")
    if tool == VENDORS:
        complete = _annual(adapter._reader(tool), values, complete)
    data = legacy_csv(tool, complete)
    if adapter.release_for(tool) != release:
        raise RuntimeError("Selected release changed")
    return data
