"""Two optional, file-number scoped OLMS reports for the IRS990 module."""

from pathlib import Path
import re

from . import finance_olms, specialist
from .module_api import Batch, Field, Report, observation
from .module_snapshot import Snapshot


TOOLS = ("olms_vendors_paid", "olms_filing_compliance")
_LIMIT = 25
_CATEGORIES = {501: "REPRESENTATIONAL", 502: "POLITICAL", 504: "GENERAL OVERHEAD",
               505: "UNION ADMINISTRATION", 506: "GENERAL DISBURSEMENTS"}
_STATUSES = ("FILED_ON_TIME", "FILED_LATE", "POTENTIAL_MISSING_FILING", "HARDSHIP_REVIEW",
             "ORIGINAL_NOT_OBSERVED", "FYE_CHANGED_REVIEW", "INSUFFICIENT_HISTORY", "TERMINATED")
_FIELDS = (
    Field("f_num", "Union file numbers", "Up to 20 OLMS numbers separated by spaces or commas, e.g. 123-456, 002468.",
          maximum=180),
    Field("year", "Period end year", "One year or the start of a range, 1900 to 2099.", False, 4),
    Field("end_year", "Through year", "Optional last period end year, inclusive.", False, 4),
)
_VENDOR_FIELDS = _FIELDS + (
    Field("payee_name", "Vendor or payee", "Contains this text. Percent and underscore are literal.", False),
    Field("type_class", "Type or class", "Contains this text, e.g. consulting.", False),
    Field("category", "Disbursement category", "Annual disbursements only.", False, 3,
          (("", "All vendor categories"), *((str(code), f"{code} · {name.title()}") for code, name in _CATEGORIES.items()))),
    Field("min_amount", "Minimum annual total", "USD, e.g. 5000. A zero threshold also includes missing totals.",
          False, 16),
)
_HISTORY_FIELDS = _FIELDS + (
    Field("status", "Filing status", "Observed filings and estimated periods have different meanings.", False, 32,
          (("", "All statuses"), *((s, s.replace("_", " ").capitalize()) for s in _STATUSES))),
    Field("min_days", "Minimum days late or overdue", "Enter whole days. Zero includes missing day counts.", False, 6),
)


def _columns(**tables):
    return {table: frozenset(columns.split()) for table, columns in tables.items()}


_VENDOR = _columns(
    organizations="f_num display_name",
    filing_periods="f_num period_start period_end latest_rpt_id",
    filings="rpt_id f_num pd_covered_from pd_covered_to form_type",
    payer_payee="rpt_id payer_payee_id name payer_payee_type rcpt_disb_type type_or_class total",
    erds_codes="code_type code code_name code_description",
)
_HISTORY = _columns(
    organizations="f_num display_name",
    compliance_results="""compliance_id f_num period_end form_type due_date initial_receive_date
        status days_late_or_overdue amendment_count hardship terminated latest_rpt_id
        result_kind reason data_as_of""",
)

# The filing period index selects the latest report, including amendments.
# Use the annual total as reported, without reading itemized transactions.
_VENDOR_SQL = """
    SELECT p.f_num, o.display_name AS union_name, p.period_start, p.period_end,
           f.rpt_id, f.form_type, f.f_num AS filed_number, f.pd_covered_from, f.pd_covered_to,
           pp.name AS payee_name, pp.total AS total_amount, pp.type_or_class,
           pp.rcpt_disb_type AS disbursement_code, ec.code_description, ec.code_name
    FROM main.filing_periods p INDEXED BY idx_olms_period_fnum_end
    CROSS JOIN main.filings f INDEXED BY uq_olms_filings_key ON f.rpt_id=p.latest_rpt_id
    CROSS JOIN main.organizations o ON o.f_num=p.f_num
    CROSS JOIN main.payer_payee pp INDEXED BY uq_olms_payer_payee_key ON pp.rpt_id=f.rpt_id
    LEFT JOIN main.erds_codes ec INDEXED BY uq_olms_erds_codes_key
      ON ec.code_type='DISBURSEMENT_CODE' AND ec.code=pp.rcpt_disb_type
    WHERE pp.payer_payee_type=1002 AND pp.rcpt_disb_type IN (501,502,504,505,506)
      AND {filters}
    ORDER BY p.period_end DESC, pp.total DESC, pp.name, f.rpt_id, pp.payer_payee_id LIMIT ?
"""
_UNIQUE = """
    SELECT f_num FROM main.filing_periods INDEXED BY idx_olms_period_latest_rpt
    WHERE latest_rpt_id=? LIMIT 2
"""
_HISTORY_SQL = """
    SELECT p.f_num, o.display_name AS union_name, p.period_end, p.form_type,
           p.due_date, p.initial_receive_date, p.status, p.days_late_or_overdue,
           p.amendment_count, p.hardship, p.terminated, p.latest_rpt_id,
           p.result_kind, p.reason, p.data_as_of
    FROM main.compliance_results p INDEXED BY idx_olms_compliance_fnum_end
    CROSS JOIN main.organizations o ON o.f_num=p.f_num
    WHERE {filters}
    ORDER BY CASE p.status WHEN 'POTENTIAL_MISSING_FILING' THEN 0 WHEN 'FILED_LATE' THEN 1 ELSE 2 END,
             p.days_late_or_overdue DESC, p.period_end DESC, p.compliance_id LIMIT ?
"""
_VENDOR_OUTPUT = tuple("""payee_name total_amount period_start period_end union_name f_num
    form_type rpt_id type_or_class disbursement_code disbursement_category""".split())
_HISTORY_OUTPUT = tuple("""status result_kind period_end union_name f_num form_type due_date
    initial_receive_date latest_rpt_id data_as_of days_late_or_overdue amendment_count
    hardship terminated reason""".split())


def _query(tool, values, *, limit=_LIMIT):
    if (tool not in TOOLS or type(values) is not dict or type(limit) is not int or not 1 <= limit <= 10000):
        raise ValueError("Invalid OLMS report")
    vendor = tool == TOOLS[0]
    fields = {f.name: f for f in (_VENDOR_FIELDS if vendor else _HISTORY_FIELDS)}
    if not {"f_num"} <= values.keys() <= fields.keys():
        raise ValueError("Invalid OLMS fields")
    for key, text in values.items():
        field = fields[key]
        if (type(text) is not str or len(text) > field.maximum or not text.isprintable()
                or text != text.strip() or field.choices and text not in dict(field.choices)):
            raise ValueError("Invalid OLMS filter")

    numbers = re.split(r" *, *| +", values["f_num"])
    if len(numbers) > 20:
        raise ValueError("Too many union file numbers")
    for number in numbers:
        finance_olms.validate(number, "union")
    args = list(dict.fromkeys(int(n.replace("-", "")) for n in numbers))
    clauses = ["p.f_num IN (" + ",".join("?" for _ in args) + ")"]

    first, last = values.get("year", ""), values.get("end_year", "")
    first, last = first or last, last or first
    if first:
        if not all(re.fullmatch(r"(?:19|20)[0-9]{2}", y) for y in (first, last)) or first > last:
            raise ValueError("Invalid period year range")
        clauses.append("p.period_end>=? AND p.period_end<?")
        args.extend((first + "-01-01", str(int(last) + 1) + "-01-01"))

    if vendor:
        for name, column in (("payee_name", "pp.name"), ("type_class", "pp.type_or_class")):
            if text := values.get(name):
                # Match literal text inside the indexed set of selected filings.
                clauses.append(column + " LIKE ? ESCAPE '!'")
                args.append("%" + text.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%")
        if category := values.get("category"):
            clauses.append("pp.rcpt_disb_type=?")
            args.append(int(category))
        if amount := values.get("min_amount"):
            if not re.fullmatch(r"[0-9]{1,13}(?:\.[0-9]{1,2})?", amount):
                raise ValueError("Invalid annual total")
            # OLMS annual amounts use whole dollars. Round the minimum up
            # without binary float conversion. The native filter counts NULL as 0.
            dollars, _, cents = amount.partition(".")
            clauses.append("COALESCE(pp.total,0)>=?")
            args.append(int(dollars) + int(bool(int(cents or 0))))
    else:
        if status := values.get("status"):
            clauses.append("p.status=?")
            args.append(status)
        if days := values.get("min_days"):
            if not re.fullmatch(r"[0-9]{1,6}", days):
                raise ValueError("Invalid days late or overdue")
            clauses.append("COALESCE(p.days_late_or_overdue,0)>=?")
            args.append(int(days))
    sql = _VENDOR_SQL if vendor else _HISTORY_SQL
    return sql.format(filters=" AND ".join(clauses)), (*args, limit + 1)


def _payee(db, row, verified):
    report = row["rpt_id"]
    if (row["f_num"] != row["filed_number"] or row["period_start"] != row["pd_covered_from"]
            or row["period_end"] != row["pd_covered_to"] or row["disbursement_code"] not in _CATEGORIES
            or row["total_amount"] is not None and type(row["total_amount"]) is not int):
        raise RuntimeError("Inconsistent union filing")
    if report not in verified:
        if [r[0] for r in db.execute(_UNIQUE, (report,))] != [row["f_num"]]:
            raise RuntimeError("Ambiguous union filing")
        verified.add(report)
    row["disbursement_category"] = (row["code_description"] or row["code_name"]
                                    or _CATEGORIES[row["disbursement_code"]])


def _display(value):
    if value is None:
        return ""
    if type(value) not in (int, str) or len(str(value)) > 4096 or not str(value).isprintable():
        raise RuntimeError("Invalid union record")
    return str(value)


class UnionReports:
    reports = (
        Report(TOOLS[0], "Union vendors",
               "Annual totals in USD on the latest report for each period, codes 501, 502 and 504–506. "
               "Do not add itemized amounts. A payee name alone cannot establish contractor status.", _VENDOR_FIELDS),
        Report(TOOLS[1], "Filing history",
               "Observed filings and estimates, including terminated unions. An inferred gap cannot establish "
               "a missed filing. Initial receipt and latest report ID may refer to different versions.", _HISTORY_FIELDS),
    )

    def __init__(self, database: Path, release_id: str):
        self.snapshot = Snapshot(database, release_id)

    def release(self):
        return self.snapshot.release()

    def run(self, tool, values, *, limit=_LIMIT):
        sql, params = _query(tool, values, limit=limit)
        vendor = tool == TOOLS[0]
        columns, headers, allowed = ((_VENDOR_OUTPUT, specialist.VENDOR_HEADERS, _VENDOR) if vendor else
                                     (_HISTORY_OUTPUT, specialist.COMPLIANCE_HEADERS, _HISTORY))
        shown, evidence, verified = [], [], set()
        partial = False
        size = 0
        functions = ("coalesce", "like") if vendor else ("coalesce",)
        with self.snapshot.open(set(allowed), columns=allowed, functions=functions) as db:
            for result in db.execute(sql, params):
                if len(shown) == limit:
                    partial = True
                    break
                row = dict(result)
                if vendor:
                    _payee(db, row, verified)
                shown.append(tuple(_display(row[k]) for k in columns))
                size += sum(len(v.encode()) for v in shown[-1])
                if size > 16 * 1024 * 1024:
                    raise RuntimeError("Report too large")
                # Project one visible record. The native header layout also
                # has fields we deliberately omit, including guessed EINs.
                record = tuple(row.get(k) for k in headers)
                fields = specialist.evidence("irs990", tool, headers, [record], 1)
                evidence.append(observation("irs990", fields) if fields else None)
        return Batch(columns, tuple(shown), tuple(evidence), partial)
