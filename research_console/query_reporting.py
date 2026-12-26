"""Selected public CFOR observations. No private reviews, notes or legal rules."""

from datetime import date
import re

from .cfor_matching import text
from .module_api import Field, Report
from .module_committees import _columns
from .module_query import Query, QueryGroup


TOOLS = ("penalty_notices", "reporting_review")
_STATUSES = (
    "Case Closed - Payment Received", "Case Closed - Penalty Waived/Mitigation",
    "Case Closed - Under Penalty Threshold", "Case Closed - No Violation",
    "Final Order Issued - Penalty Assessed", "Referred to Collections",
)
_VIOLATIONS = ("Late", "Insufficient", "Late and Insufficient")
_ID_HINT = "Up to 20 numeric IDs separated by spaces or commas. Keep leading zeros."
_DATES = (
    Field("start_date", "From", "Inclusive start date, YYYY-MM-DD.", False, 10),
    Field("end_date", "Through", "Inclusive end date, YYYY-MM-DD.", False, 10),
)
_PENALTY_FIELDS = (
    Field("filer_ids", "Filer IDs", _ID_HINT + " Or choose a status or violation year.", False, 256),
    Field("filer_name", "Filer name", "Match the notice or a recorded name for the same filer ID.", False),
    Field("violation", "Notice category", "Use the source's classification.", False, 32,
          (("", "Any category"), *((s, s) for s in _VIOLATIONS))),
    Field("status", "Case status", "Include closed and waived cases unless filtered.", False, 64,
          (("", "Any status"), *((s, s) for s in _STATUSES))),
    Field("violation_year", "Violation year", "Separate from the year of the final order.", False, 4),
    *_DATES,
    Field("min_penalty", "Minimum penalty", "USD, e.g. 100.", False, 16),
    Field("max_penalty", "Maximum penalty", "USD, e.g. 250.50.", False, 16),
)
_PENALTY_HEADERS = tuple("""case_number filer_name filer_id violation penalty_amount status final_order_date
    violation_month violation_year transaction_count first_transaction_date last_transaction_date""".split())
_PENALTY_COLUMNS = {"campaign_finance_penalties": _columns(
    "case_number filer_name filer_id violation penalty_amount status final_order_date violation_month violation_year")}

# These are public data predicates from reporting_observations_v2.json.
# Carry the source rule ID through downloads, without severity or finding IDs.
_TIMING = "recorded_filing_after_due_date"
_CLUSTER = "bulk_late_filing_cluster"
_AMOUNT = "material_transaction_version_change"
_REVISION = "amended_committee_or_purpose"
_ORDER = "penalty_status_needs_attention"
_REVIEW_FIELDS = (
    Field("filer_ids", "Filer IDs", _ID_HINT, True, 256),
    Field("rule_id", "Observation", "Dates filter current transactions or final orders.", False, 48,
          (("", "Recorded filing after due date"), (_CLUSTER, "Same-day filing clusters"),
           (_AMOUNT, "Amount, name, type or date changes"), (_REVISION, "Committee or purpose changes"),
           (_ORDER, "Assessed or referred notices"))),
    *_DATES,
    Field("min_delay_days", "Minimum days after due date", "Timing and clusters only. Default 7.", False, 4),
    Field("min_cluster_count", "Minimum cluster count", "Clusters only. Default 10.", False, 5),
    Field("min_amount_change", "Minimum amount change", "Amount changes only. Default 100 USD.", False, 14),
)
_TRANSACTION_COLUMNS = _columns("""source_record_id tran_id original_id tran_status filer_id filer
    contributor_payee contributor_payee_norm contributor_payee_committee_id purpose_codes subtype
    amount_num has_amount_issue tran_date_iso filed_date_iso due_date_iso source_process_status
    source_transaction_history_id version_count version_rank chain_integrity_flags is_default_visible
    is_active_current is_complete is_deleted source_nondisclosure_rsn""")


def _scope(v, prefix, column):
    clauses, params = [], []
    if v["filer_ids"]:
        ids = re.split(r" *, *| +", v["filer_ids"])
        if len(ids) > 20 or any(not re.fullmatch("[0-9]{1,32}", i) for i in ids):
            raise ValueError("Invalid filer IDs")
        params.extend(dict.fromkeys(ids))
        clauses.append(f"{prefix}.filer_id IN (" + ",".join("?" for _ in params) + ")")
    for field, op in (("start_date", ">="), ("end_date", "<=")):
        if value := v[field]:
            if date.fromisoformat(value).isoformat() != value:
                raise ValueError("Expected calendar date")
            clauses.append(f"{prefix}.{column}{op}?")
            params.append(value)
    if v["end_date"] and v["start_date"] > v["end_date"]:
        raise ValueError("Invalid date range")
    return clauses, params


def _money(value):
    if not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,2})?", value):
        raise ValueError("Invalid dollar amount")
    return float(value)


def _notices(v):
    clauses, params = _scope(v, "p", "final_order_date")
    if v["filer_ids"]:
        index = "idx_penalties_filer_date"
    elif v["status"]:
        index = "idx_penalties_status"
    elif v["violation_year"]:
        index = "idx_penalties_violation_year"
    else:
        raise ValueError("Choose a filer, year or status")
    if v["violation_year"]:
        if not re.fullmatch(r"[0-9]{4}", v["violation_year"]) or not 2023 <= int(v["violation_year"]) <= 2100:
            raise ValueError("Invalid notice year")
        clauses.append("p.violation_year=?")
        params.append(int(v["violation_year"]))
    for field in ("violation", "status"):
        if v[field]:
            clauses.append(f"p.{field}=?")
            params.append(v[field])
    if v["filer_name"]:
        normalized = text(v["filer_name"])
        if not normalized:
            raise ValueError("Enter a filer name")
        raw = v["filer_name"].strip().lower().replace("!", "!!").replace("%", "!%").replace("_", "!_")
        clauses.append("""(EXISTS (SELECT 1 FROM main.filers f INDEXED BY idx_filers_filer_id
             WHERE f.filer_id=p.filer_id AND f.filer_norm LIKE ?) OR lower(p.filer_name) LIKE ? ESCAPE '!')""")
        params.extend((f"%{normalized}%", f"%{raw}%"))
    low = _money(v["min_penalty"]) if v["min_penalty"] else None
    high = _money(v["max_penalty"]) if v["max_penalty"] else None
    if low is not None and high is not None and low > high:
        raise ValueError("Invalid penalty range")
    for bound, op in ((low, ">="), (high, "<=")):
        if bound is not None:
            clauses.append(f"p.penalty_amount{op}?")
            params.append(bound)
    # The filer summary is per recorded name. Joining it directly would
    # multiply notices when a committee changed its name.
    names = "FROM main.filers f INDEXED BY idx_filers_filer_id WHERE f.filer_id=p.filer_id"
    sql = f"""SELECT p.case_number AS case_number,p.filer_name AS filer_name,p.filer_id AS filer_id,
        p.violation AS violation,printf('%,.2f',p.penalty_amount) AS penalty_amount,p.status AS status,
        p.final_order_date AS final_order_date,p.violation_month AS violation_month,p.violation_year AS violation_year,
        coalesce((SELECT sum(f.transaction_count) {names}),0) AS transaction_count,
        (SELECT min(f.first_tran_date) {names}) AS first_transaction_date,
        (SELECT max(f.last_tran_date) {names}) AS last_transaction_date
        FROM main.campaign_finance_penalties p INDEXED BY {index}
        WHERE {" AND ".join(clauses)}
        ORDER BY p.final_order_date DESC,p.case_number DESC"""
    return sql, tuple(params), _PENALTY_HEADERS


def _public(alias):
    return f"""{alias}.is_complete=1 AND {alias}.is_deleted=0 AND {alias}.has_amount_issue=0
        AND {alias}.source_process_status='Complete' COLLATE NOCASE
        AND coalesce({alias}.source_nondisclosure_rsn,'')='' AND coalesce({alias}.chain_integrity_flags,'')=''
        AND length({alias}.tran_id) BETWEEN 1 AND 32 AND {alias}.tran_id NOT GLOB '*[^0-9]*'
        AND NOT EXISTS (SELECT 1 FROM main.transactions_all x INDEXED BY idx_tran_id
            WHERE x.tran_id={alias}.tran_id AND x.source_record_id<>{alias}.source_record_id)"""


# Only a complete standalone original or an unambiguous direct pair is
# supported. Never treat the amendment dates as a substitute for a missing
# original. Longer chains require the dedicated history reader.
_RECORDS = f"""FROM main.transactions_all t INDEXED BY idx_filer_date_subtype_amount
    LEFT JOIN main.transactions_all p INDEXED BY idx_tran_id
      ON t.tran_status='Amended' AND p.tran_id=t.source_transaction_history_id
        AND p.tran_id=t.original_id AND t.tran_id<>p.tran_id AND p.original_id=t.original_id
        AND p.filer_id=t.filer_id AND p.tran_status='Original'
        AND p.is_default_visible=0 AND p.is_active_current=0 AND p.version_rank=2 AND p.version_count=2
        AND coalesce(p.source_transaction_history_id,'')='' AND {_public("p")}
    WHERE t.is_default_visible=1 AND t.is_active_current=1 AND t.version_rank=1 AND {_public("t")}
        AND ((t.tran_status='Original' AND t.original_id=t.tran_id AND t.version_count=1
              AND coalesce(t.source_transaction_history_id,'')='')
          OR (t.tran_status='Amended' AND t.version_count=2 AND p.tran_id IS NOT NULL))
        AND NOT EXISTS (SELECT 1 FROM main.transactions_all x INDEXED BY idx_original_id
            WHERE x.original_id=t.original_id AND x.source_record_id<>t.source_record_id
              AND x.source_record_id IS NOT p.source_record_id)
    """


def _threshold(value, default, low, high):
    if not value:
        return default
    if not re.fullmatch("[0-9]+", value) or not low <= int(value) <= high:
        raise ValueError("Invalid threshold")
    return int(value)

def _review(v):
    rule = v["rule_id"] or _TIMING
    if ((v["min_delay_days"] and rule not in (_TIMING, _CLUSTER))
            or (v["min_cluster_count"] and rule != _CLUSTER)
            or (v["min_amount_change"] and rule != _AMOUNT)):
        raise ValueError("Select filters for this observation")
    prefix = "'2026.12-v2' AS ruleset_version,? AS rule_id"
    if rule == _ORDER:
        clauses, params = _scope(v, "p", "final_order_date")
        sql = f"""SELECT {prefix},p.final_order_date AS observation_date,p.filer_name AS filer_name,
            p.filer_id AS filer_id,p.case_number AS case_number,p.penalty_amount AS amount,p.status AS status,
            p.violation AS violation,p.violation_month AS violation_month,p.violation_year AS violation_year
            FROM main.campaign_finance_penalties p INDEXED BY idx_penalties_filer_date
            WHERE {" AND ".join(clauses)} AND p.status IN (?,?)
            ORDER BY p.final_order_date DESC,p.penalty_amount DESC,p.case_number"""
        headers = "observation_date filer_name filer_id case_number amount status violation violation_month violation_year"
        params.extend(_STATUSES[-2:])
    else:
        clauses, params = _scope(v, "t", "tran_date_iso")
        source = _RECORDS + " AND " + " AND ".join(clauses)
        if rule in (_TIMING, _CLUSTER):
            params.append(_threshold(v["min_delay_days"], 7, 1, 5000))
            sql, headers = _timing(rule, prefix, source)
            if rule == _CLUSTER:
                params.append(_threshold(v["min_cluster_count"], 10, 2, 10000))
        else:
            sql, headers = _changes(rule, prefix, source)
            if rule == _AMOUNT:
                minimum = _money(v["min_amount_change"] or "100")
                if minimum > 1e9:
                    raise ValueError("Invalid amount change")
                params.append(minimum)
    return sql, (rule, *params), ("ruleset_version", "rule_id", *headers.split())


def _timing(rule, prefix, source):
    # Select both dates from one version. Coalescing the dates independently
    # would accidentally pair a current filing date with a prior due date.
    records = f"""SELECT t.filer_id AS filer_id,t.filer AS filer_name,t.tran_id AS transaction_id,
        t.original_id AS original_id,t.amount_num AS amount,t.subtype AS subtype,t.tran_date_iso AS transaction_date,
        CASE WHEN p.tran_id IS NULL THEN t.tran_date_iso ELSE p.tran_date_iso END AS original_date,
        CASE WHEN p.tran_id IS NULL THEN t.filed_date_iso ELSE p.filed_date_iso END AS observation_date,
        CASE WHEN p.tran_id IS NULL THEN t.due_date_iso ELSE p.due_date_iso END AS recorded_due_date,
        CASE WHEN p.tran_id IS NULL THEN t.tran_id ELSE p.tran_id||','||t.tran_id END AS transaction_ids
        {source}"""
    timed = f"""SELECT a.*,julianday(observation_date)-julianday(recorded_due_date) AS days
                FROM ({records}) a"""
    if rule == _TIMING:
        headers = """observation_date filer_name filer_id transaction_ids original_id subtype amount days_after_due
                     transaction_date original_date recorded_due_date"""
        sql = f"""SELECT {prefix},observation_date,filer_name,filer_id,transaction_ids,original_id,subtype,
            amount,cast(days AS INTEGER) AS days_after_due,transaction_date,original_date,recorded_due_date
            FROM ({timed}) WHERE days>=?
            ORDER BY days DESC,abs(amount) DESC,transaction_id"""
    else:
        headers = """observation_date filer_name filer_id transaction_ids amount days_after_due cluster_count
                     first_transaction_date last_transaction_date max_days_after_due"""
        sql = f"""SELECT {prefix},date(a.observation_date) AS observation_date,max(filer_name) AS filer_name,
            filer_id,group_concat(transaction_ids ORDER BY transaction_id) AS transaction_ids,
            sum(amount) AS amount,cast(avg(days) AS INTEGER) AS days_after_due,count(transaction_id) AS cluster_count,
            min(original_date) AS first_transaction_date,max(original_date) AS last_transaction_date,
            cast(max(days) AS INTEGER) AS max_days_after_due FROM ({timed}) a
            WHERE days>=? GROUP BY filer_id,date(a.observation_date) HAVING count(transaction_id)>=?
            ORDER BY cluster_count DESC,max_days_after_due DESC,observation_date DESC,filer_id"""
    return sql, headers


def _changes(rule, prefix, source):
    headers = "observation_date filer_name filer_id transaction_ids original_id subtype amount "
    sql = f"""SELECT {prefix},t.filed_date_iso AS observation_date,t.filer AS filer_name,t.filer_id AS filer_id,
        p.tran_id||', '||t.tran_id AS transaction_ids,t.original_id AS original_id,t.subtype AS subtype,
        t.amount_num AS amount,"""
    if rule == _AMOUNT:
        headers += """prior_amount prior_counterparty current_counterparty prior_subtype prior_transaction_date
                      transaction_date amount_change changed_party"""
        sql += f"""p.amount_num AS prior_amount,p.contributor_payee AS prior_counterparty,
            t.contributor_payee AS current_counterparty,p.subtype AS prior_subtype,
            p.tran_date_iso AS prior_transaction_date,t.tran_date_iso AS transaction_date,
            abs(t.amount_num-p.amount_num) AS amount_change,
            coalesce(t.contributor_payee_norm,'')<>coalesce(p.contributor_payee_norm,'') AS changed_party
            {source} AND t.tran_status='Amended'
            AND ((amount_change>0 AND amount_change>=?) OR changed_party
                 OR coalesce(t.subtype,'')<>coalesce(p.subtype,'')
                 OR coalesce(t.tran_date_iso,'')<>coalesce(p.tran_date_iso,''))
            ORDER BY amount_change DESC,observation_date DESC,t.tran_id"""
    else:
        headers += "old_party new_party old_purpose new_purpose"
        sql += f"""nullif(trim(p.contributor_payee_committee_id),'') AS old_party,
            nullif(trim(t.contributor_payee_committee_id),'') AS new_party,
            nullif(trim(p.purpose_codes),'') AS old_purpose,nullif(trim(t.purpose_codes),'') AS new_purpose
            {source} AND t.tran_status='Amended'
            AND (old_party<>new_party OR lower(old_purpose)<>lower(new_purpose))
            ORDER BY (old_party<>new_party) IS TRUE DESC,abs(t.amount_num) DESC,t.tran_id"""
    return sql, headers


class ReportingQueries(QueryGroup):
    queries = (
        Query(Report(TOOLS[0], "Penalty notices",
                     "One row per final order. Check the case status, including waived and no-violation outcomes. "
                     "Dates filter final orders. Transaction counts cover all recorded names for each filer.",
                     _PENALTY_FIELDS), _notices,
              _PENALTY_COLUMNS | {"filers": _columns("filer_id filer_norm transaction_count first_tran_date last_tran_date")},
              ("lower", "like", "printf", "coalesce", "sum", "max", "min")),
        Query(Report(TOOLS[1], "Reporting observations",
                     "Public records only. Timing and changes cover complete original filings and single direct "
                     "amendments. Longer or uncertain chains are omitted. Private review exclusions do not apply. "
                     "Use the source filings to assess each lead.", _REVIEW_FIELDS),
              _review, _PENALTY_COLUMNS | {"transactions_all": _TRANSACTION_COLUMNS},
              ("coalesce", "length", "glob", "julianday", "abs", "date", "group_concat", "count",
               "avg", "sum", "max", "min", "lower", "nullif", "trim")),
    )
