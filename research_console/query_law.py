"""CFOR 2026.08-v1 field-level leads on verified, public filing chains.

The reviewed definitions and citations come from CFOR's
rules/oregon_law_review_v1.json. Never load a rule file or a review store at
runtime. This projection omits personal actions, exclusions and finding IDs.
"""

from datetime import date
from math import isfinite
import re
from typing import NamedTuple

from .module_api import Batch, Field, Report
from .module_committees import _columns
from .module_query import _cell, _validated
from .module_snapshot import Snapshot
from .query_reporting import _RECORDS, _scope


TOOL = "oregon_law_review"
VERSION = "2026.08-v1"
_VERIFIED = "2026-08-05"
_START, _END = "2025-01-01", "2026-01-28"
_MAX_INPUT = 5000
_MAX_PAIRS = 512
_HEADERS = tuple("""ruleset_version result_state severity rule_id rule_name observation_level
    transaction_date filer_name filer_id transaction_id counterparty subtype amount calendar_year_aggregate
    recorded_filed_date recorded_due_date fields_to_review evidence_summary citation limitations
    evidence_ids original_id ruleset_verified_on supported_start supported_end citation_sources""".split())
_SOURCES = (
    "Oregon Revised Statutes, Chapter 260 (2025 Edition with 2026 session notices) · "
    "https://www.oregonlegislature.gov/bills_laws/ors/ors260.html · "
    "Oregon Campaign Finance Manual, Rev. 01/2025 · "
    "https://sos.oregon.gov/elections/Documents/campaign-finance.pdf"
)


class _Rule(NamedTuple):
    name: str
    level: str
    citation: str
    limitations: str


_RULES = {
    "or_recorded_filing_after_due": _Rule(
        "Recorded filing after ORESTAR due date", "transaction",
        "ORS 260.057(2)-(5); pp. 14-26",
        "The rule uses the due date recorded in the ORESTAR export. Committee election activity, special "
        "schedules, corrections, and the original filing history are not independently reconstructed. An "
        "amended row may reflect the amendment filing rather than the first filing."),
    "or_contributor_detail_over_100": _Rule(
        "Contributor detail after calendar-year aggregate exceeds $100", "transaction",
        "ORS 260.083(1)(a); ORS 260.085; pp. 14 and 71-73",
        "A missing occupation or employer is not by itself evidence of a violation. ORS 260.085 permits a "
        "documented written-request process that is not visible in the public transaction export. ORESTAR's "
        "miscellaneous $100-and-under buckets are excluded because their totals can represent multiple "
        "unitemized contributors. Identity normalization and committee-entered aggregate values can also "
        "require verification."),
    "or_payee_detail_over_100": _Rule(
        "Payee and purpose detail after calendar-year aggregate exceeds $100", "transaction",
        "ORS 260.083(1)(b); pp. 14 and 71-73",
        "CFOR tests whether public export fields are populated; it does not decide whether supplied language "
        "is substantively sufficient or whether multiple payee records should be aggregated as one entity. "
        "ORESTAR's miscellaneous $100-and-under buckets are excluded because their totals can represent "
        "multiple unitemized payees."),
    "or_required_description_missing": _Rule(
        "Purpose or subtype marked as requiring description", "transaction",
        "ORS 260.083(1)(b) and (3)-(4); pp. 52-54",
        "The rule follows ORESTAR labels and the manual’s listed description requirements. It checks for a "
        "blank public description, not the quality or truth of a supplied description."),
    "or_loan_terms_missing": _Rule(
        "Loan lender or terms fields missing", "loan transaction",
        "ORS 260.056; ORS 260.083(1)(c); Loan transaction instructions",
        "The public export does not establish whether a written agreement was retained or whether all "
        "cosigner and guarantor information was separately documented. A zero-interest loan is complete only "
        "when zero is expressly reported."),
    "or_in_kind_cross_report": _Rule(
        "Committee-sourced in-kind cross-report check", "in-kind transaction",
        "ORS 260.064; ORS 260.083(3)-(4); ORS 260.095; In-kind contribution and transaction-association instructions",
        "The export does not expose every transaction association or notice between committees. An original "
        "expenditure may name a vendor rather than the beneficiary committee. Therefore, no exact mirror "
        "produces cannot_evaluate, not a potential-issue result."),
}
_TIMING, _DONOR, _PAYEE, _DESCRIPTION, _LOAN, _KIND = _RULES
_REPORT = Report(
    TOOL, "Oregon law review",
    "CFOR 2026.08-v1 disclosure checks for 2025-01-01 through 2026-01-28. These leads cannot establish a "
    "violation. Check corrections, exemptions and private records. Only public originals and single direct "
    "amendments with verified history are included. Personal exclusions do not apply. Narrow the dates if "
    "more than 5,000 records or 512 in-kind comparisons qualify.",
    (Field("filer_ids", "Filer IDs", "Up to 20 numeric IDs separated by commas or spaces. Keep leading zeros.",
           maximum=256),
     Field("rule_id", "Review criterion", "Choose an individual detail rule to include missing annual totals. "
           "The in-kind comparison runs only when selected.", False, 48,
           (("", "All five actionable checks"), *((key, rule.name) for key, rule in _RULES.items()))),
     Field("start_date", "Transaction start", "YYYY-MM-DD. Current transaction dates from 2025-01-01.", False, 10),
     Field("end_date", "Transaction end", "YYYY-MM-DD. Through 2026-01-28 inclusive.", False, 10),
     Field("min_late_hours", "Minimum hours after due date", "Timing only. Default 0.1, maximum 120000.",
           False, 8)),
)

# Source text for addresses, employment, descriptions and loan terms must
# never leave SQLite. Test only for missing values in those fields.
_FLAGS = """addr_line1 city county state occptn_txt emp_name emp_city emp_state
    purp_desc intrst_rate pymt_sched_txt""".split()
_MISSING = ", ".join(f"nullif(trim(t.{column}),'') IS NULL AS missing_{column}" for column in _FLAGS)
_PUBLIC = _columns("""source_record_id tran_id original_id tran_status filer_id filer contributor_payee
    contributor_payee_committee_id purpose_codes subtype amount_num aggregate_amount_num has_amount_issue
    tran_date_iso filed_date_iso due_date_iso source_process_status source_transaction_history_id version_count
    version_rank chain_integrity_flags is_default_visible is_active_current is_complete is_deleted
    source_nondisclosure_rsn transaction_direction book_type not_employed self_employed""")
_EDGE_COLUMNS = _columns("""transaction_id transaction_date source_committee_id target_committee_id
    amount reporter_role subtype reporter_committee_id source_line_number""")
_FUNCTIONS = ("trim", "nullif", "coalesce", "length", "glob", "like", "julianday", "abs")
_SQL = f"""SELECT t.tran_id AS tx, t.filer AS name, t.filer_id AS filer_id, t.tran_date_iso AS day,
    t.original_id AS original_id, t.contributor_payee AS party, t.subtype AS subtype, t.amount_num AS amount,
    t.aggregate_amount_num AS aggregate, t.transaction_direction AS direction, t.book_type AS book,
    t.filed_date_iso AS filed, t.due_date_iso AS due, p.tran_date_iso AS prior,
    p.filed_date_iso AS original_filed, p.due_date_iso AS original_due,
    24.0 * (CASE WHEN p.tran_id IS NULL THEN julianday(t.filed_date_iso)-julianday(t.due_date_iso)
                 ELSE julianday(p.filed_date_iso)-julianday(p.due_date_iso) END) AS hours,
    nullif(trim(t.contributor_payee),'') IS NULL AS missing_name,
    coalesce(t.contributor_payee,'') LIKE 'Miscellaneous%$100%' AS misc,
    t.not_employed='Y' AS unemployed, t.self_employed='Y' AS self_employed,
    nullif(trim(t.purpose_codes),'') IS NULL AS missing_codes,
    t.purpose_codes LIKE '%(need description)%' OR
        t.purpose_codes LIKE '%Public Office Holder Expenses%' AS flagged,
    t.purpose_codes AS codes, t.subtype LIKE 'Loan Received%' AS loan,
    t.contributor_payee_committee_id AS other, {_MISSING}
    {_RECORDS}"""


def _options(values):
    if type(values) is dict and values.get("rule_id") == "all":
        values = dict(values, rule_id="")
    v = _validated(_REPORT, values)
    for key in ("start_date", "end_date"):
        if v[key] and date.fromisoformat(v[key]).isoformat() != v[key]:
            raise ValueError("Expected a calendar date")
    v["start_date"] = max(_START, v["start_date"])
    v["end_date"] = min(_END, v["end_date"] or _END)
    clauses, params = _scope(v, "t", "tran_date_iso")
    hours = v["min_late_hours"] or "0.1"
    if (v["min_late_hours"] and v["rule_id"] not in ("", _TIMING)
            or not re.fullmatch(r"[0-9]{1,6}(?:\.[0-9])?", hours) or not 0.1 <= float(hours) <= 120000):
        raise ValueError("Invalid filing delay")
    if v["rule_id"] == _KIND:
        clauses += ["t.subtype='In-Kind Contribution'", "nullif(trim(t.contributor_payee_committee_id),'') IS NOT NULL"]
    return v["rule_id"], float(hours), " AND ".join(clauses), params


def _detail(row, donor):
    missing = []
    if row["missing_name"]:
        missing.append("contributor name" if donor else "payee name")
    if donor:
        if row["missing_addr_line1"]:
            missing.append("street address")
        if row["missing_city"]:
            missing.append("city")
    elif row["missing_city"] and row["missing_county"]:
        missing.append("city or county")
    if row["missing_state"]:
        missing.append("state")
    employment_only = donor and not missing
    if donor and row["book"] in ("Individual", "Candidate & Immediate Family", "Candidate's Immediate Family"):
        if not row["unemployed"]:
            if row["missing_occptn_txt"]:
                missing.append("occupation or not-employed indicator")
            if not row["self_employed"]:
                for field, label in (("emp_name", "employer name"), ("emp_city", "employer city"),
                                     ("emp_state", "employer state")):
                    if row["missing_" + field]:
                        missing.append(label)
    elif not donor and row["missing_codes"] and row["missing_purp_desc"]:
        missing.append("purpose or description")
    if not missing:
        return
    aggregate = row["aggregate"]
    uncertain = employment_only or aggregate is None
    state = "additional_facts_needed" if uncertain else "potential_issue"
    severity = "review" if uncertain or not donor and len(missing) == 1 else "attention"
    kind = "contributor" if donor else "payee"
    basis = (f"Reported calendar-year aggregate ${aggregate:,.2f}." if aggregate is not None else
             f"Annual aggregate unavailable. Single transaction ${row['amount']:,.2f}. Verify applicability.")
    yield (_DONOR if donor else _PAYEE, state, severity, ", ".join(missing),
           f"{basis} Public {kind} fields are blank." + (f" Book type {row['book'] or '(blank)'}." if donor else ""),
           row["tx"])


def _checks(r, selected, threshold):
    tx = r["tx"]
    if selected in ("", _TIMING) and r["hours"] is not None and r["hours"] >= threshold:
        amended = tx != r["original_id"]
        if not amended or r["prior"] and _START <= r["prior"] <= _END:
            hours = r["hours"]
            level = "high_attention" if hours >= 4320 else "attention" if hours >= 720 else "review"
            basis = (f"Original {r['original_id']} dated {r['prior']} was later amended by {tx}. "
                     "Dates refer to the original." if amended else f"Original {tx} dated {r['day']}.")
            yield (_TIMING, "potential_issue", level, "filing timing",
                   f"{basis} Recorded filing and due dates differ by approximately {hours:,.1f} hours.",
                   f"{r['original_id']},{tx}" if amended else tx)
    if not r["misc"] and (r["aggregate"] is not None and r["aggregate"] > 100
                          or selected in (_DONOR, _PAYEE) and r["aggregate"] is None and (r["amount"] or 0) > 100):
        if selected in ("", _DONOR) and r["direction"] == "money_in":
            yield from _detail(r, True)
        if selected in ("", _PAYEE) and r["direction"] == "money_out":
            yield from _detail(r, False)
    if selected in ("", _DESCRIPTION) and r["missing_purp_desc"] and (
            r["flagged"] or r["subtype"] in ("Miscellaneous Other Disbursement", "Cash Balance Adjustment",
                                             "Personal Expenditure Balance Adjustment")
            or r["subtype"] == "In-Kind Contribution" and r["missing_codes"]):
        reason = r["codes"] or r["subtype"] or "transaction classification"
        yield (_DESCRIPTION, "potential_issue", "attention", "description",
               f"Transaction {tx} uses {reason!r}. Its public description field is blank.", tx)
    if selected in ("", _LOAN) and r["loan"]:
        missing = [label for key, label in (("name", "lender name"), ("intrst_rate", "interest rate"),
                                           ("pymt_sched_txt", "repayment schedule")) if r["missing_" + key]]
        if missing:
            yield (_LOAN, "potential_issue", "attention", ", ".join(missing),
                   f"Transaction {tx} has blank loan disclosure fields in the public export.", tx)


# Never turn an omitted or nonpublic rival into a unique match. A candidate
# pair must agree with both transactions, including the reporting side,
# source line, amount and subtype, under the same direct-history safeguards.
_EDGES = """SELECT transaction_id,reporter_role,reporter_committee_id,subtype,source_line_number,amount
    FROM main.committee_money_edges INDEXED BY idx_money_edges_pair_date_amount
    WHERE source_committee_id=? AND target_committee_id=? AND transaction_date=? AND abs(amount-?)<0.005
    LIMIT 3"""
_PAIR = """t.filer_id=? AND t.contributor_payee_committee_id=? AND t.transaction_direction=?
    AND t.tran_date_iso=? AND abs(t.amount_num-?)<0.005"""
_RIVAL = f"""SELECT t.tran_id FROM main.transactions_all t INDEXED BY idx_filer_date_subtype_amount
    WHERE {_PAIR} AND t.is_active_current=1 AND t.is_complete=1 LIMIT 2"""
_CONFIRMED = f"""SELECT t.tran_id,t.filer_id,t.subtype,t.source_line_number,t.amount_num
    {_RECORDS} AND {_PAIR} LIMIT 2"""


def _kind(db, r):
    sender, recipient, day, amount = r["other"], r["filer_id"], r["day"], r["amount"]
    edges = db.execute(_EDGES, (sender, recipient, day, amount)).fetchall()
    unavailable = (_KIND, "cannot_evaluate", "information", "transaction association and originating expenditure",
                   "No unique verified same-date, same-amount committee pair. The public records do not "
                   "establish whether an originating expenditure exists.", r["tx"])
    if (len(edges) != 2 or sender == recipient or not amount or amount <= 0
            or {e[1] for e in edges} != {"source", "target"}):
        return unavailable
    for role, filer, party, direction in (("target", recipient, sender, "money_in"),
                                           ("source", sender, recipient, "money_out")):
        edge = next(e for e in edges if e[1] == role)
        args = (filer, party, direction, day, amount)
        if len(db.execute(_RIVAL, args).fetchall()) != 1:
            return unavailable
        hit = db.execute(_CONFIRMED, args).fetchall()
        if (len(hit) != 1 or tuple(hit[0]) != (edge[0], *edge[2:])
                or role == "target" and edge[0] != r["tx"]):
            return unavailable
    source = next(e for e in edges if e[1] == "source")
    if not source[3]:
        return unavailable
    consistent = "in-kind" in _cell(source[3]).casefold()
    return (_KIND, "appears_consistent" if consistent else "cannot_evaluate", "information",
            "transaction association and subtype",
            f"Source report {source[0]} ({source[3]}) has the same date and amount. "
            "The public fields do not establish an association.",
            f"{r['tx']},{source[0]}" if consistent else r["tx"])


def _money(value):
    return "" if value is None else f"{value:,.2f}"


def _project(r, result):
    key, state, severity, missing, basis, evidence = result
    rule = _RULES[key]
    original = key == _TIMING and r["tx"] != r["original_id"]
    filed, due = (r["original_filed"], r["original_due"]) if original else (r["filed"], r["due"])
    output = (VERSION, state, severity, key, rule.name, rule.level, r["day"], r["name"], r["filer_id"],
              r["tx"], r["party"], r["subtype"], _money(r["amount"]), _money(r["aggregate"]),
              (filed or "")[:19], (due or "")[:19], missing, basis, rule.citation, rule.limitations,
              evidence, r["original_id"], _VERIFIED, _START, _END, _SOURCES)
    return tuple(_cell(v) for v in output)


def _rank(entry):
    r, (key, state, severity, *_) = entry
    day = -date.fromisoformat(r["day"]).toordinal()
    amount = abs(r["amount"] or 0)
    if key == _TIMING:
        order = (-r["hours"], -amount)
    elif key in (_DONOR, _PAYEE):
        order = tuple(-n if n is not None else float("inf") for n in (r["aggregate"], r["amount"])) + (day,)
    elif key == _KIND:
        order = (day, -amount)
    else:
        order = (-amount, day)
    return (("potential_issue", "additional_facts_needed", "cannot_evaluate", "appears_consistent").index(state),
            ("high_attention", "attention", "review", "information").index(severity), key, order, r["tx"])


class LawQueries:
    reports = (_REPORT,)

    def __init__(self, database, release_id):
        self._snapshot = Snapshot(database, release_id)

    def release(self):
        return self._snapshot.release()

    def run(self, tool, values, *, limit=25):
        if tool != TOOL or type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("Invalid review request")
        selected, hours, scope, params = _options(values)
        maximum = _MAX_PAIRS if selected == _KIND else _MAX_INPUT
        columns = {"transactions_all": _PUBLIC | _columns(" ".join(_FLAGS))}
        if selected == _KIND:
            columns["transactions_all"] |= _columns("source_line_number")
            columns["committee_money_edges"] = _EDGE_COLUMNS
        leads, budget = [], 8 * 1024**2
        with self._snapshot.open(columns, functions=_FUNCTIONS, columns=columns) as db:
            data = db.execute(_SQL + " AND " + scope + " LIMIT ?", (*params, maximum + 1))
            for index, row in enumerate(data):
                if index == maximum:
                    raise ValueError("Narrow the transaction dates or filer IDs")
                budget -= sum(len(_cell(v).encode()) for v in row)
                if budget < 0:
                    raise RuntimeError("Review input too large")
                for field in ("amount", "aggregate", "hours"):
                    value = row[field]
                    if value is not None and (type(value) not in (float, int) or not isfinite(value)):
                        raise RuntimeError("Invalid reported number")
                findings = (_kind(db, row),) if selected == _KIND else _checks(row, selected, hours)
                leads.extend((row, item) for item in findings)
        leads.sort(key=_rank)
        budget, rows = (256 * 1024 if limit <= 25 else 16 * 1024**2), []
        for row, result in leads[:limit]:
            cells = _project(row, result)
            budget -= sum(len(v.encode()) for v in cells)
            if budget < 0:
                raise RuntimeError("Review output too large")
            rows.append(cells)
        return Batch(_HEADERS, tuple(rows), (None,) * len(rows), len(leads) > limit)
