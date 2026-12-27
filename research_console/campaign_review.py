"""A temporary reading aid for one checked public CFOR result, with no store access."""

from dataclasses import dataclass
import re

from . import query_activity, query_flows, query_law, query_patterns, query_reporting, query_spending
from .outside_review import FILING as OUTSIDE_FILING
from .module_committees import _id


@dataclass(frozen=True, slots=True, repr=False)
class Worksheet:
    committees: tuple[str, ...]
    transactions: tuple[str, ...]
    caution: str
    facts: tuple[tuple[str, str], ...]


# Only selected facts are highlighted. The host also shows the unmodified row.
_PROFILES = {
    "investigation_patterns": (
        "pattern_type first_date last_date amount_1 amount_2 b_receipt_date b_payment_date "
        "date_order competing_paths first_reports second_reports possible_reversal_ids review_queue",
        "Dates start with each group’s earliest report. Check both legs and any reversals. "
        "Similar amounts cannot establish that the same funds moved twice."),
    "rapid_transfers": (
        "first_date last_date receipt payment days_between date_order context_coverage "
        "first_reports second_reports possible_reversal_ids review_queue",
        "Compare the intermediary’s own receipt and payment with other cash activity. "
        "Scheduled payments or other funds could explain the timing."),
    "contribution_clusters": (
        "pattern_type first_date recipient reported_employer distinct_names matching_reports "
        "total_reported amounts_and_names evidence_quality next_check",
        "Names and employment are unverified. A common event or payroll schedule could "
        "explain same-day contributions. Verify the source of funds separately."),
    "spending_review": (
        "review_queue first_date last_date payee roles cash_total statement_history payment_details next_check",
        "A payee name match cannot establish identity. Check role dates, invoices and "
        "repayments before counting spending."),
    "committee_activity_patterns": (
        "pattern_type first_date last_date last_supporting_report direction total_amount "
        "distinct_counterparties evidence_quality next_check",
        "Scheduled distributions can produce a burst. Overlapping windows can reuse payments, "
        "and both sides may report the same transfer."),
    "coordination_patterns": (
        "pattern_type first_date last_date last_supporting_report direction receipt_from "
        "receipt_amount total_amount order_of_reports evidence_quality next_check",
        "Timing cannot establish coordination or trace funds. For dispersals the total "
        "covers payouts only. Check other receipts and balances."),
    "oregon_law_review": (
        "rule_name result_state transaction_id original_id transaction_date recorded_filed_date "
        "recorded_due_date subtype amount evidence_summary citation limitations",
        "The screen cannot establish a violation or compliance. Check source filings and "
        "the rule’s coverage. Timing checks use the original filing and due dates."),
    "reporting_review": (
        "observation_date transaction_date original_date prior_transaction_date recorded_due_date "
        "first_transaction_date last_transaction_date original_id subtype prior_subtype amount prior_amount "
        "prior_counterparty current_counterparty old_party new_party old_purpose new_purpose "
        "days_after_due cluster_count case_number status",
        "Timing uses the original filing. Version checks omit longer or uncertain chains. "
        "Verify amendments and current order status before drawing conclusions."),
    "outside_money": (
        "date filed status original_id month first_date last_date start_date end_date subtype "
        "region recipient place location amount selected total unknown",
        "Reported locations cannot establish residence or the source of funds. "
        "Check unknown locations and inspect individual receipts before interpreting totals."),
}
REVIEW_TOOLS = tuple(_PROFILES)

_FIXED = {
    "investigation_patterns": query_flows._PATH_HEADERS,
    "rapid_transfers": query_flows._RAPID_HEADERS,
    "spending_review": query_spending._HEADERS,
    "committee_activity_patterns": query_activity._HEADERS,
    "coordination_patterns": query_activity._HEADERS,
    "oregon_law_review": query_law._HEADERS,
}
_OUTSIDE = {
    query_patterns._RECEIPT: "Individual receipt",
    query_patterns._GEOGRAPHY: "Geographic summary",
    ("month", *query_patterns._MIX): "Monthly summary",
    ("filer_id", "recipient", "names_reported", *query_patterns._MIX): "Recipient summary",
}
# Reporting builds different projections per rule. Never interpret a name as
# an ID, or a penalty case number as a transaction reference.
_REPORTING = {
    query_reporting._TIMING: ("Recorded filing after due date",
                              "transaction_ids original_id subtype amount days_after_due "
                              "transaction_date original_date recorded_due_date"),
    query_reporting._CLUSTER: ("Same-day filing cluster",
                               "transaction_ids amount days_after_due cluster_count "
                               "first_transaction_date last_transaction_date max_days_after_due"),
    query_reporting._AMOUNT: ("Changed transaction",
                              "transaction_ids original_id subtype amount prior_amount prior_counterparty "
                              "current_counterparty prior_subtype prior_transaction_date transaction_date "
                              "amount_change changed_party"),
    query_reporting._REVISION: ("Committee or purpose change",
                                "transaction_ids original_id subtype amount old_party new_party old_purpose new_purpose"),
    query_reporting._ORDER: ("Assessed or referred notice",
                             "case_number amount status violation violation_month violation_year"),
}


def _layout(tool, columns, record):
    """Recognize only the public result layouts, including continuation cells."""
    if tool == "outside_money" and columns == OUTSIDE_FILING:
        return "Reported transaction · outside money trail"
    if tool in _FIXED and columns == _FIXED[tool]:
        return ""
    if tool == "reporting_review" and record.get("rule_id") in _REPORTING:
        title, tail = _REPORTING[record["rule_id"]]
        if columns == tuple(("ruleset_version rule_id observation_date filer_name filer_id " + tail).split()):
            return title
    if tool == "outside_money" and columns[-4:] == ("start_date", "end_date", "subtype", "region"):
        if columns[:-4] in _OUTSIDE:
            return _OUTSIDE[columns[:-4]]
    if tool == "contribution_clusters":
        base = query_patterns._SCREEN
        end = base.index("transaction_ids") + 1
        extra = tuple(f"transaction_ids_{n}" for n in range(2, len(columns) - len(base)))
        if columns == (*base[:end], *extra, *base[end:], "start_date", "end_date"):
            return ""
    raise ValueError("Unrecognized campaign review layout")


def _references(tool, record):
    committees, transactions = [], []
    skipped = False

    def add(target, value, separator=None, count=None, *, maximum=None):
        # A malformed reference field is unavailable as a whole. Do not mine
        # text, dates, reversal annotations or other numbers for partial hits.
        nonlocal skipped
        if not value:
            return
        ids = value.split(separator) if separator else [value]
        if (all(map(_id, ids)) and (count is None or str(len(ids)) == count)
                and (maximum is None or len(ids) <= maximum)):
            target.extend(ids)
        else:
            skipped = True

    for key in ("committee_a_id", "committee_b_id", "committee_c_id", "committee_id",
                "filer_id", "receipt_from", "old_party", "new_party"):
        add(committees, record.get(key))
    add(committees, record.get("counterparty_ids"), ", ", record.get("distinct_counterparties"))
    if tool == "contribution_clusters":
        # _clusters appends this exact, validated suffix after the filed name.
        suffix = re.search(r" \(([0-9]{1,32})\)\Z", record["recipient"])
        if suffix and suffix.start():
            add(committees, suffix[1])
        else:
            skipped = True
        chunks = [v for k, v in record.items() if k.startswith("transaction_ids")]
        while chunks and not chunks[-1]:
            chunks.pop()
        add(transactions, ", ".join(chunks), ", ", record["matching_reports"])
    elif tool == "reporting_review":
        rule = record["rule_id"]
        ids = record.get("transaction_ids")
        if rule == query_reporting._TIMING:
            add(transactions, ids, ",", maximum=2)
        elif rule == query_reporting._CLUSTER:
            add(transactions, ids, ",")
        elif rule in (query_reporting._AMOUNT, query_reporting._REVISION):
            add(transactions, ids, ", ", "2")
    elif tool == "oregon_law_review":
        add(transactions, record["evidence_ids"], ",", maximum=2)
        add(transactions, record["transaction_id"])
    else:
        count = record.get("transaction_count") if tool == "spending_review" else None
        add(transactions, record.get("transaction_ids"), ", ", count)
        add(transactions, record.get("transaction_id"))
    add(transactions, record.get("original_id"))
    return tuple(dict.fromkeys(committees)), tuple(dict.fromkeys(transactions)), skipped


_DATES = {
    "investigation_patterns": ("First leg’s earliest report", "Second leg’s earliest report"),
    "rapid_transfers": ("B’s first receipt date", "B’s last payment date"),
    "committee_activity_patterns": ("First group start", "Last group start"),
    "coordination_patterns": ("First group start", "Last group start"),
    "contribution_clusters": ("Receipt date", ""),
    "spending_review": ("First payment date", "Last payment date"),
    "outside_money": ("First receipt date", "Last receipt date"),
}
_LABELS = {
    "pattern_type": "Pattern", "date": "Receipt date", "filed": "Filed on",
    "b_receipt_date": "B’s receipt date", "b_payment_date": "B’s payment date",
    "first_reports": "First leg reports", "second_reports": "Second leg reports",
    "possible_reversal_ids": "Possible reversals excluded from ID comparison",
    "amount_1": "First amount", "amount_2": "Second amount", "transaction_id": "Transaction ID",
    "original_id": "Original transaction ID", "old_party": "Prior committee ID",
    "new_party": "Current committee ID", "receipt_from": "Sending committee ID",
    "region": "Selected region", "selected": "Selected amount", "unknown": "Amount with unknown location",
}


def _label(tool, key, record):
    if tool == "outside_money" and "relationship" in record:
        if key in ("date", "committee_id", "recipient"):
            return {"date": "Transaction date", "committee_id": "Other committee ID",
                    "recipient": "Reporting committee"}[key]
    if key in ("first_date", "last_date"):
        return _DATES[tool][key == "last_date"]
    if key == "observation_date":
        if record["rule_id"] == query_reporting._ORDER:
            return "Final order date"
        if record["rule_id"] in (query_reporting._TIMING, query_reporting._CLUSTER):
            return "Original filing date"
        return "Amendment filing date"
    if key == "days_after_due" and record["rule_id"] == query_reporting._CLUSTER:
        return "Average days after due date (whole days)"
    return _LABELS.get(key, key.replace("_", " ").capitalize())


def worksheet(tool, columns, row):
    """Project one server-held public row. Never infer evidence beyond that row."""
    if (type(tool) is not str or tool not in REVIEW_TOOLS or type(columns) is not tuple
            or type(row) is not tuple or not 0 < len(columns) == len(row) <= 48
            or any(type(v) is not str or len(v) > 4096 or "\0" in v for v in (*columns, *row))):
        raise ValueError("Invalid campaign review row")
    record = dict(zip(columns, row, strict=True))
    title = _layout(tool, columns, record)
    committees, transactions, skipped = _references(tool, record)
    fields, caution = _PROFILES[tool]
    if tool == "outside_money" and columns == OUTSIDE_FILING:
        fields = ("relationship transaction_id original_id date filed status filer_id recipient committee_id "
                  "party subtype amount place purpose statement_id source line flags")
        caution += " Compare the other filings separately. A possible match does not establish use of funds."
    facts = [("Review", title or tool.replace("_", " ").capitalize())]
    facts.extend((_label(tool, k, record), record[k]) for k in fields.split() if record.get(k))
    if skipped:
        caution += " Some references were ambiguous and were left out of the comparison."
    if not transactions:
        caution += " This row supplies no comparable transaction IDs. Check individual filings."
    return Worksheet(committees, transactions, caution, tuple(facts))


def compare_ids(sheet, kind, entered):
    """Partition exact pasted IDs. Absence is relative only to this row’s listed references."""
    if (type(sheet) is not Worksheet or type(kind) is not str or kind not in ("committee", "transaction")
            or type(entered) is not str or not 1 <= len(entered) <= 512
            or not re.fullmatch(r"[0-9, \t\r\n]+", entered)):
        raise ValueError("Expected numeric campaign IDs")
    groups = [group.split() for group in entered.split(",")]
    if not all(groups) or not all(_id(v) for group in groups for v in group):
        raise ValueError("Expected numeric campaign IDs")
    entered_ids = dict.fromkeys(v for group in groups for v in group)
    available = set(sheet.committees if kind == "committee" else sheet.transactions)
    return tuple(v for v in entered_ids if v in available), tuple(v for v in entered_ids if v not in available)
