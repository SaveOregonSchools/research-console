"""A small, read-only view of already authorized, displayed native report tuples.

No source access or form interpretation. Omit the optional view on contract drift.
Row numbers refer to this preview alone. All returned strings require normal
template text escaping. Never infer identity or calculate totals from a preview.
"""

from dataclasses import dataclass
from datetime import date, datetime
import re


LIMIT = 12
FILING_HEADERS = ("ein", "org_name", "tax_year", "filing_type", "filing_id")
CONTRACTOR_HEADERS = tuple("""filer_ein filer_org_name filer_dba_name filer_city filer_state
    filer_zip tax_year return_type period_end filing_id contractor_name services_desc
    compensation_amt address1 address2 city region postal_code country is_us_address""".split())
TRANSACTION_HEADERS = tuple("""tran_id original_id tran_status tran_date_iso filer_id filer
    contributor_payee book_type subtype amount aggregate_amount transaction_direction
    contributor_payee_committee_id emp_name occupation city state zip5 addr_line1 addr_line2
    purpose_codes purpose_desc filed_date_iso source_line_number source_process_status
    is_deleted is_complete""".split())
CHAIN_HEADERS = ("chain_row_count",) + TRANSACTION_HEADERS
VENDOR_HEADERS = tuple("""f_num union_name matched_union_ein affiliation union_state
    period_start period_end form_type rpt_id counterparty_id payee_name matched_recipient_ein
    recipient_location type_or_class disbursement_code disbursement_category itemized_amount
    non_itemized_amount total_amount""".split())
STATEMENT_HEADERS = tuple("""committee_id committee_name committee_type statement_type effective_at
    expiration_at person_name role election office_district_position candidate_party status
    source_filename""".split())
SCHEDULE_R_HEADERS = tuple("""filer_ein filer_tax_year relationship_category related_ein
    related_name primary_activities direct_controlling_entity ownership_pct controlled_org_ind
    total_income_amt end_of_year_assets_amt share_of_total_income_amt share_of_eoy_assets_amt
    transaction_type involved_amt method_of_amount_determination exempt_code_section
    public_charity_status entity_type general_or_managing_partner_ind disproportionate_allocations_ind
    all_partners_c3s_ind predominant_income_type ubi_code_v_amt address_line1 address_line2 city
    state_abbrev province_or_state postal_code country domicile_state domicile_country filing_id""".split())
COMPLIANCE_HEADERS = tuple("""f_num union_name affiliation state period_end form_type due_date
    initial_receive_date status days_late_or_overdue amendment_count hardship terminated
    latest_rpt_id result_kind reason data_as_of""".split())
FILER_SUMMARY_HEADERS = tuple("""filer_id filer transaction_count first_tran_date last_tran_date
    total_money_in total_money_out net_money_in_minus_out""".split())
RECONCILIATION_HEADERS = tuple("""match_status sender_id sender recipient_id recipient
    expenditure_transaction_id expenditure_date expenditure_amount contribution_transaction_id
    contribution_date contribution_amount date_difference_days candidate_count candidate_transaction_ids
    explanation expenditure_parts contribution_parts""".split())
_ROLES = {
    ("money_in", "Cash Contribution"): "Contributor",
    ("money_in", "In-Kind Contribution"): "In-kind contributor",
    ("money_out", "Cash Expenditure"): "Payee",
    ("money_out", "Personal Expenditure for Reimbursement"): "Reimbursement expense",
    ("money_out", "Miscellaneous Other Disbursement"): "Other disbursement",
}
_MISSING = "Not reported"
_CHECK = "Check source row"
_GROUPED = r"(?:0|[1-9][0-9]{0,2}(?:,[0-9]{3}){0,4})"


@dataclass(frozen=True, slots=True)
class Entry:
    number: int
    title: str
    role: str
    amount: str
    details: tuple[tuple[str, str], ...]
    warning: str


@dataclass(frozen=True, slots=True)
class Summary:
    title: str
    note: str
    entries: tuple[Entry, ...]
    more: bool


def _text(value, limit=300):
    if value is None:
        return _MISSING
    if (type(value) is not str or len(value) > limit or not value.isprintable()
            or re.search(r"[<>\\]|://|\b(?:www\.|mailto:|javascript:|file:)", value, re.I)):
        raise ValueError
    return value if value.strip() else _MISSING


def _number(value, *, optional=False):
    # The native identifiers are text. Never strip leading zeros or convert
    # unknown originals into the transaction ID.
    if optional and value in (None, ""):
        return _MISSING
    if type(value) is not str or not re.fullmatch("[0-9]{1,32}", value) or not value.strip("0"):
        raise ValueError
    return value


def _day(value):
    if value is None or type(value) is str and not value.strip():
        return _MISSING
    if type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        try:
            return date.fromisoformat(value).isoformat()
        except ValueError:
            pass
    return _CHECK


def _amount(value, *, campaign=False):
    if value is None or type(value) is str and not value.strip():
        return _MISSING
    # CFOR already formats its displayed amount to cents. No raw decimal,
    # amount-quality flag or precision beyond the preview is available here.
    if campaign:
        if type(value) is not str or not re.fullmatch(_GROUPED + r"\.[0-9]{2}", value):
            return _CHECK
        value = value.replace(",", "")
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,14})(?:\.[0-9]{1,2})?", str(value)):
        return _CHECK
    units, _, fraction = str(value).partition(".")
    if campaign and (int(units) >= 10_000_000 or value == "0.00"):
        return _CHECK
    return f"${int(units):,}.{fraction.ljust(2, '0')}"


def _filing_identity(raw_ein, raw_id, year):
    ein = _number(raw_ein)
    filing = _text(raw_id, 128)
    if len(ein) != 9 or not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", filing):
        raise ValueError
    year = (_MISSING if year in (None, "") else str(year)
            if re.fullmatch("[1-9][0-9]{3}", str(year)) else _CHECK)
    return ein, filing, year


def _filing(number, r):
    ein, filing, year = _filing_identity(r["ein"], r["filing_id"], r["tax_year"])
    organization = _text(r["org_name"])
    warning = "Check the filing year." if year in (_CHECK, _MISSING) else ""
    if organization == _MISSING:
        warning = (warning + " No matching organization name in this report.").strip()
    return Entry(number, organization, "Filing", "",
                 (("Filer EIN", ein), ("Tax year", year),
                  ("Return type", _text(r["filing_type"], 32)), ("Filing ID", filing)), warning)


def _contractor(number, r):
    ein, filing, year = _filing_identity(r["filer_ein"], r["filing_id"], r["tax_year"])
    amount = _amount(r["compensation_amt"])
    details = (
        ("Filer", _text(r["filer_org_name"])), ("Filer EIN", ein),
        ("Tax year", year), ("Period end", _day(r["period_end"])),
        ("Return type", _text(r["return_type"], 32)), ("Filing ID", filing),
        ("Services", _text(r["services_desc"], 512)),
    )
    return Entry(number, _text(r["contractor_name"]), "Contractor", amount, details,
                 "Verify the compensation in the filing." if amount == _CHECK else "")


def _schedule_r(number, r):
    ein, filing, year = _filing_identity(r["filer_ein"], r["filing_id"], r["filer_tax_year"])
    category = r["relationship_category"]
    other = _number(r["related_ein"], optional=True)
    if other != _MISSING and len(other) != 9:
        raise ValueError
    details = [("Filer EIN", ein), ("Tax year", year), ("Filing ID", filing), ("Listed EIN", other)]
    warning = ""
    if category == "Transactions with Related Org":
        details.extend((("Transaction type", _text(r["transaction_type"])),
                        ("Amount involved", _amount(r["involved_amt"]))))
        warning = "Check the transaction type and direction in Part V."
    elif category == "Unrelated Taxable Partnership":
        warning = "Part VI lists unrelated partnerships. Keep these separate from related organizations."
    elif category in ("Related Tax-Exempt Org", "Related Taxable Corporation/Trust",
                      "Related Taxable Partnership", "Disregarded Entity"):
        details.append(("Reported controller", _text(r["direct_controlling_entity"])))
        if category == "Disregarded Entity":
            warning = "The filer may already include this entity’s income and assets."
    else:
        raise ValueError
    return Entry(number, _text(r["related_name"]), category, "", tuple(details), warning)


def _compliance(number, r):
    union, report = r["f_num"], r["latest_rpt_id"]
    kind, status = r["result_kind"], r["status"]
    if type(union) is not int or not 0 < union < 10**6:
        raise ValueError
    details = [("Union file number", str(union)), ("Data as of", _day(r["data_as_of"]))]
    period = _day(r["period_end"])
    warning = ""
    if kind == "OBSERVED":
        if (status not in ("FILED_ON_TIME", "FILED_LATE", "HARDSHIP_REVIEW", "ORIGINAL_NOT_OBSERVED")
                or type(report) is not int or not 0 < report < 10**10):
            raise ValueError
        details.extend((("Period end", period), ("Form", _text(r["form_type"], 32)),
                        ("Due date", _day(r["due_date"])), ("Initial receipt", _day(r["initial_receive_date"])),
                        ("Latest report ID", str(report))))
        if status == "HARDSHIP_REVIEW":
            warning = "A hardship filing may have an earlier paper receipt date."
        elif status == "ORIGINAL_NOT_OBSERVED":
            warning = "The original or dates needed to assess timeliness were unavailable."
    elif report is not None or r["initial_receive_date"] is not None:
        raise ValueError
    elif kind in ("CURRENT_EXPECTATION", "HISTORICAL_GAP") and status == "POTENTIAL_MISSING_FILING":
        details.extend((("Expected period end", period), ("Expected due date", _day(r["due_date"]))))
        warning = "An inferred gap in these records cannot establish a missed filing."
    elif kind == "EXPECTATION" and status in ("TERMINATED", "INSUFFICIENT_HISTORY", "FYE_CHANGED_REVIEW"):
        details.append(("Last observed period end", period))
        warning = "The available history supports no next filing estimate."
    else:
        raise ValueError
    details.append(("Result kind", kind))
    return Entry(number, _text(r["union_name"]), status.replace("_", " ").capitalize(), "",
                 tuple(details), warning)


def _transaction(number, r, *, committee=False):
    status = _text(r["tran_status"], 48)
    process = _text(r["source_process_status"], 48)
    party = _text(r["contributor_payee"])
    subtype, direction = _text(r["subtype"], 100), _text(r["transaction_direction"], 32)
    role = _ROLES.get((direction, subtype), "Other transaction")
    amount = _amount(r["amount"], campaign=True)
    original = _number(r["original_id"], optional=True)
    line = r["source_line_number"]
    if type(line) is not int or line <= 0:
        raise ValueError
    for flag in (r["is_deleted"], r["is_complete"]):
        if flag is not None and (type(flag) is not int or flag not in (0, 1)):
            raise ValueError
    warnings = []
    if r["is_deleted"] == 1 or status.casefold() == "deleted":
        warnings.append("Marked deleted.")
    elif r["is_deleted"] is None or status not in ("Original", "Amended"):
        warnings.append("Transaction status uncertain.")
    if r["is_complete"] != 1 or process.casefold() != "complete":
        warnings.append("Processing incomplete or uncertain.")
    if party == _MISSING:
        warnings.append("No party identified.")
        role = "Other transaction"
    if (direction, subtype) not in _ROLES and any(subtype == name for _, name in _ROLES):
        warnings.append("Direction missing or inconsistent with transaction type.")
    if amount == _CHECK:
        warnings.append("Verify the transaction amount.")
    if warnings and amount != _MISSING:
        amount = _CHECK
    if original == _MISSING:
        warnings.append("Original ID missing. Grouping is uncertain.")
    details = [
        ("Filer", _text(r["filer"])), ("Filer ID", _number(r["filer_id"])),
        ("Transaction ID", _number(r["tran_id"])), ("Original ID", original),
        ("Type", subtype), ("Source direction", direction),
        ("Transaction date", _day(r["tran_date_iso"])), ("Filed date", _day(r["filed_date_iso"])),
        ("Transaction status", status), ("Processing", process), ("Source line", str(line)),
    ]
    if "chain_row_count" in r:
        count = r["chain_row_count"]
        if type(count) is not str or not re.fullmatch(_GROUPED, count) or int(count.replace(",", "")) < 2:
            raise ValueError
        details.append(("Source rows for original ID", count if original != _MISSING else _CHECK))
    if committee:
        other = _number(r["contributor_payee_committee_id"], optional=True)
        book_type = _text(r["book_type"])
        details.extend((("Other committee ID", other), ("Book type", book_type)))
        if other == _MISSING:
            if "committee" not in book_type.casefold():
                raise ValueError
            warnings.append("Book type alone cannot identify the other committee.")
    else:
        employer = _text(r["emp_name"])
        if employer != _MISSING:
            details.append(("Employer mention", employer))
    return Entry(number, party, role, amount, tuple(details), " ".join(warnings))


def _transfer(number, r):
    return _transaction(number, r, committee=True)


def _filer_total(value, *, signed=False):
    # Native formatted aggregates can be zero or exceed the single-payment limit.
    if value in (None, ""):
        return _MISSING
    if type(value) is not str or not re.fullmatch(("-?" if signed else "") + _GROUPED + r"\.[0-9]{2}", value):
        return _CHECK
    return ("-" if value.startswith("-") else "") + "$" + value.removeprefix("-")


def _filer_summary(number, r):
    count = r["transaction_count"]
    if type(count) is not str or not re.fullmatch(_GROUPED, count) or count == "0":
        raise ValueError
    first, last = _day(r["first_tran_date"]), _day(r["last_tran_date"])
    received, spent = _filer_total(r["total_money_in"]), _filer_total(r["total_money_out"])
    net = _filer_total(r["net_money_in_minus_out"], signed=True)
    warnings = []
    if _CHECK in (first, last) or _MISSING in (first, last) or first > last:
        warnings.append("Verify transaction dates.")
    if _CHECK in (received, spent, net) or _MISSING in (received, spent, net):
        net = _CHECK  # The query substitutes zero for missing components.
        warnings.append("Check the source totals before using the net.")
    details = (
        ("Filer ID", _number(r["filer_id"])), ("Transactions", count),
        ("First transaction", first), ("Last transaction", last),
        ("Money in", received), ("Money out", spent), ("Net", net),
    )
    return Entry(number, _text(r["filer"]), "Recorded filer name", "", details, " ".join(warnings))


def _cash_side(r, side):
    ids, dates, amount = (r[side + suffix] for suffix in ("_transaction_id", "_date", "_amount"))
    if (ids, dates, amount) == ("", "", ""):
        return ()
    if type(ids) is not str or type(dates) is not str or type(amount) is not str:
        raise ValueError
    keys, days = ids.split(", "), dates.split(", ")
    if (len(keys) not in (1, 2) or len(keys) != len(days) or any(_day(day) != day for day in days)
            or not re.fullmatch(r"(?:0|[1-9][0-9]{0,14})\.[0-9]{2}", amount) or amount == "0.00"):
        raise ValueError
    return tuple((_number(key), day) for key, day in zip(keys, days))


def _reconciliation(number, r):
    status = r["match_status"]
    outgoing, incoming = _cash_side(r, "expenditure"), _cash_side(r, "contribution")
    sizes = sorted((len(outgoing), len(incoming)))
    if sizes == [1, 1]:
        expected = ("Both sides found (same date)" if outgoing[0][1] == incoming[0][1]
                    else "Possible match (different dates)")
        if status != expected:
            raise ValueError
    elif sizes == [1, 2]:
        if status != "Possible combined report (two to one)":
            raise ValueError
    elif sizes != [0, 1] or status not in ("Opposite report not found", "Multiple possible pairings",
                                          "Committee not found in filer data"):
        raise ValueError
    if outgoing and incoming and r["expenditure_amount"] != r["contribution_amount"]:
        raise ValueError
    details = [("Sender ID", _number(r["sender_id"])), ("Recipient ID", _number(r["recipient_id"]))]
    for side, rows in (("expenditure", outgoing), ("contribution", incoming)):
        for key, day in rows:
            details.append((side.capitalize() + " ID", f"{key} · {day}"))
        if rows:
            details.append((side.capitalize() + " total", _amount(r[side + "_amount"])))
    title = f'{_text(r["sender"])} → {_text(r["recipient"])}'
    # Retain native caveats, including counterparts outside the date filter.
    return Entry(number, title, status, "", tuple(details), _text(r["explanation"], 512))


def _vendor(number, r):
    # Transaction mode shares these first 19 columns, repeating the annual
    # total. The exact header check rejects that wider shape before projection.
    union, report, code = r["f_num"], r["rpt_id"], r["disbursement_code"]
    if (type(union) is not int or not 0 < union < 10**6
            or type(report) is not int or not 0 < report < 10**10
            or type(code) is not int or code not in (501, 502, 504, 505, 506)):
        raise ValueError
    start, end = _day(r["period_start"]), _day(r["period_end"])
    total = r["total_amount"]
    amount = _amount(total) if total is None or type(total) is int else _CHECK
    warnings = []
    if _CHECK in (start, end) or _MISSING in (start, end) or start > end:
        warnings.append("Verify the reporting period.")
    if amount in (_CHECK, _MISSING):
        warnings.append("Verify the annual total in the report.")
    details = (
        ("Union display name", _text(r["union_name"])), ("Union file number", str(union)),
        ("Report ID", str(report)), ("Form", _text(r["form_type"], 32)),
        ("Period start", start), ("Period end", end), ("Type or class", _text(r["type_or_class"])),
        ("Disbursement code", str(code)), ("Category", _text(r["disbursement_category"])),
    )
    return Entry(number, _text(r["payee_name"]), "Annual payee", amount, details, " ".join(warnings))


def _minute(value):
    # The statement importer preserves minute precision without a time zone.
    if value in (None, ""):
        return _MISSING
    if type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}", value):
        try:
            datetime.fromisoformat(value)
            return value
        except ValueError:
            pass
    return _CHECK


def _statement(number, r):
    effective, expiration = _minute(r["effective_at"]), _minute(r["expiration_at"])
    warning = ""
    if effective in (_MISSING, _CHECK) or expiration == _CHECK:
        warning = "Verify the statement dates."
    elif expiration == _MISSING:
        warning = "No expiration reported. Current service is unverified."
    elif expiration < effective:
        warning = "Expiration precedes the effective date. Check the statement."
    details = (
        ("Committee", _text(r["committee_name"])), ("Committee ID", _number(r["committee_id"])),
        ("Committee type", _text(r["committee_type"])), ("Statement type", _text(r["statement_type"])),
        ("Status", _text(r["status"])), ("Effective", effective), ("Expiration", expiration),
        ("Election", _text(r["election"])), ("Office, district or position", _text(r["office_district_position"])),
        ("Candidate party", _text(r["candidate_party"])),
    )
    return Entry(number, _text(r["person_name"]), _text(r["role"]), "", details, warning)


_VERSIONS = ("Never add versions. Row order and status cannot establish the current version. "
             "Transaction dates may reflect corrections. Employer mentions carry no attributed payment.")
_REPORTS = {
    ("irs990", "filings_by_eins"): (
        FILING_HEADERS, _filing, "Filings by organization",
        "The index selects a filing for each EIN and tax year. Earlier versions may exist."),
    ("irs990", "ngo_contractors_out"): (
        CONTRACTOR_HEADERS, _contractor, "Contractor compensation",
        "Tax year and period end describe the filing. Payment dates and identity matches remain unverified."),
    ("irs990", "ngo_related_orgs_sched_r"): (
        SCHEDULE_R_HEADERS, _schedule_r, "Schedule R organizations and transactions",
        "Each row describes one filing. Verify the listed entity and any control relationship in Schedule R."),
    ("irs990", "olms_filing_compliance"): (
        COMPLIANCE_HEADERS, _compliance, "Union filing history and expected periods",
        "Check the underlying reports before drawing compliance conclusions. The initial receipt and latest "
        "report ID can refer to different versions."),
    ("irs990", "olms_vendors_paid"): (
        VENDOR_HEADERS, _vendor, "Annual union payees",
        "Each amount is the reported annual total. Never add itemized amounts to it. "
        "The filters set the scope. Union labels can change. A payee name alone cannot establish "
        "identity or contractor status."),
    ("cfor", "transactions_search"): (TRANSACTION_HEADERS, _transaction, "Contributions and spending", _VERSIONS),
    ("cfor", "contributor_payee_search"): (TRANSACTION_HEADERS, _transaction, "Contributors and payees", _VERSIONS),
    ("cfor", "amended_transaction_chains"): (
        CHAIN_HEADERS, _transaction, "Transaction versions", _VERSIONS + " Filters can omit rows from a chain."),
    ("cfor", "committee_transfers"): (
        TRANSACTION_HEADERS, _transfer, "Committee transactions",
        "A committee ID or book type can qualify a row. Check both sides before linking reports. "
        "Check dates and amendments. Never add versions."),
    ("cfor", "committee_reconciliation"): (
        RECONCILIATION_HEADERS, _reconciliation, "Committee cash report comparisons",
        "Compare the two sides without adding their totals. Check the original transaction IDs. "
        "A missing counterpart in this search cannot establish a failure to file."),
    ("cfor", "filer_summary"): (
        FILER_SUMMARY_HEADERS, _filer_summary, "Activity by recorded filer name",
        "One filer ID may have several names. Check individual transactions and amendments before combining "
        "rows. Net measures money in minus money out. Cash on hand may differ."),
    ("cfor", "committee_statement_history"): (
        STATEMENT_HEADERS, _statement, "Committee statement roles",
        "Dates apply to the statement. A recorded role alone cannot establish identity, continuous service "
        "or authority to represent the committee."),
}


def summarize(app_id, qkey, headers, rows) -> Summary | None:
    """Inspect only the leading native tuples. Never consume a cursor or export."""
    if type(app_id) is not str or type(qkey) is not str or len(app_id) > 12 or len(qkey) > 48:
        return None
    report = _REPORTS.get((app_id, qkey))
    if report is None:
        return None
    expected, project, title, note = report
    if (type(headers) not in (list, tuple) or len(headers) != len(expected)
            or any(type(h) is not str for h in headers) or tuple(headers) != expected
            or type(rows) not in (list, tuple) or not rows):
        return None
    entries = []
    try:
        for number, row in enumerate(rows[:LIMIT], 1):
            if type(row) is not tuple or len(row) != len(expected):
                return None
            for value in row:
                if (value is not None and type(value) not in (str, int, float)
                        or type(value) is int and not -(2**63) <= value < 2**63
                        or type(value) is str and len(value) > 8192):
                    return None
            entries.append(project(number, dict(zip(expected, row))))
    except ValueError:
        return None
    return Summary(title, note, tuple(entries), len(rows) > LIMIT)


@dataclass(frozen=True, slots=True)
class _Selection:
    """Allow only the named fields from a visible summary, never an underlying row."""

    locator: tuple[str, ...]
    version: tuple[str, ...]
    detail: tuple[str, ...]
    caution: str
    amount: str = ""


_RETURN = ("Filer EIN", "Filing ID")
_PAYMENT = ("Filer ID", "Transaction ID", "Original ID", "Source line")
_STATUS = ("Transaction status", "Processing")
_ACTIVITY = ("Filer", "Type", "Source direction", "Transaction date", "Filed date")
_AMENDMENTS = ("Current version unverified. Dates may reflect corrections. Never add versions. "
               "Filters can omit records.")
_SELECTIONS = {
    _filing: _Selection(
        _RETURN, ("Tax year",), ("Return type",),
        "Filing index selection. Earlier filings may exist."),
    _contractor: _Selection(
        _RETURN, ("Tax year", "Period end"), ("Filer", "Return type"),
        "No contractor row ID. The filing period does not identify a payment date.",
        "Reported compensation"),
    _schedule_r: _Selection(
        (*_RETURN, "Listed EIN"), ("Tax year",),
        ("Transaction type", "Amount involved", "Reported controller"),
        "Schedule R has no row ID here. Verify the listed entity and relationship in the return."),
    _vendor: _Selection(
        ("Union file number", "Report ID", "Disbursement code"), ("Period start", "Period end"),
        ("Union display name", "Form", "Category"),
        "No payee row ID. An annual total can include several payments. Do not add itemized amounts.",
        "Annual total"),
    _compliance: _Selection(
        ("Union file number", "Latest report ID", "Expected period end", "Last observed period end"),
        ("Result kind", "Data as of"), ("Period end", "Form", "Due date", "Initial receipt", "Expected due date"),
        "Filing history observation. Initial receipt and latest report may refer to different versions."),
    _transaction: _Selection(
        _PAYMENT, _STATUS, (*_ACTIVITY, "Source rows for original ID"), _AMENDMENTS, "Displayed amount"),
    _transfer: _Selection(
        (*_PAYMENT, "Other committee ID"), _STATUS, (*_ACTIVITY, "Book type"),
        _AMENDMENTS + " Check the other committee's report.", "Displayed amount"),
    _statement: _Selection(
        ("Committee ID", "Effective"), ("Statement type", "Status"),
        ("Committee", "Expiration"),
        "No statement row ID. Dates concern the statement. The role alone cannot establish tenure or authority."),
    _reconciliation: _Selection(
        ("Sender ID", "Recipient ID", "Expenditure ID", "Contribution ID"), (),
        ("Expenditure total", "Contribution total"),
        "Compare the two sides without adding them. A counterpart can be outside the selected dates. "
        "Check candidate reports before drawing conclusions."),
    _filer_summary: _Selection(
        ("Filer ID",), ("First transaction", "Last transaction"),
        ("Transactions", "Money in", "Money out", "Net"),
        "Aggregate observation for this recorded name. Filters omitted. Check amendments and name variants. "
        "Net measures money in minus money out. Cash on hand can differ."),
}


def evidence(module_id, qkey, headers, rows, number) -> dict[str, str] | None:
    """Project one visible, one-based result. The issuer adds source and observation time.

    A locator can identify a parent filing or a group of observations. Never
    substitute preview position, search parameters or source paths for a row ID.
    """
    if type(number) is not int or not 1 <= number <= LIMIT:
        return None
    summary = summarize(module_id, qkey, headers, rows)
    if summary is None or number > len(summary.entries):
        return None
    entry = summary.entries[number - 1]
    project = _REPORTS[module_id, qkey][1]
    fields = _SELECTIONS.get(project)
    if fields is None or entry.number != number:
        return None

    def selected(labels):
        # Two payments can correspond to one receipt. Do not collapse the
        # repeated ID labels into a dictionary or keep just the final ID.
        return [f"{k} {v}" for k, v in entry.details if k in labels]

    locator = " · ".join([qkey, *selected(fields.locator)])
    version = " · ".join(["Report observation", *selected(fields.version)])
    details = [entry.role, *selected(fields.detail)]
    if fields.amount:
        details.append(f"{fields.amount} {entry.amount}")
    # Reconciliation displays a free-text explanation in the native report.
    # Keep the structured match status and the fixed cautions only.
    if entry.warning and project is not _reconciliation:
        details.append(entry.warning)
    details.append(fields.caution)
    detail = " · ".join(details)
    # Preserve exact identifiers and cautions. Skip an unrepresentable
    # selection without modifying the native report or other result cards.
    for value, maximum in ((entry.title, 200), (locator, 380), (version, 180), (detail, 640)):
        if (not value or value.strip() != value or not value.isprintable() or len(value) > maximum
                or re.search(r"\\|://|\b(?:https?|ftp|file|data|mailto|javascript):", value, re.I)):
            return None
    return dict(title=entry.title, locator=locator, version=version, detail=detail)
