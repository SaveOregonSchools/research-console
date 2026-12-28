"""Allowlisted follow-ups from displayed cells. Never run a destination search."""

import re


# Lookups start on a blank report. Never put a partially entered name or ID
# into a URL, or confuse the two archives' local document identifiers.
_PREREQUISITES = {
    "osint": (("item_id", "captures", "Find a local item ID"),),
    "legiview": (
        ("session", "sessions", "Find a session code"),
        ("measure", "bills", "Find a measure number"),
        ("document_id", "documents", "Find a LegiView document ID"),
    ),
    "edscanner": (
        ("district_id", "districts", "Find a district ID"),
        ("meeting_id", "board_meetings", "Find a meeting ID"),
        ("document_id", "board_documents", "Find a board document ID"),
    ),
}


def prerequisites(ui, source, report, values, invalid_fields=()):
    """Look up a missing or rejected identifier in an available report."""
    if source not in _PREREQUISITES:
        return ()
    module = next((m for m in ui.modules if m.app_id == source), None)
    if module is None:
        return ()
    tools = {t.key: t for t in module.tools}
    needed = set(invalid_fields)
    if not needed:
        needed = {f.name for f in report.fields if not values.get(f.name, "").strip()}
        if source == "legiview" and report.key == "documents" and values.get("name", "").strip():
            needed.discard("measure")  # Exact testimony names can span a whole session.
    return tuple((ui.tool(module, tools[target]), label) for field, target, label in _PREREQUISITES[source]
                 if field in needed and target in tools and target != report.key)


def empty_result(ui, source, report, values, *, directory_only=False, coverage=False):
    """Explain the search boundary. A follow-up must start with a blank, admitted form."""
    def lookup(message, target="", label=""):
        if target and target != report.key:
            for module in ui.modules:
                if module.app_id == source:
                    for tool in module.tools:
                        if tool.key == target:
                            return message, ui.tool(module, tool), label
        return message, "", ""

    def filled(key):
        return bool(values.get(key, "").strip())

    if source == "legiview":
        if report.key == "sessions":
            return lookup("Leave Session blank to see recent sessions." if filled("session") else
                          "There are no recent sessions in this publication. Check the source archive.")
        if report.key == "document_versions":
            return lookup("Check the local LegiView document ID. A linked document may have no recorded versions.",
                          "documents", "Find a LegiView document ID")
        if report.key == "documents" and filled("name"):
            tip = ("Check the full testimony name. For a partial match, clear Exact testimony name "
                   "and enter a measure and part of the Submitter name.")
        else:
            tip = "Check the session code and measure number together. The same number can recur across sessions."
        return lookup(tip + " The session inventory may be incomplete.", "sessions", "Check session coverage")
    if source == "edscanner":
        if report.key == "districts":
            return lookup("Check the two-letter state code. Try a shorter district name or clear optional filters.")
        if directory_only:
            return lookup("This publication includes the district directory only.")
        if report.key == "document_versions":
            return lookup("Use the ID from Board documents. A document may have no recorded versions.",
                          "board_documents", "Find a board document ID")
        if report.key in ("board_agenda", "board_documents", "meeting_versions"):
            return lookup("Check the meeting ID. A listed meeting may have no collected material for this report.",
                          "board_meetings", "Find a meeting ID")
        tip = "Check the district ID. " + ("Try clearing Meeting year. " if filled("year") else "")
        return lookup(tip + "A district listing alone does not establish collection coverage.",
                      "districts", "Check district coverage" if coverage else "Find a district ID")
    if source == "irs990":
        if filled("ein_list"):
            return lookup("Check all nine digits of the filer EIN, including leading zeros. Check the filing period.")
        if filled("f_num") or filled("f_nums"):
            return lookup("Check the union file number and reporting period against the union filing.")
    if source == "cfor":
        if filled("transaction_id") and filled("filer_id"):
            from .module_cfor import AMENDMENT_REPORT

            # Only this reader returns a successful empty amendment batch for
            # a verified singleton. Unavailable histories fail before this point.
            if report is AMENDMENT_REPORT and values["transaction_id"] == values.get("original_id"):
                return lookup("This release has one verified version of the transaction. "
                              "There are no amendments to compare.")
            return lookup("Check that the transaction and filer IDs come from the same record. Keep leading zeros.")
        if filled("committee_id") or filled("filer_id"):
            return lookup("Check the exact ID, including leading zeros, and the dates covered by this report.")
    return None


# Only public IDs from the displayed row can seed a related form. In
# particular, agreement document IDs are not board document IDs.
_NEXT = {
    ("osint", "captures"): ("capture_detail",),
    ("legiview", "sessions"): ("bills",),
    ("legiview", "bills"): ("sponsors", "hearings", "documents"),
    ("legiview", "sponsors"): ("hearings", "documents"),
    ("legiview", "hearings"): ("documents",),
    ("legiview", "documents"): ("document_versions", "bills"),
    ("edscanner", "districts"): ("board_sources", "board_meetings", "labor_agreements"),
    ("edscanner", "board_sources"): ("board_meetings",),
    ("edscanner", "board_meetings"): ("board_agenda", "board_documents", "meeting_versions"),
    ("edscanner", "board_agenda"): ("board_documents",),
    ("edscanner", "board_documents"): ("document_versions",),
    ("cfor", "transactions_search"): ("amended_transaction_chains",),
    ("cfor", "contributor_payee_search"): ("amended_transaction_chains",),
    ("cfor", "committee_statement_history"): ("filer_summary",),
}


def related(source, tool, columns, row):
    targets = _NEXT.get((source, tool), ())
    if not targets:
        return
    cells = dict(zip(columns, row, strict=True))
    for target in targets:
        if source == "osint":
            values = {"item_id": cells.get("Item ID", "")}
            if re.fullmatch(r"A[a-f0-9]{24}", values["item_id"]):
                yield target, values
                continue
        elif source == "legiview":
            if target == "document_versions":
                values = {"document_id": cells.get("LegiView document ID", "")}
            else:
                values = {"session": cells.get("Session", "")}
                if target != "bills" or tool == "documents":
                    values["measure"] = cells.get("Measure", "")
                if tool == "documents" and target == "bills":
                    from .legislative import LegislativeQuery
                    try:
                        query = LegislativeQuery(values["session"], values["measure"])
                    except ValueError:
                        continue
                    if (query.session_key, query.measure) != (values["session"], values["measure"]):
                        continue
        elif source == "cfor":
            if target == "filer_summary":
                values = {"filer_id": cells.get("Committee ID", "")}
            else:
                values = {"transaction_id": cells.get("Transaction ID", ""),
                          "filer_id": cells.get("Filer ID", ""), "original_id": cells.get("Original ID", "")}
        else:
            field = ("document_id" if target == "document_versions" else
                     "meeting_id" if target in ("board_agenda", "board_documents", "meeting_versions") else
                     "district_id")
            values = {field: cells.get(field, "")}
        if all(re.fullmatch(r"[0-9]{1,32}", value) and value.strip("0") if key.endswith("_id")
               else re.fullmatch(r"[A-Z0-9]{2,20}", value) for key, value in values.items()):
            yield target, values


# Explicit roles matter. An incoming grant names a grantor, an outgoing one
# names a recipient. Never substitute the current filer or a suggested match.
_EINS = {
    "ngo_ein_by_name": ("ein", "filings_by_eins", "ngo_core_data_lookup"),
    "filings_by_eins": ("ein", "ngo_contractors_out", "ngo_grants_io", "ngo_related_orgs_sched_r"),
    "ngo_core_data_lookup": ("ein", "nonprofit_deep_dive", "lobbying_political_activity"),
    "nonprofit_deep_dive": ("ein", "ngo_grants_io", "ngo_contractors_out", "fraud_risk_dashboard"),
    "investigative_discovery": ("ein", "fraud_risk_dashboard", "nonprofit_deep_dive"),
    "fraud_risk_dashboard": ("ein", "filings_by_eins", "nonprofit_deep_dive"),
    "lobbying_political_activity": ("ein", "filings_by_eins"),
    "ngo_contractors_out": ("filer_ein", "nonprofit_deep_dive"),
    "people_lookup_v2": ("EIN", "filings_by_eins"),
    "ngo_related_orgs_sched_r": ("related_ein", "filings_by_eins"),
    "ngo_grants_out": ("recipient_ein", "ngo_grants_in"),
    "ngo_grants_io": ("recipient_ein", "ngo_grants_in"),
    "ngo_grants_in": ("grantor_ein", "ngo_grants_out"),
}
_UNIONS = {
    "olms_union_deep_dive": ("olms_vendors_paid", "olms_grants_paid", "olms_irs_match_audit"),
    "olms_vendors_paid": ("olms_union_deep_dive",),
    "olms_grants_paid": ("olms_union_deep_dive",),
    "olms_counterparty_explorer": ("olms_union_deep_dive",),
    "olms_filing_compliance": ("olms_union_deep_dive",),
    "olms_irs_match_audit": ("olms_union_deep_dive", "olms_filing_compliance"),
}
_TAX_NAMES = {
    "people_lookup_v2": "Filed name", "ngo_contractors_out": "contractor_name",
    "olms_vendors_paid": "payee_name", "olms_grants_paid": "payee_name",
    "ngo_grants_out": "recipient_name", "ngo_grants_io": "recipient_name",
}
_FILERS = {
    "filer_lookup": ("filer_summary", "filer_year_summary", "filer_money_flow_summary"),
    "filer_summary": ("committee_transfers", "reporting_review", "spending_review"),
    "filer_year_summary": ("filer_money_flow_summary", "outside_money", "contribution_clusters"),
    "penalty_notices": ("reporting_review", "filer_summary"),
    "reporting_review": ("penalty_notices", "filer_summary", "oregon_law_review"),
    "oregon_law_review": ("reporting_review", "filer_summary"),
    "outside_money": ("filer_summary", "contribution_clusters"),
    "spending_review": ("filer_summary", "filer_money_flow_summary"),
    "committee_transfers": ("committee_reconciliation", "rapid_transfers", "investigation_patterns"),
    "rapid_transfers": ("investigation_patterns", "committee_activity_patterns", "filer_summary"),
    "investigation_patterns": ("rapid_transfers", "coordination_patterns", "filer_summary"),
    "committee_activity_patterns": ("coordination_patterns", "filer_summary"),
    "coordination_patterns": ("committee_activity_patterns", "filer_summary"),
}
_TRANSFER_TOOLS = ("rapid_transfers", "investigation_patterns", "committee_activity_patterns",
                   "coordination_patterns")


def _number(value):
    return re.fullmatch("[0-9]{1,32}", value) and value.strip("0")


def _name(value):
    # A numeric string can be interpreted as an EIN. Do not silently shorten
    # long names or forward missing-name placeholders as people.
    return (2 <= len(value) <= 120 and value == value.strip() and value.isprintable()
            and re.search("[A-Za-z]", value)
            and value.casefold() not in {"unknown", "unreported", "not reported", "withheld", "undisclosed"})


def testimony_names(columns, row):
    """Only displayed testimony fields. A city or organization is never a substitute."""
    cells = dict(zip(columns, row, strict=True))
    if (cells.get("Kind") != "public_testimony" or cells.get("OLIS entity") != "CommitteePublicTestimony"
            or not re.fullmatch("[0-9]{1,20}", cells.get("Source ID", ""))):
        return
    for field in ("Submitter", "On behalf of"):
        name = cells.get(field, "")
        if (not _name(name) or name.casefold() in {"omitted", "none", "n/a", "na", "self", "myself",
                                                  "not applicable", "not provided", "anonymous"}
                or re.search(r"[;|@<>\\/]|://|\bwww\.", name, re.I)):
            continue
        yield field, name, f"{cells['Session']} {cells['Measure']} · Testimony {cells['Source ID']}"


_COMPENSATION = tuple("""ein tax_year filing_id person_name title_txt comp_from_org comp_from_related
    other_compensation total_reported_compensation source_rows first_officer_id""".split())


def _financial_party(source, tool, columns, cells):
    """Only a named party from a recognized projection, never a user SQL alias."""
    if source == "irs990":
        from . import module_people, specialist
        if tool == "ngo_contractors_out":
            base = specialist.CONTRACTOR_HEADERS
            if columns in (base, (*base, "filing_status"), (*base, "indexed_filer_name")):
                return "Contractor", cells["contractor_name"]
        if tool == "people_lookup_v2" and columns == module_people._COLUMNS:
            if (cells["Role"], cells["Part VII"]) in (("contractor", "B"), ("officer", "A")):
                return cells["Role"].capitalize(), cells["Filed name"]
        if tool == "nonprofit_deep_dive" and columns == _COMPENSATION:
            # Compensation may include employees without an officer designation.
            return "Compensation name", cells["person_name"]
    elif source == "cfor":
        from . import module_cfor, query_campaign, query_spending
        if tool == "spending_review" and columns == query_spending._HEADERS:
            return "Payee", cells["payee"]
        if tool == "address_search" and columns == tuple(query_campaign._ADDRESS_FIELDS.split()):
            name = cells["contributor_payee"]
            direction, subtype = cells["transaction_direction"], cells["subtype"]
        elif tool in (module_cfor.TRANSACTIONS, module_cfor.PARTIES, module_cfor.AMENDMENTS) and (
                columns == module_cfor._PAYMENTS and cells["Role"] in ("Contributor", "Payee")
                and cells["Reported name"] == cells["Contributor or payee"]):
            name = cells["Reported name"]
            direction, subtype = cells["Source direction"], cells["Type"]
        else:
            return
        if direction == "money_in" and subtype in ("Cash Contribution", "In-Kind Contribution"):
            role = "Contributor"
        elif direction == "money_out" and subtype == "Cash Expenditure":
            role = "Payee"
        else:
            return
        if cells.get("Role", role) == role:
            return role, name


def _whole_name(name):
    from .module_legiview import valid_testimony_name
    return valid_testimony_name(name) and not re.search(r"[\[\](){}·…]|\.\.\.|^[=+]", name)


def financial_names(source, tool, columns, row):
    """Offer the displayed spelling once, without splitting or trimming a field."""
    if (type(source) is not str or type(tool) is not str or type(columns) is not tuple
            or type(row) is not tuple or not 0 < len(columns) == len(row) <= 56
            or any(type(v) is not str for v in (*columns, *row))):
        return
    party = _financial_party(source, tool, columns, dict(zip(columns, row, strict=True)))
    if party and _whole_name(party[1]):
        yield party


def outside_links(tx):
    """Prepare from one displayed, public filing only. Never use a pattern's inferred identity."""
    from .outside_data import Tx
    from .finance_irs import valid_filed_name
    from .cfor_matching import text

    if type(tx) is not Tx or not _number(tx.id) or not _number(tx.filer_id):
        return
    yield "cfor", "filer_summary", "Reporting committee", {"filer_id": tx.filer_id}
    if _number(tx.original_id):
        yield "cfor", "amended_transaction_chains", "Amendment history", {
            "transaction_id": tx.id, "original_id": tx.original_id, "filer_id": tx.filer_id}
    if tx.misc:
        return
    if _number(tx.party_id) and tx.filer_id != tx.party_id:
        yield "cfor", "filer_summary", "Other committee", {"filer_id": tx.party_id}
        yield "cfor", "committee_transfers", "Transfers between these committees", {
            "filer_id": tx.filer_id, "other_id": tx.party_id}
    name = tx.party
    if (not _whole_name(name) or name.casefold() in {"misc", "miscellaneous", "unitemized", "redacted"}
            or re.search(r"^-|(?:\d[ .-]*){7}", name)):
        return
    role = "Payee" if tx.outgoing else "Contributor"
    if text(name):
        yield "cfor", "contributor_payee_search", "Oregon · Contributors and payees", {
            "name": name, "match": "exact"}
    yield "irs990", "ngo_ein_by_name", "Form 990 · Organizations", {"q": name}
    if valid_filed_name(name):
        yield "irs990", "people_lookup_v2", "Form 990 · Contractors and officers", {
            "name": name, "match": "exact"}
    if len(re.findall("[a-zA-Z0-9]", name)) >= 3:
        yield "irs990", "olms_counterparty_explorer", "Union payments · Recipient names", {"name": name}
    # The host takes this through the existing three-publication testimony handoff.
    yield "legiview", "documents", role, {"name": name}


def _tax(tool, row):
    if tool in _EINS:
        column, *reports = _EINS[tool]
        ein = row.get(column, "")
        if re.fullmatch("[0-9]{2}-?[0-9]{7}", ein) and int(ein.replace("-", "")):
            for key in reports:
                field = "ein" if key in ("nonprofit_deep_dive", "fraud_risk_dashboard") else "ein_list"
                yield "irs990", key, {field: ein}
    number = row.get("f_num", "")
    if re.fullmatch("[0-9]{1,6}", number) and int(number):
        for key in _UNIONS.get(tool, ()):
            # Explicitly selected file numbers may be outside education.
            values = {"f_nums" if key == "olms_grants_paid" else "f_num": number}
            if key in ("olms_grants_paid", "olms_irs_match_audit"):
                values["scope"] = "all"
            yield "irs990", key, values
    party = row.get("counterparty_id", "")
    candidate = tool == "olms_counterparty_explorer" and "canonical_name" in row
    if (tool == "olms_grants_paid" or candidate) and re.fullmatch("cp_[0-9a-f]{24}", party):
        yield "irs990", "olms_counterparty_explorer", {"counterparty_id": party}
    name = row.get(_TAX_NAMES.get(tool), "")
    if _name(name):
        if (tool in ("ngo_grants_out", "ngo_grants_io", "ngo_contractors_out")
                and len(re.findall("[a-zA-Z0-9]", name)) >= 3):
            yield "irs990", "olms_counterparty_explorer", {"name": name}
        if tool in ("ngo_contractors_out", "people_lookup_v2"):
            yield "cfor", "committee_statement_history", {"name": name}
        yield "cfor", "transactions_search", {"name": name}


def _campaign(tool, row):
    column = ("committee_b_id" if tool in ("rapid_transfers", "investigation_patterns") else
              "committee_id" if tool in ("spending_review", *_TRANSFER_TOOLS) else "filer_id")
    filer = row.get(column, "")
    if _number(filer):
        for key in _FILERS.get(tool, ()):
            if key in ("filer_summary", "committee_transfers"):
                yield "cfor", key, {"filer_id": filer}
            elif key in ("contribution_clusters", "outside_money", "committee_reconciliation",
                         "spending_review", *_TRANSFER_TOOLS):
                yield "cfor", key, {"committee_id": filer}
            else:
                yield "cfor", key, {"filer_ids": filer}
        if tool in ("address_search", "committee_transfers", "outside_money", "reporting_review", "oregon_law_review"):
            # Never split or choose from a grouped list of transaction IDs.
            column = {"outside_money": "transaction_id", "reporting_review": "transaction_ids",
                      "oregon_law_review": "transaction_id"}.get(tool, "tran_id")
            transaction, original = row.get(column, ""), row.get("original_id", "")
            if _number(transaction) and _number(original):
                yield "cfor", "amended_transaction_chains", {
                    "filer_id": filer, "transaction_id": transaction, "original_id": original}
    if tool in ("transactions_search", "contributor_payee_search", "amended_transaction_chains"):
        if _number(row.get("Filer ID", "")):
            yield "cfor", "filer_summary", {"filer_id": row["Filer ID"]}
        if row.get("Role") not in ("Contributor", "Payee"):
            return  # An employer mention does not identify a party.
        name = row.get("Reported name", "")
    else:
        column = {"address_search": "contributor_payee", "entity_summary": "contributor_payee",
                  "filer_money_flow_summary": "contributor_payee", "committee_statement_history": "Reported name",
                  "spending_review": "payee"}.get(tool)
        name = row.get(column, "")
        if _name(name):
            yield "cfor", "transactions_search", {"name": name}
    if _name(name):
        yield "irs990", "people_lookup_v2", {"name": name}


def leads(source, tool, columns, row):
    """Expanded catalogs only. Dates, role claims and match decisions never carry over."""
    if tool == "ask_database":
        return  # A user-defined alias cannot establish the provenance of a cell.
    cells = dict(zip(columns, row, strict=True))
    if source == "irs990":
        yield from _tax(tool, cells)
    elif source == "cfor":
        yield from _campaign(tool, cells)
