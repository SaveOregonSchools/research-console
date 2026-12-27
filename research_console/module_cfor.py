"""Bound public Oregon campaign reports. No review, investigation or personal stores."""

from contextlib import ExitStack
from dataclasses import replace
from datetime import date, timedelta
from itertools import chain, islice, zip_longest
import re

from . import cfor_matching, finance_cfor, finance_history, specialist
from .module_api import Batch, Field, Report, observation
from .module_snapshot import Snapshot


TOOLS = ("transactions_search", "contributor_payee_search", "amended_transaction_chains",
         "committee_statement_history")
TRANSACTIONS, PARTIES, AMENDMENTS, ROLES = TOOLS
_LIMIT = 25

# Only identifiers and public periods can pass from a saved case. In particular,
# do not use a case title or a saved person's spelling as a query.
REVIEW_FIELDS = {
    AMENDMENTS: ("filer_id", "transaction_id", "original_id"),
    ROLES: ("committee_id", "effective"),
    "filer_summary": ("filer_id",),
    "committee_transfers": ("filer_id", "other_id", "transaction_id", "original_id"),
    "committee_reconciliation": ("sender", "recipient", "expenditure", "contribution",
                                 "start_date", "end_date", "date_tolerance"),
}


def revisit(tool, fields):
    """Return fresh criteria, a public label and exact display keys, never a row assertion."""
    if tool not in REVIEW_FIELDS or set(fields) != set(REVIEW_FIELDS[tool]):
        raise ValueError("Unknown campaign review")
    for key, value in fields.items():
        if key in ("effective", "start_date", "end_date"):
            if not re.fullmatch(r"(?:19|20)\d{2}-\d{2}-\d{2}", value, re.ASCII):
                raise ValueError("Invalid campaign date")
            date.fromisoformat(value)
        elif key == "date_tolerance":
            if not re.fullmatch(r"[0-9]|[12][0-9]|30", value):
                raise ValueError("Invalid tolerance")
        elif not re.fullmatch("[0-9]{1,32}", value) or not value.strip("0"):
            raise ValueError("Invalid campaign ID")
    if tool == AMENDMENTS:
        _validate(tool, fields)
        return fields, "Transaction " + fields["transaction_id"], (
            ("Transaction ID", fields["transaction_id"]), ("Original ID", fields["original_id"]),
            ("Filer ID", fields["filer_id"]))
    if tool == ROLES:
        number, day = fields["committee_id"], fields["effective"]
        return (dict(committee_id=number, start_date=day, end_date=day),
                f"Committee {number} · effective {day}", (("Committee ID", number), ("Effective", day)))
    if tool == "filer_summary":
        return fields, "Filer " + fields["filer_id"], (("filer_id", fields["filer_id"]),)
    if tool == "committee_transfers":
        return (dict(filer_id=fields["filer_id"], other_id=fields["other_id"]),
                "Transfer " + fields["transaction_id"],
                (("tran_id", fields["transaction_id"]), ("original_id", fields["original_id"]),
                 ("filer_id", fields["filer_id"]), ("contributor_payee_committee_id", fields["other_id"])))
    start, end = fields["start_date"], fields["end_date"]
    if not 0 <= (date.fromisoformat(end) - date.fromisoformat(start)).days <= 365:
        raise ValueError("Invalid review period")
    return (dict(committee_id=fields["sender"], start_date=start, end_date=end,
                 date_tolerance=fields["date_tolerance"]),
            f"Expenditure {fields['expenditure']} · contribution {fields['contribution']}",
            (("sender_id", fields["sender"]), ("recipient_id", fields["recipient"]),
             ("expenditure_transaction_id", fields["expenditure"]),
             ("contribution_transaction_id", fields["contribution"])))


def review_rows(keys, batch):
    positions = [(batch.columns.index(column), value, column == "Effective") for column, value in keys]
    return tuple(i for i, row in enumerate(batch.rows, 1)
                 if all((row[j][:10] if day else row[j]) == value for j, value, day in positions))
_NAME = Field("name", "Reported name", "At least two characters. Check the filed spelling.", maximum=120)
_YEAR = Field("year", "Transaction year", "Optional · 1900–2099. Filing dates can differ.", False, 4)
_PARTIES = (("", "Contributors and payees"), ("contributor", "Contributor"), ("payee", "Payee"))
_REPORTS = (
    Report(TRANSACTIONS, "Contributions and spending",
           "Current contributions and payments by name prefix. Search employer mentions separately. "
           "A mention attributes no contribution or expenditure to the employer.",
           (_NAME, Field("role", "Role", "Use the role recorded on the transaction.", False, 20,
                         (*_PARTIES, ("employer", "Employer mention"))), _YEAR)),
    Report(PARTIES, "Contributors and payees",
           "Current cash and in-kind contributors and cash expenditure payees. Normalization can omit "
           "middle initials and suffixes. Matching names alone cannot establish identity.",
           (_NAME, Field("role", "Role", "Select a side or compare both.", False, 20, _PARTIES),
            _YEAR, Field("match", "Name matching", "Exact compares normalized spellings.", False, 8,
                         (("", "Name prefix"), ("exact", "Exact normalized name"))))),
    Report(AMENDMENTS, "Amendment history",
           "Follow a verified chain in this release from the current transaction back to the original. "
           "Only chains with two or more versions appear. Incomplete chains are unavailable. "
           "Never add amounts across versions.",
           (Field("transaction_id", "Transaction ID", "Any version in the chain.", maximum=32),
            Field("original_id", "Original ID", "Use the original transaction ID.", maximum=32),
            Field("filer_id", "Filer ID", "Keep any leading zeros.", maximum=32))),
    Report(ROLES, "Committee roles",
           "Find names on committee statements, including expired statements. The dates describe "
           "the statement. A recorded role alone does not establish tenure or authority.",
           (Field("name", "Person named on statement", "Enter a name prefix, including at least two characters.",
                  maximum=120),
            Field("year", "Statement effective year", "Optional · 1900–2099.", False, 4),
            Field("title", "Recorded role", "An empty filter includes all recorded titles.", False, 40,
                  (("", "All recorded titles"), *((v, v) for v in finance_cfor.STATEMENT_TITLES))))),
)
_BY_ID = {spec.key: spec for spec in _REPORTS}
AMENDMENT_REPORT = _BY_ID[AMENDMENTS]
_DATES = (
    Field("start_date", "Start date", "YYYY-MM-DD, inclusive. A year further limits the dates.", False, 10),
    Field("end_date", "End date", "YYYY-MM-DD, inclusive.", False, 10),
)
_CASH_FIELDS = (
    Field("filer_id", "Filer ID", "One exact numeric ID. Keep any leading zeros.", False, 32),
    *_DATES,
    Field("min_amount", "Minimum amount", "USD. Leave amounts blank for employer mentions.", False, 16),
    Field("max_amount", "Maximum amount", "USD, including this amount.", False, 16),
    Field("subtype", "Transaction type", "Use a type consistent with the selected role.", False, 32,
          (("", "Any eligible type"), *((v, v) for v in (*finance_cfor._CONTRIBUTIONS, "Cash Expenditure")))),
    Field("state", "Contributor or payee state", "Two-letter code on the transaction.", False, 2),
)
_TITLES = (*finance_cfor.STATEMENT_TITLES, "Candidate", "Controlling Candidate", "Chief Petitioner",
           "Alternate Transaction Filer", "Correspondence Recipient")
_TYPES = ("Original", "Amendment", "Discontinuation", "Administrative Discontinuation")
_ROLE_FIELDS = (
    Field("committee_id", "Committee ID", "One exact numeric ID. Keep any leading zeros.", False, 32),
    *_DATES,
    Field("statement_type", "Statement type", "Applies to the statement in effect on its recorded date.", False,
          32, (("", "All statement types"), *((v, v) for v in _TYPES))),
    Field("current_only", "Expiration", "A missing expiration does not confirm current service.", False, 1,
          (("", "All statements"), ("1", "No recorded expiration"))),
)


def _expand(report):
    if report.key == AMENDMENTS:
        return report
    if report.key == ROLES:
        title = replace(report.fields[-1], choices=(("", "All recorded titles"), *((v, v) for v in _TITLES)))
        return replace(report, fields=(*report.fields[:-1], title, *_ROLE_FIELDS),
                       summary=report.summary + " Date filters use the effective date.")
    return replace(report, fields=(*report.fields, *_CASH_FIELDS),
                   summary=report.summary + " Date filters use transaction dates, including corrections.")


_EXPANDED = {key: _expand(spec) for key, spec in _BY_ID.items()}
_PAYMENTS = ("Reported name", "Role", "Amount", "Filer", "Filer ID", "Transaction ID", "Original ID",
             "Transaction date", "Filed date", "Type", "Source direction", "Status", "Processing",
             "Version in release", "Predecessor ID", "Versions", "Date quality", "Source date",
             "Source line", "Contributor or payee", "Review")
_STATEMENTS = ("Reported name", "Recorded role", "Committee", "Committee ID", "Effective", "Expiration",
               "Statement type", "Status", "First source row", "Occurrences")


def _columns(names):
    # Imported fields may still carry their uppercase source spelling.
    return frozenset(value for name in names.split() for value in (name, name.upper()))


_PUBLIC = {
    "transactions_all": _columns("""
        source_record_id tran_id original_id tran_status filer_id filer contributor_payee
        contributor_payee_norm contributor_payee_name_norm book_type subtype transaction_direction
        emp_name emp_name_norm city state zip5 amount amount_num has_amount_issue tran_date
        tran_date_iso tran_date_source_iso tran_date_quality tran_date_correction_method
        tran_date_correction_confidence filed_date_iso source_process_status source_transaction_history_id
        version_count version_rank chain_integrity_flags source_filename source_line_number
        source_line_end_number is_default_visible is_active_current is_complete is_deleted
        source_nondisclosure_rsn"""),
    "committee_statement_people": _columns("""
        statement_person_id statement_id person_name person_name_norm role source_first_row_number
        source_occurrences"""),
    "committee_statements": _columns("""
        statement_id committee_id committee_name status statement_type effective_at expiration_at
        source_filename source_first_row_number"""),
}


def _validate(tool, values, specs=_BY_ID):
    if (type(tool) is not str or tool not in specs or type(values) is not dict
            or set(values) != {f.name for f in specs[tool].fields}):
        raise ValueError("Invalid campaign report")
    for field in specs[tool].fields:
        value = values[field.name]
        if (type(value) is not str or not value.isprintable() or len(value) > field.maximum
                or field.choices and value not in dict(field.choices)):
            raise ValueError("Invalid report field")
    if tool == AMENDMENTS:
        if not finance_history.valid_reference(**values) or not all(v.strip("0") for v in values.values()):
            raise ValueError("Invalid transaction keys")
        return
    name = values["name"].strip()
    if (len(name) < 2 or not cfor_matching.text(name)
            or values["year"] and not re.fullmatch("(?:19|20)[0-9]{2}", values["year"])
            or values.get("match") == "exact" and (";" in name or "|" in name)):
        raise ValueError("Invalid campaign filters")


def _read(db, release, tool, values):
    if tool == AMENDMENTS:
        records = finance_history.revisit(db, release=release, **values)
        if not records:
            # An incomplete chain, withheld record and unknown reference look identical.
            raise RuntimeError("Transaction history unavailable")
        return records if len(records) >= 2 else ()
    name = values["name"].strip()
    year = int(values["year"]) if values["year"] else None
    if tool == ROLES:
        return finance_cfor.search(db, name, release, role="statement", year=year, limit=_LIMIT + 1,
                                   statement_title=values["title"])
    # Do not request an unconstrained lookup. That would also probe the statement
    # index and could mix employer appearances with actual transaction parties.
    roles = (values["role"],) if values["role"] else ("contributor", "payee")
    streams = [finance_cfor.search(db, name, release, role=role, year=year, limit=_LIMIT + 1,
                                   exact=values.get("match") == "exact") for role in roles]
    merged = chain.from_iterable(zip_longest(*streams))
    return tuple(islice((row for row in merged if row is not None), _LIMIT + 1))


def _projection(tool, headers, data):
    native = tuple(data.get(k) for k in headers)
    return specialist.evidence("cfor", tool, headers, [native], 1)


def _payment_projection(tool, headers, data, *, release_version=None):
    # The case format requires a clean title. Keep every filed character in
    # the signed observation and make padding visible even in normal HTML.
    # Do not change the result row, name matching, or the general validators.
    filed = data["contributor_payee"]
    if type(filed) is not str or len(filed) > 200:
        return None
    title = filed.strip(" ")
    if not title:
        return None
    fields = _projection(tool, headers, dict(data, contributor_payee=title))
    if fields and release_version is not None:
        # Only the native reader resolves transaction versions for a release.
        # Replace the fixed trailing caution, never a phrase in filed text.
        caution = specialist._AMENDMENTS
        if (tool not in (TRANSACTIONS, PARTIES, AMENDMENTS) or release_version not in ("Current", "Superseded")
                or not caution.startswith("Current version unverified. ")
                or not fields["detail"].endswith(" · " + caution)):
            return None
        fields["version"] += " · " + release_version + " in this release"
        fields["detail"] = (fields["detail"].removesuffix(caution) + "Later changes unknown. "
                            + caution.removeprefix("Current version unverified. "))
    if fields and title != filed:
        left = len(filed) - len(filed.lstrip(" "))
        right = len(filed) - len(filed.rstrip(" "))
        fields["detail"] += f" · Filed name “{filed}” (leading spaces {left}, trailing spaces {right})."
    return fields


def _save(fields):
    if fields:
        try:
            return observation("cfor", fields)
        except ValueError:
            # Keep the authorized result visible. Do not truncate evidence fields.
            pass
    return None


def transfer_observation(data):
    """Use the party citation rules for the committee report's public columns."""
    filed = data["contributor_payee"]
    # The original committee projector represents missing and blank names as
    # an unidentified party with a warning. Preserve those observations too.
    missing = filed is None or type(filed) is str and not filed.strip(" ")
    project = _projection if missing else _payment_projection
    return _save(project("committee_transfers", specialist.TRANSACTION_HEADERS, data))


def _statement(record, *, evidence=True):
    details = dict(record.details)
    effective, expiration = details["Effective at"], details["Expiration"]
    row = (record.name, details["Recorded role"], record.counterparty, details["Committee ID"],
           effective, expiration, details["Statement type"], details["Status"],
           details["First source row"], details["Source occurrences"])
    if not evidence:
        return row, None
    fields = _projection(ROLES, specialist.STATEMENT_HEADERS, dict(
        committee_id=details["Committee ID"], committee_name=record.counterparty, person_name=record.name,
        role=details["Recorded role"], statement_type=details["Statement type"], status=details["Status"],
        effective_at=effective, expiration_at=None if expiration == "No recorded expiration" else expiration))
    if fields:
        fields["locator"] += f" · First source row {details['First source row']}"
    return row, _save(fields)


def _payment(tool, record, *, evidence=True):
    d = dict(record.details)
    employer = record.role == "employer"
    name = record.name
    filer_id, original = d["Filer ID"], d["Original ID"]
    transaction = d["Effective transaction ID"] if employer else record.key
    status, process = d.get("Transaction status", ""), d.get("Processing", "")
    if (not all(re.fullmatch("[0-9]{1,32}", value) and value.strip("0")
                for value in (transaction, filer_id))
            or original != "Unreported" and not re.fullmatch("[0-9]{1,32}", original)
            or status.strip().lower() == "deleted" or process.strip().lower() != "complete"):
        raise RuntimeError("Inconsistent campaign source")
    line = d["Source line"]
    current = "Current" if record.active else "Superseded"
    filed, subtype, direction = d.get("Filed date", ""), d.get("Source subtype", ""), d.get("Source direction", "")
    role = "Employer mention" if employer else record.role.capitalize()
    if employer:
        amount = ""
        review = "Employer mention only. No payment is attributed to the employer."
        if original == "Unreported":
            review += " Original ID missing. Grouping is uncertain."
        fields = dict(title=name,
                      locator=(f"{tool} · Filer ID {filer_id} · Transaction ID {transaction} "
                               f"· Original ID {original} · Source line {line}"),
                      version=f"Report observation · Transaction status {status} · Processing {process}",
                      detail=(f"{review} Contributor/payee {d['Contributor/payee']} · Filer {record.counterparty} "
                              f"· Transaction date {record.date} · Filed date {filed or 'Unreported'}. "
                              "Dates may reflect corrections."))
    else:
        cents = record.amount_cents
        if cents is None or cents < 0 or cents > 10**17 - 1 or status not in ("Original", "Amended"):
            raw, amount, review = None, "Check source", "Check the reported amount and status."
        else:
            raw = f"{cents // 100:,}.{cents % 100:02d}"
            amount, review = "$" + raw, ""
        if d.get("Chain flags"):
            review = "Check the version links and amount."
        headers = specialist.CHAIN_HEADERS if tool == AMENDMENTS else specialist.TRANSACTION_HEADERS
        fields = _payment_projection(tool, headers, dict(
            tran_id=transaction, original_id=original if original != "Unreported" else None,
            tran_status=status, filer_id=filer_id,
            filer=record.counterparty, contributor_payee=name, subtype=subtype, transaction_direction=direction,
            tran_date_iso=record.date, filed_date_iso=filed or None, source_process_status=process,
            source_line_number=int(line.split("-", 1)[0]), amount=raw, is_deleted=0, is_complete=1,
            chain_row_count=d["Version count"]), release_version=current) if evidence else None
        if fields:
            if "-" in line:
                fields["locator"] += "-" + line.partition("-")[2]
            if review:
                fields["detail"] += " " + review
    if tool == AMENDMENTS:
        changes = d.get("Changes in next version", "")
        if changes:
            review = (review + " Changes in next version · " + changes).strip()
    row = (name, role, amount, record.counterparty, filer_id, transaction, original, record.date,
           filed, subtype, direction, status, process, current, d.get("Predecessor ID", ""),
           d["Version count"], d.get("Date quality", ""), d.get("Source date", ""), line,
           d.get("Contributor/payee", name), review)
    return row, _save(fields) if evidence else None


class CampaignReports:
    reports = _REPORTS

    def __init__(self, database, release_id):
        self.snapshot = Snapshot(database, release_id)

    def release(self):
        return self.snapshot.release()

    def run(self, tool, values):
        _validate(tool, values)
        tables = ({"committee_statement_people", "committee_statements"} if tool == ROLES
                  else {"transactions_all"})
        try:
            with self.snapshot.open(tables, columns=_PUBLIC) as db:
                records = _read(db, self.release(), tool, values)
            selected = [_statement(r) if tool == ROLES else _payment(tool, r) for r in records[:_LIMIT]]
        except (KeyError, TypeError, ValueError, ArithmeticError):
            raise RuntimeError("Campaign source unavailable") from None
        return Batch(_STATEMENTS if tool == ROLES else _PAYMENTS,
                     tuple(row for row, _ in selected), tuple(item for _, item in selected), len(records) > _LIMIT)


def _filters(tool, values):
    committee = values["committee_id" if tool == ROLES else "filer_id"]
    if committee and (not re.fullmatch("[0-9]{1,32}", committee) or not committee.strip("0")):
        raise ValueError("Invalid committee ID")
    start, end = values["start_date"], values["end_date"]
    for day in (start, end):
        if day and (not re.fullmatch(r"(?:19|20)[0-9]{2}-[0-9]{2}-[0-9]{2}", day)
                    or not finance_cfor.valid_campaign_date(day, int(day[:4]), statement=False)):
            raise ValueError("Invalid day")
    year = values["year"]
    if (start and end and start > end or year and (start[:4] > year or end and end[:4] < year)):
        raise ValueError("Conflicting dates")
    stop = (date.fromisoformat(end) + timedelta(days=1)).isoformat() if end else ""
    if tool == ROLES:
        return finance_cfor._ReportFilters(start, stop, committee, statement_type=values["statement_type"],
                                           open_only=values["current_only"] == "1")
    state, subtype, role = values["state"], values["subtype"], values["role"]
    if state and not re.fullmatch("[a-zA-Z]{2}", state):
        raise ValueError("Invalid state")
    if subtype and role in ("contributor", "payee") and (subtype == "Cash Expenditure") != (role == "payee"):
        raise ValueError("Inconsistent role and transaction type")

    def amount(value):
        if not value:
            return None
        if role == "employer" or not re.fullmatch(r"-?[0-9]{1,12}(?:\.[0-9]{1,2})?", value):
            raise ValueError("Invalid amount")
        return float(value)

    minimum, maximum = amount(values["min_amount"]), amount(values["max_amount"])
    if minimum is not None and maximum is not None and minimum > maximum:
        raise ValueError("Conflicting amounts")
    return finance_cfor._ReportFilters(start, stop, committee, subtype=subtype,
                                       state=state.upper(), minimum=minimum, maximum=maximum)


def _filtered(stack, db, tool, values, filters, bound):
    name = values["name"].strip()
    year = int(values["year"]) if values["year"] else None
    roles = ("statement",) if tool == ROLES else ((values["role"],) if values["role"] else ("contributor", "payee"))
    streams = []
    for role in roles:
        family = (role if role in ("statement", "employer") else
                  "exact" if values.get("match") == "exact" else "party")
        streams.append(finance_cfor._rows(stack, db, family, role, name, bound, year, values.get("title", ""),
                                          filters=filters))
    return islice(finance_cfor._interleave(streams), bound)


class ExpandedCampaignReports(CampaignReports):
    """Keep the original preview order and citation projection for filtered results."""
    reports = tuple(_EXPANDED.values())

    def run(self, tool, values, *, limit=_LIMIT):
        if type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("Invalid result limit")
        if tool == AMENDMENTS and limit == _LIMIT:
            return super().run(tool, values)
        if type(tool) is not str or tool not in (TRANSACTIONS, PARTIES, ROLES) or type(values) is not dict:
            raise ValueError("Invalid campaign report")
        # Old clients still submit the original fields. Only the added
        # refinements are optional on such requests.
        extra = _ROLE_FIELDS if tool == ROLES else _CASH_FIELDS
        values = {**{f.name: "" for f in extra}, **values}
        _validate(tool, values, _EXPANDED)
        filters = _filters(tool, values)
        tables = {"committee_statement_people", "committee_statements"} if tool == ROLES else {"transactions_all"}
        rows, evidence, partial = [], [], False
        preview = limit <= _LIMIT
        budget = 256 * 1024 if preview else 16 * 1024**2
        try:
            with self.snapshot.open(tables, columns=_PUBLIC) as db, ExitStack() as stack:
                release = self.release()
                for family, raw in _filtered(stack, db, tool, values, filters, limit + 1):
                    if len(rows) == limit:
                        partial = True
                        break
                    if family == "statement":
                        row, item = _statement(finance_cfor._statement(raw, release), evidence=preview)
                    else:
                        record = finance_cfor._transaction(raw, release, family == "employer")
                        row, item = _payment(tool, record, evidence=preview)
                    budget -= sum(len(cell.encode()) for cell in row)
                    if budget < 0 or any(len(cell) > 4096 or "\0" in cell for cell in row):
                        raise RuntimeError("Campaign results too large")
                    rows.append(row)
                    evidence.append(item)
        except (KeyError, TypeError, ValueError, ArithmeticError):
            raise RuntimeError("Campaign source unavailable") from None
        return Batch(_STATEMENTS if tool == ROLES else _PAYMENTS, tuple(rows), tuple(evidence), partial)
