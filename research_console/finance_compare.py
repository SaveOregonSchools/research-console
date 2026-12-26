"""Compare already authorized financial records without inferring identity.

The caller checks the owner, grants and workspace before Cases.get() and again
before disclosing this view. The model has no storage, clock or source lookup.
Dates describe the record. Reviews, saves and identity inferences never create
events in the chronology.
"""

from dataclasses import dataclass, fields
from datetime import date, datetime
import re

from . import cfor_matching
from .finance_cases import MAX_ITEMS
from .records import Record


_SOURCES = {"irs": "IRS Form 990", "cfor": "Oregon campaign finance", "olms": "Union reports · DOL OLMS"}
_REF = re.compile("[a-f0-9]{32}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_STAMP = re.compile(_DAY.pattern + r"[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]+)?)?(?:Z|[+-][0-9]{2}:[0-9]{2})?")
_MISSING = {"", "unknown", "unreported", "no recorded expiration"}


@dataclass(frozen=True)
class Choice:
    ref: str
    number: int
    name: str
    source: str
    role: str
    decision: str
    status: str

    @property
    def label(self) -> str:
        name = self.name if len(self.name) <= 100 else self.name[:99] + "…"
        return f"{self.number} · {name} · {self.role} · {self.source} · {self.status}"


@dataclass(frozen=True)
class ComparisonRow:
    label: str
    left: str
    right: str
    different: bool


@dataclass(frozen=True)
class Event:
    citation: Choice
    when: str
    kind: str
    precision: str
    note: str


@dataclass(frozen=True)
class CampaignReferences:
    filer: str
    original: str
    numbers: tuple[int, ...]


@dataclass(frozen=True)
class CaseView:
    choices: tuple[Choice, ...]
    left: Choice | None
    right: Choice | None
    rows: tuple[ComparisonRow, ...]
    timeline: tuple[Event, ...]
    years: tuple[Event, ...]
    undated: tuple[Event, ...]
    campaign_references: tuple[CampaignReferences, ...]


@dataclass(frozen=True)
class NameRow:
    citation: Choice
    kind: str
    location: str
    counterparty: str
    date_kind: str
    date: str
    release: str
    rule: str
    reason: str
    warnings: tuple[str, ...]
    related: tuple[int, ...]


@dataclass(frozen=True)
class NameReview:
    anchor: NameRow
    rows: tuple[NameRow, ...]
    decision: str
    total: int


def _known(value):
    return value.strip().casefold() not in _MISSING


def _status(record, info, *, saved=True):
    if record.source == "irs":
        return "Canonical filing" if record.active else "Noncanonical filing"
    if record.source == "olms":
        if not record.active:
            return "Historical report"
        return "Latest report in saved release" if saved else "Latest report in searched release"
    if record.date_kind == "Statement effective date":
        return " · ".join(filter(None, ("Statement snapshot", info.get("Status"))))
    status = info.get("Transaction status", "")
    if status.casefold() in {"deleted", "cancelled", "canceled", "void", "voided"}:
        return status
    current = "Current in saved release" if saved else "Current in searched release"
    state = current if record.active else record.visibility
    return " · ".join(filter(None, (state, status)))


def _read(item, number):
    if type(item) is not dict:
        raise ValueError("Invalid case citation")
    try:
        record = Record(**{field.name: item[field.name] for field in fields(Record)})
        ref, decision = item["ref"], item["decision"]
        if (type(ref) is not str or not _REF.fullmatch(ref) or record.source not in _SOURCES
                or decision not in ("unresolved", "supported", "excluded")
                or type(record.amount_cents) not in (int, type(None)) or type(record.active) is not bool
                or not all(type(x) is str for x in (
                    record.release, record.key, record.role, record.kind, record.name, record.location,
                    record.counterparty, record.date, record.date_kind, record.event, record.locator))
                or type(record.details) is not tuple
                or not all(type(p) is tuple and len(p) == 2 and all(type(v) is str for v in p)
                           for p in record.details)
                or len(dict(record.details)) != len(record.details) or item["digest"] != record.digest):
            raise ValueError("Invalid case citation")
    except (KeyError, TypeError):
        raise ValueError("Invalid case citation") from None
    info = dict(record.details)
    choice = Choice(ref, number, record.name, _SOURCES[record.source], record.role, decision, _status(record, info))
    return choice, record, info


def _summary(info, *labels):
    return " · ".join(f"{key} {info[key]}" for key in labels if info.get(key))


def _amount(record):
    if record.date_kind == "Statement effective date" or record.role in ("employer", "officer", "union report"):
        return "", "No payment attributed to this role"
    meaning = {
        "contractor": "Contractor compensation", "payee": "Reported expenditure",
        "contributor": "Reported contribution", "union payee": "Annual payee total",
    }.get(record.role, "Reported transaction amount")
    cents = record.amount_cents
    if cents is None:
        return "", meaning
    amount = ("-$" if cents < 0 else "$") + f"{abs(cents) // 100:,}.{abs(cents) % 100:02}"
    return amount, meaning


def _values(choice, r, info):
    amount, basis = _amount(r)
    amounts = ""
    if r.role == "union payee":
        amounts = _summary(info, "Reported annual total (USD)", "Itemized component (USD)",
                           "Non-itemized component (USD)")
    elif r.source == "cfor" and r.role != "employer" and r.date_kind != "Statement effective date":
        amounts = info.get("Original amount text", "")
    return {
        "Source": _SOURCES[r.source],
        "Filed name": r.name,
        "Role": r.role,
        "Reported address or place": r.location,
        "Organization or file": r.counterparty,
        "Filer location": info.get("Filer location", ""),
        "Role details": _summary(info, "Position", "Services", "Recorded role", "Book type", "Reported employer",
                                 "Contributor/payee", "Source subtype", "Source direction",
                                 "Type or class", "Category"),
        "Amount": amount,
        "Amount meaning": basis,
        "Reported amount details": amounts,
        "Date or year": r.date,
        "Date meaning": r.date_kind,
        "Covered period": _summary(info, "Reporting period", "Reporting period start", "Reporting period end",
                                   "Compensation period", "Period start", "Period end"),
        "Filing or statement dates": _summary(info, "Return timestamp", "Filed date", "Effective at",
                                               "Expiration", "Original received", "Report received"),
        "Status": choice.status if choice else _status(r, info, saved=False),
        "Filing identifiers": _summary(info, "Filer EIN", "Filing ID", "Filer ID", "Committee ID", "Statement ID",
                                       "F_NUM", "Report ID", "Original report ID", "Form"),
        "Payment identifiers": _summary(info, "Original ID", "Effective transaction ID", "Version transaction ID",
                                        "Predecessor ID", "Superseded by", "Payee ID", "Disbursement code",
                                        "Counterparty ID"),
        "Changes": _summary(info, "Amended indicator", "Version count", "Changes in next version",
                            "Original observed", "Amendment count", "Reported amendment indicator"),
        "Date evidence": _summary(info, "Original date text", "Source date", "Date quality", "Correction method"),
        "Review flags": _summary(info, "Name interpretation", "Amount review", "Chain flags", "Source position",
                                 "Filing history", "Identity strength", "Identity review"),
        "Scope": info.get("Scope", ""),
        "Record ID": r.key,
        "Source location": r.locator,
        "Release": r.release,
        "Case decision": choice.decision if choice else "",
    }


def _compare(left, right):
    a, b = _values(*left), _values(*right)
    for label, first in a.items():
        if label == "Case decision" and (not left[0] or not right[0]):
            continue
        second = b[label]
        if not first and not second and label != "Amount":
            continue
        different = _known(first) and _known(second) and first != second
        yield ComparisonRow(label, first or "—", second or "—", different)


def compare_lead(start: Record | dict, candidate: Record) -> tuple[ComparisonRow, ...]:
    """Compare a just-rechecked result or owner-scoped snapshot with a new hit.

    No saved review applies to an unsaved lead. A saved starting citation
    describes its original release, even when the live source has moved on.
    """
    left = _read(start, 1) if isinstance(start, dict) else (None, start, dict(start.details))
    if left[1].source == candidate.source:
        raise ValueError("Expected a cross-source lead")
    right = None, candidate, dict(candidate.details)
    return tuple(_compare(left, right))


def saved_record(item: dict) -> Record:
    """Recover the stored evidence without transferring review metadata."""
    return _read(item, 1)[1]


def compare_latest(item: dict, records: tuple[Record, ...]) -> dict:
    """Compare an exact saved campaign occurrence to a complete, visible chain."""
    from .finance_history import can_revisit, valid_revisit

    left = _read(item, 1)
    _, saved, details = left
    if not can_revisit(saved) or not valid_revisit(saved.key, saved.event, details["Filer ID"], records):
        raise ValueError("Expected the checked transaction history for this citation")
    latest = records[0]
    if latest.key != saved.key:
        status = "A different transaction version is current"
    elif not saved.active:
        status = "A previously superseded version is now current"
    elif latest.digest != saved.digest:
        status = "Same transaction number, different citation details"
    else:
        status = "The current citation matches the saved details"
    # Release is compared separately. A source locator or correction note
    # alone can change the digest, even when the reported amount is identical.
    return dict(status=status, current=latest, rows=tuple(_compare(
        left, (None, latest, dict(latest.details)))), chain=tuple(r.key for r in records),
        same_release=latest.release == saved.release)


def _precision(value, kind):
    """Keep the reported calendar day and zone. Do not create a midnight or a January date."""
    if re.fullmatch("[0-9]{4}", value) and int(value):
        return "year"
    if kind != "Tax year":
        try:
            if _DAY.fullmatch(value):
                date.fromisoformat(value)
                return "day"
            if _STAMP.fullmatch(value):
                datetime.fromisoformat(value)
                return "timestamp"
        except ValueError:
            pass
    return "unknown"


def _events(choice, r, info):
    """An event identifies a saved assertion, even when another version shares a date."""
    def add(kind, value, note="", *, primary=False):
        if primary or _known(value):
            yield Event(choice, value or "Unreported", kind, _precision(value, kind), note)

    if r.source == "irs":
        caution = "A reporting period does not establish a payment date."
        yield from add(r.date_kind, r.date, caution, primary=True)
        yield from add("Reporting period start", info.get("Reporting period start", ""), caution)
        end = info.get("Reporting period end", "")
        if end != r.date:
            yield from add("Reporting period end", end, caution)
        yield from add("Return timestamp", info.get("Return timestamp", ""))
    elif r.source == "olms":
        caution = "This boundary describes the union report, which can cover multiple payments."
        yield from add("Reporting period start", info.get("Period start", ""), caution)
        yield from add("Reporting period end", r.date, caution, primary=True)
        if (info.get("Original observed") == "Yes" and info.get("Original report ID")
                and info["Original report ID"] != info.get("Report ID")):
            yield from add("Original report received", info.get("Original received", ""))
        yield from add("Report received", info.get("Report received", ""))
    elif r.date_kind == "Statement effective date":
        note = "Statement dates alone cannot establish the length of service."
        yield from add(r.date_kind, info.get("Effective at") or r.date, note, primary=True)
        yield from add("Statement expiration", info.get("Expiration", ""), note)
    else:
        note = _summary(info, "Source date", "Date quality", "Correction method")
        if r.role == "employer":
            note = "Employer mention only. No payment attributed to this employer. " + note
        yield from add(r.date_kind, r.date, note.strip(), primary=True)
        yield from add("Transaction filed", info.get("Filed date", ""))


def case_view(case: dict, left: str | None = None, right: str | None = None) -> CaseView:
    """Show the entire case chronology and optionally compare two distinct citation references.

    Exact values differ literally. Neither equality nor differences decide identity.
    Same-day events stay in citation order. Year-only and unclear dates are separate.
    """
    view, _ = _case_snapshot(case, left, right)
    return view


def _case_snapshot(case, left=None, right=None):
    """Keep public choices and private record projections on one ordered snapshot."""
    if (type(case) is not dict or type(case.get("items")) is not list
            or type(case.get("count")) is not int or not 0 <= case["count"] <= MAX_ITEMS
            or case["count"] != len(case["items"])):
        raise ValueError("Invalid case")
    records = [_read(item, number) for number, item in enumerate(case["items"], 1)]
    by_ref = {c.ref: (c, r, info) for c, r, info in records}
    if len(by_ref) != len(records):
        raise ValueError("Duplicate citation reference")
    rows = ()
    first = second = None
    if left is not None or right is not None:
        if (not all(type(x) is str and _REF.fullmatch(x) for x in (left, right)) or left == right):
            raise ValueError("Select two separate citations")
        if left not in by_ref or right not in by_ref:
            raise LookupError("Citation unavailable")
        rows = tuple(_compare(by_ref[left], by_ref[right]))
        first, second = by_ref[left][0], by_ref[right][0]
    from .finance_history import can_revisit

    timeline, years, undated = [], [], []
    repeats = {}
    for record in records:
        choice, snapshot, info = record
        if can_revisit(snapshot):
            repeats.setdefault((info["Filer ID"], snapshot.event), []).append(choice.number)
        for event in _events(*record):
            if event.precision == "unknown":
                undated.append(event)
            elif event.precision == "year":
                years.append(event)
            else:
                timeline.append(event)
    timeline.sort(key=lambda event: event.when[:10])
    years.sort(key=lambda event: event.when)
    # Exact occurrence references only. Never decide which release to prefer,
    # merge parties across versions, or attach these groups to a filtered graph.
    groups = tuple(CampaignReferences(filer, original, tuple(numbers))
                   for (filer, original), numbers in repeats.items() if len(numbers) > 1)
    view = CaseView(tuple(c for c, _, _ in records), first, second, rows,
                    tuple(timeline), tuple(years), tuple(undated), groups)
    return view, records


def _name_rule(first, second):
    """Explain a spelling comparison only. Never change token order or infer a person."""
    if any(not _known(name) or not any(c.isalnum() for c in name) for name in (first, second)):
        return "unknown", "A filed name is missing or unclear."
    if first == second:
        return "same", "Same filed spelling."
    if len(first) == len(second) and first.lower() == second.lower():
        return "case", "Only capitalization differs."
    # CFOR's token extraction keeps ASCII letters and numbers only. Never
    # equate a name with a version that discarded other letters or marks.
    if not (first.isascii() and second.isascii()):
        return "different", "Different spelling. Campaign normalization skipped to preserve special characters."
    if cfor_matching.text(first) == cfor_matching.text(second):
        return "text", "Same after campaign text normalization."
    key = cfor_matching.person(first)
    if key and key == cfor_matching.person(second):
        return "person", "Campaign name matching can ignore initials and suffixes. The resulting names are the same."
    return "different", "Different filed spellings."


def _name_row(entry, anchor, references):
    choice, record, info = entry
    related = tuple(n for n in references.get(choice.number, ()) if n != choice.number)
    rule = reason = ""
    warnings = []
    if anchor is not None:
        rule, reason = _name_rule(anchor.name, record.name)
        if _known(record.kind) and _known(anchor.kind) and record.kind != anchor.kind:
            warnings.append("Reported party types differ.")
        if record.source == anchor.source and record.release != anchor.release:
            warnings.append("Different saved releases.")

    # A filer address or the contributor's address is not an employer location.
    location = record.location
    if record.role == "employer":
        location = "Unreported"
        warnings.append("Employer mention only. No payment or address attributed.")
    elif not _known(location):
        location = "Unreported"
        warnings.append("No party location reported.")
    if info.get("Name interpretation"):
        warnings.append("Both a person and a business are named.")
    if _precision(record.date, record.date_kind) == "unknown":
        warnings.append("Date missing or uncertain.")
    elif info.get("Date quality") == "corrected":
        warnings.append("Transaction date corrected. Check the source.")
    if record.date_kind == "Statement effective date":
        warnings.append("A statement date alone cannot establish tenure.")
    if not record.active:
        warnings.append("Check the current version before relying on this record.")
    if info.get("Chain flags"):
        warnings.append("Check the flagged transaction history.")
    if info.get("Original observed") == "No":
        warnings.append("Original union report unavailable in this release.")
    if related:
        warnings.append("Shared campaign transaction reference. Avoid double counting.")
    return NameRow(choice, record.kind, location, record.counterparty, record.date_kind,
                   record.date, record.release, rule, reason, tuple(warnings), related)


def review_names(case: dict, anchor: str, decision: str = "") -> NameReview:
    """Compare one saved spelling to the other citations in the authorized case.

    Filtering affects the other rows only. Repeated campaign references and
    original citation numbers always describe the entire case.
    """
    if (type(anchor) is not str or not _REF.fullmatch(anchor)
            or type(decision) is not str or decision not in ("", "unresolved", "supported", "excluded")):
        raise ValueError("Invalid name review selection")
    view, records = _case_snapshot(case)
    start = next((entry for entry in records if entry[0].ref == anchor), None)
    if start is None:
        raise LookupError("Citation unavailable")
    references = {n: group.numbers for group in view.campaign_references for n in group.numbers}
    rows = tuple(_name_row(entry, start[1], references) for entry in records
                 if entry[0].ref != anchor and (not decision or entry[0].decision == decision))
    return NameReview(_name_row(start, None, references), rows, decision, len(records) - 1)
