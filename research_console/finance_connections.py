"""One step from a reporting organization to an occurrence in a saved citation.

The caller supplies one authorized case and its validated CaseView, then
rechecks access before delivery. No lookup, persistence or identity resolution.
An arrow describes the reported role, never a conclusion about a money trail.
"""

from collections import Counter
from dataclasses import dataclass
import re

from .finance_cases import MAX_ITEMS
from .finance_compare import CaseView, Choice, Event, _amount, _known, _read


@dataclass(frozen=True)
class Row:
    citation: Choice
    source_id: str
    release: str
    id_label: str
    identifier: str
    filer: str
    label: str
    kind: str
    role: str
    verb: str
    direction: str
    amount: str
    basis: str
    when: str
    date_kind: str
    note: str
    reference: str

    @property
    def hub(self):
        return self.source_id, self.release, self.id_label, self.identifier


@dataclass(frozen=True)
class Group:
    source_id: str
    source: str
    release: str
    id_label: str
    identifier: str
    name: str
    rows: tuple[Row, ...]


@dataclass(frozen=True)
class Spelling:
    name: str
    rows: tuple[Row, ...]

    @property
    def across_sources(self):
        return len({row.source_id for row in self.rows}) > 1

    @property
    def mixed_kinds(self):
        return len({row.kind for row in self.rows if _known(row.kind)}) > 1


@dataclass(frozen=True)
class Options:
    sources: tuple[tuple[str, str], ...]
    roles: tuple[tuple[str, str], ...]
    decisions: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Connections:
    groups: tuple[Group, ...]
    spellings: tuple[Spelling, ...]
    rows: tuple[Row, ...]
    timeline: tuple[Event, ...]
    years: tuple[Event, ...]
    undated: tuple[Event, ...]
    options: Options


_ROLES = {
    "contractor": "Contractor", "officer": "Officer", "contributor": "Contributor",
    "payee": "Payee", "employer": "Employer mention", "statement": "Committee roles",
    "union report": "Union report", "union payee": "Union payee",
}


def _number(value):
    # Preserve leading zeroes. Never group placeholders or normalize strings.
    return bool(re.fullmatch(r"[0-9]{1,32}", value) and value.strip("0"))


def _row(choice, record, info, *, id_label, verb, direction, reference, note,
         role=None, label=None, filer=None, when=None):
    amount, basis = _amount(record)
    warning = info.get("Amount review")
    if warning and direction != "context":
        amount = ""
        note += " " + warning
    elif amount.startswith("-"):
        note += " Negative amount as filed. Direction follows the reported role."
    return Row(choice, record.source, record.release, id_label, info[id_label],
               filer or record.counterparty, label or record.name, record.kind, role or record.role,
               verb, direction, amount, basis, when or record.date, record.date_kind, note.strip(), reference)


def _irs(choice, record, info):
    ein, filing = info.get("Filer EIN", ""), info.get("Filing ID", "")
    if (record.date_kind != "Tax year" or record.role not in ("contractor", "officer")
            or len(ein) != 9 or not _number(ein) or info.get("Filing") != "Canonical"
            or not _known(filing) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", filing)
            or info.get("Name interpretation")):
        return None
    contractor = record.role == "contractor"
    return _row(choice, record, info, id_label="Filer EIN",
                verb="Reports contractor compensation to" if contractor else "Lists as officer",
                direction="out" if contractor else "context", reference=f"Filing ID {filing}",
                note=("The tax year does not identify a payment date." if contractor else
                      "Officer listing on this return. No compensation attributed."))


def _statement(choice, record, info):
    role, start = info.get("Recorded role", ""), info.get("Effective at", "")
    if (not _number(info.get("Committee ID", "")) or not _known(role) or role.lower() != record.role
            or not _known(start) or start[:10] != record.date
            or info.get("Status", "").strip().casefold() not in ("approved", "active", "expired")):
        return None
    end = info.get("Expiration", "")
    note = "A statement records a role at one point in time. It cannot establish tenure."
    if _known(end):
        note += " Recorded expiration " + end + "."
    return _row(choice, record, info, id_label="Committee ID", role="statement",
                verb=f"Lists as {role}", direction="context", reference="Committee statement",
                note=note, when=start)


def _cfor(choice, record, info):
    # A statement can name any role, even one spelled like a transaction role.
    if record.date_kind == "Statement effective date":
        return _statement(choice, record, info)
    original = info.get("Original ID", "")
    effective = info.get("Effective transaction ID", "")
    prefix = "E" if record.role == "employer" else ""
    status = info.get("Transaction status", "").strip().casefold()
    if (record.date_kind != "Transaction date"
            or not all(_number(v) for v in (info.get("Filer ID", ""), original, effective))
            or record.key != prefix + effective or record.event != prefix + original
            or status != ("original" if original == effective else "amended")
            or status == "original" and "Predecessor ID" in info
            or status == "amended" and (not _number(info.get("Predecessor ID", ""))
                                        or info["Predecessor ID"] == effective)
            or info.get("Processing", "").strip().casefold() != "complete"
            or {"Superseded by", "Version transaction ID", "Chain flags"}.intersection(info)):
        return None
    subtype, direction = info.get("Source subtype"), info.get("Source direction")
    if record.role == "employer":
        verb, flow = "Records an employer mention of", "context"
        note = "The employer is mentioned on this transaction. No payment attributed."
    elif (record.role == "contributor" and direction == "money_in"
          and subtype in ("Cash Contribution", "In-Kind Contribution")):
        verb = ("Reports an in-kind contribution from" if subtype == "In-Kind Contribution"
                else "Reports a cash contribution from")
        flow = "in"
        note = "Value reported in kind." if subtype == "In-Kind Contribution" else ""
    elif record.role == "payee" and direction == "money_out" and subtype == "Cash Expenditure":
        verb, flow, note = "Reports a cash expenditure to", "out", ""
    else:
        return None
    if info.get("Correction method"):
        note = (note + " Check the corrected transaction date in the citation.").strip()
    return _row(choice, record, info, id_label="Filer ID", verb=verb, direction=flow, note=note,
                reference=f"Original ID {original} · Effective transaction ID {effective}")


def _olms(choice, record, info):
    report = info.get("Report ID", "")
    if (record.date_kind != "Reporting period end" or info.get("Period end") != record.date
            or not re.fullmatch(r"[1-9][0-9]{0,5}", info.get("F_NUM", ""))
            or not re.fullmatch(r"[1-9][0-9]{0,9}", report)):
        return None
    if record.role == "union report" and "Payee ID" not in info:
        form = info.get("Form", "")
        return _row(choice, record, info, id_label="F_NUM", filer=record.name,
                    label=(form + " " if _known(form) else "") + f"report {report}",
                    verb="Filed", direction="context", reference=f"Report ID {report}",
                    note="The period end and the report receipt date are separate.")
    party = info.get("Payee ID", "")
    if (record.role != "union payee" or not re.fullmatch(r"[1-9][0-9]{0,18}", party)
            or info.get("Disbursement code") not in ("501", "502", "504", "505", "506")):
        return None
    return _row(choice, record, info, id_label="F_NUM", verb="Lists annual payee", direction="out",
                reference=f"Report ID {report} · Payee ID {party}",
                note="Annual total for the covered period. No individual payment date or contract established.")


def _eligible(case, view):
    if (type(case) is not dict or type(case.get("items")) is not list or type(view) is not CaseView
            or type(case.get("count")) is not int or not 0 <= case["count"] <= MAX_ITEMS
            or case["count"] != len(case["items"]) or len(view.choices) != case["count"]):
        raise ValueError("Invalid case view")
    observations, versions = [], {}
    for number, (expected, item) in enumerate(zip(view.choices, case["items"]), 1):
        choice, record, info = _read(item, number)
        if choice != expected:
            raise ValueError("Mismatched case view")
        if (choice.decision == "excluded" or not record.active or not _known(record.name)
                or not all(_known(v) for v in (record.release, record.key, record.event))):
            continue
        row = {"irs": _irs, "cfor": _cfor, "olms": _olms}[record.source](expected, record, info)
        if row is None:
            continue
        # A CFOR employer mention and payment can coexist only on the same
        # effective version. Keep different releases independent.
        if row.id_label == "Filer ID":
            origin = (row.hub, info["Original ID"])
            versions.setdefault(origin, set()).add(info["Effective transaction ID"])
            occurrence = row.role == "employer"
        elif row.source_id == "olms":
            origin, occurrence = (row.hub, info["Report ID"]), info.get("Payee ID")
        else:
            origin, occurrence = (row.hub, record.key), None
        observations.append((origin, occurrence, row))
    counts = Counter((origin, occurrence) for origin, occurrence, _ in observations)
    return tuple(row for origin, occurrence, row in observations
                 if counts[origin, occurrence] == 1 and len(versions.get(origin, ())) <= 1)


def _group(rows):
    first = rows[0]
    names = {r.filer for r in rows if _known(r.filer)}
    return Group(first.source_id, first.citation.source, first.release, first.id_label, first.identifier,
                 next(iter(names)) if len(names) == 1 else "", tuple(rows))


def _spellings(rows):
    """Index the exact saved name after filtering. Preserve every separate occurrence."""
    names = {}
    for row in rows:
        # For an OLMS report the saved name is the union, while label is a form and report ID.
        names.setdefault(row.citation.name, []).append(row)
    groups = (Spelling(name, tuple(items)) for name, items in names.items())
    # Ignore case only when ordering headings. Never use a search key to group parties.
    return tuple(sorted(groups, key=lambda g: (
        not g.across_sources, len(g.rows) == 1, g.name.casefold(), g.name)))


def connections(case: dict, view: CaseView, *, source="", role="", decision="") -> Connections:
    """Apply one set of filters to occurrences, typed hubs and saved clocks.

    Keep the audit chronology intact. Filtering it by the original opaque
    references preserves citation numbers, same-day order and date precision.
    """
    eligible = _eligible(case, view)
    options = Options(
        tuple({r.source_id: r.citation.source for r in eligible}.items()),
        tuple({r.role: _ROLES[r.role] for r in eligible}.items()),
        tuple({r.citation.decision: r.citation.decision.capitalize() for r in eligible}.items()),
    )
    for value, choices in ((source, options.sources), (role, options.roles), (decision, options.decisions)):
        if type(value) is not str or value and value not in dict(choices):
            raise ValueError("Invalid connection filter")
    rows = tuple(r for r in eligible if (not source or source == r.source_id)
                 and (not role or role == r.role) and (not decision or decision == r.citation.decision))
    hubs = {}
    for row in rows:
        hubs.setdefault(row.hub, []).append(row)
    selected = {r.citation.ref for r in rows}

    def filtered(events):
        return tuple(e for e in events if e.citation.ref in selected)

    return Connections(tuple(_group(group) for group in hubs.values()), _spellings(rows), rows,
                       filtered(view.timeline), filtered(view.years), filtered(view.undated), options)
