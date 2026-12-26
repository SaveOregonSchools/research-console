"""Screen a single authorized Form 990 page for Oregon payee leads.

The caller owns admission, exact workspace/release checks, the normal CFOR
reader and revalidation before delivery. A reader failure aborts this action.
Nothing here accepts SQL, searches other pages, persists a result or infers
identity from a spelling, a party type or the timing of a reported payment.
"""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
import re
from time import monotonic

from .finance_cases import validate_search
from .finance_history import valid_reference
from .records import Record


MAX_QUERIES = 3
PAGE_SIZE = 25
DISPATCH_SECONDS = 5.0
_TYPES = ("person", "business")
_MISSING = ("", "unknown", "unreported")


@dataclass(frozen=True)
class Lead:
    record: Record
    filer_id: str
    original_id: str
    reason: str
    caution: str


@dataclass(frozen=True)
class Contractor:
    number: int
    record: Record
    term: str
    status: str
    leads: tuple[Lead, ...]
    truncated: bool
    omitted: int

    @property
    def name(self):
        return self.record.name

    @property
    def kind(self):
        return self.record.kind

    @property
    def year(self):
        return self.record.date

    @property
    def filer(self):
        return self.record.counterparty

    @property
    def filing(self):
        return dict(self.record.details)["Filing ID"]


@dataclass(frozen=True)
class Screen:
    irs_release: str
    cfor_release: str
    rows: tuple[Contractor, ...]
    displayed: int
    queries: int
    distinct_events: int
    duplicates: int
    skipped: tuple[tuple[str, int], ...]
    excluded: tuple[tuple[str, int], ...]
    more_irs: bool
    budget_exhausted: bool
    name_count: int
    start: int

    @property
    def next_start(self):
        end = self.start + self.queries
        return end if self.queries and end < self.name_count else None

    @property
    def previous_start(self):
        return max(0, self.start - MAX_QUERIES) if self.start else None

    @property
    def eligible(self):
        return len(self.rows)

    @property
    def screened(self):
        return sum(row.status == "screened" for row in self.rows)

    @property
    def deferred(self):
        return self.eligible - self.screened

    @property
    def ambiguous(self):
        """Type cautions count contractor/transaction pairs. All pairs remain leads."""
        return sum(bool(lead.caution) for row in self.rows for lead in row.leads)

    @property
    def truncated(self):
        return any(row.truncated for row in self.rows)

    @property
    def complete(self):
        """Coverage of this bounded rule, never a statement about all activity."""
        return not (self.more_irs or self.deferred or self.truncated or self.excluded)


def _page(records, source, release):
    # Readers request one extra row for pagination. Its contents are never
    # screened, even if every displayed record is ineligible.
    if type(records) not in (tuple, list) or len(records) > PAGE_SIZE + 1:
        raise ValueError("Invalid screening page")
    for record in records:
        if type(record) is not Record or record.source != source or record.release != release:
            raise PermissionError("Screening source changed")
    return tuple(records[:PAGE_SIZE]), len(records) > PAGE_SIZE


def _contractor_issue(record, fields):
    if record.role != "contractor" or record.date_kind != "Tax year":
        return "Other Form 990 role"
    if record.active is not True or fields.get("Filing") != "Canonical":
        return "Noncanonical or unconfirmed filing"
    if fields.get("Name interpretation"):
        return "Both person and business names reported"
    ein, filing = fields.get("Filer EIN", ""), fields.get("Filing ID", "")
    if (not re.fullmatch("[0-9]{9}", ein) or not ein.strip("0")
            or filing.casefold() in _MISSING or not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", filing)
            or record.key.strip().casefold() in _MISSING or record.event != record.key
            or record.locator.strip().casefold() in _MISSING):
        return "Missing or inconsistent filing reference"
    if record.name.strip().casefold() in _MISSING:
        return "No filed contractor name"
    try:
        validate_search(" ".join(record.name.split()), "cfor", "payee")
    except ValueError:
        return "Name outside campaign search limits"
    return ""


def _payee_issue(record, fields):
    if (record.role != "payee" or record.date_kind != "Transaction date"
            or fields.get("Source subtype") != "Cash Expenditure"
            or fields.get("Source direction") != "money_out"):
        return "Outside the cash expenditure payee role"
    status = fields.get("Transaction status", "").strip().casefold()
    if (record.active is not True or status not in ("original", "amended")
            or fields.get("Processing", "").strip().casefold() != "complete"
            or {"Superseded by", "Version transaction ID", "Chain flags"}.intersection(fields)):
        return "Historical, incomplete or flagged transaction"
    filer = fields.get("Filer ID")
    if (not valid_reference(record.key, record.event, filer) or record.locator.strip().casefold() in _MISSING
            or not all(x.strip("0") for x in (record.key, record.event, filer))
            or fields.get("Original ID") != record.event
            or fields.get("Effective transaction ID") != record.key
            or status != ("original" if record.key == record.event else "amended")):
        return "Missing or inconsistent transaction reference"
    previous = fields.get("Predecessor ID")
    if ((status == "original" and previous is not None)
            or (status == "amended" and (not valid_reference(previous, record.event, filer)
                                         or not previous.strip("0") or previous == record.key))):
        return "Inconsistent predecessor"
    if record.name.strip().casefold() in _MISSING:
        return "No filed payee name"
    return ""


def _lead(contractor, payee):
    # The native query uses imported prefix columns, which may omit initials
    # and suffixes. Compare the two actual spellings separately for display.
    reason = ("Same filed spelling" if contractor.name == payee.name
              else "Different spelling returned by the payee prefix search")
    caution = ""
    if contractor.kind not in _TYPES or payee.kind not in _TYPES:
        caution = "Party type is undetermined in at least one source."
    elif contractor.kind != payee.kind:
        caution = "One source reports a person and the other reports a business."
    return Lead(payee, dict(payee.details)["Filer ID"], payee.event, reason, caution)


def screen(irs_rows: list[Record] | tuple[Record, ...],
           lookup: Callable[[dict], list[Record] | tuple[Record, ...]], *,
           irs_release: str, cfor_release: str, start: int = 0) -> Screen:
    """Use one payee lookup per filed spelling, in the order first displayed.

    Feed through both readers' pagination sentinels. Each call retains the
    reader's own deadline. The soft dispatch budget stops *new* calls only.
    All transaction years are eligible. Tax years do not date individual work.

    Skips count IRS rows. Exclusions and duplicate hits count CFOR results per
    actual query, even when several contractors reuse the same query.
    """
    if (not callable(lookup) or any(type(value) is not str or not value.strip() or len(value) > 160
                                    for value in (irs_release, cfor_release))):
        raise ValueError("Missing screening scope")
    displayed, more = _page(irs_rows, "irs", irs_release)
    skipped, excluded = Counter(), Counter()
    anchors, terms, seen = [], {}, {}
    for number, record in enumerate(displayed, 1):
        fields = dict(record.details)
        issue = ("Ambiguous filing fields" if len(fields) != len(record.details)
                 else _contractor_issue(record, fields))
        if issue:
            skipped[issue] += 1
            continue
        if record.key in seen:
            if seen[record.key] != record:
                raise ValueError("Conflicting contractor references")
            skipped["Repeated contractor occurrence"] += 1
            continue
        seen[record.key] = record
        term = " ".join(record.name.split())
        # CFOR lowercases a query before generating prefixes. Keep punctuation,
        # initials and suffixes intact, even when two lookups return the same hit.
        terms.setdefault(term.lower(), term)
        anchors.append((number, record, term))

    if type(start) is not int or not 0 <= start < max(len(terms), 1):
        raise ValueError("Invalid contractor selection")
    pages, events, members, conflicts = {}, {}, {}, set()
    expired = False
    started = monotonic()
    for key, term in tuple(terms.items())[start:]:
        if len(pages) >= MAX_QUERIES:
            break
        if monotonic() - started >= DISPATCH_SECONDS:
            expired = True
            break
        records, truncated = _page(lookup({"term": term, "role": "payee", "offset": 0}),
                                   "cfor", cfor_release)
        identifiers = []
        for record in records:
            fields = dict(record.details)
            issue = ("Ambiguous transaction fields" if len(fields) != len(record.details)
                     else _payee_issue(record, fields))
            if issue:
                excluded[issue] += 1
                continue
            event = (fields["Filer ID"], record.event)
            if events.setdefault(event, record) != record:
                conflicts.add(event)
            # History requires unique native transaction IDs across filers.
            # Detect collisions in the pages we actually saw, without probing
            # the rest of the source or claiming to have checked the chain.
            for member in (record.key, record.event, fields.get("Predecessor ID")):
                if member:
                    prior = members.setdefault(member, event)
                    if prior != event:
                        conflicts.update((event, prior))
            identifiers.append(event)
        pages[key] = (identifiers, truncated, len(records))

    # Withhold contradictory active versions across the complete set of
    # returned pages. A repeated identical event may inform several leads.
    unique_pages, hits = {}, 0
    for key, (identifiers, truncated, length) in pages.items():
        accepted = [event for event in identifiers if event not in conflicts]
        if len(accepted) != len(identifiers):
            excluded["Conflicting current transaction versions"] += len(identifiers) - len(accepted)
        hits += len(accepted)
        results = tuple(events[event] for event in dict.fromkeys(accepted))
        unique_pages[key] = (results, truncated, length - len(results))
    rows = []
    for number, record, term in anchors:
        if term.lower() not in unique_pages:
            rows.append(Contractor(number, record, term, "deferred", (), False, 0))
            continue
        matches, truncated, omitted = unique_pages[term.lower()]
        leads = tuple(_lead(record, match) for match in matches)
        rows.append(Contractor(number, record, term, "screened", leads, truncated, omitted))
    distinct = len(events) - len(conflicts)
    return Screen(irs_release, cfor_release, tuple(rows), len(displayed), len(pages), distinct,
                  hits - distinct, tuple(skipped.items()), tuple(excluded.items()), more, expired, len(terms), start)
