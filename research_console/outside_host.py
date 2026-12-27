"""Host-only POST workflow. Never place result sets, file paths or user input in URLs."""

from collections import defaultdict
from dataclasses import dataclass, replace
from threading import Lock, Timer
from time import monotonic

from werkzeug.exceptions import TooManyRequests

from . import outside_data as source, outside_review as review, outside_trail
from .finance_wire import require
from .outside_money import Analysis, Criteria, DEFAULTS, PAGE, Unavailable, day, money, pct


ACTIONS = ("committee_lookup", "committee_select", "pac_run", "pac_change", "pac_trail", "pac_back",
           "pac_part", "pac_csv", "pac_filing", "pac_sender", *outside_trail.ACTIONS)


@dataclass(frozen=True, repr=False)
class Page:
    values: tuple = ()
    page: int = 1
    recipient: str = ""
    part: int = 1
    sender: str = ""


class Index:
    """Only one public slice in memory. Never attach it to individual receipts."""

    def __init__(self):
        self.lock = Lock()
        self.key = self.analysis = self.timer = None
        self.until = 0

    def expire(self, stamp):
        with self.lock:
            if stamp == self.until:
                self.key = self.analysis = self.timer = None

    def get(self, snapshot, binding, rules):
        key = snapshot.release(), binding, rules
        if self.key != key or monotonic() >= self.until:
            if self.timer:
                self.timer.cancel()
            self.key = self.analysis = self.timer = None
            data = source.load(snapshot, rules.start, rules.end, window=rules.window, follow=rules.follow)
            if data.registration_start and rules.start < data.registration_start:
                raise Unavailable("Choose a start date covered by committee registration history.")
            result = Analysis(data, rules, lambda ids, start: source.history(snapshot, ids, start))
            require(snapshot.release() == data.release == key[0])
            self.key, self.analysis = key, result
            self.until = monotonic() + 300
            self.timer = Timer(300, self.expire, args=(self.until,))
            self.timer.daemon = True
            self.timer.start()
        return self.analysis


def lookup(snapshot, issue, term="", selected=""):
    matches, error = (), ""
    if term:
        try:
            matches = source.lookup(snapshot, term)
        except (ValueError, RuntimeError):
            error = "Committee search unavailable. Check the spelling or use an exact ID below."
    return dict(term=term, matches=matches, issue=issue, selected=selected,
                error=error, truncated=len(matches) >= 20)


def defaults(snapshot, release, issue, manual=False):
    error = first = last = ""
    try:
        first, last = source.coverage(snapshot)
    except (RuntimeError, ValueError):
        error = "Statewide coverage is unavailable in this release. Try Review a committee."
    start = max(first, last[:4] + "-01-01") if last else ""
    return dict(first=first, last=last, release=release, error=error, manual=manual or not last,
                issue=issue, values=dict(DEFAULTS, start_date=start, end_date=last),
                results=None, trail=None, filing=False)


def _ranking(rows, state, analysis):
    count = len(rows)
    pages = max(1, (count + PAGE - 1) // PAGE)
    require(1 <= state.page <= pages)
    first = (state.page - 1) * PAGE
    warnings = []
    r, data = analysis.rules, analysis.data
    view = dict(state.values)["view"]
    if view in ("transfers", "patterns") and day(r.end) + r.follow > day(data.last):
        warnings.append(f"Follow-up ends at {data.last}. Later payments may be missing.")
    if view == "transfers" and (day(r.start) - 2 * r.window < day(data.first)
                                or day(r.end) + 2 * r.window > day(data.last)):
        warnings.append("Matches near the snapshot boundaries may have competing filings outside coverage.")
    return dict(count=count, transfers=sum(r["transfers"] for r in rows), gross=money(sum(r["gross"] for r in rows)),
                page=state.page, pages=pages, warnings=warnings, rows=rows[first:first+PAGE])


def _senders(leads):
    """Compare distinct receipts with a single prior period per sender."""
    grouped = defaultdict(list)
    for lead in leads:
        grouped[lead.tx.party_id].append(lead)
    if len(grouped) > 200:
        raise Unavailable("Narrow the dates to compare up to 200 senders in one trail.")
    for sender, group in sorted(grouped.items(), key=lambda item: (-sum(x.tx.cents for x in item[1]), item[0])):
        latest = max(group, key=lambda x: (x.tx.date, x.tx.id))
        yield dict(id=sender, name=latest.tx.party, count=len(group), gross=money(sum(x.tx.cents for x in group)),
                   latest=latest.tx.date, prior=money(latest.outside), share=pct(latest.outside, latest.prior))


def _render_trail(outside, state, row, groups, filing, tickets, senders):
    pairs = tuple(review.pages(groups))
    total = (len(pairs) + 4) // 5
    require(1 <= state.part <= total)
    start = (state.part - 1) * 5
    entries = []
    for index, (group, offset) in enumerate(pairs[start:start+5], start):
        filings = []
        for n, (label, tx) in enumerate(group.filings[offset:offset+20], offset):
            if filing is not None and filing != (index, n, tx.id):
                continue
            record = review._record(tx, label)
            item = dict(zip(review.FILING, record, strict=True))
            item.update(id=tx.id, filer=tx.filer, party_id=tx.party_id, label=label, source=review._source(tx),
                        outgoing=tx.outgoing, focus=group.kind == "direct" or tx.id in group.focus,
                        filing_ticket=None if filing else outside["issue"]("pac_filing", (index, n, tx.id)))
            item.update(tickets(tx, label, record, n + 1))
            filings.append(item)
        if not filings:
            continue
        if filing:
            entries.append(dict(title=filings[0]["label"],
                                kind="filing", offset=0, total=1, alternatives=(),
                                filings=filings, reason="Reported transaction in this snapshot. Compare the original ID."))
            break
        notes = list(group.notes)
        if len(group.filings) > 20:
            notes.append(f"Showing filings {offset+1}–{offset+len(filings)} of {len(group.filings)} for this item. "
                         "Continued sections refer to the same item.")
        item = dict(title=group.title, reason=group.reason, facts=group.facts, notes=notes, filings=filings,
                    kind=group.kind, alternatives=group.alternatives, offset=offset, total=len(group.filings))
        if group.anchor:
            item.update(tickets(group.anchor, group.summary, None, index + 1))
            if any("save_ticket" in row or "signed" in row for row in filings):
                item["trail_review"] = outside["issue"]("trail_review", outside_trail.marker(group, index, offset))
        entries.append(item)
    require(filing is None or len(entries) == 1)
    outside.update(filing=bool(filing), trail=dict(id=row["id"], name=row["name"], count=len(groups),
                                                  sender=state.sender, senders=senders,
                                                  page=state.part, pages=total, entries=entries))


def navigate(index, snapshot, binding, outside, state, action, argument, tickets, *, choices=(), authorize=None):
    """Build a complete ranking before slicing. Fail a whole export on any limit."""
    if action == "pac_change":
        changes = dict(argument)
        page = changes.pop("page", 1)
        require(changes.keys() <= {"view", "filter", "sort"})
        state = Page(tuple((dict(state.values) | changes).items()), page)
    elif action == "pac_trail":
        state = replace(state, recipient=argument, part=1)
    elif action == "pac_part":
        state = replace(state, part=argument)
    elif action == "pac_sender":
        require(state.recipient)
        state = replace(state, sender=argument, part=1)
    elif action == "pac_back":
        state = replace(state, recipient="", sender="", part=1)
    outside["state"] = state
    values = outside["values"] = dict(state.values)
    rules = Criteria.parse(values, outside["first"], outside["last"])
    if not index.lock.acquire(blocking=False):
        raise TooManyRequests()
    try:
        analysis = index.get(snapshot, binding, rules)
        rows = analysis.rank(values)
        ranking = _ranking(rows, state, analysis)
        groups = None
        if state.recipient:
            match = next((r for r in rows if r["id"] == state.recipient), None)
            require(match is not None)
            view = values["view"]
            senders = tuple(_senders(match["leads"])) if view != "patterns" else ()
            if state.sender:
                require(any(sender["id"] == state.sender for sender in senders))
                match = dict(match, leads=[x for x in match["leads"] if x.tx.party_id == state.sender], matches=[])
                view = "transfers"
            groups = tuple(review.entries(analysis, match, view))
        if action == "pac_csv":
            return state, review.export(rows, groups, outside["release"], values, state.sender)
        if action in outside_trail.ACTIONS:
            require(groups)
            outside_trail.prepare(outside, groups, state.part, action, argument, choices, authorize)
            return state, None
        outside["results"] = ranking
        if state.recipient:
            filing = argument if action == "pac_filing" else None
            _render_trail(outside, state, match, groups, filing, tickets, senders)
        return state, None
    finally:
        index.lock.release()
