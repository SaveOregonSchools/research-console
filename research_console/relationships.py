"""Bounded evidence paths within one complete, authorized case snapshot.

A node is one numbered occurrence. No new source reads, saved graph,
global identifiers, person merges or inferred transitive claims.
"""

from collections import defaultdict
from dataclasses import dataclass
from itertools import combinations
import re

from .case_reference import LABELS, SPECIALISTS
from .finance_cases import validate_links, validate_search
from .module_catalog import BY_ID
from .finance_compare import _amount, _precision, _read, case_view
from .finance_connections import connections
from .reference_links import links as shared_references

KINDS = {"context": "Context", "corroborates": "Corroboration",
         "contradicts": "Contradiction", "possible_match": "Possible match"}
DECISIONS = {"unresolved": "Unresolved", "supported": "Supported", "excluded": "Excluded"}
BASIS = {"review": "My reviews", "filer": "Same reporting ID", "name": "Exact spelling",
         "locator": "Same source record", "digest": "Matching file checksum"}
STATUS = {"supported": "Supported reviews", "unresolved": "Unresolved reviews", "clue": "Source clues"}
PAGE = 8
_ARCHIVE_ROLES = {
    "legiview": {"sessions": "Session", "bills": "Measure", "sponsors": "Sponsor listing",
                 "hearings": "Hearing", "documents": "Legislative document",
                 "document_versions": "Archive version"},
    "edscanner": {"districts": "District", "board_sources": "Board source",
                  "board_meetings": "Board meeting", "board_agenda": "Agenda item",
                  "board_documents": "Board document", "meeting_versions": "Meeting version",
                  "document_versions": "File version", "labor_agreements": "Labor agreement"},
}


def _report_choice(source, locator, detail):
    """Display only recognized fields from the authorized, saved observation."""
    money = r"-?\$(?:0|[1-9][0-9]{0,2}(?:,[0-9]{3}){0,5})\.[0-9]{2}"
    fields = detail.split(" · ")
    filing = r" · Filer EIN [0-9]{9} · Filing ID ([A-Za-z0-9][A-Za-z0-9_.-]{0,127})"
    if source == "irs990":
        match = re.fullmatch("people_lookup_v2" + filing + r" · Part VII ([AB]) · Import row [1-9][0-9]{0,18}", locator)
        if match:
            role = "Officer" if match[2] == "A" else "Contractor"
            label = f"Filing ID {match[1]} · {role}"
            if role == "Contractor" and len(fields) == 2:
                amount = re.match(r"Contractor compensation (" + money + r")\. Payment date unknown\.", fields[1])
                if amount:
                    label += " · " + amount[1]
            return label
        match = re.fullmatch("ngo_contractors_out" + filing, locator)
        if match and fields[0] == "Contractor":
            label = f"Filing ID {match[1]} · Contractor"
            amount = re.fullmatch("Reported compensation (" + money + ")", fields[3]) if len(fields) == 5 else None
            return label + (" · " + amount[1] if amount else "")
    if source == "cfor":
        match = re.fullmatch(
            r"(?:contributor_payee_search|transactions_search|amended_transaction_chains|committee_transfers)"
            r" · Filer ID [0-9]{1,32} · Transaction ID ([0-9]{1,32}) · Original ID (?:[0-9]{1,32}|Not reported)"
            r" · Source line [0-9]+(?:-[0-9]+)?(?: · Other committee ID (?:[0-9]{1,32}|Not reported))?", locator)
        if match:
            label = f"Transaction ID {match[1]}"
            if detail.startswith("Employer mention only. No payment is attributed to the employer."):
                return label + " · Employer mention"
            if fields[0] in ("Contributor", "Payee", "In-kind contributor", "Reimbursement expense",
                              "Other disbursement", "Other transaction"):
                label += " · " + fields[0]
                amounts = [v for v in fields if v.startswith("Displayed amount ")]
                if len(amounts) == 1 and re.fullmatch("Displayed amount " + money, amounts[0]):
                    label += " · " + amounts[0].removeprefix("Displayed amount ")
                return label
    return ""


@dataclass(frozen=True)
class Item:
    slot: str
    ref: str
    caption: str
    source: str
    label: str
    title: str
    role: str
    context: str
    when: str
    clock: str
    version: str
    locator: str
    decision: str
    status: str
    value: str
    detail: str

    @property
    def option(self):
        if self.role == "Specialist report":
            label = _report_choice(self.source, self.locator, self.detail)
            if label:
                return f"{self.caption} · {label} · {self.title[:68]} · {self.when or 'Unknown date'}"
        return f"{self.caption} · {self.title[:68]} · {self.role[:40]} · {self.when or 'Unknown date'}"

    @property
    def precision(self):
        return _precision(self.when, self.clock)

    @property
    def year(self):
        return self.when[:4] if self.precision != "unknown" else "unknown"

    @property
    def anchor(self):
        return self.caption.lower().replace(" ", "-")


@dataclass(frozen=True)
class Edge:
    basis: str
    label: str
    status: str
    reason: str


@dataclass(frozen=True)
class Step:
    origin: Item
    target: Item
    edge: Edge


def _items(case):
    for i, raw in enumerate(case["items"], 1):
        choice, record, info = _read(raw, i)
        amount, basis = _amount(record)
        if info.get("Amount review"):
            amount = ""
        role = "Committee role" if record.date_kind == "Statement effective date" else record.role.capitalize()
        yield Item(f"C{i}", raw["ref"], f"Citation {i}", record.source, choice.source,
                   record.name, role, record.counterparty, record.date, record.date_kind,
                   record.release, record.locator, choice.decision, choice.status,
                   f"{basis} · {amount}" if amount else "",
                   f"Recorded role · {record.role}" if role == "Committee role" else info.get("Scope", ""))
    for i, raw in enumerate(case.get("references", ()), 1):
        source = raw["source"]
        role = {"legiview": "Testimony", "osint": "Retained capture",
                "edscanner": "Board document" if " · Document " in raw["locator"] else "Board meeting"
                }.get(source, "Indexed file")
        if source in SPECIALISTS:
            role = "Specialist report"
        tool, _, locator = raw["locator"].partition(" · ")
        if tool in _ARCHIVE_ROLES.get(source, {}):
            role = _ARCHIVE_ROLES[source][tool]
            if source == "legiview" and " · CommitteePublicTestimony " in locator:
                role = "Written testimony"
        yield Item(f"R{i}", raw["ref"], f"Reference {i}", source, LABELS[source],
                   raw["title"], role, "", raw["observed"],
                   "Report viewed" if source in SPECIALISTS else "Observed or recorded",
                   raw["version"], raw["locator"], "", "Historical reference", "", raw["detail"])


def _pair(a, b):
    return tuple(sorted((a, b)))


def export_reviews(case):
    """Use stable, unambiguous display numbers for both kinds of endpoint."""
    numbers = {item.ref: item.caption for item in _items(case)}
    def revision(row):
        return {k: row[k] for k in ("version", "kind", "decision", "note", "reviewed_at")}
    return [dict(revision(row), left=numbers[row["left"]], right=numbers[row["right"]],
                 history=[revision(prior) for prior in row["history"]])
            for row in validate_links(case)]


class Explorer:
    def __init__(self, case):
        self.items = {item.slot: item for item in _items(case)}
        self.refs = {item.ref: item for item in self.items.values()}
        if not self.items or len(self.refs) != len(self.items):
            raise ValueError("Expected unique case items")
        self.active = {k: v for k, v in self.items.items() if v.decision != "excluded"}
        self.reviews = {}
        self.edges = defaultdict(list)
        self.ledger = []
        for review in validate_links(case):
            a, b = (self.refs[review[k]] for k in ("left", "right"))
            pair = _pair(a.slot, b.slot)
            self.reviews[pair] = review
            hidden = review["decision"] == "excluded" or any(k not in self.active for k in pair)
            self.ledger.append((a, b, review, hidden))
            if not hidden:
                self.edges[pair].append(Edge("review", KINDS[review["kind"]], review["decision"], review["note"]))

        # Financial clues use only eligible, unambiguous filed occurrences.
        self.filed = connections(case, case_view(case))
        self.money = {f"C{row.citation.number}": row for row in self.filed.rows
                      if row.direction in {"in", "out"} and row.amount}
        for group in self.filed.groups:
            label = f"{group.id_label} {group.identifier} · {group.release}"
            self._group((f"C{r.citation.number}" for r in group.rows), "filer", label)
        for spelling in self.filed.spellings:
            self._group((f"C{r.citation.number}" for r in spelling.rows), "name",
                        "Only the saved spelling matches. Verify the party and role.")
        for group in shared_references(case.get("references", [])):
            reason = ("Compare the two file observations. A copy can repeat the same account."
                      if group.kind == "digest" else
                      "Checksums vary across records at this location. Compare the two saved versions." if group.changed else
                      "Same source location. Check version and observation date.")
            self._group((f"R{i}" for i in group.numbers), group.kind, reason)
        self.options = {
            "source": dict(sorted({i.source: ("Oregon campaign finance" if i.source == "cfor"
                                              else i.label) for i in self.active.values()}.items())),
            "role": {v: v for v in sorted({i.role for i in self.active.values()})},
            "year": {y: "Unknown date" if y == "unknown" else y
                     for y in sorted({i.year for i in self.active.values()})},
            "basis": BASIS, "status": STATUS,
        }

    def _group(self, slots, basis, reason):
        for a, b in combinations(slots, 2):
            pair = _pair(a, b)
            # A review supersedes suggestions. In particular, an excluded
            # pairing must never reappear as an automatic edge.
            if pair not in self.reviews and a in self.active and b in self.active:
                self.edges[pair].append(Edge(basis, BASIS[basis], "clue", reason))

    def pair(self, left, right):
        if left == right or left not in self.items or right not in self.items:
            raise ValueError("Select two records")
        return self.items[left], self.items[right], self.reviews.get(_pair(left, right))

    def reviewed_neighbors(self, item):
        """One direct assessment per pair. Never infer support along a path."""
        for a, b, row, hidden in self.ledger:
            if not hidden and item in (a, b):
                yield (b if item == a else a), row

    @property
    def questions(self):
        """Latest explicit judgments only. Keep conflicts apart from pending work."""
        pending, conflicts = [], []
        for a, b, row, hidden in self.ledger:
            if hidden:
                continue
            if row["decision"] == "unresolved":
                pending.append((a, b, row))
            elif row["kind"] == "contradicts":
                conflicts.append((a, b, row))
        return pending, conflicts

    def leads(self, labor):
        """Only saved, eligible financial parties and reviewed destination types."""
        options = {}
        for row in self.filed.rows:
            slot = f"C{row.citation.number}"
            for key, caption in (("irs", "Form 990"), ("cfor", "Campaign finance"), ("payee", "Union payees")):
                if (key == "payee" and (not labor or row.source_id == "olms")
                        or key == row.source_id or row.role == "union report"
                        or key == "irs" and re.fullmatch(r"[0-9]{2}-?[0-9]{7}", row.citation.name.strip())):
                    continue
                try:
                    validate_search(row.citation.name, key, "")
                except ValueError:
                    continue
                options[slot, key] = caption
        return options

    def reports(self, ui):
        """One briefing per exact, source-typed reporting ID and release."""
        if not ui.can_search:
            return
        routes = {
            "Filer EIN": ("irs990", ("ngo_related_orgs_sched_r", "filings_by_eins", "ngo_contractors_out"),
                          "Check Schedule R for reported affiliations, then compare the return and period."),
            "Filer ID": ("cfor", ("filer_summary", "committee_transfers", "committee_reconciliation"),
                         "Check reported totals and the two sides of a transfer. Dates and amendments can differ."),
            "Committee ID": ("cfor", ("committee_statement_history", "filer_lookup", "filer_summary"),
                             "Check role dates and the committee ID before looking at transactions."),
            "F_NUM": ("irs990", ("olms_filing_compliance", "olms_union_deep_dive", "olms_vendors_paid"),
                      "Check report periods and gaps before comparing annual payee amounts."),
        }
        for group in self.filed.groups:
            app, keys, hint = routes[group.id_label]
            if app not in ui.access.modules or group.source_id == "olms" and not ui.labor:
                continue
            module = BY_ID[app]
            tools = {t.key: t for t in module.tools}
            routes_for_group = tuple((ui.tool(module, tools[k]), tools[k].title) for k in keys)
            events = tuple((self.active[f"C{r.citation.number}"], r) for r in group.rows)
            yield dict(group=group, events=events, links=routes_for_group, hint=hint)

    def trace(self, start="", *, source="", role="", year="", basis="", status="", depth="1", page="1"):
        filters = dict(source=source, role=role, year=year, basis=basis, status=status)
        if (any(value and value not in self.options[key] for key, value in filters.items())
                or depth not in ("1", "2") or not page.isascii() or not page.isdigit() or len(page) > 2):
            raise ValueError("Invalid filter")
        if start and start not in self.active:
            raise ValueError("Unknown starting point")
        if not self.active:
            return None

        if not start:
            start = next((k for k in self.active if any(k in pair for pair in self.edges)), next(iter(self.active)))
        anchor = self.active[start]
        blocked = {k for pair, rev in self.reviews.items() if start in pair and rev["decision"] == "excluded"
                   for k in pair if k != start}
        adjacency = defaultdict(list)
        for (a, b), candidates in self.edges.items():
            edge = next((e for e in candidates if (not basis or e.basis == basis)
                         and (not status or e.status == status)), None)
            if edge is not None:
                adjacency[a].append((b, edge))
                adjacency[b].append((a, edge))

        # One shortest qualifying path per destination. Restrictions apply
        # before expansion, so a filtered intermediary cannot bridge a path.
        reached = {start: ()}
        frontier = [start]
        for _ in range(int(depth)):
            following = []
            for here in frontier:
                for there, edge in adjacency[here]:
                    item = self.active[there]
                    if (there in reached or there in blocked or source and source != item.source
                            or role and role != item.role or year and year != item.year):
                        continue
                    reached[there] = (*reached[here], Step(self.active[here], item, edge))
                    following.append(there)
            frontier = following
        paths = list(reached.values())[1:]
        pages = max(1, (len(paths) + PAGE - 1) // PAGE)
        if not 1 <= int(page) <= pages or str(int(page)) != page:
            raise ValueError("Invalid page")
        first = (int(page) - 1) * PAGE
        visible = paths[first:first + PAGE]
        # Show a shared first step once per page. If a branch continues
        # across pages, retain its first record as context on each page.
        branches = {}
        for path in visible:
            head = path[0]
            branches.setdefault(head.target.slot, [head]).extend(path[1:])
        timeline = [self.active[k] for k in reached]
        dated = sorted((i for i in timeline if i.precision in ("day", "timestamp")), key=lambda i: i.when[:10])
        years = sorted((i for i in timeline if i.precision == "year"), key=lambda i: i.year)
        undated = [i for i in timeline if i.precision == "unknown"]
        return dict(anchor=anchor, paths=visible, branches=tuple(branches.values()),
                    all_paths=paths, page=int(page), pages=pages,
                    first=first + 1, last=first + len(visible), depth=depth, filters=filters,
                    timeline=(("Recorded days", dated), ("Year only", years), ("Unknown date", undated)))
