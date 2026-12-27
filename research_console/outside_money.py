"""Statewide discovery from a complete public cash slice. No workspace access.

IDs are opaque. Monetary inputs and comparisons use integer cents or exact
fractions. Each transfer is keyed by the recipient filing, never by a join.
"""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from decimal import Decimal, ROUND_HALF_UP
from fractions import Fraction
import re
import unicodedata


DEFAULTS = dict(start_date="", end_date="", committee_id="", location="", min_cash="10000.00",
                min_share="25", window="7", recent_days="7", check_amount="10000.00", follow="30",
                filter="all", sort="gross", view="dollars")
FILTERS = ("all", "recent", "same", "possible", "ambiguous", "missing", "reverse", "concentrated")
MATCH = dict(same="Unique same-date match", possible="Possible match on a different date",
             ambiguous="Ambiguous · competing filings", missing="No visible counterpart in window")
MAX_WORK = 2_000_000
PAGE = 20


class Unavailable(RuntimeError):
    """Reject whole rankings on budget or coverage failure."""


def day(value):
    return date.fromisoformat(value).toordinal()


def money(cents):
    return f"${cents // 100:,}.{cents % 100:02d}"


def pct(value, total):
    if not total:
        return "Unavailable"
    return str((Decimal(100 * value) / total).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)) + "%"


def _number(raw, maximum, scale=1, minimum=0):
    if not re.fullmatch(r"[0-9]{1,10}" + (r"(?:\.[0-9]{1,2})?" if scale == 100 else ""), raw):
        raise ValueError("Enter whole days and amounts or percentages with at most two decimal places.")
    n = int(Decimal(raw) * scale)
    if not minimum <= n <= maximum:
        raise ValueError("Check the permitted range for amounts, days and percentages.")
    return n


@dataclass(frozen=True)
class Criteria:
    start: str
    end: str
    cash: int
    points: int
    window: int
    recent: int
    check: int
    follow: int

    @classmethod
    def parse(cls, values, first, last):
        if (values.keys() != DEFAULTS.keys() or any(type(v) is not str for v in values.values())
                or values["filter"] not in FILTERS or values["sort"] not in ("gross", "share")
                or values["view"] not in ("dollars", "share", "transfers", "patterns")):
            raise ValueError("Check the ranking controls.")
        if not re.fullmatch(r"[0-9]{0,32}", values["committee_id"]):
            raise ValueError("Use a numeric committee ID or leave it blank.")
        if not re.fullmatch(r"[\w .’'-]{0,48}", values["location"]):
            raise ValueError("Use a state abbreviation or country.")
        start, end = values["start_date"], values["end_date"]
        try:
            valid = (first <= start <= end <= last and all(re.fullmatch(r"\d{4}-\d{2}-\d{2}", d)
                                                           for d in (start, end))
                     and day(end) - day(start) < 366)
        except ValueError:
            valid = False
        if not valid:
            raise ValueError("Choose up to 366 days within the displayed release coverage.")
        cash = _number(values["min_cash"], 999999999999, 100)
        points = _number(values["min_share"], 10000, 100)
        if not cash and not points:
            raise ValueError("Keep at least one prior funding threshold above zero.")
        return cls(start, end, cash, points, _number(values["window"], 14),
                   _number(values["recent_days"], 30, minimum=1),
                   _number(values["check_amount"], 999999999999, 100, 1),
                   _number(values["follow"], 60, minimum=1))


def _normalized(text):
    return " ".join(re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", text).casefold()))


def identity(row, vendor=False):
    if row.party_id:
        return ("committee", row.party_id)
    if row.misc:
        return None
    name = _normalized(row.party)
    if vendor:
        name = re.sub(r" (?:l l c|llc|incorporated|inc|corporation|corp|llp)$", "", name)
    region = _normalized(row.state if row.region != "international" else row.country)
    if not name or not region or name in {"unknown", "miscellaneous", "anonymous", "unitemized"}:
        return None
    return ("provisional", name, region)


def location(row, location):
    return not location or location in (row.state.casefold(), row.country.casefold(), row.place.casefold())


def _direction(tx):
    return (tx.filer_id, tx.party_id) if tx.outgoing else (tx.party_id, tx.filer_id)


def _between(rows, low, high):
    left = bisect_left(rows, low, key=lambda t: t.date)
    right = bisect_right(rows, high, key=lambda t: t.date)
    return rows[left:right]


def _iso(ordinal):
    return date.fromordinal(ordinal).isoformat()


@dataclass(frozen=True, slots=True)
class Pair:
    status: str
    candidates: tuple
    rivals: tuple


@dataclass(frozen=True, slots=True)
class Lead:
    tx: object
    prior: int
    outside: int
    local: int
    latest: object
    largest: tuple | None
    largest_total: int
    pair: Pair
    reverse: tuple
    earlier: tuple
    cutoff: int

    @property
    def days(self):
        return day(self.tx.date) - day(self.latest.date) if self.latest else None

    def accepts(self, key, recent):
        if key == "recent":
            return self.days is not None and 1 <= self.days <= recent
        if key == "concentrated":
            return self.largest_total * 2 >= self.outside
        if key == "reverse":
            return bool(self.reverse)
        return key == "all" or key == self.pair.status


@dataclass(frozen=True, slots=True)
class Pattern:
    donors: tuple
    payments: tuple
    vendor: tuple
    prior: tuple

    @property
    def ids(self):
        return {t.filer_id for t in self.donors}


class Analysis:
    """One bounded index, keyed to the selected source and calculation windows."""

    def __init__(self, data, rules, history):
        self.data, self.rules = data, rules
        self.work = 0
        self.receipts = defaultdict(list)
        self.spending = defaultdict(list)
        self.pacs = defaultdict(list)
        self.edges = defaultdict(list)
        self.leads = defaultdict(list)
        self.patterns = defaultdict(list)
        self.direct = defaultdict(list)
        self.pairs = defaultdict(list)
        seen = set()
        requests = defaultdict(list)
        duplicates = defaultdict(list)
        for tx in sorted(data.rows, key=lambda t: (t.date, t.id)):
            if tx.id in seen or tx.cents <= 0:
                raise Unavailable("Duplicate identifier or invalid cash amount.")
            seen.add(tx.id)
            edge = tx.party_id and tx.party_id != tx.filer_id
            if edge:
                direction = _direction(tx)
                self.edges[direction].append(tx)
                self.pairs[direction, tx.cents, tx.outgoing].append(tx)
            if tx.outgoing:
                self.spending[tx.filer_id].append(tx)
                continue
            if not rules.start <= tx.date <= rules.end:
                continue
            self.receipts[tx.filer_id].append(tx)
            if tx.outside:
                key = identity(tx)
                if key:
                    duplicates[key, tx.date, tx.cents].append(tx)
            if tx.pac:
                self.pacs[tx.filer_id].append(tx)
                if tx.outside:
                    self.direct[tx.filer_id].append(tx)
                elif edge and tx.region == "oregon":
                    requests[tx.party_id].append(tx)
        if len(self.pacs) > 10000:
            raise Unavailable("Too many PACs for complete ranking.")
        for sender, txs in requests.items():
            self._qualify(sender, txs)
        self._patterns(duplicates, history)

    def budget(self, n):
        self.work += n
        if self.work > MAX_WORK:
            raise Unavailable("Narrow the dates to compare all eligible records.")

    def _opposites(self, tx):
        group = self.pairs.get((_direction(tx), tx.cents, not tx.outgoing), ())
        when = day(tx.date)
        candidates = _between(group, _iso(when - self.rules.window), _iso(when + self.rules.window))
        self.budget(len(candidates))
        return candidates

    def match(self, tx):
        candidates = tuple(self._opposites(tx))
        if not candidates:
            return Pair("missing", (), ())
        rivals = {r.id: r for candidate in candidates for r in self._opposites(candidate) if r.id != tx.id}
        status = ("ambiguous" if len(candidates) > 1 or rivals else
                  "same" if tx.date == candidates[0].date else "possible")
        return Pair(status, candidates, tuple(rivals.values()))

    def _reverse(self, tx):
        rows = self.edges.get((tx.filer_id, tx.party_id), ())
        d, delta = day(tx.date), self.rules.follow
        def section(start, end):
            found = _between(rows, _iso(start), _iso(end))
            self.budget(len(found))
            return tuple(found)
        return section(d + 1, d + delta), section(d - delta, d)

    def _qualify(self, sender, transfers):
        rules = self.rules
        prior = self.receipts.get(sender, ())
        donor_totals = defaultdict(int)
        total = outside = local = pos = 0
        latest = largest = None
        for tx in transfers:
            while pos < len(prior) and prior[pos].date < tx.date:
                row = prior[pos]
                pos += 1
                total += row.cents
                if row.region == "oregon":
                    local += row.cents
                if row.outside:
                    outside += row.cents
                    if row.cents >= rules.check:
                        latest = row
                    key = identity(row)
                    if key:
                        donor_totals[key] += row.cents
                        if (largest is None or (-donor_totals[key], key) < (-donor_totals[largest], largest)):
                            largest = key
            if not outside or outside < rules.cash or outside * 10000 < total * rules.points:
                continue
            reverse, earlier = self._reverse(tx)
            self.leads[tx.filer_id].append(Lead(tx, total, outside, local, latest, largest,
                                                donor_totals.get(largest, 0), self.match(tx), reverse, earlier, pos))

    def _patterns(self, groups, history):
        matches = []
        wanted = set()
        for (_, when, _), donors in groups.items():
            ids = {t.filer_id for t in donors}
            if len(ids) < 2 or not ids.intersection(self.pacs):
                continue
            checks = defaultdict(list)
            for fid in sorted(ids):
                payments = _between(self.spending.get(fid, ()), _iso(day(when) + 1),
                                    _iso(day(when) + self.rules.follow))
                self.budget(len(payments))
                for payment in payments:
                    who = identity(payment, vendor=True)
                    if who:
                        checks[who, payment.cents].append(payment)
            for (vendor, _), payments in checks.items():
                parties = {t.filer_id for t in payments}
                if len(parties) >= 2 and parties.intersection(self.pacs):
                    self.budget(len(donors) + len(payments))
                    matches.append((tuple(t for t in donors if t.filer_id in parties), tuple(payments), vendor))
                    wanted.update(parties)
        if not wanted:
            return
        previous = defaultdict(list)
        for tx in history(tuple(sorted(wanted)), self.rules.start):
            key = identity(tx, vendor=True)
            if key:
                previous[tx.filer_id, key].append(tx)
        for donors, payments, vendor in matches:
            ids = {t.filer_id for t in donors}
            examples = tuple(t for fid in sorted(ids) for t in previous.get((fid, vendor), ()))
            self.budget(len(examples) + len(ids))
            pattern = Pattern(donors, payments, vendor, examples)
            for fid in {t.filer_id for t in donors if t.pac}:
                self.patterns[fid].append(pattern)

    def rank(self, values):
        """No display filter ever changes the receipt denominator or candidate graph."""
        view, region = values["view"], values["location"].casefold().strip()
        rows = []
        first_match = {}
        if region:
            # One prefix position per sender. Repeated transfers often
            # overlap thousands of the same earlier filings.
            for sender, receipts in self.receipts.items():
                first_match[sender] = next((i for i, t in enumerate(receipts)
                                            if t.outside and location(t, region)), len(receipts))
        for fid, cash in self.pacs.items():
            if values["committee_id"] and fid != values["committee_id"]:
                continue
            direct = [t for t in self.direct.get(fid, ()) if location(t, region)]
            selected = sum(t.cents for t in direct)
            total = sum(t.cents for t in cash)
            leads = [lead for lead in self.leads.get(fid, ()) if
                     (view != "transfers" or lead.accepts(values["filter"], self.rules.recent))]
            if region:
                leads = [lead for lead in leads if first_match[lead.tx.party_id] < lead.cutoff]
            patterns = [p for p in self.patterns.get(fid, ()) if any(
                t.filer_id == fid and location(t, region) for t in p.donors)]
            gross = sum(lead.tx.cents for lead in leads)
            if view == "transfers":
                if not leads:
                    continue
                amount = gross
                sample = min(leads, key=lambda a: (a.days if a.days is not None else 10**8, -a.tx.cents, a.tx.id))
                if sample.latest:
                    reason = (f"Received {money(sample.tx.cents)} {sample.days} day"
                              f"{'' if sample.days == 1 else 's'} after the sender reported "
                              f"{money(sample.latest.cents)} from outside Oregon.")
                else:
                    reason = (f"Received {money(sample.tx.cents)} after the sender reported "
                              f"{money(sample.outside)} outside Oregon in earlier cash receipts.")
            elif view == "patterns":
                if not patterns:
                    continue
                donors = {t.id: t for p in patterns for t in p.donors if t.filer_id == fid}
                amount = sum(t.cents for t in donors.values())
                example = patterns[0]
                reason = (f"{len(example.ids)} committees reported equal receipts of {money(example.donors[0].cents)} "
                          f"followed by equal payments of {money(example.payments[0].cents)} to a common vendor.")
            else:
                amount = selected
                reason = (f"{money(amount)} of {money(total)} in cash was reported outside Oregon."
                          if amount else "No direct cash reported outside Oregon for this selection.")
            sums = {k: sum(t.cents for t in direct if t.region == k) for k in ("domestic", "international")}
            sums["unknown"] = sum(t.cents for t in cash if t.region == "unknown")
            value = Fraction(amount, total)
            rows.append(dict(id=fid, name=cash[-1].committee_name or cash[-1].filer,
                             reason=reason, amount=money(amount), share=pct(amount, total), total=money(total),
                             direct=money(selected), transfers=len(leads), patterns=len(patterns),
                             **{k: money(n) for k, n in sums.items()}, gross=gross,
                             key=value if view == "share" or view == "transfers" and values["sort"] == "share" else amount,
                             leads=leads, matches=patterns, receipts=direct))
        rows.sort(key=lambda r: (-r["key"], r["id"]))
        for rank, row in enumerate(rows, 1):
            row["rank"] = rank
        return rows
