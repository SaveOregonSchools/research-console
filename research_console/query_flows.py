"""Bounded public cash paths on a single closed Oregon campaign snapshot.

Match CFOR's directed cash-ledger reconciliation in memory. Never import the
standalone app, create its statewide cache or consult personal review state.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
import re

from .module_api import Batch, Field, Report
from .module_committees import (_CASH_IDS, _COLUMNS, _EDGES, _MAX_EDGES, _MAX_PAIR, _VISIBLE,
                                _Cash, _amount, _cash, _check, _columns, _day, _id, _pairs)
from .module_query import _cell, _validated
from .module_snapshot import Snapshot


_WINDOW = 7
_ALLOWED = {**_COLUMNS, "transactions_all": _COLUMNS["transactions_all"] | _columns("purpose_codes")}


@dataclass(frozen=True, slots=True)
class Flow:
    edge: int
    sender: str
    recipient: str
    sender_name: str
    recipient_name: str
    status: str
    purpose: str
    first_date: str
    last_date: str
    cents: int
    items: tuple[_Cash, ...]
    ids: tuple[str, ...]
    source_total: int | None
    target_total: int | None


def _flow(status, items, purposes):
    first = next((r for r in items if r.outgoing), items[0])
    sent = sum(r.cents for r in items if r.outgoing) or None
    received = sum(r.cents for r in items if not r.outgoing) or None
    _check(not sent or not received or sent == received)
    kinds = {purposes[r.edge] for r in items if r.outgoing}
    purpose = "other" if "other" in kinds else "contribution" if kinds == {"contribution"} else "unknown"
    return Flow(first.edge, first.sender, first.recipient, first.sender_name, first.recipient_name,
                status, purpose, items[0].iso, items[-1].iso, sent or received, items,
                tuple(r.number for r in items), sent, received)


def _ledger(db, committee_id, start_date, end_date, *, rapid=False):
    lo, hi = _day(start_date), _day(end_date)
    if not _id(committee_id) or not 0 <= hi - lo < 366:
        raise ValueError("Expected a committee and at most 366 days")
    # The oldest reporter can precede B's own date by seven days. Include
    # two more windows to see every rival for direct and split comparisons.
    left = max(1, lo - (_WINDOW if rapid else 0))
    before = date.fromordinal(max(1, left - 2*_WINDOW)).isoformat()
    after = date.fromordinal(min(date.max.toordinal(), hi + 2*_WINDOW)).isoformat()
    groups = defaultdict(list)
    edges, records, numbers, purposes = set(), set(), set(), {}
    for side in ("source", "target"):
        sql = _EDGES.format(side=side, visible=_VISIBLE)
        for row in db.execute(sql, (committee_id, before, after, _MAX_EDGES + 1)):
            item = _cash(row)
            pair = groups[item.sender, item.recipient]
            if len(edges) >= _MAX_EDGES or len(pair) >= _MAX_PAIR:
                raise ValueError("Narrow the comparison period")
            record = row["source_record_id"]
            _check(record not in records and item.edge not in edges and item.number not in numbers)
            records.add(record)
            edges.add(item.edge)
            numbers.add(item.number)
            pair.append(item)
            if item.outgoing:
                raw, = db.execute("SELECT purpose_codes FROM main.transactions_all WHERE source_record_id=?",
                                  (record,)).fetchone()
                code = _cell(raw).strip().casefold()
                purposes[item.edge] = ("unknown" if not code else "contribution"
                                       if code == "cash contribution" else "other")

    # Never allow an incomplete ledger or undisclosable counterpart to turn
    # a possible match into a unique reciprocal report.
    actual = db.execute(_CASH_IDS, (before, after, committee_id, committee_id, _MAX_EDGES + 1))
    _check(records == {row[0] for row in actual})
    known = {}
    selected = []
    for pair, reports in groups.items():
        for number in pair:
            if number not in known:
                known[number] = db.execute("""
                    SELECT filer_id FROM main.filers INDEXED BY idx_filers_filer_id WHERE filer_id=? LIMIT 1
                    """, (number,)).fetchone() is not None
        reports.sort(key=lambda r: (r.day, r.edge))
        reconciled = (_pairs(reports, _WINDOW) if all(known[n] for n in pair)
                      else (("cannot_evaluate", (r,), ()) for r in reports))
        for status, items, _ in reconciled:
            if left <= items[0].day <= hi:
                selected.append(_flow(status, items, purposes))
    return tuple(sorted(selected, key=lambda f: (f.first_date, f.edge)))


def ledger(snapshot, committee_id, start_date, end_date):
    """Verified groups involving the selected committee, by earliest component date."""
    with snapshot.open(_ALLOWED, columns=_ALLOWED) as db:
        return _ledger(db, committee_id, start_date, end_date)


_COMMON_FIELDS = (
    Field("committee_id", "Committee ID", "One numeric ID. Keep leading zeros.", maximum=32),
    Field("start_date", "Start date", "YYYY-MM-DD, inclusive.", maximum=10),
    Field("end_date", "End date", "YYYY-MM-DD, up to 366 days. Narrow busy periods.", maximum=10),
)
_RAPID = Report(
    "rapid_transfers", "Rapid contributions",
    "B must report a receipt from A followed by a contribution to C for 50–100% of that receipt. "
    "Shares include B’s other disclosed cash activity from seven days before to seven days after. "
    "Scheduled payments or other funds can explain a match. No personal exclusions.",
    (*_COMMON_FIELDS,
     Field("min_amount", "Minimum receipt", "USD, default 1000.", False, 13),
     Field("max_days", "Maximum days apart", "1–30 days. Default 7. Use B’s own reports.", False, 2),
     Field("min_share", "Minimum share on each side (%)", "0–100. Default 0.", False, 6),
     Field("queue", "Review queue", "Priority for inspection only.", False, 7,
           (("", "All matches"), ("focused", "Concentrated activity"), ("context", "Wider activity"),
            ("check", "Check reports first"))),
     Field("show_overlaps", "Shared reports", "One transaction can appear in several paths.", False, 1,
           (("", "Group overlapping paths"), ("1", "Include all overlaps")))),
)
_PATHS = Report(
    "investigation_patterns", "Two-step paths and return flows",
    "Follow A to B to C through the selected B, or money reported in both directions with one committee. "
    "Dates use each group’s earliest report. Same-day order is unknown. All overlaps are shown. "
    "Check the underlying reports before connecting payments. No personal exclusions.",
    (*_COMMON_FIELDS,
     Field("pattern_type", "Path", "A return may start or end with the selected committee.", False, 11,
           (("", "Both patterns"), ("return_flow", "Return flows"), ("two_step", "Two-step paths"))),
     Field("min_amount", "Minimum on each leg", "USD, default 1000.", False, 13),
     Field("max_days", "Maximum days apart", "0–365 days. Default 180.", False, 3),
     Field("min_similarity", "Minimum similarity (%)", "Smaller divided by larger. Default 50.", False, 6)),
)
_BASE = tuple("""committee_a_id committee_a committee_b_id committee_b committee_c_id committee_c
    first_status second_status first_purpose second_purpose corroborated_edges transaction_ids
    first_reports second_reports possible_reversal_ids date_order""".split())
_RAPID_HEADERS = tuple("""interest_score review_queue first_date last_date receipt payment days_between
    window_start window_end cash_contributions cash_expenditures receipt_share_pct payment_share_pct
    similar_other_receipts similar_other_payments other_candidates context_coverage""".split()) + _BASE
_PATH_HEADERS = tuple("""pattern_type first_date last_date elapsed_days amount_1 amount_2 amount_similarity_pct
    review_queue b_receipt_date b_payment_date b_days_between competing_paths""".split()) + _BASE


def _parameters(v, rapid):
    lo, hi = _day(v["start_date"]), _day(v["end_date"])
    if not (_id(v["committee_id"]) and 0 <= hi - lo < 366 and 1 < date.fromordinal(lo).year
            and date.fromordinal(hi).year < 9999):
        raise ValueError("Choose a committee and a valid interval")
    amount, days = v["min_amount"] or "1000", v["max_days"] or ("7" if rapid else "180")
    threshold = (v["min_share"] or "0") if rapid else (v["min_similarity"] or "50")
    if (not re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,2})?", amount)
            or not (int(rapid) <= Decimal(amount)*100 <= 10**11)
            or not re.fullmatch("[0-9]{1,3}", days) or not int(rapid) <= int(days) <= (30 if rapid else 365)
            or not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,2})?", threshold) or Decimal(threshold) > 100):
        raise ValueError("Invalid transfer filters")
    return int(Decimal(amount)*100), int(days), int(Decimal(threshold)*100)


def _member_dates(first, second):
    # For a split comparison every incoming part must precede every outgoing
    # part to establish B's own chronology. Missing sides stay missing.
    income = [r.day for r in first.items if not r.outgoing]
    expense = [r.day for r in second.items if r.outgoing]
    return income, expense


def _candidates(flows, v, rapid, params):
    minimum, days, basis = params
    focus = v["committee_id"]
    incoming = [r for r in flows if r.recipient == focus]
    outgoing = [r for r in flows if r.sender == focus]
    pairs = []
    for left in incoming:
        for right in outgoing:
            first, second = left, right
            returning = left.sender == right.recipient
            if rapid:
                if (returning or first.status in ("ambiguous", "cannot_evaluate")
                        or second.status in ("ambiguous", "cannot_evaluate")
                        or first.purpose == "other" or second.purpose != "contribution"
                        or not first.target_total or not second.source_total
                        or first.target_total < minimum
                        or not second.source_total <= first.target_total <= 2*second.source_total):
                    continue
                income, expense = _member_dates(first, second)
                if (not 0 < min(expense) - max(income) <= days or min(income) < _day(v["start_date"])
                        or max(expense) > _day(v["end_date"])):
                    continue
            else:
                if v["pattern_type"] and v["pattern_type"] != ("return_flow" if returning else "two_step"):
                    continue
                if returning and (first.first_date, first.edge) > (second.first_date, second.edge):
                    first, second = second, first
                small, large = sorted((first.cents, second.cents))
                if (small < minimum or 10000*small < basis*large or
                        not 0 <= second.items[0].day - first.items[0].day <= days):
                    continue
            if len(pairs) >= 10000:
                raise ValueError("Narrow the path search")
            pairs.append((first, second))
    return pairs


def _iso(day):
    return date.fromordinal(day).isoformat()


def _reversals(db, pairs):
    # Index by the reporting committee and counterparty, exactly as with
    # a cash observation. A possible refund is context only. Never subtract.
    observed = {r for pair in pairs for flow in pair for r in flow.items}
    by_actor = defaultdict(list)
    for item in observed:
        by_actor[item.sender if item.outgoing else item.recipient].append(item)
    result = defaultdict(list)
    count = 0
    for actor, items in by_actor.items():
        first, last = min(r.day for r in items), max(r.day for r in items)
        cash = defaultdict(list)
        for r in items:
            cash[(r.recipient if r.outgoing else r.sender, r.outgoing, r.cents)].append(r)
        rows = db.execute(f"""
            SELECT t.tran_id,t.tran_date_iso,t.contributor_payee_committee_id,t.subtype,
                   CAST(ROUND(t.amount_num*100) AS INTEGER)
            FROM main.transactions_all t INDEXED BY idx_filer_date_subtype_amount
            WHERE t.filer_id=? AND t.tran_date_iso BETWEEN ? AND ?
              AND t.subtype IN ('Lost or Returned Check','Return or Refund of Contribution')
              AND t.amount_num>0 AND {_VISIBLE} LIMIT 10001
            """, (actor, _iso(first), _iso(last + 180)))
        for tid, day, other, subtype, amount in rows:
            count += 1
            if count > 10000:
                raise ValueError("Too many possible reversals")
            for r in cash.get((other, subtype == "Lost or Returned Check", amount), ()):
                if _id(tid) and tid != r.number and 0 <= _day(day) - r.day <= 180:
                    result[r.number].append((day, tid))
    return {k: ", ".join(tid for _, tid in sorted(set(matches))) for k, matches in result.items()}


def _base(first, second, reversals):
    def parts(flow):
        return " | ".join(f"{r.number} · {'sender' if r.outgoing else 'recipient'} · {r.iso} · {_amount(r.cents)}"
                          for r in flow.items)

    ids = first.ids + second.ids
    flags = " | ".join(f"{tid} → {reversals[tid]}" for tid in ids if tid in reversals)
    return (first.sender, first.sender_name, first.recipient, first.recipient_name,
            second.recipient, second.recipient_name, first.status, second.status, first.purpose, second.purpose,
            int(first.status == "matched") + int(second.status == "matched"), ", ".join(ids), parts(first),
            parts(second), flags, "Ordered" if first.last_date < second.first_date else "Order uncertain")


def _paths(pairs, reversals):
    usage = Counter(flow.edge for pair in pairs for flow in pair)
    results = []
    for first, second in pairs:
        base = _base(first, second, reversals)
        statuses = first.status, second.status
        other = (first.purpose, second.purpose).count("other")
        if base[-2]:
            queue = "Possible reporting explanations"
        elif other or set(statuses) & {"ambiguous", "cannot_evaluate"} or statuses == ("unmatched", "unmatched"):
            queue = "Insufficient information"
        elif set(statuses) & {"possible", "combined"}:
            queue = "Possible reporting explanations"
        else:
            queue = "Money-flow leads"
        start, end = first.items[0].day, second.items[0].day
        similarity = 100 * min(first.cents, second.cents) / max(first.cents, second.cents)
        income, expense = _member_dates(first, second)
        gap = min(expense) - max(income) if income and expense else ""
        label = "Return flow" if first.sender == second.recipient else "Two-step path"
        row = (label, _iso(start), _iso(end), end - start, _amount(first.cents), _amount(second.cents),
               f"{similarity:.1f}", queue, _iso(max(income)) if income else "", _iso(min(expense)) if expense else "",
               gap, max(usage[first.edge], usage[second.edge])-1, *base)
        # CFOR's candidate order, before any statewide or personal ranking.
        rank = (first.last_date >= second.first_date, other, -statuses.count("matched"),
                -similarity, end-start, start, first.edge, second.edge)
        results.append((rank, row))
    return [row for _, row in sorted(results)]


def _rapid(db, pairs, reversals, values, threshold):
    if not pairs:
        return []
    bounds = [db.execute(f"""SELECT t.tran_date_iso FROM main.transactions_all t INDEXED BY idx_tran_date
            WHERE t.tran_date_iso IS NOT NULL AND {_VISIBLE} ORDER BY t.tran_date_iso {order} LIMIT 1""").fetchone()[0]
              for order in ("ASC", "DESC")]
    context = db.execute(f"""
        SELECT t.tran_id, t.subtype, t.tran_date_iso, CAST(ROUND(t.amount_num*100) AS INTEGER)
        FROM main.transactions_all t INDEXED BY idx_filer_date_subtype_amount
        WHERE t.filer_id=? AND t.tran_date_iso BETWEEN ? AND ?
          AND t.subtype IN ('Cash Contribution','Cash Expenditure') AND t.amount_num>0 AND {_VISIBLE} LIMIT 10001
        """, (values["committee_id"], _iso(_day(values["start_date"])-7),
              _iso(_day(values["end_date"])+7))).fetchall()
    if len(context) > 10000 or len(context) * len(pairs) > 2_000_000:
        raise ValueError("Narrow the cash activity window")
    support = {"matched": 12, "possible": 5, "combined": 2, "unmatched": -8}
    names = dict(_RAPID.fields[-2].choices)
    ranked = []
    for first, second in pairs:
        income, expense = _member_dates(first, second)
        start, end, gap = min(income), max(expense), min(expense) - max(income)
        lo, hi = _iso(start - 7), _iso(end + 7)
        ids = first.ids + second.ids
        amounts = (first.target_total, second.source_total)
        totals, similar = [0, 0], [0, 0]
        for tid, kind, day, cents in context:
            if lo <= day <= hi:
                side = int(kind == "Cash Expenditure")
                totals[side] += cents
                if tid not in ids and 10*abs(cents - amounts[side]) <= amounts[side]:
                    similar[side] += 1
        _check(all(t >= a for t, a in zip(totals, amounts)))
        if any(10000*a < threshold*t for t, a in zip(totals, amounts)):
            continue
        shares = [100*a/t for t, a in zip(totals, amounts)]
        statuses = first.status, second.status
        base = _base(first, second, reversals)
        outside = lo < bounds[0] or hi > bounds[1]
        flagged = bool(base[-2]) or first.last_date >= second.first_date or outside
        if flagged:
            queue = "check"
        elif min(shares) >= 20 and not any(similar) and not set(statuses) & {"combined", "unmatched"}:
            queue = "focused"
        else:
            queue = "context"
        if values["queue"] and values["queue"] != queue:
            continue
        score = (min(45, min(shares)*.9) + 20*amounts[1]/amounts[0] + max(0, 16-gap)
                 + round(sum(support[k] for k in statuses)/2) - min(25, sum(similar)*5) - 30*flagged)
        score = max(0, min(100, round(score)))
        prefix = (score, names[queue], _iso(start), _iso(end), *map(_amount, amounts), gap, lo, hi,
                  *map(_amount, totals), *(f"{p:.2f}" for p in shares), *similar)
        suffix = ("Outside release date range" if outside else "Within release date range", *base)
        rank = (-score, -amounts[0], start, ", ".join(ids))
        ranked.append((rank, (first.edge, second.edge), prefix, suffix))

    # Only group candidates sharing an edge with the selected representative.
    owners, selected, overlaps = {}, [], Counter()
    for _, edges, prefix, suffix in sorted(ranked):
        competing = [owners[e] for e in edges if e in owners]
        if competing:
            overlaps[min(competing)] += 1
            continue
        if not values["show_overlaps"]:
            owners.update(dict.fromkeys(edges, len(selected)))
        selected.append((prefix, suffix))
    return [(*prefix, overlaps[index], *suffix) for index, (prefix, suffix) in enumerate(selected)]


class FlowQueries:
    reports = (_RAPID, _PATHS)

    def __init__(self, database, release_id):
        self._snapshot = Snapshot(database, release_id)

    def release(self):
        return self._snapshot.release()

    def run(self, tool, values, *, limit=25):
        report = next((r for r in self.reports if r.key == tool), None)
        if report is None or type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("Invalid flow report")
        rapid = report is _RAPID
        fields = _validated(report, values)
        params = _parameters(fields, rapid)
        with self._snapshot.open(_ALLOWED, functions=("round",), columns=_ALLOWED) as db:
            flows = _ledger(db, fields["committee_id"], fields["start_date"], fields["end_date"], rapid=rapid)
            pairs = _candidates(flows, fields, rapid, params)
            reversals = _reversals(db, pairs)
            if rapid:
                headers = _RAPID_HEADERS
                results = _rapid(db, pairs, reversals, fields, params[2])
            else:
                headers = _PATH_HEADERS
                results = _paths(pairs, reversals)
            rows = tuple(tuple(map(_cell, row)) for row in results[:limit])
            budget = 256 * 1024 if limit <= 25 else 16 * 1024**2
            if sum(len(value.encode()) for row in rows for value in row) > budget:
                raise RuntimeError("Report too large")
        return Batch(headers, rows, (None,) * len(rows), len(results) > limit)
