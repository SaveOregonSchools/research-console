"""Focused CFOR rolling windows over the verified, reconciled public ledger.

Scope the native outbound and inbound burst rules to the central committee.
The pass-through screen likewise requires the selected intermediary. These
screens use no private exclusions, filing-person index or personal actions.
"""

from collections import Counter, defaultdict
from decimal import Decimal
from itertools import groupby
from math import log10
import re

from .module_api import Batch, Field, Report
from .module_committees import _day, _id
from .module_query import _cell, _validated
from .module_snapshot import Snapshot
from .query_flows import ledger


_QUEUES = {
    "leads": "Money-flow leads",
    "explanations": "Possible reporting explanations",
    "uncertain": "Insufficient information",
}
_DATES = (
    Field("start_date", "Start date", "YYYY-MM-DD. Each group uses its earliest report.", maximum=10),
    Field("end_date", "End date", "Inclusive, up to 366 days. Counterpart reports can fall outside.", maximum=10),
)
_WINDOW = (
    Field("min_amount", "Minimum transfer", "USD per grouped transfer, default 500.", False, 13),
    Field("window_days", "Window days", "0–90 days after each start date, default 7. Use 0 for one day.", False, 2),
)
_REVIEW = (
    Field("queue", "Review queue", "Inspect the reporting support and individual IDs.", False, 12,
          (("", "All queues"), *_QUEUES.items())),
    Field("show_overlaps", "Overlapping candidates", "Totals in different windows can include the same report.",
          False, 1, (("", "Group overlapping leads"), ("1", "Show each candidate"))),
)
_OUTBOUND = Report(
    "committee_activity_patterns", "Outbound committee activity",
    "Find cash payments from one committee to several others. Timing can reflect a regular schedule. "
    "Possible date and split matches count once. Scores rank review priority. Personal exclusions are not applied.",
    (Field("committee_id", "Sending committee ID", "One numeric ID. Keep leading zeros.", maximum=32),
     *_DATES,
     Field("pattern_type", "Pattern", "Roll forward from each payment date.", False, 16,
           (("", "Both outbound patterns"), ("outbound_burst", "Outbound burst"),
            ("repeated_amount", "Repeated amount"))),
     *_WINDOW,
     Field("min_counterparties", "Minimum recipients", "2–100 distinct committees, default 3.", False, 3),
     *_REVIEW),
)
_INBOUND = Report(
    "coordination_patterns", "Committee receipts and dispersal",
    "Compare grouped cash receipts at one committee with nearby payments. Timing alone cannot show "
    "coordination or trace funds. Scores omit filing-name bonuses. Personal exclusions are not applied.",
    (Field("committee_id", "Receiving committee ID", "One recipient or intermediary. Keep leading zeros.", maximum=32),
     *_DATES,
     Field("pattern_type", "Pattern", "Pass-through windows exclude payments back to the sender.", False, 18,
           (("", "All three patterns"), ("synchronized_equal", "Equal-amount receipts"),
            ("converging_burst", "Converging receipts"), ("pass_through", "Rapid pass-through"))),
     *_WINDOW,
     Field("min_participants", "Minimum sources or recipients",
           "2–100 senders in a burst or recipients after a receipt. Default 3.", False, 3),
     Field("min_coverage", "Minimum coverage (%)", "Pass-through only, 0–1,000. Default 50.", False, 4),
     Field("max_coverage", "Maximum coverage (%)", "Pass-through only, 1–5,000. Default 150.", False, 4),
     *_REVIEW),
)
_PATTERNS = {
    "outbound_burst": "Rapid outbound hub/spoke dispersal",
    "repeated_amount": "Repeated-amount outbound burst",
    "synchronized_equal": "Synchronized equal-amount transfers",
    "converging_burst": "Converging committee-funding burst",
    "pass_through": "Rapid pass-through / dispersal",
}
_COMMON = {50000, 100000, 150000, 200000, 250000, 300000, 500000, 1000000}
_HEADERS = tuple("""ledger_score pattern_type first_date last_date committee_id direction
    transaction_count distinct_counterparties participant_count total_amount common_amount
    receipt_from receipt_amount coverage_pct order_of_reports competing_receipts
    counterparty_ids transaction_ids receipt_report_ids last_supporting_report review_queue
    evidence_quality other_candidates next_check start_date end_date window_days""".split())


def _number(value, default, low, high):
    if not value:
        return default
    if not re.fullmatch("[0-9]+", value) or not low <= int(value) <= high:
        raise ValueError("Invalid activity threshold")
    return int(value)


def _options(report, values):
    v = _validated(report, values)
    if not _id(v["committee_id"]) or not 0 <= _day(v["end_date"]) - _day(v["start_date"]) < 366:
        raise ValueError("Invalid committee or date interval")
    amount = v["min_amount"] or "500"
    if not re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,2})?", amount) or Decimal(amount) > 10**9:
        raise ValueError("Invalid minimum payment")
    v["cents"] = int(Decimal(amount) * 100)
    v["window"] = _number(v["window_days"], 7, 0, 90)
    field = "min_counterparties" if report is _OUTBOUND else "min_participants"
    v["count"] = _number(v[field], 3, 2, 100)
    if report is _INBOUND:
        if v["pattern_type"] not in ("", "pass_through") and (v["min_coverage"] or v["max_coverage"]):
            raise ValueError("Coverage applies only to pass-through candidates")
        v["low"] = _number(v["min_coverage"], 50, 0, 1000)
        v["high"] = _number(v["max_coverage"], 150, 1, 5000)
        if v["low"] > v["high"]:
            raise ValueError("Invalid coverage range")
    choices = next(field.choices for field in report.fields if field.name == "pattern_type")
    v["patterns"] = [key for key, _ in choices if key and v["pattern_type"] in ("", key)]
    return v


def _assess(flows):
    counts = Counter(f.status for f in flows)
    uncertain = counts["ambiguous"] + counts["cannot_evaluate"]
    other = sum(f.purpose == "other" for f in flows)
    unknown = sum(f.purpose == "unknown" for f in flows)
    if uncertain or other or counts["unmatched"] == len(flows):
        queue = "uncertain"
    elif counts["possible"] or counts["combined"]:
        queue = "explanations"
    else:
        queue = "leads"
    labels = {"matched": "same-date pairs", "possible": "date differences", "combined": "possible split groups",
              "unmatched": "one-sided", "ambiguous": "ambiguous", "cannot_evaluate": "unverified IDs"}
    parts = [f"{counts[k]} {label}" for k, label in labels.items() if counts[k]]
    if other:
        parts.append(f"{other} other purposes")
    if unknown:
        parts.append(f"{unknown} unknown purposes")
    support = round((12 * counts["matched"] + 5 * counts["possible"] + 2 * counts["combined"]
                     - 22 * uncertain - 18 * other - 8 * counts["unmatched"]) / len(flows))
    return queue, ", ".join(parts), support


def _windows(pattern, incoming, outgoing, v):
    if pattern == "pass_through":
        # Include same-day payments, but leave their order explicitly unresolved.
        for receipt in incoming:
            day = _day(receipt.first_date)
            payouts = [f for f in outgoing if f.recipient != receipt.sender
                       and 0 <= _day(f.first_date) - day <= v["window"]]
            if len({f.recipient for f in payouts}) < v["count"]:
                continue
            spent = sum(f.cents for f in payouts)
            if v["low"] * receipt.cents <= 100 * spent <= v["high"] * receipt.cents:
                yield payouts, receipt, 0
        return
    repeated = pattern in ("repeated_amount", "synchronized_equal")
    outbound = pattern in ("outbound_burst", "repeated_amount")
    tiers = defaultdict(list)
    for flow in outgoing if outbound else incoming:
        tiers[flow.cents if repeated else 0].append(flow)
    for common, tier in tiers.items():
        days = [_day(f.first_date) for f in tier]
        first = end = 0
        for day, same_day in groupby(days):
            while end < len(tier) and days[end] <= day + v["window"]:
                end += 1
            block = tier[first:end]
            if len({f.recipient if outbound else f.sender for f in block}) >= v["count"]:
                yield block, None, common
            first += len(list(same_day))


def _candidates(flows, v):
    active = sorted((f for f in flows if f.cents >= v["cents"]), key=lambda f: (f.first_date, f.edge))
    incoming = [f for f in active if f.recipient == v["committee_id"]]
    outgoing = [f for f in active if f.sender == v["committee_id"]]
    uses = Counter()
    rows = []
    remaining = 50000
    for key in v["patterns"]:
        for block, receipt, common in _windows(key, incoming, outgoing, v):
            members = [receipt, *block] if receipt else block
            remaining -= len(members)
            if remaining < 0:
                raise ValueError("Narrow the period or window for a complete comparison")
            ids = sorted(t for f in members for t in f.ids)
            queue, quality, support = _assess(members)
            if receipt:
                # Competition is assessed before filtering the review queue.
                uses.update(f.edge for f in block)
            if v["queue"] and queue != v["queue"]:
                continue
            direction = "inbound" if key in ("synchronized_equal", "converging_burst") else "outbound"
            parties = {f.sender if direction == "inbound" else f.recipient for f in block}
            rows.append(dict(
                pattern=key, first=members[0].first_date, last=block[-1].first_date,
                latest=max(f.last_date for f in members), direction=direction, common=common,
                block=block, receipt=receipt, count=len(members), amount=sum(f.cents for f in block),
                participants=len(parties) + 1 + bool(receipt), parties=sorted(parties),
                ids=", ".join(ids), evidence=set(ids), queue=queue, quality=quality, support=support,
                competing=0, coverage=None, ordered=None, alternatives=0,
            ))
    for row in rows:
        if receipt := row["receipt"]:
            row["competing"] = max(uses[f.edge] - 1 for f in row["block"])
            row["coverage"] = 100 * row["amount"] / receipt.cents
            row["ordered"] = receipt.last_date < row["block"][0].first_date
        row["score"] = _score(row, v["window"])
    return sorted(rows, key=lambda r: (-r["score"], r["first"], _PATTERNS[r["pattern"]], r["ids"]))


def _score(row, window):
    # Native ranking without the optional uncommon-filing-name bonus.
    elapsed = _day(row["last"]) - _day(row["first"])
    timing = max(0, 1 - elapsed / max(1, window))
    amount = log10(row["amount"] / 100 + 1)
    if row["pattern"] in ("outbound_burst", "repeated_amount"):
        points = (24 + min(25, len(row["parties"]) * 4) + min(15, amount * 3)
                  + 10 * timing + (3 if row["common"] else 0))
    else:
        time = 12 * timing
        if row["receipt"]:
            base = 30 + 15 * max(0, 1 - abs(row["coverage"] - 100) / 100) - min(18, row["competing"] * 5)
            if not row["ordered"]:
                time = -8
        elif row["common"]:
            base = 30 - (7 if row["common"] in _COMMON else 0)
        else:
            base = 22
        points = base + time + min(18, (row["participants"] - 2) * 3) + min(10, amount * 2)
    return max(0, min(100, round(points + row["support"])))


def _group(rows):
    # Compare against selected leaders only. Do not transitively merge windows.
    selected, owners = [], defaultdict(list)
    for row in rows:
        ids = row["evidence"]
        for i in sorted({i for value in ids for i in owners[value]}):
            leader = selected[i]
            other = leader["evidence"]
            if (row["receipt"] and leader["receipt"] or ids <= other or other <= ids
                    or 5 * len(ids & other) >= 4 * len(ids | other)):
                leader["alternatives"] += 1
                break
        else:
            for value in ids:
                owners[value].append(len(selected))
            selected.append(row)
    return selected


def _money(cents):
    return f"{cents // 100:,}.{cents % 100:02d}"


def _display(row, v):
    receipt = row["receipt"]
    if receipt:
        order = "Reported receipt first" if row["ordered"] else "Order uncertain"
        follow = "Check balances and other receipts. The total covers only outgoing payments."
    elif row["direction"] == "inbound":
        order = ""
        follow = "Check common fundraising dates and counterpart reports. Timing alone cannot show coordination."
    else:
        order = ""
        follow = "Check payment purposes, counterpart reports and ordinary distribution schedules."
    return (row["score"], _PATTERNS[row["pattern"]], row["first"], row["last"], v["committee_id"],
            "receipt and payouts" if receipt else row["direction"], row["count"], len(row["parties"]),
            row["participants"], _money(row["amount"]), _money(row["common"]) if row["common"] else "",
            receipt.sender if receipt else "", _money(receipt.cents) if receipt else "",
            f"{row['coverage']:.1f}" if receipt else "", order, row["competing"] if receipt else "",
            ", ".join(row["parties"]), row["ids"], ", ".join(receipt.ids) if receipt else "",
            row["latest"], _QUEUES[row["queue"]], row["quality"], row["alternatives"], follow,
            v["start_date"], v["end_date"], v["window"])


class ActivityQueries:
    reports = (_OUTBOUND, _INBOUND)

    def __init__(self, database, release_id):
        self._snapshot = Snapshot(database, release_id)

    def release(self):
        return self._snapshot.release()

    def run(self, tool, values, *, limit=25):
        report = next((r for r in self.reports if r.key == tool), None)
        if not report or type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("Unknown report or invalid limit")
        v = _options(report, values)
        flows = ledger(self._snapshot, v["committee_id"], v["start_date"], v["end_date"])
        ranked = _candidates(flows, v)
        if not v["show_overlaps"]:
            ranked = _group(ranked)
        if any(len(row["ids"]) > 4096 or len(", ".join(row["parties"])) > 4096 for row in ranked):
            raise ValueError("Narrow the period or window to display every report ID")
        rows = tuple(tuple(map(_cell, _display(row, v))) for row in ranked[:limit])
        budget = 256 * 1024 if limit <= 25 else 16 * 1024**2
        if sum(len(cell.encode("utf-8")) for row in rows for cell in row) > budget:
            raise RuntimeError("Report too large")
        self.release()
        return Batch(_HEADERS, rows, (None,) * len(rows), len(ranked) > limit)
