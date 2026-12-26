"""Public, single-recipient CFOR screens on complete, bounded receipt sets.

Keep the native contribution_clusters and _outside_data denominators before
applying narrower display filters. No private findings or exclusion lists are
opened. Both screens are separate from native review actions.
"""

from collections import Counter, defaultdict
from decimal import Decimal
from itertools import groupby
import re

from .cfor_matching import text
from .module_api import Batch, Field, Report
from .module_committees import _columns, _day, _id, _VISIBLE
from .module_query import Query, QueryGroup, _cell, _validated


_PERIOD = (
    Field("committee_id", "Recipient committee ID", "One numeric committee ID.", maximum=32),
    Field("start_date", "Start date", "YYYY-MM-DD, inclusive.", maximum=10),
    Field("end_date", "End date", "Up to 731 days. Narrow the range above 10,000 receipts.", maximum=10),
)
_FOCUSED, _WIDER = "Focused matches", "Wider activity"
_CLUSTERS = Report(
    "contribution_clusters", "Employer contribution clusters",
    "Equal individual cash contributions on one day with a common reported employer. "
    "Shared events and regular deductions can explain matches. Public records only. "
    "Personal exclusions are not applied. Long ID lists continue in numbered columns.",
    (*_PERIOD, Field("employer", "Employer contains", "Normalized spelling. Other employers stay in daily counts.", False),
     Field("min_amount", "Minimum contribution", "USD, default 100.00.", False, 13),
     Field("min_names", "Minimum names per amount", "3–500 normalized names, default 3.", False, 3),
     Field("queue", "Review queue", "The score helps prioritize leads.", False, 7,
           (("", "All clusters"), ("focused", _FOCUSED), ("context", _WIDER)))),
)
_OUTSIDE = Report(
    "outside_money", "Outside money",
    "Compare public receipts by reported location. Unknown locations stay in the denominator. "
    "A reported address cannot establish the source of funds.",
    (*_PERIOD, Field("subtype", "Contribution type", "Compare the two types separately.", False, 7,
                     (("", "Cash"), ("in_kind", "In-kind"))),
     Field("view", "Group by", "Receipt details include transaction IDs and source lines.", False, 9,
           (("", "Recipient"), ("timeline", "Month"), ("geography", "State or country"), ("receipts", "Receipt"))),
     Field("region", "Location", "The selected share uses all eligible receipts.", False, 13,
           (("", "Outside Oregon"), ("oregon", "Oregon"), ("domestic", "Other US"),
            ("international", "International"), ("unknown", "Unknown"), ("all", "All locations")))),
)
_COMMON = """filer_id filer tran_date_iso tran_id subtype amount_num has_amount_issue is_misc_transaction
             is_default_visible is_active_current version_rank is_complete is_deleted source_nondisclosure_rsn
             source_record_id"""
_CLUSTER_COLUMNS = _columns(_COMMON + """ book_type contributor_payee_name_norm emp_name emp_name_norm
    not_employed self_employed tran_date_was_corrected is_committee_transaction""")
_OUTSIDE_COLUMNS = _columns(_COMMON + " state source_country original_id filed_date_iso tran_status source_line_number")
_FIELDS = {
    "filer_id": "t.filer_id", "recipient": "t.filer", "date": "t.tran_date_iso", "transaction_id": "t.tran_id",
    "cents": "cast(round(t.amount_num*100) AS INTEGER)",
}


def _cluster_filters(values):
    employer = text(values["employer"])
    amount = values["min_amount"] or "100"
    names = values["min_names"] or "3"
    if (values["employer"] and not employer or not re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,2})?", amount)
            or not Decimal("0.01") <= Decimal(amount) <= 10**9 or not re.fullmatch("[0-9]{1,3}", names)
            or not 3 <= int(names) <= 500):
        raise ValueError("Invalid cluster filters")
    return employer, int(Decimal(amount) * 100), int(names)


def _receipts(values, *, clusters):
    start, end = values["start_date"], values["end_date"]
    if not _id(values["committee_id"]) or not 0 <= _day(end) - _day(start) < 731:
        raise ValueError("Invalid committee or date interval")
    if clusters:
        _cluster_filters(values)
        columns = dict(_FIELDS, name="t.contributor_payee_name_norm", reported="t.emp_name",
                       employer="t.emp_name_norm", unemployed="t.not_employed", self_employed="t.self_employed")
        clause = """AND t.book_type='Individual' AND t.has_amount_issue=0 AND t.tran_date_was_corrected=0
                    AND t.is_misc_transaction=0 AND t.is_committee_transaction=0 AND t.tran_id<>''"""
    else:
        columns = dict(_FIELDS, state="t.state", country="t.source_country", misc="t.is_misc_transaction",
                       original_id="t.original_id", filed="t.filed_date_iso", status="t.tran_status",
                       source_line_number="t.source_line_number", issue="t.has_amount_issue")
        clause = ""
    kind = "In-Kind Contribution" if values.get("subtype") else "Cash Contribution"
    sql = f"""SELECT {', '.join(f'{expr} AS {key}' for key, expr in columns.items())}
        FROM transactions_all t INDEXED BY idx_filer_date_subtype_amount
        WHERE t.filer_id=? AND t.tran_date_iso BETWEEN ? AND ? AND t.subtype=?
          AND t.amount_num>0 AND {_VISIBLE} {clause}
        ORDER BY t.tran_date_iso, t.tran_id, t.source_record_id"""
    return sql, (values["committee_id"], start, end, kind), tuple(columns)


_PLACEHOLDERS = {
    "n a", "na", "none", "unknown", "not employed", "unemployed", "self", "self employed", "retired",
    "not applicable", "not provided", "not available", "not disclosed", "information requested", "requested",
    "pending", "student", "homemaker", "anonymous", "undisclosed", "withheld", "no employer", "",
}
_SCREEN = tuple("""interest_score pattern_type first_date last_date recipient reported_employer distinct_names
    matching_reports total_reported amounts_and_names day_reports_at_these_amounts day_reports_all_amounts
    names_on_three_or_more_dates transaction_ids explanation review_queue evidence_quality ranking_reason
    other_candidates next_check""".split())


def _rank(names, count, total, at_amount, daily, repeat):
    concentration, share = count / at_amount, count / daily
    reasons = []
    if concentration <= .5:
        reasons.append("common amount elsewhere that day")
    if daily >= 100 or (daily >= 20 and share < 1 / 3):
        reasons.append("busy receipt day")
    if names >= 10 and total < 10000 * count:
        reasons.append("many small contributions")
    if repeat * 2 >= names:
        reasons.append("frequent giving in this period")
    if names < count:
        reasons.append("repeated names")
    raw = 30 * concentration + 20 * share + min(25, 3 * names) + min(25, total * names / count / 25000)
    return round(raw / 2) + (0 if reasons else 50), reasons


def _clusters(rows, values):
    needle, minimum, how_many = _cluster_filters(values)
    queue = {"": None, "focused": _FOCUSED, "context": _WIDER}[values["queue"]]
    appearances = Counter()
    groups = []
    for day, daily in groupby(rows, lambda r: r["date"]):
        amounts, seen = Counter(), set()
        tiers = defaultdict(lambda: defaultdict(list))
        for row in daily:
            amount, name, employer = row["cents"], row["name"], row["employer"]
            amounts[amount] += 1
            if (row["unemployed"] != "N" or row["self_employed"] != "N" or name in _PLACEHOLDERS
                    or employer in _PLACEHOLDERS or needle not in employer):
                continue
            seen.add((employer, name))
            if amount >= minimum:
                tiers[employer][amount].append(row)
        appearances.update(seen)
        for employer, levels in tiers.items():
            labels = {c: {r["name"] for r in matches} for c, matches in levels.items()}
            eligible = sorted(c for c in levels if len(labels[c]) >= how_many)
            if eligible:
                selected = [r for c in eligible for r in levels[c]]
                names = set().union(*(labels[c] for c in eligible))
                breakdown = [f"${c / 100:,.2f} ({len(labels[c])} names)" for c in eligible]
                groups.append((day, employer, names, selected, breakdown,
                               sum(amounts[c] for c in eligible), sum(amounts.values())))
    ranked = []
    for day, employer, names, selected, tiers, at_amount, daily in groups:
        repeat = sum(appearances[employer, name] >= 3 for name in names)
        count, total = len(selected), sum(r["cents"] for r in selected)
        score, reasons = _rank(len(names), count, total, at_amount, daily, repeat)
        group = _WIDER if reasons else _FOCUSED
        if queue and group != queue:
            continue
        first = selected[0]
        recipient = f"{first['recipient']} ({first['filer_id']})"
        reported = first["reported"] or employer
        ids = ", ".join(sorted(r["transaction_id"] for r in selected))
        money = f"{total / 100:,.2f}"
        summary = ", ".join(tiers) if len(tiers) <= 3 else f"{len(tiers)} amounts each meet the minimum number of names"
        reason = (f"{count} of {at_amount} individual cash reports at these amounts, {daily} at all amounts that day. "
                  f"{repeat} matching names appear on at least three dates for this employer and recipient "
                  f"from {values['start_date']} through {values['end_date']}.")
        if reasons:
            reason += " Lower priority due to " + ", ".join(reasons) + "."
        fields = (score, "Same-day employer cluster", day, day, recipient, reported, len(names), count, money,
                  ", ".join(tiers), at_amount, daily, repeat, ids,
                  f"{recipient} reported ${money} in matching receipts listing {reported} as employer. {summary}.",
                  group, f"{len(names)} normalized names on {count} reports. Names and employment are unverified. "
                  "A shared event or payroll schedule could explain this.", reason, 0,
                  "Check fundraiser invitations, contribution records, refunds and regular deductions. "
                  "Verify the source of funds independently before drawing conclusions.")
        ranked.append(((-score, -total, day, ids), fields))
    ranked.sort(key=lambda pair: pair[0])
    return _SCREEN, (fields for _, fields in ranked)


_TERRITORIES = {
    "puerto rico": "PR", "guam": "GU", "american samoa": "AS", "northern mariana islands": "MP",
    "us virgin islands": "VI", "u.s. virgin islands": "VI", "united states virgin islands": "VI",
}
_STATES = set("""AK AL AR AZ CA CO CT DC DE FL GA HI IA ID IL IN KS KY LA MA MD ME MI MN MO MS MT NC ND NE
    NH NJ NM NV NY OH OK OR PA RI SC SD TN TX UT VA VT WA WI WV WY AS GU MP PR VI""".split())
_US = {"", "united states", "united states of america", "us", "usa", "u.s.", "u.s.a."}
_UNKNOWN = {"unknown", "other", "none", "n/a", "not provided", "not disclosed", "unspecified"}


def _place(state, country, misc):
    if misc:
        return "Unknown"
    state, country = state.strip().upper(), country.strip()
    name = country.casefold()
    if name in _US:
        return state if state in _STATES else "Unknown"
    if name in _TERRITORIES:
        code = _TERRITORIES[name]
        return code if state in ("", code) else "Unknown"
    if state in _STATES or name in _UNKNOWN or not any(c.isalpha() for c in name):
        return "Unknown"
    return "International · " + country


def _location(place):
    if place == "OR":
        return "Oregon"
    if place == "Unknown":
        return "Unknown"
    return "Other US" if len(place) == 2 else "International"


def _dollars(cents):
    return f"{Decimal(cents) / 100:.2f}"


_REGIONS = {"": ("Other US", "International"), "domestic": ("Other US",), "international": ("International",),
            "oregon": ("Oregon",), "unknown": ("Unknown",), "all": ("Oregon", "Other US", "International", "Unknown")}
_MIX = tuple("""selected selected_pct total outside outside_pct oregon other_us international unknown
                receipts all_receipts""".split())
_RECEIPT = tuple("""transaction_id original_id date filed status filer_id recipient place location amount
                    source_line_number""".split())
_GEOGRAPHY = ("place", "location", "selected", "receipts", "recipients", "first_date", "last_date")


def _mix(rows):
    cents = Counter()
    selected = receipts = 0
    for row in rows:
        cents[row["location"]] += row["cents"]
        if row["chosen"]:
            selected += row["cents"]
            receipts += 1
    total = sum(cents.values())
    outside = cents["Other US"] + cents["International"]
    return (_dollars(selected), f"{100.0 * selected / total:.2f}", _dollars(total), _dollars(outside),
            f"{100.0 * outside / total:.2f}", _dollars(cents["Oregon"]), _dollars(cents["Other US"]),
            _dollars(cents["International"]), _dollars(cents["Unknown"]), receipts, len(rows))


def _outside(rows, values):
    group = values["view"]
    for row in rows:
        if row["issue"] != "0" or row["misc"] not in ("0", "1"):
            raise RuntimeError("Unverified receipt")
        row["place"] = _place(row["state"], row["country"], row["misc"] == "1")
        row["location"] = _location(row["place"])
        row["chosen"] = row["location"] in _REGIONS[values["region"]]
    if group == "receipts":
        detail = [r for r in rows if r["chosen"]]
        detail.sort(key=lambda r: (-r["cents"], -_day(r["date"]), r["transaction_id"]))
        return _RECEIPT, (tuple(_dollars(r["cents"]) if k == "amount" else r[k] for k in _RECEIPT)
                          for r in detail)
    if group == "geography":
        places = defaultdict(list)
        for row in rows:
            if row["chosen"]:
                places[row["place"]].append(row)
        ranked = [(key, sum(r["cents"] for r in records), len(records), records[0]["date"], records[-1]["date"])
                  for key, records in places.items()]
        ranked.sort(key=lambda r: (-r[1], -r[2], r[0]))
        return _GEOGRAPHY, ((place, _location(place), _dollars(total), count, 1, first, last)
                            for place, total, count, first, last in ranked)
    if group == "timeline":
        months = groupby(rows, lambda r: r["date"][:7])
        return ("month", *_MIX), ((month, *_mix(list(monthly))) for month, monthly in months)
    headers = ("filer_id", "recipient", "names_reported", *_MIX)
    if not rows:
        return headers, ()
    label = max(rows, key=lambda r: (r["date"], r["recipient"]))["recipient"]
    return headers, ((values["committee_id"], label, len({r["recipient"] for r in rows}), *_mix(rows)),)


def _continued_ids(headers, findings):
    """Preserve full ID lists and one row per cluster within the host cell limit."""
    index = headers.index("transaction_ids")
    rows = []
    width = 1
    for finding in findings:
        chunks = []
        current = ""
        for identifier in finding[index].split(", "):
            if current and len(current) + len(identifier) + 2 > 4096:
                chunks.append(current)
                current = ""
            current = current + ", " + identifier if current else identifier
        chunks.append(current)
        width = max(width, len(chunks))
        rows.append((finding, chunks))
    if len(headers) + 2 + width - 1 > 48:
        raise ValueError("Too many IDs to display. Narrow the filters.")
    extra = tuple(f"transaction_ids_{n}" for n in range(2, width + 1))
    expanded = (*headers[:index+1], *extra, *headers[index+1:])
    return expanded, ((*row[:index], *parts, *(("",) * (width-len(parts))), *row[index+1:])
                      for row, parts in rows)


class PatternQueries(QueryGroup):
    queries = (
        Query(_CLUSTERS, lambda v: _receipts(v, clusters=True), {"transactions_all": _CLUSTER_COLUMNS}, ("round",)),
        Query(_OUTSIDE, lambda v: _receipts(v, clusters=False), {"transactions_all": _OUTSIDE_COLUMNS}, ("round",)),
    )

    def run(self, tool, values, *, limit=25):
        # The display limit applies to findings, never to the comparison set.
        if type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("Invalid limit")
        data = super().run(tool, values, limit=10000)
        if data.partial:
            raise ValueError("Narrow the interval to at most 10,000 eligible receipts")
        rows = [dict(zip(data.columns, row, strict=True)) for row in data.rows]
        for row in rows:
            if not re.fullmatch("[0-9]{1,18}", row["cents"]) or int(row["cents"]) <= 0 or not row["recipient"]:
                raise RuntimeError("Invalid receipt")
            row["cents"] = int(row["cents"])
        report, analyze = (_CLUSTERS, _clusters) if tool == _CLUSTERS.key else (_OUTSIDE, _outside)
        fields = _validated(report, values)
        headers, findings = analyze(rows, fields)
        if report is _CLUSTERS:
            headers, findings = _continued_ids(headers, findings)
        context = ("start_date", "end_date", "subtype", "region") if report is _OUTSIDE else ("start_date", "end_date")
        if report is _OUTSIDE:
            fields["subtype"] = "In-Kind Contribution" if fields["subtype"] else "Cash Contribution"
            fields["region"] = fields["region"] or "outside"
        extra = tuple(fields[key] for key in context)
        result, partial = [], False
        budget = 256 * 1024 if limit <= 25 else 16 * 1024**2
        for finding in findings:
            if len(result) == limit:
                partial = True
                break
            cells = tuple(_cell(value) for value in (*finding, *extra))
            budget -= sum(len(v.encode("utf-8")) for v in cells)
            if budget < 0:
                raise RuntimeError("Report too large")
            result.append(cells)
        self.release()
        return Batch((*headers, *context), tuple(result), (None,) * len(result), partial)
