"""Selected CFOR filer and committee reports from one immutable public release.

Follow CFOR's filing-name totals, default transaction visibility and directed
cash comparison rules. Never open the native app, its workspace or a cache.
"""

from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import date
from math import isfinite
from pathlib import Path
import re

from . import finance_cfor, specialist
from .module_api import Batch, Field, Report, observation
from .module_snapshot import Snapshot


TOOLS = ("filer_summary", "committee_transfers", "committee_reconciliation")
_FILER = Field("filer_id", "Filer ID", "One numeric ID. Keep any leading zeros.", maximum=32)
_LIMIT = 25
_EXPORT = 10000
_DIRECTIONS = (("", "Any direction"), ("money_in", "Money in"), ("money_out", "Money out"),
               ("adjustment", "Adjustment"), ("other", "Other"))
_SUBTYPES = ("Cash Contribution", "Cash Expenditure", "In-Kind Contribution",
             "Personal Expenditure for Reimbursement", "Miscellaneous Other Receipt",
             "Miscellaneous Other Disbursement", "Items Sold at Fair Market Value",
             "Account Payable", "Return or Refund of Contribution", "Refunds and Rebates",
             "Loan Received (Non-Exempt)", "Loan Payment (Non-Exempt)", "Cash Balance Adjustment")
_EXTRA = (
    Field("direction", "Direction", "As reported by this filer.", False, 16, _DIRECTIONS),
    Field("subtype", "Transaction type", "Use a type consistent with the selected direction.", False, 48,
          (("", "Any reported type"), *((v, v) for v in _SUBTYPES))),
    Field("start_date", "Start date", "Inclusive transaction date, YYYY-MM-DD.", False, 10),
    Field("end_date", "End date", "Inclusive. Year and date filters apply together.", False, 10),
    Field("min_amount", "Minimum amount", "USD, inclusive. Uses the numeric amount in the release.", False, 16),
    Field("max_amount", "Maximum amount", "USD, inclusive. Review any flagged amounts.", False, 16),
    Field("party", "Contributor or payee", "Literal text within the filed name. Ignores ASCII case.", False),
)
_MAX_EDGES = 1024
_MAX_PAIR = 96
_ID = re.compile(r"[0-9]{1,32}")
_ISO = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def _columns(names):
    # CFOR retains the source's uppercase spellings for some columns.
    return frozenset(n for name in names.split() for n in (name, name.upper()))


_FILER_COLUMNS = _columns("""rowid filer_id filer transaction_count first_tran_date last_tran_date
    total_money_in total_money_out""")
_TRANSACTION_COLUMNS = _columns("""source_record_id tran_id original_id tran_status tran_date_iso
    filed_date_iso filer_id filer contributor_payee book_type subtype amount_num transaction_direction
    contributor_payee_committee_id source_line_number source_process_status is_complete is_deleted
    version_rank is_default_visible is_active_current source_nondisclosure_rsn is_committee_transaction
    has_amount_issue tran_date_quality amount chain_integrity_flags""")
_LEDGER_COLUMNS = _columns("""edge_id transaction_id transaction_date source_committee_id
    target_committee_id source_committee_name target_committee_name amount reporter_role subtype
    reporter_committee_id source_line_number""")
_COLUMNS = {
    "transactions_all": _TRANSACTION_COLUMNS,
    "filers": _FILER_COLUMNS,
    "committee_money_edges": _LEDGER_COLUMNS,
}
_VISIBLE = """
    t.is_default_visible=1 AND t.is_active_current=1 AND t.version_rank=1
    AND t.is_complete=1 AND t.is_deleted=0
    AND (t.source_nondisclosure_rsn IS NULL OR t.source_nondisclosure_rsn='')
"""
_FILERS = """
    SELECT filer_id, filer, transaction_count, first_tran_date, last_tran_date,
           ROUND(total_money_in,2), ROUND(total_money_out,2),
           ROUND(COALESCE(total_money_in,0)-COALESCE(total_money_out,0),2),
           total_money_in, total_money_out
    FROM main.filers INDEXED BY idx_filers_filer_id
    WHERE filer_id=?
    ORDER BY transaction_count DESC, filer, rowid LIMIT ?
"""
_TRANSFER_FIELDS = tuple("""tran_id original_id tran_status tran_date_iso filer_id filer
    contributor_payee book_type subtype amount transaction_direction contributor_payee_committee_id
    filed_date_iso source_line_number source_process_status is_deleted is_complete
    has_amount_issue tran_date_quality""".split())
_TRANSFERS = f"""
    SELECT t.tran_id, t.original_id, t.tran_status, t.tran_date_iso, t.filer_id, t.filer,
           t.contributor_payee, t.book_type, t.subtype, t.amount_num, t.transaction_direction,
           t.contributor_payee_committee_id, t.filed_date_iso, t.source_line_number,
           t.source_process_status, t.is_deleted, t.is_complete, t.has_amount_issue, t.tran_date_quality,
           t.amount, t.chain_integrity_flags
    FROM main.transactions_all AS t INDEXED BY idx_filer_id
    WHERE t.filer_id=? AND t.is_committee_transaction=1 AND {_VISIBLE}
"""

# Restrict each side of the derived ledger by committee and date. Verify the
# contributing transaction in the same snapshot before using even its amount.
# A missing, restricted or stale edge must never turn a rival into a unique pair.
_EDGES = """
    SELECT e.edge_id, e.transaction_id, e.transaction_date, e.source_committee_id,
           e.target_committee_id, e.source_committee_name, e.target_committee_name,
           e.amount AS ledger_amount, e.reporter_role, t.source_record_id, t.amount, t.amount_num,
           t.chain_integrity_flags, t.has_amount_issue
    FROM main.committee_money_edges AS e INDEXED BY idx_money_edges_{side}_date
    LEFT JOIN main.transactions_all AS t INDEXED BY idx_tran_id
      ON t.tran_id=e.transaction_id AND t.filer_id=e.reporter_committee_id
      AND t.source_line_number=e.source_line_number AND t.tran_date_iso=e.transaction_date
      AND t.amount_num=e.amount AND t.has_amount_issue=0 AND t.subtype=e.subtype
      AND t.tran_status IN ('Original','Amended') AND t.source_process_status='Complete' COLLATE NOCASE
      AND {visible}
      AND ((e.reporter_role='source' AND t.transaction_direction='money_out'
            AND t.filer_id=e.source_committee_id AND t.contributor_payee_committee_id=e.target_committee_id
            AND t.filer IS e.source_committee_name AND t.contributor_payee IS e.target_committee_name)
        OR (e.reporter_role='target' AND t.transaction_direction='money_in'
            AND t.filer_id=e.target_committee_id AND t.contributor_payee_committee_id=e.source_committee_id
            AND t.filer IS e.target_committee_name AND t.contributor_payee IS e.source_committee_name))
    WHERE e.{side}_committee_id=? AND e.transaction_date BETWEEN ? AND ?
      AND ((e.reporter_role='source' AND e.subtype='Cash Expenditure')
        OR (e.reporter_role='target' AND e.subtype='Cash Contribution'))
    LIMIT ?
"""

# The edge join alone cannot find an omitted rival. Check both sides from
# the transaction date index, including reporters unknown to the ledger.
# Only compare source row IDs within this snapshot. The stricter join above
# must also accept every record. Never construe a timeout as a missing side.
_CASH_IDS = """
    SELECT t.source_record_id
    FROM main.transactions_all AS t INDEXED BY idx_tran_date
    WHERE t.tran_date_iso BETWEEN ? AND ?
      AND (t.filer_id=? OR t.contributor_payee_committee_id=?)
      AND t.is_active_current=1 AND t.is_complete=1
      AND t.filer_id<>'' AND t.contributor_payee_committee_id<>''
      AND t.filer_id<>t.contributor_payee_committee_id AND t.amount_num>0
      AND ((t.transaction_direction='money_out' AND t.subtype='Cash Expenditure')
        OR (t.transaction_direction='money_in' AND t.subtype='Cash Contribution'))
    LIMIT ?
"""


def _id(value):
    return type(value) is str and _ID.fullmatch(value) and bool(value.strip("0"))


def _day(value):
    if not _ISO.fullmatch(value):
        raise ValueError("Expected an ISO date")
    return date.fromisoformat(value).toordinal()


def _check(valid):
    if not valid:
        raise RuntimeError("Cannot verify committee data")


def _money(value):
    if value is None:
        return ""
    _check(type(value) in (int, float) and isfinite(value))
    return f"{value:,.2f}"


def _show(value):
    if value is None:
        return ""
    _check(type(value) in (str, int) and len(str(value)) <= 4096 and str(value).isprintable())
    return str(value)


def _batch(tool, columns, rows, context="", *, limit=_LIMIT):
    shown, evidence = [], []
    remaining = 256 * 1024 if limit == _LIMIT else 16 * 1024**2
    for row in rows:
        if len(shown) == limit:
            return Batch(columns, tuple(shown), tuple(evidence), True)
        cells = tuple(map(_show, row))
        remaining -= sum(len(v.encode()) for v in cells)
        _check(remaining >= 0)
        shown.append(cells)
        if limit != _LIMIT:
            evidence.append(None)
            continue
        if tool == TOOLS[1]:
            from .module_cfor import transfer_observation

            # Omit addresses, employer, occupation, purpose and other private
            # fields both from the query and the CSV.
            selected = dict(zip(columns, row, strict=True))
            evidence.append(None if selected["amount"] == "Check source" else transfer_observation(selected))
            continue
        fields = specialist.evidence("cfor", tool, columns, [row], 1)
        if fields and context:
            fields["version"] += context
        evidence.append(observation("cfor", fields) if fields else None)
    return Batch(columns, tuple(shown), tuple(evidence))


def _summary(db, filer, limit):
    # Native filers are precomputed over active, complete records. Avoid
    # disclosing an aggregate if its source scope exceeds this adapter's.
    withheld = db.execute(f"""
        SELECT t.source_record_id FROM main.transactions_all t INDEXED BY idx_filer_id
        WHERE t.filer_id=? AND t.is_active_current=1 AND t.is_complete=1
          AND ({_VISIBLE}) IS NOT TRUE LIMIT 1
    """, (filer,)).fetchone()
    _check(withheld is None)
    return _batch(TOOLS[0], specialist.FILER_SUMMARY_HEADERS, _filers(db, filer, limit), limit=limit)


def _filers(db, filer, limit):
    for entry in db.execute(_FILERS, (filer, limit + 1)):
        number, name, count, first, last, received, spent, net = entry[:8]
        _check(all(v is None or type(v) in (int, float) and isfinite(v) for v in entry[8:]))
        _check(number == filer and type(count) is int and count > 0)
        yield number, name, f"{count:,}", first, last, _money(received), _money(spent), _money(net)


def _transfers(db, values, limit):
    filer, other_id, year = values["filer_id"], values.get("other_id"), values.get("year")
    query, args = _TRANSFERS, [filer]
    if other_id:
        if not _id(other_id):
            raise ValueError("Invalid committee ID")
        query += " AND t.contributor_payee_committee_id=?"
        args.append(other_id)
    if year:
        if not re.fullmatch(r"(?:19|20)[0-9]{2}", year):
            raise ValueError("Invalid transaction year")
        query += " AND t.tran_date_iso>=? AND t.tran_date_iso<?"
        args.extend((year + "-01-01", str(int(year) + 1) + "-01-01"))
    start, end = values.get("start_date", ""), values.get("end_date", "")
    if start:
        _day(start)
    if end:
        _day(end)
    if (start and end and start > end or year and (start[:4] > year or end and end[:4] < year)):
        raise ValueError("Conflicting transfer dates")
    low, high = values.get("min_amount", ""), values.get("max_amount", "")
    if any(v and not re.fullmatch(r"-?[0-9]{1,12}(?:\.[0-9]{1,2})?", v) for v in (low, high)):
        raise ValueError("Invalid amount")
    if low and high and float(low) > float(high):
        raise ValueError("Conflicting amounts")
    for clause, value in (
        ("t.tran_date_iso>=?", start), ("t.tran_date_iso<=?", end),
        ("t.transaction_direction=?", values.get("direction")), ("t.subtype=?", values.get("subtype")),
        ("t.amount_num>=?", float(low) if low else None), ("t.amount_num<=?", float(high) if high else None),
        ("instr(lower(t.contributor_payee),lower(?))>0", values.get("party", "").strip()),
    ):
        if value is not None and value != "":
            query += " AND " + clause
            args.append(value)
    query += " ORDER BY t.tran_date_iso DESC,t.amount_num DESC,t.tran_id DESC,t.source_record_id LIMIT ?"
    for r in db.execute(query, (*args, limit + 1)):
        _check(_id(r[0]) and r[4] == filer and _show(r[2]).strip().lower() != "deleted"
               and _show(r[14]).strip().lower() == "complete")
        amount = "Check source" if finance_cfor._cents(r) is None or r[17] != 0 else _money(r[9])
        yield (*r[:9], amount, *r[10:19])


@dataclass(frozen=True, slots=True)
class _Cash:
    edge: int
    number: str
    iso: str
    day: int
    sender: str
    recipient: str
    sender_name: str
    recipient_name: str
    cents: int
    outgoing: bool


def _cash(row):
    edge, number, iso, sender, recipient, source, target, value, role, current = row[:10]
    _check(current is not None and type(edge) is int and edge > 0 and _id(number)
           and _id(sender) and _id(recipient) and sender != recipient
           and type(value) in (float, int) and 0 < value < 10**15 and type(iso) is str)
    # Apply the shared reader's stricter guards before comparing whole cents.
    # Sub-cent values or uncertain chains cannot support a reciprocal match.
    cents = finance_cfor._cents(row)
    _check(cents is not None and cents > 0)
    try:
        day = _day(iso)
    except ValueError:
        raise RuntimeError("Invalid ledger date") from None
    return _Cash(edge, number, iso, day, sender, recipient, _show(source), _show(target),
                 cents, role == "source")


def _pairs(rows, window):
    """CFOR cash-ledger semantics. Resolve direct and split rivals before choosing anything."""
    direct, split, competing = {}, {}, set()
    for anchor in rows:
        opposite = [r for r in rows if anchor.outgoing != r.outgoing and abs(r.day - anchor.day) <= window]
        direct[anchor.edge] = [r for r in opposite if r.cents == anchor.cents]
        earlier = defaultdict(list)
        for part in opposite:
            if part.cents >= anchor.cents:
                continue
            for first in earlier[anchor.cents - part.cents]:
                if part.day - first.day <= window:
                    triple = (anchor, first, part)
                    for r in triple:
                        if r.edge in split:
                            competing.add(r.edge)
                        else:
                            split[r.edge] = triple
            earlier[part.cents].append(part)

    assigned = set()
    for row in rows:
        if row.edge in assigned:
            continue
        rivals = direct[row.edge]
        if rivals:
            other = rivals[0]
            if len(rivals) == 1 and len(direct[other.edge]) == 1:
                assigned.add(other.edge)
                yield ("matched" if row.day == other.day else "possible"), (row, other), ()
            else:
                yield "ambiguous", (row,), rivals
        elif row.edge in split:
            triple = split[row.edge]
            if any(r.edge in competing or direct[r.edge] for r in triple):
                yield "ambiguous", (row,), tuple(r for r in triple if r != row)
            else:
                assigned.update(r.edge for r in triple)
                yield "combined", tuple(sorted(triple, key=lambda r: (r.day, r.edge))), ()
        else:
            yield "unmatched", (row,), ()


_STATUS = {
    "matched": ("Both sides found (same date)", "Unique reciprocal reports agree on committee IDs, cash amount and date."),
    "possible": ("Possible match (different dates)", "Check the date difference and both source filings."),
    "combined": ("Possible combined report (two to one)", "Side amounts are totals. Check both parts and references."),
    "ambiguous": ("Multiple possible pairings", "Competing claims remain unresolved. Candidate IDs are examples."),
    "unknown": ("Committee not found in filer data", "A committee ID is missing from the loaded filer data."),
    "unmatched": ("Opposite report not found", "Check the selected window, source coverage and amendments."),
}


def _amount(cents):
    return f"{cents // 100}.{cents % 100:02d}"


def _side(items):
    if not items:
        return "", "", ""
    return (", ".join(r.number for r in items), ", ".join(r.iso for r in items),
            _amount(sum(r.cents for r in items)))


def _format(key, items, rivals, outside):
    first = items[0]
    status, note = _STATUS[key]
    if outside:
        note += " A counterpart is outside the selected date range."
    sent, received = ([r for r in items if r.outgoing == direction] for direction in (True, False))
    candidates = rivals or items[1:]
    return (status, first.sender, first.sender_name, first.recipient, first.recipient_name,
            *_side(sent), *_side(received), items[-1].day - first.day if len(items) > 1 else "",
            len(candidates), ", ".join(r.number for r in candidates), note,
            *(", ".join(_amount(r.cents) for r in side) if len(side) > 1 else "" for side in (sent, received)))


def _compare(db, committee, start_date, end_date, date_tolerance="", *, limit=_LIMIT):
    lo, hi = _day(start_date), _day(end_date)
    if not 0 <= hi - lo <= 365 or not re.fullmatch(r"[0-9]|[12][0-9]|30", date_tolerance or "7"):
        raise ValueError("Invalid observation window")
    window = int(date_tolerance or "7")
    # The second window includes rivals of possible counterparts outside
    # the date filter. Truncating the input could manufacture a unique pair.
    before = date.fromordinal(max(1, lo - 2 * window)).isoformat()
    after = date.fromordinal(min(date.max.toordinal(), hi + 2 * window)).isoformat()
    pairs, seen, records = defaultdict(list), set(), set()
    for side in ("source", "target"):
        sql = _EDGES.format(side=side, visible=_VISIBLE)
        for row in db.execute(sql, (committee, before, after, _MAX_EDGES + 1)):
            item = _cash(row)
            pair = pairs[item.sender, item.recipient]
            _check(len(seen) < _MAX_EDGES and item.edge not in seen and len(pair) < _MAX_PAIR)
            _check(row["source_record_id"] not in records)
            records.add(row["source_record_id"])
            seen.add(item.edge)
            pair.append(item)
    actual = db.execute(_CASH_IDS, (before, after, committee, committee, _MAX_EDGES + 1))
    _check(records == {row[0] for row in actual})
    known, selected = {}, []
    for pair, rows in pairs.items():
        for number in pair:
            if number not in known:
                known[number] = db.execute("""
                    SELECT filer_id FROM main.filers INDEXED BY idx_filers_filer_id WHERE filer_id=? LIMIT 1
                """, (number,)).fetchone() is not None
        rows.sort(key=lambda r: (r.day, r.edge))
        groups = (_pairs(rows, window) if all(known[n] for n in pair)
                  else (("unknown", (r,), ()) for r in rows))
        for key, items, rivals in groups:
            inside = [r for r in items if lo <= r.day <= hi]
            if inside:
                selected.append(((inside[0].day, inside[0].edge), key, items, rivals, len(inside) < len(items)))
    selected.sort(key=lambda item: item[0])
    rows = (_format(*item[1:]) for item in selected[:limit + 1])
    context = f" · Dates {start_date} to {end_date} · Tolerance {window} days"
    return _batch(TOOLS[2], specialist.RECONCILIATION_HEADERS, rows, context, limit=limit)


class CommitteeReports:
    reports = (
        Report(TOOLS[0], "Filer summary",
               "One row per recorded name in the release. The same ID can have several names. "
               "Net receipts less spending can differ from cash on hand.", (_FILER,)),
        Report(TOOLS[1], "Committee transfers",
               "Current complete records flagged by committee ID or book type. Verify the other committee "
               "and any corrections before treating a row as a transfer.",
               (_FILER, Field("other_id", "Other committee ID", "Optional exact numeric ID.", False, 32),
                Field("year", "Transaction year", "Optional four-digit year, 1900 to 2099.", False, 4))),
        Report(TOOLS[2], "Compare committee reports",
               "Check cash expenditures against contributions in either direction. Select up to 366 days. "
               "One side may fall outside your dates. Check split or competing reports. A missing match "
               "does not establish a failure to file. Never add the two sides.",
               (Field("committee_id", "Committee ID", "One numeric ID for either side.", maximum=32),
                Field("start_date", "Start date", "Inclusive, YYYY-MM-DD.", maximum=10),
                Field("end_date", "End date", "Inclusive, YYYY-MM-DD.", maximum=10),
                Field("date_tolerance", "Days apart", "Optional, 0 to 30 days. Defaults to 7.", False, 2))),
    )

    def __init__(self, database: Path, release_id: str):
        self.snapshot = Snapshot(database, release_id)

    def release(self):
        return self.snapshot.release()

    def run(self, tool, values, *, limit=_LIMIT):
        if tool not in TOOLS or type(values) is not dict or type(limit) is not int or limit not in (_LIMIT, _EXPORT):
            raise ValueError("Unknown report")
        fields = self.reports[TOOLS.index(tool)].fields
        if (not {f.name for f in fields if f.required} <= values.keys() <= {f.name for f in fields}
                or any(type(v) is not str for v in values.values()) or not _id(values[fields[0].name])):
            raise ValueError("Invalid committee selection")
        for field in fields:
            value = values.get(field.name, "")
            if (len(value) > field.maximum or value and not value.isprintable()
                    or field.choices and value not in dict(field.choices)
                    or field.name == "party" and value and not value.strip()):
                raise ValueError("Invalid committee filter")
        tables = {"transactions_all"}
        if tool != TOOLS[1]:
            tables.add("filers")
        if tool == TOOLS[2]:
            tables.add("committee_money_edges")
        functions = ("round", "coalesce") if tool == TOOLS[0] else ()
        if tool == TOOLS[1] and values.get("party"):
            functions = ("instr", "lower")
        with self.snapshot.open(tables, functions=functions, columns=_COLUMNS) as db:
            if tool == TOOLS[0]:
                return _summary(db, values["filer_id"], limit)
            if tool == TOOLS[1]:
                return _batch(tool, _TRANSFER_FIELDS, _transfers(db, values, limit), limit=limit)
            return _compare(db, values["committee_id"], values["start_date"], values["end_date"],
                            values.get("date_tolerance", ""), limit=limit)


class ExpandedCommitteeReports(CommitteeReports):
    reports = tuple(replace(report, fields=report.fields + _EXTRA) if report.key == TOOLS[1] else report
                    for report in CommitteeReports.reports)
