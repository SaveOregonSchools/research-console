"""Project filing evidence, distinct leads and bounded exports from a complete analysis."""

from dataclasses import dataclass
from itertools import islice

from .module_api import Batch, observation
from .outside_money import MATCH, MAX_WORK, Unavailable, _between, _iso, day, identity, money, pct


FILING = tuple("""transaction_id original_id date filed status filer_id recipient committee_id party
    subtype amount place city state country purpose statement_id committee_type election office
    source line flags relationship""".split())
RANK = tuple("""rank id name amount share total direct domestic international unknown transfers gross
    patterns reason""".split())
MAX_DETAIL = 50_000


@dataclass(frozen=True)
class Entry:
    title: str
    reason: str
    facts: tuple
    notes: tuple
    filings: tuple
    anchor: object
    summary: str
    kind: str = "direct"
    alternatives: tuple = ()
    focus: frozenset[str] = frozenset()


def _record(tx, label):
    return (tx.id, tx.original_id, tx.date, tx.filed, tx.status, tx.filer_id, tx.filer, tx.party_id,
            tx.party, "Cash Expenditure" if tx.outgoing else "Cash Contribution", money(tx.cents), tx.place,
            tx.city, tx.state, tx.country, tx.purpose, tx.statement_id, tx.committee_type, tx.election, tx.office,
            tx.source_filename, tx.line, tx.flags, label)


def _source(tx):
    return " · ".join(part for part in (tx.source_filename, "Line " + tx.line if tx.line else "") if part)


def _days(n):
    return f"{abs(n)} day" + ("" if abs(n) == 1 else "s")


def citation(tx, label, release, v):
    """Only fixed fields from a verified result. No free-form annotation or query text."""
    side = "paid" if tx.outgoing else "received"
    fields = dict(
        title=f"{tx.filer} {side} {money(tx.cents)} · {tx.date}",
        # The evidence is a public transaction. Keep the existing signed
        # transaction locator and identify the analysis that surfaced it.
        locator=(f"transactions_search · Filer ID {tx.filer_id} · Transaction ID {tx.id} "
                 f"· Original ID {tx.original_id or 'unknown'} · Source line {tx.line or 'unknown'} "
                 f"· Outside money · Statement ID {tx.statement_id or 'unknown'}"
                 + (f" · {tx.source_filename}" if tx.source_filename else "")),
        version=f"Report observation · Release {release} · {v['start_date']} to {v['end_date']}",
        detail=(f"{label}. Filed {tx.filed or 'unknown'} · {tx.status} · {tx.party or 'Unidentified party'} "
                f"#{tx.party_id or 'unknown'}. {tx.place or 'Unknown location'}. "
                f"{v['view']} / {v['sort']} / {v['filter']}, recipient {v['committee_id'] or 'all'}, "
                f"location {v['location'] or 'all'}. Prior ≥ ${v['min_cash']} and {v['min_share']}%. "
                f"Check ≥ ${v['check_amount']} in {v['recent_days']} days. "
                f"Match ±{v['window']} days, follow {v['follow']} days. "
                "Possible relationship only. No allocation of funds."))
    try:
        return observation("cfor", fields)
    except ValueError:
        # Never silently remove an unsafe or overlong part of a citation.
        return None


def _limits(tx, data, rules):
    start, end = day(data.first), day(data.last)
    when = day(tx.date)
    if when - 2 * rules.window < start or when + 2 * rules.window > end:
        yield "The release does not cover the entire counterpart and competing-match window."
    if when + rules.follow > end:
        yield f"Follow-up is shortened at {data.last}. Later payments or reverse transfers may be missing."


def _transfer(a, lead):
    t, pair = lead.tx, lead.pair
    prior = a.receipts[t.party_id][:lead.cutoff]
    donor = [x for x in prior if x.outside and lead.largest and identity(x) == lead.largest]
    recent = lead.latest
    reason = (f"{t.filer} reported {money(t.cents)} from {t.party} (#{t.party_id}) on {t.date}. "
              f"The sender previously reported {money(lead.outside)} outside Oregon.")
    facts = [("Filing reconciliation", MATCH[pair.status]),
             ("Sender’s earlier outside cash", f"{money(lead.outside)} / {money(lead.prior)} "
                                               f"({pct(lead.outside, lead.prior)})"),
             ("Earlier Oregon receipts", money(lead.local)),
             ("Earlier unknown locations", money(lead.prior - lead.outside - lead.local)),
             ("Latest substantial receipt", f"{money(recent.cents)} on {recent.date} · {_days(lead.days)} earlier"
              if recent else "None visible above the selected minimum before this receipt")]
    notes = ["Prior balances are unavailable in this cash slice. Earlier funding can recur across leads.",
             *_limits(t, a.data, a.rules)]
    if day(t.date) - a.rules.recent < day(a.rules.start):
        notes.append("The preceding receipt window is shortened at the selected start.")
    if donor:
        names = sorted({x.party + (", " + x.city if x.city else "") for x in donor})
        facts.extend([("Largest identifiable outside contributor", " · ".join(names)),
                      ("Contribution count", str(len(donor)) + (" · repeated" if len(donor) > 1 else " · single check")),
                      ("Share of prior outside cash", f"{money(lead.largest_total)} / {money(lead.outside)} "
                       f"({pct(lead.largest_total, lead.outside)})"),
                      ("Share of all prior cash", f"{money(lead.largest_total)} / {money(lead.prior)} "
                       f"({pct(lead.largest_total, lead.prior)})")])
        if lead.largest[0] == "provisional":
            notes.append("Contributor identity is provisional. Compare reported names and locations.")
    else:
        facts.append(("Largest identifiable outside contributor", "Unavailable"))
    filings = [("Recipient’s reported transfer", t)]
    focus = {t.id}
    for payment in pair.candidates:
        focus.add(payment.id)
        filings.append((MATCH[pair.status] + " · sender payment", payment))
        gap = day(t.date) - day(payment.date)
        facts.append((f"Payment {payment.id} · {payment.date}", _days(gap) + " "
                      + ("before receipt" if gap > 0 else "after receipt" if gap < 0 else "· same day")))
        if recent:
            interval = day(payment.date) - day(recent.date)
            facts.append((f"Outside check relative to {payment.id}", _days(interval) + " "
                          + ("before payment" if interval > 0 else "after payment" if interval < 0 else "· same day")))
        if gap > 0:
            between = [x for x in prior if x.date >= payment.date and x.outside]
            if between:
                notes.append(f"{money(sum(x.cents for x in between))} reported outside Oregon on or after "
                             f"payment {payment.id} preceded the receipt. It was not earlier than that payment.")
    if pair.rivals:
        filings.extend(("Competing receipt · do not reuse payment", r) for r in pair.rivals)
    if pair.status == "ambiguous":
        notes.append("At least one report has competing matches. No payment was assigned.")
    if pair.status == "missing":
        notes.append("No visible counterpart in this window does not establish an unreported transaction.")
    if recent:
        filings.append(("Latest substantial outside receipt", recent))
        focus.add(recent.id)
        # Put competing local funding alongside the featured check. A large
        # local receipt should not be buried in pages of earlier receipts.
        same_day = (x for x in prior if x.region == "oregon" and x.date == recent.date)
        alternative = max(same_day, key=lambda x: (x.cents, x.id), default=None)
        if alternative:
            focus.add(alternative.id)
            filings.append(("Largest Oregon receipt on the same day as the outside check", alternative))
    if donor:
        focus.add(donor[-1].id)
        filings.extend(("Largest outside contributor", r) for r in donor if r != recent)
    if lead.reverse:
        notes.append("The reverse direction is a separate gross report. Do not net it or presume a refund.")
    for row in lead.reverse:
        focus.add(row.id)
        gap = day(row.date) - day(t.date)
        kind = "payment" if row.outgoing else "receipt"
        label = f"Reverse {kind} · {_days(gap)} later"
        facts.append((label, f"{money(row.cents)} · {row.date} · {row.id}"))
        filings.append((label, row))
    filings.extend(("Earlier or same-day reverse context", row) for row in lead.earlier)
    if lead.reverse:
        before = a.edges[(t.party_id, t.filer_id)]
        filings.extend(("Earlier receipt on this directed pair", r) for r in before
                       if not r.outgoing and a.rules.start <= r.date < t.date)
    later = _between(a.spending.get(t.filer_id, ()), _iso(day(t.date)+1), _iso(day(t.date)+a.rules.follow))
    after = [r for r in later if r.party_id != t.party_id]
    if after:
        focus.add(after[0].id)
        facts.append(("Other later cash payments", f"{len(after)} · first five shown for context"))
        filings.extend(("Reported spending · use of funds unverified", r) for r in after[:5])
    featured = {r.id for _, r in filings}
    filings.extend((f"Sender funding · {r.region}", r) for r in reversed(prior) if r.id not in featured)
    summary = (f"Transfer lead from #{t.party_id}. Earlier outside {money(lead.outside)} / {money(lead.prior)}. "
               f"{MATCH[pair.status]}" + (" · " + pair.candidates[0].id if len(pair.candidates) == 1 else "")
               + (f". Earlier check {recent.id} on {recent.date}" if recent else ""))
    return Entry(f"Transfer lead · {money(t.cents)} on {t.date}", reason, tuple(facts), tuple(notes),
                 tuple(filings), t, summary, kind="transfer", focus=frozenset(focus),
                 alternatives=(money(lead.local), money(lead.prior - lead.outside - lead.local)))


def _pattern(a, match, fid):
    anchor = next(t for t in match.donors if t.filer_id == fid)
    label = f"Equal receipts of {money(anchor.cents)} on {anchor.date}"
    vendor = match.payments[0]
    facts = (("Committees", ", ".join("#" + k for k in sorted(match.ids))),
             ("Contributor spellings and cities", " · ".join(sorted({
                 ", ".join(filter(None, (t.party, t.city))) for t in match.donors}))),
             ("Vendor spellings", " · ".join(sorted({t.party for t in match.payments}))),
             ("Prior payments", f"{len(match.prior)} visible from {a.data.history_start} before {a.rules.start}"
              if a.data.history_start < a.rules.start else "Earlier coverage unavailable"))
    notes = ["Shared or recurring services can explain equal payments. Check each purpose and the earlier examples."]
    if match.vendor[0] == "provisional" or identity(anchor)[0] == "provisional":
        notes.append("Similar names within a state or country give a possible match only. Verify identity separately.")
    if day(anchor.date) + a.rules.follow > day(a.data.last):
        notes.append(f"Follow-up is shortened at {a.data.last}.")
    filings = [("Equal outside receipt", t) for t in match.donors]
    filings.extend((f"Vendor payment · {_days(day(t.date)-day(anchor.date))} later", t) for t in match.payments)
    filings.extend(("Earlier vendor payment", t) for t in match.prior)
    summary = (f"Possible match across {len(match.ids)} committees. Compare receipt "
               f"{next(t.id for t in match.donors if t.filer_id != fid)} and payments "
               f"{next(t.id for t in match.payments if t.filer_id == fid)}, "
               f"{next(t.id for t in match.payments if t.filer_id != fid)}")
    return Entry(label, f"Each committee later reported paying {money(vendor.cents)} to {vendor.party}.",
                 facts, tuple(notes), tuple(filings), anchor, summary, kind="pattern",
                 focus=frozenset(t.id for t in (*match.donors, *match.payments)))


def entries(a, row, view):
    fid = row["id"]
    def groups():
        if view in ("transfers", "share", "dollars"):
            remaining = MAX_WORK
            for lead in sorted(row["leads"], key=lambda x: (x.days is None, x.days, x.tx.id)):
                # Limit comparisons across repeated leads independently of
                # the number of rows eventually displayed or exported.
                remaining -= (lead.cutoff * (1 + len(lead.pair.candidates)) + len(a.spending.get(fid, ())))
                if lead.reverse:
                    remaining -= len(a.edges[(lead.tx.party_id, fid)])
                if remaining < 0 or lead.cutoff > MAX_DETAIL:
                    raise Unavailable("Narrow the period to compare all earlier filings for this PAC.")
                yield _transfer(a, lead)
        for match in row["matches"]:
            yield _pattern(a, match, fid)
        if view in ("share", "dollars"):
            receipts = row["receipts"]
            if receipts:
                yield Entry("Direct cash reported outside Oregon", row["reason"], (), (),
                            tuple(("Direct outside receipt", tx) for tx in receipts), None, "")
            elif not row["leads"]:
                yield Entry("Receipt context", row["reason"], (), (),
                            tuple(("Recipient cash", tx) for tx in a.pacs[fid]), None, "")
    count = 0
    for entry in groups():
        count += len(entry.filings)
        if count > MAX_DETAIL:
            raise Unavailable("Narrow the period to see the complete trail of filings.")
        yield entry


def pages(entries):
    # Show every lead before continuation pages of supporting receipts.
    for entry in entries:
        yield entry, 0
    for entry in entries:
        for i in range(20, len(entry.filings), 20):
            yield entry, i


def export(rows, entries, release, values, sender=""):
    """Full scope or explicit refusal. Reuse the host's spreadsheet neutralization."""
    extra = ("release", "filter_sender", *("filter_committee_id" if k == "committee_id" else k for k in values))
    suffix = (release, sender, *values.values())
    if entries is None:
        columns = (*RANK, *extra)
        stream = (tuple(str(r[k]) if k != "gross" else money(r[k]) for k in RANK) + suffix for r in rows)
    else:
        columns = ("lead", "reason", "evidence", "limitations", *FILING, *extra)
        stream = ((entry.title, entry.reason, " | ".join(f"{k} = {v}" for k, v in entry.facts),
                   " | ".join(entry.notes), *_record(tx, label), *suffix)
                  for entry in entries for label, tx in entry.filings)
    content = []
    remaining = 16 * 1024**2
    for row in islice(stream, 10001):
        remaining -= sum(len(v.encode("utf-8")) + v.count('"') + 3 for v in row)
        if (len(content) == 10000 or remaining < 0 or any(len(v) > 4096 or "\x00" in v for v in row)):
            raise Unavailable("Narrow the dates to export a complete result.")
        content.append(row)
    return Batch(columns, tuple(content), (None,) * len(content))
