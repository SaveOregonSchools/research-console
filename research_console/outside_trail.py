"""Review a rechecked group of public filings. Only the private case writer can save."""

from dataclasses import dataclass, replace

from . import outside_review as review
from .finance_wire import require
from .module_api import observation
from .outside_money import MATCH, money


ACTIONS = ("trail_review", "trail_choose", "trail_confirm", "trail_edit")
KEYS = tuple(f"pick_{n}" for n in range(20))


@dataclass(frozen=True, repr=False)
class Selection:
    index: int
    anchor: str
    offset: int
    ordered: tuple
    selected: tuple = ()


def choice_fields(form):
    fields = set(form) - {"action", "ticket"}
    require(fields <= set(KEYS) and all(form[k] == "1" for k in fields))
    return tuple(k for k in KEYS if k in fields)


def marker(group, index, offset):
    return Selection(index, group.anchor.id, offset, tuple(
        (label, tx.id) for label, tx in group.filings[offset:offset+20]))


def compact(records, release, v):
    """One bounded observation, or none. Never clip a set or add the two sides."""
    if len(records) < 2:
        return None
    ids = ", ".join(t.id for t in records)
    detail = " | ".join(
        f"{t.id} {t.date} #{t.filer_id} {'paid' if t.outgoing else 'received'} {money(t.cents)} "
        f"{'to' if t.outgoing else 'from'} #{t.party_id or '?'}, filed {t.filed or '?'}, "
        f"original {t.original_id or '?'}, statement {t.statement_id or '?'}, line {t.line or '?'}"
        for t in records)
    fields = dict(
        title=f"Outside money · {len(records)} selected filings",
        locator=f"transactions_search · Outside money · Transaction IDs {ids}",
        version=f"Report observation · Release {release} · {v['start_date']} to {v['end_date']}",
        detail=(f"{detail}. {v['view']} / {v['filter']}. Prior ≥ ${v['min_cash']} and {v['min_share']}%. "
                f"Check ≥ ${v['check_amount']} in {v['recent_days']} days. "
                f"Match ±{v['window']} days, follow {v['follow']} days. "
                "Filings can describe the same transfer. No allocation of funds."))
    try:
        return observation("cfor", fields)
    except ValueError:
        return None


def prepare(outside, groups, part, action, selection, choices, authorize):
    require(type(selection) is Selection and action in ACTIONS and callable(authorize))
    i = selection.index
    require((part - 1) * 5 <= i < part * 5)
    group, offset = next((pair for j, pair in enumerate(review.pages(groups)) if i == j), (None, None))
    require(group and group.anchor and marker(group, i, offset) == replace(selection, selected=()))
    v, release, issue = outside["values"], outside["release"], outside["issue"]
    options, defaults, seen = {}, [], set()
    for k, (label, tx) in zip(KEYS, group.filings[offset:offset+20]):
        entry = review.citation(tx, label, release, v)
        if not entry or tx.id in seen:
            continue
        seen.add(tx.id)
        if tx.id == group.anchor.id or label == MATCH["same"] + " · sender payment":
            defaults.append(k)
        fields = dict(zip(review.FILING, review._record(tx, label), strict=True))
        fields.update(key=k, label=label, id=tx.id, filer=tx.filer, party_id=tx.party_id,
                      outgoing=tx.outgoing, source=review._source(tx))
        options[k] = (tx, entry, fields)
    require(options)
    selected = selection.selected
    if action == "trail_review":
        selected = tuple(defaults)
    elif action == "trail_choose":
        selected = choices
    require(selected == tuple(k for k in options if k in selected))
    selection = replace(selection, selected=selected)
    stage, ticket, edit, summary, notice, error = "choose", None, None, None, "", ""
    if action == "trail_confirm":
        require(selected)
        stage = "ready"
        if len(selected) > 1:
            entry = compact([options[k][0] for k in selected], release, v)
            if entry:
                summary = authorize(entry)
            else:
                notice = "The full selection exceeds the summary limit. Save individual filings or select fewer."
    elif action == "trail_choose" and selected:
        stage = "confirm"
        ticket = issue("trail_confirm", selection)
    else:
        if action == "trail_choose":
            error = "Choose at least one filing to continue."
        ticket = issue("trail_choose", selection)
    if stage != "choose":
        edit = issue("trail_edit", selection)
    rows = []
    for k, (_, entry, row) in options.items():
        if stage != "choose" and k not in selected:
            continue
        if stage == "ready":
            row.update(authorize(entry))
        rows.append(dict(row, selected=k in selected))
    outside["trail_review"] = dict(stage=stage, title=group.title, reason=group.reason,
        release=release, rows=rows, ticket=ticket, edit_ticket=edit, error=error, notice=notice,
        summary=summary, total=len(group.filings), offset=offset)
