"""Read-only CFOR preparation receipt validation and allowlisted Admin projection."""

from datetime import date, datetime, timezone
import json
import re


NAME = "campaign-preparation.json"
LIMIT = 4096
COUNTS = ("files", "manifest_rows", "visible", "amendments", "unresolved", "statements",
          "statement_people", "penalties", "canonical_edges")
DATES = ("first_transaction", "last_transaction", "last_statement", "last_penalty", "ledger_built")
_ISSUES = {"schema", "indexes", "manifest", "transaction_dates", "corrections",
           "statements", "penalties", "ledger", "history"}
_OPTIONAL = {"statements": "statement", "penalties": "penalty"}
_SIDES = ("before", "after")
_MAX_TIME = 253402300799
_ERROR = "Campaign preparation unavailable"


def _require(ok):
    if not ok:
        raise ValueError(_ERROR)


def _unique(items):
    obj = dict(items)
    _require(len(obj) == len(items))
    return obj


def _load(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    return json.loads(raw.decode("ascii"), object_pairs_hook=_unique)


def _digest(tag):
    return type(tag) is str and re.fullmatch("[a-f0-9]{64}", tag)


def _binding(pin, release):
    _require(_digest(pin) and type(release) is str and re.fullmatch("CFOR-[a-f0-9]{16}", release))


def _paired(fields, side):
    return {key: pair[side] for key, pair in fields.items()}


def _summary(counts, dates):
    _require(all(type(n) is int and 0 <= n < 10**13 for n in counts.values()))
    _require(counts["files"] and 0 < counts["visible"] <= counts["manifest_rows"]
             and counts["amendments"] <= counts["manifest_rows"]
             and counts["canonical_edges"] <= counts["visible"]
             and counts["statements"] <= counts["statement_people"])
    for name, day in dates.items():
        if ((name == "last_penalty" and not counts["penalties"])
                or (name == "last_statement" and not counts["statements"])):
            _require(day is None)
        else:
            _require(type(day) is str and len(day) == 10 and date.fromisoformat(day).isoformat() == day)
    _require(dates["first_transaction"] <= dates["last_transaction"])


def _verdict(counts, dates):
    """A contraction warrants human review even if explained by corrections.

    File counts, amended versions and canonical edges can change through
    regrouping or reconciliation. Display those without assuming loss.
    """
    for fields, keys in ((counts, COUNTS), (dates, DATES)):
        _require(type(fields) is dict and fields.keys() == set(keys)
                 and all(type(pair) is dict and pair.keys() == set(_SIDES) for pair in fields.values()))
    for side in _SIDES:
        _summary(_paired(counts, side), _paired(dates, side))
    before, after = (_paired(counts, side) for side in _SIDES)
    old, new = (_paired(dates, side) for side in _SIDES)
    losses = {issue for name, issue in (
        ("manifest_rows", "manifest"), ("visible", "history"), ("statements", "statements"),
        ("statement_people", "statements"), ("penalties", "penalties")
    ) if after[name] < before[name]}
    if after["unresolved"] > before["unresolved"]:
        losses.add("corrections")
    if new["first_transaction"] > old["first_transaction"] or new["last_transaction"] < old["last_transaction"]:
        losses.add("transaction_dates")
    if new["ledger_built"] < old["ledger_built"]:
        losses.add("ledger")
    for issue, name in _OPTIONAL.items():
        key = "last_" + name
        if old[key] and (not new[key] or new[key] < old[key]):
            losses.add(issue)
    # An explicitly empty supplemental table on both sides has no date.
    gaps = {key for key in _OPTIONAL if not before[key] and not after[key]}
    return ("regression" if losses else None), sorted(losses | gaps)


def _validate_attempt(item, now):
    _require(type(item) is dict and item.keys() == {
        "status", "started", "finished", "candidate", "reason", "issues", "counts", "dates"})
    _require(_digest(item["candidate"]) and type(item["started"]) is int and type(item["finished"]) is int
             and 0 < item["started"] <= item["finished"] <= now)
    reason, issues = item["reason"], item["issues"]
    _require(type(issues) is list and len(issues) <= len(_ISSUES)
             and all(type(issue) is str and issue in _ISSUES for issue in issues)
             and issues == sorted(set(issues)) and item["status"] == ("checked" if reason is None else "withheld"))
    if reason in ("baseline", "candidate", "coverage"):
        _require(item["counts"] == {} and item["dates"] == {}
                 and (reason != "coverage" or issues) and (reason != "candidate" or not issues))
    else:
        _require((reason, issues) == _verdict(item["counts"], item["dates"]))


def _receipt(raw, pin, release, now):
    _binding(pin, release)
    data = _load(raw)
    _require(type(now) is int and 0 < now <= _MAX_TIME and type(data) is dict
             and data.keys() == {"pin", "release", "deep", "latest", "checked"}
             and data["pin"] == pin and data["release"] == release and data["deep"] is True)
    latest, prior = data["latest"], data["checked"]
    _validate_attempt(latest, now)
    if prior is not None:
        _validate_attempt(prior, latest["started"])
        _require(prior["status"] == "checked" and latest["status"] == "withheld")
    return data


def decode(raw, pin, release, now):
    """Allowlisted Admin view. checked is the prior success after a withheld attempt."""
    def utc(epoch):
        return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    def view(item):
        if item is None:
            return None
        return dict(status=item["status"], started=utc(item["started"]), finished=utc(item["finished"]),
                    reason=item["reason"], issues=item["issues"], counts=item["counts"], dates=item["dates"])

    try:
        data = _receipt(raw, pin, release, now)
        return {"latest": view(data["latest"]), "checked": view(data["checked"])}
    except Exception:
        raise ValueError(_ERROR) from None
