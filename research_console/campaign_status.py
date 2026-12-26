"""Validate and display an aggregate check tied to one CFOR publication."""

from datetime import date, datetime, timezone
import json
from pathlib import Path
import re
import time


NAME = "campaign.json"
LIMIT = 4096
COUNTS = ("files", "manifest_rows", "rejected", "corrections", "corrected", "unresolved",
          "statement_source_rows", "penalty_source_rows", "ledger_version", "ledger_source_rows",
          "canonical_edges", "indexes", "required_indexes")
DEEP = ("raw", "history", "visible", "analysis", "amendments", "deleted", "noncomplete", "statements",
        "statement_people", "penalties", "edge_observations", "filing_people")
DATES = ("first_transaction", "last_transaction", "first_statement", "last_statement", "first_penalty",
         "last_penalty", "ledger_built", "statement_imported", "penalty_imported")
ISSUES = {"schema", "indexes", "manifest", "transaction_dates", "corrections", "statements", "penalties",
          "ledger", "history"}


def _require(ok):
    if not ok:
        raise ValueError("Unverified campaign summary")


def _unique(pairs):
    result = dict(pairs)
    _require(len(pairs) == len(result))
    return result


def _load(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    try:
        return json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise ValueError("Invalid campaign summary") from None


def _review(value):
    """Only the quick diagnostic may cross from the detached worker to the host."""
    _require(type(value) is dict and value.keys() == {"status", "deep", "counts", "dates", "issues"}
             and value["deep"] is False)
    counts, dates, issues = value["counts"], value["dates"], value["issues"]
    _require(type(issues) is list and all(type(key) is str and key in ISSUES for key in issues)
             and issues == sorted(set(issues)) and value["status"] == ("review" if issues else "checked"))
    _require(type(counts) is dict and counts.keys() == set(COUNTS + DEEP)
             and all(counts[key] is None for key in DEEP)
             and all(n is None or type(n) is int and 0 <= n < 10**13 for n in counts.values()))
    _require(counts["required_indexes"] == 21 and counts["indexes"] is not None
             and counts["indexes"] <= 21 and (counts["indexes"] < 21) == ("indexes" in issues))
    _require(type(dates) is dict and dates.keys() == set(DATES))
    for day in dates.values():
        _require(day is None or type(day) is str and len(day) == 10 and date.fromisoformat(day).isoformat() == day)
    if not issues:
        _require(all(counts[k] is not None for k in COUNTS) and all(dates.values())
                 and counts["files"] and counts["manifest_rows"] and not counts["rejected"]
                 and counts["corrections"] == counts["corrected"] + counts["unresolved"]
                 and counts["ledger_version"] == 3
                 and counts["canonical_edges"] <= counts["ledger_source_rows"] <= counts["manifest_rows"])
        for key in ("transaction", "statement", "penalty"):
            _require(dates["first_" + key] <= dates["last_" + key])


def _binding(pin, release):
    _require(type(pin) is str and re.fullmatch("[a-f0-9]{64}", pin)
             and type(release) is str and re.fullmatch("CFOR-[a-f0-9]{16}", release))


def _history(previous, release):
    _require(type(previous) is list and len(previous) <= 5
             and all(type(k) is str and re.fullmatch("CFOR-[a-f0-9]{16}", k) for k in previous)
             and len(previous) == len(set(previous)) and release not in previous)
    return previous


def encode(summary, pin, release, now, *, previous=()):
    _binding(pin, release)
    value = _load(summary)
    _review(value)
    _require(type(now) is int and 0 < now <= 253402300799)
    data = dict(value=value, pin=pin, release=release, checked=now, previous=_history(list(previous), release))
    body = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
    _require(len(body) <= LIMIT)
    return body


def decode(raw, pin, release, now):
    _binding(pin, release)
    data = _load(raw)
    _require(type(data) is dict and data.keys() == {"value", "pin", "release", "checked", "previous"}
             and data["pin"] == pin and data["release"] == release and type(data["checked"]) is int
             and type(now) is int and 0 < data["checked"] <= now <= 253402300799)
    _review(data["value"])
    checked = datetime.fromtimestamp(data["checked"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return dict(data["value"], checked=checked, release=release, previous=_history(data["previous"], release))


def reader(root, pin, release):
    from .legislative_status import _read
    from . import campaign_preparation as preparation
    _binding(pin, release)
    _require(isinstance(root, Path) and root.is_absolute() and ".." not in root.parts
             and root.name == "operations" and not root.anchor.startswith(("//", "\\\\")))

    def read():
        try:
            card = decode(_read(root, name=NAME, limit=LIMIT), pin, release, int(time.time()))
        except (ValueError, OSError, OverflowError, RecursionError, RuntimeError):
            raise RuntimeError("Campaign status unavailable") from None
        try:
            raw = _read(root, name=preparation.NAME, limit=preparation.LIMIT)
            comparison = preparation.decode(raw, pin, release, int(time.time()))
        except FileNotFoundError:
            comparison = None
        except (ValueError, OSError, OverflowError, RecursionError, RuntimeError):
            # Keep trusted coverage visible. A malformed or stale observation
            # is distinct from a missing one, and cannot clear a warning.
            comparison = "unavailable"
        return dict(card, comparison=comparison)
    return read
