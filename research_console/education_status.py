"""One public Education comparison, bound to the currently selected projection.

The operator also loads this module outside the web package. No archive,
workspace, credentials or application imports are needed to check a receipt.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import time


NAME = "education.json"
LIMIT = 4096
_PARENTS = {
    "districts": None,
    "board_sources": "districts",
    "board_meetings": "board_sources",
    "board_agenda_items": "board_meetings",
    "board_documents": "board_meetings",
    "board_meeting_versions": "board_meetings",
    "board_document_versions": "board_documents",
    "district_contract_packages": "districts",
    "district_contract_documents": "district_contract_packages",
}
TABLES = tuple(_PARENTS)
METRICS = ("before", "after", "inserted", "removed", "revised")
REVIEW = ("unreviewed", "needs_review", "verified")


def _require(ok):
    if not ok:
        raise ValueError("Invalid Education receipt")


def _unique(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs))
    return result


def _fields(value, names):
    _require(type(value) is dict and value.keys() == set(names) and all(type(k) is str for k in value))


def _counts(value, names):
    _fields(value, names)
    _require(all(type(n) is int and 0 <= n < 2**31 for n in value.values()))


def validate_delta(delta):
    """Check conservation of IDs and package review counts without receiving IDs."""
    _fields(delta, ("tables", "review_status"))
    tables, review = delta["tables"], delta["review_status"]
    _fields(tables, TABLES)
    _fields(review, ("before", "after"))
    for name, parent in _PARENTS.items():
        row = tables[name]
        _counts(row, METRICS)
        common = row["before"] - row["removed"]
        _require(common == row["after"] - row["inserted"] and row["revised"] <= common)
        if parent:
            # Every projected child has an eligible parent in that projection.
            previous = tables[parent]
            _require(all(not row[side] or previous[side] for side in ("before", "after")))
            if common > row["revised"]:
                _require(previous["before"] > previous["removed"])
    packages = tables["district_contract_packages"]
    for side in ("before", "after"):
        _counts(review[side], REVIEW)
        _require(sum(review[side].values()) == packages[side])
    # Each unchanged package must fit into the same bucket on both sides.
    # A revised package can change another field while retaining its status.
    unchanged = packages["before"] - packages["removed"] - packages["revised"]
    _require(sum(min(review["before"][key], review["after"][key]) for key in REVIEW) >= unchanged)
    return delta


def _digest(value):
    _require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value))


def _validate(value, digest, now):
    _digest(digest)
    _fields(value, ("sha256", "status", "checked", "compared", "delta"))
    _require(type(value["sha256"]) is str and value["sha256"] == digest)
    status, checked, compared = value["status"], value["checked"], value["compared"]
    _require(type(status) is str and status in ("checking", "busy", "changed", "unchanged"))
    _require(type(checked) is int and type(now) is int and 0 <= checked <= now <= 253402300799)
    if status in ("checking", "busy"):
        _require(compared is None and value["delta"] is None)
        return
    _require(type(compared) is int and 0 <= compared <= checked)
    delta = validate_delta(value["delta"])
    if status == "unchanged":
        _require(all(row["inserted"] == row["removed"] == row["revised"] == 0
                     for row in delta["tables"].values()))


def encode(value, digest, now):
    _validate(value, digest, now)
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    _require(len(raw) <= LIMIT)
    return raw


def _utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def decode(raw, digest, now):
    _require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise ValueError("Invalid Education receipt") from None
    _validate(value, digest, now)
    return dict(status=value["status"], checked=_utc(value["checked"]),
                compared=None if value["compared"] is None else _utc(value["compared"]),
                stale=now - value["checked"] > 300, delta=value["delta"])


def reader(root, digest, release):
    """Validate configuration now and reopen only the approved receipt on demand."""
    from .legislative_status import _read

    _digest(digest)
    label = "EdScanner-" + digest[:16]
    _require(isinstance(root, Path) and root.is_absolute() and ".." not in root.parts
             and root.name == "operations" and not root.anchor.startswith(("//", "\\\\"))
             and type(release) is str and release in (label, label + "-districts-only"))

    def read():
        try:
            return decode(_read(root, name=NAME, limit=LIMIT), digest, int(time.time()))
        except (ValueError, OSError, OverflowError, RecursionError, RuntimeError):
            raise RuntimeError("Education status unavailable") from None

    return read
