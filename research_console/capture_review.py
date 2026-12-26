"""Compare an observation with visible rows from one authorized personal report."""

from datetime import datetime
from hashlib import sha256

from . import retained
from .module_osint import _HEADERS, _METHODS


REVIEW_FIELDS = {"captures": ("provider", "api", "kind", "item", "captured", "digest")}


def _keys(provider, api, kind, item, captured, digest):
    # Receipts hold only opaque comparisons, never private report rows.
    def tag(*values):
        return sha256(repr(values).encode()).digest()
    instant = datetime.fromisoformat(captured).isoformat(timespec="microseconds")
    return tag(provider, api, kind, item), tag(instant), tag(digest)


def prepare(fields):
    if (type(fields) is not dict or fields.keys() != set(REVIEW_FIELDS["captures"])
            or any(type(v) is not str for v in fields.values())):
        raise ValueError("Invalid observation")
    provider, api, kind, item, captured, digest = (fields[k] for k in REVIEW_FIELDS["captures"])
    for (name, plugin), (platform, allowed) in retained._SOURCES.items():
        if name != provider or plugin not in _METHODS or allowed.get(api) != kind:
            continue
        # Apply the same identifier formats and UTC date checks as the reader.
        candidate = retained._capture(provider, allowed, (
            platform, api, item, "", "", "", "", captured, "", "", digest))
        if candidate and digest == digest.lower():
            return platform, _keys(**fields)
    raise ValueError("Invalid observation")


def compare(keys, batch):
    if batch.columns != _HEADERS or len(batch.rows) > 25:
        raise ValueError("Unexpected capture columns")
    matches = []
    for number, row in enumerate(batch.rows, 1):
        record = dict(zip(batch.columns, row, strict=True))
        current = _keys(record["Provider"], record["API"], record["Kind"], record["Platform item ID"],
                        record["Captured (UTC)"], record["Recorded SHA-256"])
        if current[0] == keys[0]:
            matches.append((number, current[1] == keys[1], current[2] == keys[2]))
    return tuple(matches)
