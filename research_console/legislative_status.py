"""Bounded LegiView run counts for a single approved public projection.

The publisher and reader share this format. Neither opens the LegiView database.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import time


FIELDS = frozenset((
    "queued", "running", "completed", "completed_with_errors", "failed", "paused", "canceled", "interrupted",
    "errors_retryable", "errors_nonretryable", "anomalies_material", "anomalies_other",
))
NAME = "legislative.json"
LIMIT = 1024


def _require(ok):
    if not ok:
        raise ValueError("Invalid collection receipt")


def _unique(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs))
    return result


def _counts(value):
    _require(type(value) is dict and value.keys() == FIELDS
             and all(type(n) is int and 0 <= n < 2**31 for n in value.values()))
    return value


def _stamp(digest):
    _require(type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest))


def projection(raw, digest, captured):
    """Parse only the closed projector's strict private diagnostic stream."""
    _stamp(digest)
    _require(type(raw) is bytes and len(raw) <= LIMIT and raw.endswith(b"\n"))
    proof, body, end = raw.split(b"\n")
    _require(not end and proof == digest.encode("ascii"))
    counts = json.loads(body.decode("ascii"), object_pairs_hook=_unique)
    return dict(sha256=digest, captured=captured, counts=None if counts is None else _counts(counts))


def _validate(value, digest, now):
    _stamp(digest)
    _require(type(value) is dict and value.keys() == {"sha256", "captured", "checked", "counts"}
             and value["sha256"] == digest
             and type(value["captured"]) is int and type(value["checked"]) is int
             and 1_388_534_400 <= value["captured"] <= value["checked"] <= now)
    if value["counts"] is not None:
        _counts(value["counts"])


def encode(sample, digest, now):
    _require(type(sample) is dict and sample.keys() == {"sha256", "captured", "counts"})
    value = dict(sample, checked=now)
    _validate(value, digest, now)
    body = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    _require(len(body) <= LIMIT)
    return body


def _utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def decode(raw, digest, now):
    _require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    value = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
    _validate(value, digest, now)
    if value["counts"] is None:
        return None
    return dict(captured=_utc(value["captured"]), checked=_utc(value["checked"]),
                stale=now - value["checked"] > 300, counts=value["counts"])


def _directory(root):
    info = root.lstat()
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o750
             and root.resolve(strict=True) == root)
    return info.st_gid


def _read(root, *, name=NAME, limit=LIMIT):
    _require((name, limit) in ((NAME, LIMIT), ("education.json", 4096), ("campaign.json", 4096),
                               ("campaign-preparation.json", 4096), ("filing.json", 4096)))
    group = _directory(root)
    path = root / name
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and (info.st_uid, info.st_gid, info.st_nlink) == (0, group, 1)
                 and stat.S_IMODE(info.st_mode) == 0o440 and 0 < info.st_size <= limit)
        data = os.read(fd, limit + 1)
        end = os.fstat(fd)
        _require(len(data) == info.st_size and os.path.samestat(path.lstat(), info)
                 and (info.st_ctime_ns, info.st_mtime_ns, info.st_size) ==
                     (end.st_ctime_ns, end.st_mtime_ns, end.st_size)
                 and _directory(root) == group)
        return data
    finally:
        os.close(fd)


def reader(root, digest, release):
    _stamp(digest)
    _require(isinstance(root, Path) and root.is_absolute() and ".." not in root.parts
             and root.name == "operations" and type(release) is str
             and re.fullmatch("LegiView-[0-9]{8}-" + digest[:16], release))

    def read():
        try:
            return decode(_read(root), digest, int(time.time()))
        except (ValueError, OSError, OverflowError, RecursionError):
            raise RuntimeError("Collection status unavailable") from None
    return read
