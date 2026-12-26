"""An authorized owner's recent interactive archive jobs. No queue initialization or recovery.

The private gate holds the maintenance lock and checks the current grant,
registration and marker on both sides of this call. Never accept a client path.
"""

from contextlib import closing
from datetime import datetime
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
from time import monotonic
from uuid import UUID


STATUSES = ("queued", "running", "completed", "failed")
LIMIT = 10
_SECONDS = 1.5
_MAX_COPY = 8 * 1024**2
_MAX_FILE = 64 * 1024**2
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00")
_OUTPUT = ("status", "created_at", "started_at", "completed_at", "heartbeat_at", "attempt_count",
           "progress_current", "progress_total", "available_at", "blocked_until")
_FIELDS = {*_OUTPUT, "not_before"}
_ALLOW = {
    "jobs": {"id", "ROWID", "module_key", "handler_key", "status", "created_at", "started_at", "completed_at",
             "progress_current", "progress_total", "attempt_count", "heartbeat_at", "available_at", "throttle_key"},
    "job_bindings": {"job_id", "owner", "role", "login", "automation"},
    "job_throttles": {"throttle_key", "blocked_until"},
}
_KEYS = {"jobs": "id", "job_bindings": "job_id", "job_throttles": "throttle_key"}
_NUMBERS = {"progress_current", "progress_total", "attempt_count", "automation"}
_JOIN = " FROM jobs j JOIN job_bindings b ON b.job_id COLLATE BINARY = j.id "
_SCOPE = """
    WHERE b.owner COLLATE BINARY = ? AND b.role COLLATE BINARY IN ('User','Admin')
      AND typeof(b.automation)='integer' AND b.automation=0
      AND typeof(b.login)='text' AND length(b.login)=43 AND length(CAST(b.login AS BLOB))=43
      AND b.login NOT GLOB '*[^a-zA-Z0-9_-]*'
      AND j.module_key COLLATE BINARY='social_media_archive'
      AND j.handler_key COLLATE BINARY='social_media_archive.batch'
"""
_COUNTS = "SELECT count(1)," + ",".join(
    "count(CASE WHEN j.status COLLATE BINARY=? THEN 1 END)" for _ in STATUSES) + _JOIN + _SCOPE
_LATEST = """
    SELECT j.status,j.created_at,j.started_at,j.completed_at,
           CASE WHEN j.status='running' THEN j.heartbeat_at ELSE '' END,j.attempt_count,
           CASE WHEN j.status='running' THEN j.progress_current END,
           CASE WHEN j.status='running' THEN j.progress_total END,
           CASE WHEN j.status='queued' THEN j.available_at ELSE '' END,
           CASE WHEN t.blocked_until IS NULL THEN '' ELSE t.blocked_until END
""" + _JOIN + """
    LEFT JOIN job_throttles t ON j.status='queued' AND j.throttle_key<>''
      AND t.throttle_key COLLATE BINARY=j.throttle_key
""" + _SCOPE + " ORDER BY j.created_at COLLATE BINARY DESC,j.rowid DESC LIMIT ?"


def _require(ok):
    if not ok:
        raise ValueError("Queue status unavailable")


def _number(value):
    return type(value) is int and 0 <= value < 2**31


def _validate(value):
    _require(type(value) is dict and value.keys() == {"counts", "latest"})
    counts, latest = value["counts"], value["latest"]
    _require(type(counts) is dict and counts.keys() == set(STATUSES) and all(map(_number, counts.values()))
             and type(latest) is list and len(latest) == min(LIMIT, sum(counts.values())))
    remaining, previous = dict(counts), None
    for row in latest:
        _require(type(row) is dict and row.keys() == _FIELDS)
        status = row["status"]
        _require(type(status) is str and status in STATUSES and remaining[status] > 0
                 and _number(row["attempt_count"]))
        remaining[status] -= 1
        for name in ("created_at", "started_at", "completed_at", "heartbeat_at",
                     "available_at", "blocked_until", "not_before"):
            stamp = row[name]
            _require(type(stamp) is str and (not stamp or (
                _TIME.fullmatch(stamp) and datetime.fromisoformat(stamp).isoformat(timespec="seconds") == stamp)))
        created, started, completed = row["created_at"], row["started_at"], row["completed_at"]
        _require(created and (previous is None or created <= previous) and (not started or started >= created))
        previous = created
        _require(row["not_before"] == max(row["available_at"], row["blocked_until"]))
        if status == "queued":
            _require(not started and not completed)
        else:
            _require(not row["not_before"])
        current, total, heartbeat = row["progress_current"], row["progress_total"], row["heartbeat_at"]
        if status == "running":
            _require(started and not completed and row["attempt_count"] > 0 and heartbeat >= started
                     and _number(current) and _number(total) and 0 < total and current <= total)
        else:
            _require(current is None and total is None and not heartbeat)
            if status != "queued":
                _require(completed >= (started or created))
    return value


def validate(value) -> dict:
    """Accept the exact metadata contract on both sides of the private channel."""
    try:
        return _validate(value)
    except (ValueError, TypeError, OverflowError):
        raise ValueError("Queue status unavailable") from None


def _identity(info, folder=False):
    _require(not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    _require(stat.S_ISDIR(info.st_mode) if folder else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    if os.name == "posix":
        _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == (0o700 if folder else 0o600))
    changed = info.st_ctime_ns if os.name == "posix" else getattr(info, "st_birthtime_ns", None)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, changed


def _optional(path):
    try:
        return _identity(path.lstat())
    except FileNotFoundError:
        return None


def _read(path, expected, length, offset=0):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb", buffering=0) as stream:
        _require(_identity(os.fstat(stream.fileno())) == expected)
        if offset:
            stream.seek(offset)
        data = bytearray(length)
        _require(stream.readinto(data) == length and _identity(os.fstat(stream.fileno())) == expected)
    _require(_identity(path.lstat()) == expected)
    return data


def _mounted(paths):
    return sys.platform == "linux" and all(os.statvfs(p).f_flag & os.ST_RDONLY for p in paths)


def _wal_state(wal, log, shm, index, pagesize):
    # The two native-endian WAL index headers must agree and identify a
    # committed frame of this WAL. Do not fall back to a stale main file.
    header = _read(wal, log, 32)
    shared = _read(shm, index, 96)
    _require(header[:4] in (b"7\x7f\x06\x82", b"7\x7f\x06\x83")
             and int.from_bytes(header[4:8], "big") == 3007000
             and int.from_bytes(header[8:12], "big") == pagesize
             and shared[:48] == shared[48:] and int.from_bytes(shared[:4], sys.byteorder) == 3007000
             and shared[12] == 1 and shared[13] == (header[3] & 1)
             and int.from_bytes(shared[14:16], sys.byteorder) == (1 if pagesize == 65536 else pagesize)
             and shared[32:40] == header[16:24])
    committed = int.from_bytes(shared[16:20], sys.byteorder)
    pages = int.from_bytes(shared[20:24], sys.byteorder)
    _require(0 < committed <= (log[2] - 32) // (24 + pagesize) and 0 < pages * pagesize <= _MAX_FILE)
    frame = _read(wal, log, 24, 32 + (committed - 1) * (24 + pagesize))
    _require(frame[8:16] == header[16:24] and int.from_bytes(frame[4:8], "big") == pages
             and all(int.from_bytes(frame[i:i+4], "big") == int.from_bytes(shared[i+8:i+12], sys.byteorder)
                     for i in (16, 20)))
    return header, shared, frame


def _pin(directory, owner):
    _require(directory.resolve(strict=True) == directory)
    folder = _identity(directory.lstat(), True)
    marker, main = directory / ".owner", directory / "job_queue.sqlite"
    identity = _identity(marker.lstat())
    _require(identity[2] == 101)
    content = _read(marker, identity, 101)
    _require(re.fullmatch(owner.encode("ascii") + rb":[a-f0-9]{64}", content))
    wal, shm, journal = (main.with_name(main.name + suffix) for suffix in ("-wal", "-shm", "-journal"))
    _require(_optional(journal) is None)
    database = _identity(main.lstat())
    log, index = _optional(wal), _optional(shm)
    _require(512 <= database[2] <= _MAX_FILE and (log is None) == (index is None))
    header = _read(main, database, 100)
    pagesize = int.from_bytes(header[16:18], "big")
    pagesize = 65536 if pagesize == 1 else pagesize
    _require(header[:16] == b"SQLite format 3\0" and 512 <= pagesize <= 65536
             and not pagesize & (pagesize - 1) and not database[2] % pagesize)
    state = None
    if log is None:
        _require(database[2] <= _MAX_COPY and header[18:20] in (b"\1\1", b"\2\2")
                 and header[24:28] == header[92:96] and int.from_bytes(header[28:32], "big") * pagesize == database[2])
    else:
        _require(header[18:20] == b"\2\2" and 32 <= log[2] <= _MAX_FILE and not (log[2] - 32) % (24 + pagesize)
                 and 32768 <= index[2] <= _MAX_FILE and not index[2] % 32768
                 and _mounted((directory, marker, main, wal, shm)))
        state = _wal_state(wal, log, shm, index, pagesize)
    return database, log, index, folder, identity, content, state, header


def _permit(action, name, column, schema, origin):
    if not origin:
        if action == sqlite3.SQLITE_SELECT or (action == sqlite3.SQLITE_FUNCTION and column in (
                "count", "length", "typeof", "glob")):
            return sqlite3.SQLITE_OK
        if schema == "main":
            if action == sqlite3.SQLITE_READ and column in _ALLOW.get(name, ()):
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_PRAGMA and name in ("table_list", "table_xinfo") and column in _ALLOW:
                return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _query(db, owner, deadline):
    budget = 2000

    def halt():
        nonlocal budget
        budget -= 1
        return int(budget <= 0 or monotonic() >= deadline)

    db.set_progress_handler(halt, 1000)
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2_000_000)
    db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("PRAGMA cache_size=-2048")
    db.execute("BEGIN")
    db.set_authorizer(_permit)
    for table, fields in _ALLOW.items():
        relation, = db.execute(f"PRAGMA main.table_list({table})")
        _require(relation[2] == "table" and relation[4] == 0)
        columns = db.execute(f"PRAGMA main.table_xinfo({table})").fetchall()
        _require(all(not hidden and key.lower() not in ("rowid", "_rowid_", "oid")
                     for _, key, _, _, _, _, hidden in columns))
        shape = {key: (kind, required, pk) for _, key, kind, required, _, pk, _ in columns}
        _require(sum(row[5] for row in columns) == 1)
        for key in fields - {"ROWID"}:
            primary = key == _KEYS[table]
            _require(shape[key] == ("INTEGER" if key in _NUMBERS else "TEXT", int(not primary), int(primary)))
    (total, *counts), = db.execute(_COUNTS, (*STATUSES, owner))
    _require(sum(counts) == total)
    latest = []
    for row in db.execute(_LATEST, (owner, LIMIT)):
        item = dict(zip(_OUTPUT, row, strict=True))
        item["not_before"] = max(item["available_at"], item["blocked_until"])
        latest.append(item)
    _require(db.in_transaction and monotonic() < deadline)
    return validate(dict(counts=dict(zip(STATUSES, counts, strict=True)), latest=latest))


def lookup(directory: Path, owner: str) -> dict:
    """A missing or changing queue is unavailable. Only an observed empty queue returns zeroes."""
    try:
        deadline = monotonic() + _SECONDS
        _require(type(owner) is str and str(UUID(owner)) == owner and UUID(owner).int
                 and isinstance(directory, Path) and directory.is_absolute() and ".." not in directory.parts
                 and not directory.anchor.startswith(("//", "\\\\")) and directory.name == owner
                 and directory.parent.name == "users")
        before = _pin(directory, owner)
        main = directory / "job_queue.sqlite"
        if before[1] is None:
            # A read-only SQLite open of a closed WAL-mode file can still
            # create sidecars. Deserialize only a stable checkpoint. SQLite's
            # memory VFS needs rollback-format flags on this private copy.
            data = _read(main, before[0], before[0][2])
            _require(data[:100] == before[-1] and _pin(directory, owner) == before)
            data[18:20] = b"\1\1"
            with closing(sqlite3.connect(":memory:", timeout=0)) as db:
                db.deserialize(data)
                del data
                result = _query(db, owner, deadline)
        else:
            # Preserve SQLite snapshot semantics for an active WAL. The
            # kernel-enforced mount prevents even shared-memory writes.
            with closing(sqlite3.connect(main.as_uri() + "?mode=ro&cache=private", uri=True, timeout=0)) as db:
                _require(_pin(directory, owner) == before)
                result = _query(db, owner, deadline)
                _require(_pin(directory, owner) == before)
        _require(_pin(directory, owner) == before and monotonic() < deadline)
        return result
    except (OSError, sqlite3.Error, ValueError, RuntimeError, LookupError, TypeError, OverflowError, AttributeError):
        raise ValueError("Queue status unavailable") from None
