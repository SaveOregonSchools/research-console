"""Saved WACZ receipts. Never open an artifact, dispatch jobs or expose a path.

Only the offline publisher and the private owner service can call read_queue.
The report host sees a signed-in owner's projection, never the queue itself.
"""

from contextlib import closing
from dataclasses import astuple, dataclass
from hashlib import sha256
import re
import sqlite3
from time import monotonic

from . import owner_jobs as jobs, retained
from .case_reference import DIGEST, Reference, encode
from .module_snapshot import _authorizer


KEY = re.compile(r"A[0-9a-f]{24}")
WINDOW = 100
SCHEMA = """CREATE TABLE saved_archives (
    position INTEGER PRIMARY KEY, archive_key TEXT UNIQUE, completed TEXT, site TEXT,
    outcome TEXT, size INTEGER, digest TEXT
);"""
_FIELDS = {"saved_archives": {"position", "archive_key", "completed", "site", "outcome", "size", "digest"}}
_SITES = {"facebook": "Facebook", "instagram": "Instagram", "x": "X", "youtube": "YouTube",
          "tiktok": "TikTok", "threads": "Threads", "bluesky": "Bluesky"}
_OUTCOMES = {"completed": "Completed", "completed — time limit reached": "Time limit reached",
             "completed — size limit reached": "Size limit reached"}
_ALLOW = {
    "jobs": {"id", "module_key", "handler_key", "status", "created_at", "started_at", "completed_at",
             "progress_current", "progress_total", "error", "worker_id", "heartbeat_at", "result_json"},
    "job_bindings": {"job_id", "owner", "role", "login", "automation"},
}
# Legacy completed history was migrated without login bindings. It belongs
# to the verified private workspace. An existing binding must always agree.
# Extract only reviewed fields, never return paths or full result JSON.
_QUERY = r"""
SELECT j.id, j.created_at, j.started_at, j.completed_at,
       json_extract(j.result_json,'$.platform'), json_extract(j.result_json,'$.status'),
       json_extract(j.result_json,'$.wacz_bytes'), json_extract(j.result_json,'$.sha256'),
       json_extract(j.result_json,'$.partial')
FROM jobs j LEFT JOIN job_bindings b ON b.job_id COLLATE BINARY=j.id
WHERE j.module_key COLLATE BINARY='social_media_archive'
  AND j.handler_key COLLATE BINARY='social_media_archive.batch'
  AND j.status COLLATE BINARY='completed'
  AND j.error='' AND j.worker_id='' AND j.heartbeat_at=''
  AND j.progress_total>0 AND j.progress_current=j.progress_total
  AND (b.job_id IS NULL OR (b.owner COLLATE BINARY=? AND b.role COLLATE BINARY IN ('User','Admin')
       AND b.automation=0 AND typeof(b.automation)='integer'
       AND typeof(b.login)='text' AND length(b.login)=43 AND length(CAST(b.login AS BLOB))=43
       AND b.login NOT GLOB '*[^a-zA-Z0-9_-]*'))
  AND CASE WHEN typeof(j.result_json)='text' AND json_valid(j.result_json) THEN
    json_type(j.result_json,'$.wacz_bytes')='integer'
    AND json_type(j.result_json,'$.wacz_path')='text'
    AND json_extract(j.result_json,'$.wacz_path') GLOB 'runs/?*.wacz'
    AND instr(json_extract(j.result_json,'$.wacz_path'),'\')=0
    AND instr(json_extract(j.result_json,'$.wacz_path'),'/../')=0
    AND instr(json_extract(j.result_json,'$.wacz_path'),'//')=0
    AND instr(json_extract(j.result_json,'$.wacz_path'),'/./')=0
    AND instr(json_extract(j.result_json,'$.wacz_path'),':')=0
    AND json_extract(j.result_json,'$.validation_status') IS NOT 'package_invalid'
  END
ORDER BY j.completed_at COLLATE BINARY DESC, j.id COLLATE BINARY DESC LIMIT ?
"""


@dataclass(frozen=True)
class Archive:
    key: str
    completed: str
    site: str
    outcome: str
    size: int
    digest: str

    def valid(self):
        return (all(type(x) is str for x in (self.key, self.completed, self.site, self.outcome, self.digest))
                and KEY.fullmatch(self.key) and retained._stamp(self.completed)
                and self.site in _SITES.values() and self.outcome in (*_OUTCOMES.values(), "Partial")
                and type(self.size) is int and 0 < self.size < 2**63 and DIGEST.fullmatch(self.digest))

    def project(self, scope, tool):
        kind = f"{self.site} WACZ" if self.outcome == "Completed" else f"{self.site} WACZ ({self.outcome})"
        note = (f"{self.size:,} bytes · {self.outcome}. Time is archive job completion. "
                "The whole-file SHA-256 was recorded at collection. Availability and completeness are unverified.")
        ref = Reference("osint", scope, f"Web archive · {kind}", f"{tool} · Browsertrix · WACZ · Archive {self.key}",
                        "Completed UTC " + self.completed, self.digest, self.completed, note)
        encode(ref)
        row = (self.key, "Web archive", kind, self.key, "Unknown", "Unknown", "Unknown", "Unknown",
               self.completed, "Browsertrix", "WACZ", self.digest)
        if tool == "capture_detail":
            row += ("Saved web archive", "Job completion · " + self.outcome, note)
        return row, ref


def _query(db, owner, deadline):
    # Keep these permissions separate from the interactive job summary.
    steps = 2000

    def stop():
        nonlocal steps
        steps -= 1
        return int(steps <= 0 or monotonic() >= deadline)

    db.set_progress_handler(stop, 1000)
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2_000_000)
    db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("BEGIN")
    db.set_authorizer(jobs._permit)
    for table, fields in _ALLOW.items():
        relation, = db.execute(f"PRAGMA main.table_list({table})")
        jobs._require(relation[2] == "table" and relation[4] == 0)
        columns = db.execute(f"PRAGMA main.table_xinfo({table})").fetchall()
        jobs._require(all(not row[6] for row in columns) and sum(row[5] for row in columns) == 1)
        shape = {row[1]: (row[2], row[5]) for row in columns}
        for name in fields:
            jobs._require(shape.get(name) == ("INTEGER" if name in jobs._NUMBERS else "TEXT",
                                               int(name == jobs._KEYS[table])))
    db.set_authorizer(_authorizer(_ALLOW, {"json_extract", "json_valid", "json_type", "instr",
                                           "glob", "typeof", "length"}, _ALLOW))
    records = []
    for job, created, started, end, site, status, size, digest, partial in db.execute(_QUERY, (owner, WINDOW)):
        if not (type(job) is str and re.fullmatch("[a-f0-9]{32}", job)
                and all(retained._stamp(v) and jobs._TIME.fullmatch(v) for v in (created, started, end))
                and created <= started <= end and status in _OUTCOMES and site in _SITES
                and partial in (None, 0, 1)):
            continue
        key = "A" + sha256(f"rc-wacz-v1:{owner}:{job}".encode()).hexdigest()[:24]
        entry = Archive(key, end, _SITES[site], "Partial" if partial else _OUTCOMES[status], size, digest)
        if entry.valid():
            records.append(entry)
    jobs._require(db.in_transaction and monotonic() < deadline)
    return records


def read_queue(directory):
    """Use the same bounded, pinned SQLite snapshots as the private jobs reader."""
    owner = directory.name
    deadline = monotonic() + jobs._SECONDS
    before = jobs._pin(directory, owner)
    path = directory / "job_queue.sqlite"
    if before[1] is None:
        data = jobs._read(path, before[0], before[0][2])
        jobs._require(data[:100] == before[-1] and jobs._pin(directory, owner) == before)
        data[18:20] = b"\1\1"  # SQLite's in-memory VFS requires rollback format.
        with closing(sqlite3.connect(":memory:", timeout=0)) as db:
            db.deserialize(data)
            del data
            records = _query(db, owner, deadline)
    else:
        # _pin requires a kernel-enforced read-only mount for a live WAL.
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro&cache=private", uri=True, timeout=0)) as db:
            jobs._require(jobs._pin(directory, owner) == before)
            records = _query(db, owner, deadline)
            jobs._require(jobs._pin(directory, owner) == before)
    jobs._require(jobs._pin(directory, owner) == before and monotonic() < deadline)
    return records


def publish(db, records):
    db.execute(SCHEMA)
    db.executemany("INSERT INTO saved_archives VALUES (?,?,?,?,?,?,?)",
                   ((i, *astuple(row)) for i, row in enumerate(records, 1)))


def published(snapshot):
    # Existing metadata-only releases and cache fixtures predate this table.
    with snapshot.open({"sqlite_master"}, columns={"sqlite_master": {"name", "type"}}) as db:
        found = db.execute("SELECT type FROM sqlite_master WHERE name='saved_archives'").fetchone()
    if found is None:
        return []
    jobs._require(found[0] == "table")
    with snapshot.open(_FIELDS, columns=_FIELDS) as db:
        records = [Archive(*row) for row in db.execute(
            "SELECT archive_key,completed,site,outcome,size,digest FROM saved_archives ORDER BY position LIMIT ?",
            (WINDOW,))]
    jobs._require(all(row.valid() for row in records) and len({row.key for row in records}) == len(records))
    return records
