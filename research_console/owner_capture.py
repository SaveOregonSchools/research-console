"""An explicit, metadata-only read of one active owner's native capture cache.

The private service holds the native maintenance lock and verifies the login,
role, source policy and current enrollment before and after this call. Never
use a browser-supplied owner, scope or location. No initialization, fallback,
published copy, provider method or job runs here.
"""

from contextlib import closing
from hashlib import sha256
from pathlib import Path
import re
import sqlite3
import subprocess
from time import monotonic
from uuid import UUID

from . import module_archives as archives, module_osint as captures, retained
from .case_reference import DIGEST
from .module_osint_store import _small
from .module_snapshot import _authorizer


def _require(ok):
    if not ok:
        raise retained.Unavailable


def _pin(directory):
    folder = retained._private(directory, directory=True)
    marker = retained._private(directory / ".owner", directory=False)
    cache = retained._identity(directory / "osint_cache.db")
    # An absent file is not evidence of an empty capture history.
    _require(marker.st_size == 101 and cache is not None)
    # A preview receipt binds the cache and queue in one version. _verify
    # remains stat-only, including for older owners without a job queue.
    queue = []
    for suffix in ("", "-wal", "-shm", "-journal"):
        try:
            info = retained._private(directory / ("job_queue.sqlite" + suffix), directory=False)
        except FileNotFoundError:
            queue.append(None)
        else:
            queue.append(retained._signature(info))
    # An idle worker can open and close a WAL queue between the preview and
    # export. Creating then removing the empty sidecars changes the directory
    # timestamps even when every source file is identical. Bind the private
    # directory by identity and permissions, and every file by full signature.
    parent = (folder.st_dev, folder.st_ino, folder.st_mode, folder.st_uid, folder.st_gid)
    return parent, retained._signature(marker), cache, tuple(queue)


def _owner(directory, scope):
    _, marker = _small(directory / ".owner", 101)
    _require(re.fullmatch(directory.name.encode("ascii") + rb":[0-9a-f]{64}", marker)
             and sha256(b"rc-private-osint-v1\0" + marker).hexdigest() == scope)


def _schema(db, deadline):
    # Takes a shared transaction lock, checks rollback mode and real tables,
    # and applies the retained reader's step, time and value-size limits.
    retained._prepare(db, deadline)

    def metadata(action, pragma, table, schema, origin):
        if (action == sqlite3.SQLITE_PRAGMA and schema == "main" and origin is None
                and pragma in ("table_xinfo", "index_list") and table in captures._COLUMNS):
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    db.set_authorizer(metadata)
    for table in captures._COLUMNS:
        # INTEGER PRIMARY KEY DESC is backed by a separate index, so its
        # declared id need not equal the physical rowid used by _read.
        _require(not any(r[3] == "pk" for r in db.execute(f"PRAGMA main.index_list({table})")))
        _require(not any(r[1].lower() in ("_rowid_", "oid", "rowid")
                         for r in db.execute(f"PRAGMA main.table_xinfo({table})")))
    # Narrower than the native panel. Never select text or canonical_url.
    db.set_authorizer(_authorizer(captures._COLUMNS, (), captures._COLUMNS))


def lookup(directory, scope, tool, values):
    """Return a stat-based version and a private Batch, or None for _verify.

    _verify is a pin check only. It never opens the capture database and
    cannot independently grant access. The caller compares the version with
    the one issued after a successful read for this exact owner.
    """
    if type(tool) is not str or type(scope) is not str or not DIGEST.fullmatch(scope):
        raise ValueError("Invalid capture request")
    if tool == "_verify":
        if values is not None:
            raise ValueError("Invalid capture request")
    else:
        args = captures._filters(tool, values)
    try:
        _require(isinstance(directory, Path) and directory.is_absolute() and directory.parent.name == "users"
                 and not directory.anchor.startswith(("//", "\\\\")) and ".." not in directory.parts
                 and str(UUID(directory.name)) == directory.name and UUID(directory.name).int)
        before = _pin(directory)
        version = sha256(repr(("rc-live-osint-v1", directory.name, scope, before)).encode()).hexdigest()
        if tool == "_verify":
            return version, None
        _owner(directory, scope)
        saved = ()
        if captures.wants_archives(args) and any(before[3]):
            saved = archives.read_queue(directory)
        path = directory / "osint_cache.db"
        deadline = monotonic() + retained._SECONDS
        retained._rollback_format(path, before[2])
        _require(monotonic() < deadline and _pin(directory) == before)
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro&cache=private", uri=True, timeout=0)) as db:
            _require(_pin(directory) == before)
            _schema(db, deadline)
            # The live reader cannot issue case references or confer save authority.
            result = captures._batch(db, scope, tool, args, values.get("page"), saved, personal=True)
            _require(db.in_transaction and _pin(directory) == before)
        _owner(directory, scope)
        _require(_pin(directory) == before and monotonic() < deadline)
        return version, result
    except (sqlite3.Error, OSError, subprocess.SubprocessError, RuntimeError, TypeError, ValueError, OverflowError):
        raise retained.Unavailable("Retained capture metadata unavailable") from None
