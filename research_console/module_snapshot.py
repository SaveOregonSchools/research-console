"""Read-only SQLite snapshot boundary shared by all installed source adapters."""

from contextlib import closing, contextmanager
from hashlib import sha256
import os
from pathlib import Path
import re
import sqlite3
import stat
import time


_SECONDS = 2.5


def _deny():
    raise RuntimeError("Source unavailable")


def _stamp(path):
    if (not isinstance(path, Path) or not path.is_absolute() or ".." in path.parts
            or path.anchor.startswith(("//", "\\\\")) or ":" in path.name):
        _deny()
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not info.st_size
                or (os.name == "posix" and info.st_mode & 0o022)
                or path.resolve(strict=True) != path
                or any(getattr(p.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                       for p in (path, *path.parents))
                or any(os.path.lexists(str(path) + s) for s in ("-journal", "-wal", "-shm"))):
            _deny()
        # SQLite increments its file change counter even when a same-size update
        # falls inside the filesystem's time resolution. A publisher must still
        # stage and atomically replace a closed file, never edit a release in use.
        with path.open("rb") as f:
            if not os.path.samestat(info, os.fstat(f.fileno())):
                _deny()
            header = f.read(100)
        if (len(header) != 100 or header[:16] != b"SQLite format 3\0"
                or not os.path.samestat(info, path.lstat())):
            _deny()
    except OSError:
        _deny()
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, header)


def _authorizer(tables, functions, columns):
    tables, functions = frozenset(tables), frozenset(functions)

    def permit(action, name, column, schema, origin):
        if not origin:
            if action == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if (action == sqlite3.SQLITE_READ and schema == "main" and name in tables
                    and (columns is None or column in columns.get(name, ()))):
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_FUNCTION and column in functions:
                return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    return permit


class Snapshot:
    """Pin one closed file. A changed file needs explicit operator reselection."""

    def __init__(self, database: Path, release_id: str):
        if type(release_id) is not str or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,47}", release_id):
            raise ValueError("Invalid source release")
        self.database = database
        self._stamp = _stamp(database)
        self._release = sha256(repr((release_id, str(database), self._stamp)).encode()).hexdigest()

    def release(self):
        if _stamp(self.database) != self._stamp:
            _deny()
        return self._release

    @contextmanager
    def open(self, allowed_tables, *, functions=(), columns=None):
        self.release()
        try:
            with closing(sqlite3.connect(self.database.as_uri() + "?mode=ro&immutable=1&cache=private",
                                         uri=True, timeout=0.3)) as db:
                self.release()
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA temp_store=MEMORY")
                db.execute("PRAGMA cache_size=-8192")
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2_000_000)
                db.set_authorizer(_authorizer(allowed_tables, functions, columns))
                deadline = time.monotonic() + _SECONDS
                db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 4000)
                yield db
                if time.monotonic() >= deadline:
                    _deny()
        except sqlite3.Error:
            raise RuntimeError("Source unavailable") from None
        finally:
            self.release()
