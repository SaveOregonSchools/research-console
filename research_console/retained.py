"""One owner's bounded view of normalized OSINT observations.

Search happens locally in the displayed rows. This reader never invokes a
plugin, opens an archive or queue, nor calls the native cache initializer.
An item is overwritten on recapture. Match order is not a publication date,
and neither a matching account nor a stored hash establishes a person's identity.
"""

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import time
from uuid import UUID


LIMIT = 100
_SECONDS = 1.0
_STEPS = 50000
_TEXT = 600
_POST = "GET /2/tweets/search/recent"
_COMMENT = "youtube.data.v3.commentThreads"
# Exact known official API stores shared by the two native roles. No broad
# platform match, admin override, dry run, status message or profile lookup.
_SOURCES = {
    ("X API", "x_recent_search"): ("X", {_POST: "Post"}),
    ("X API", "x_conversation_replies_scan"): ("X", {_POST: "Post"}),
    ("X API", "x_full_archive_search"): ("X", {"GET /2/tweets/search/all": "Post"}),
    ("X API", "x_user_timeline_scan"): ("X", {"GET /2/users/:id/tweets": "Post"}),
    ("YouTube Data API", "youtube_keyword_search"): ("YouTube", {"youtube.data.v3.search": "Video"}),
    ("YouTube Data API", "youtube_channel_scan"):
        ("YouTube", {"youtube.data.v3.playlistItems": "Video", _COMMENT: "Comment"}),
    ("YouTube Data API", "youtube_video_comments_scan"): ("YouTube", {_COMMENT: "Comment"}),
}
_COLUMNS = {
    "item_matches": {"id", "item_id", "query_run_id"},
    "query_runs": {"id", "provider", "plugin_key", "status"},
    "osint_items": {"id", "platform", "source_api", "platform_item_id", "author_id", "author_handle",
                    "author_display_name", "created_at", "captured_at_utc", "text", "canonical_url", "content_hash"},
}
_MATCHES = "SELECT id,item_id,query_run_id FROM item_matches ORDER BY id DESC LIMIT ?"
_RUN = "SELECT provider,plugin_key,status FROM query_runs WHERE id=?"
_ITEM = """SELECT platform,source_api,platform_item_id,author_id,author_handle,author_display_name,
                  created_at,captured_at_utc,text,canonical_url,content_hash
           FROM osint_items WHERE id=? AND platform COLLATE BINARY=? AND source_api COLLATE BINARY IN (?,?)"""
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                    r"(?:\.[0-9]{1,6})?(?:Z|\+00:00)")
_NUMBER = re.compile(r"[1-9][0-9]{0,19}")
_VIDEO = re.compile(r"[a-zA-Z0-9_-]{11}")
_SENSITIVE = re.compile(
    r"(?i)(?:https?:|://|www\.|mailto:|file:|[/\\]{2}|[a-z]:\\|/(?:opt|home|var|users)/|"
    r"\b(?:authorization|bearer|cookie|password|passwd|session(?:[_-]?id)?|secret|token|api[_-]?key|"
    r"(?:access|refresh|id)[_-]?token|credentials?|signature|x-amz-|csrf)\b|"
    r"(?:token|secret|password|key|session|cookie|sig|auth)\s*[:=]|"
    r"[?&][\w.-]{1,60}=|[a-z0-9_-]{32,})"
)


class Unavailable(RuntimeError):
    """The store is unsafe, busy or not in the reviewed shape. Discard all results."""


@dataclass(frozen=True, slots=True)
class Capture:
    provider: str
    platform: str
    source_api: str
    kind: str
    platform_item_id: str
    author_id: str
    author_handle: str
    author_display_name: str
    created_at: str
    captured_at_utc: str
    text: str
    canonical_url: str
    content_hash: str
    citation: str
    truncated: bool


@dataclass(frozen=True, slots=True)
class Review:
    items: tuple[Capture, ...]
    limit: int = LIMIT


def _private(path, *, directory):
    info = path.lstat()
    if (path.resolve(strict=True) != path
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or (directory and not stat.S_ISDIR(info.st_mode))
            or (not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1))
            or (os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
        raise PermissionError
    return info


def _binding(scope):
    actor, folder = scope.actor, scope.directory
    account = UUID(actor.user_id)
    if (not account.int or type(actor.user_id) is not str or str(account) != actor.user_id
            or type(actor.app_id) is not str or actor.app_id != "osint"
            or type(actor.role) is not str or actor.role not in ("Admin", "User")
            or type(actor.session_id) is not str or not re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", actor.session_id)
            or scope.denied is not False or not callable(scope.check) or not callable(scope.checker.is_active)
            or not isinstance(folder, Path) or not folder.is_absolute() or folder.anchor.startswith(("//", "\\\\"))
            or folder.name != actor.user_id or folder.parent.name != "users"):
        raise PermissionError
    info = _private(folder, directory=True)
    return actor.user_id, actor.role, actor.session_id, folder, info.st_dev, info.st_ino


def _guard(scope, authorize):
    try:
        actor, checker = scope.actor, scope.checker
        initial = _binding(scope)
        expected = scope.directory / "osint_cache.db"
    except Exception:
        raise PermissionError("Unverified workspace") from None

    def check():
        try:
            if scope.actor is actor and scope.checker is checker and _binding(scope) == initial:
                granted = authorize()
                if (type(granted) is type(expected) and str(granted) == str(expected)
                        and scope.actor is actor and scope.checker is checker and _binding(scope) == initial):
                    return expected
        except Exception:
            pass
        raise PermissionError("Access unavailable")
    return check


def _identity(path):
    # Include dangling links. Never ask SQLite to recover a live journal,
    # ignore a pending WAL or create shared memory even for a read-only open.
    for suffix in ("-journal", "-wal", "-shm"):
        try:
            path.with_name(path.name + suffix).lstat()
        except FileNotFoundError:
            continue
        raise Unavailable
    try:
        info = _private(path, directory=False)
    except FileNotFoundError:
        return None
    if info.st_size < 512:
        raise Unavailable
    return _signature(info)


def _signature(info):
    # On Windows lstat and fstat can disagree on the meaning of ctime.
    changed = getattr(info, "st_birthtime_ns", None) if os.name == "nt" else info.st_ctime_ns
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, changed


# Closing any ordinary descriptor for this inode in the threaded Unix worker
# can drop another request's POSIX SQLite locks. Do the 20-byte preflight in
# an isolated child. Both the filename and expected identity travel on stdin.
_HEADER_PROBE = r"""
import os, stat, sys
raw = sys.stdin.buffer.read(8193)
if len(raw) > 8192:
    sys.exit(1)
fields, _, path = raw.partition(b'\n')
expected = tuple(map(int, fields.split()))
def correct():
    st = os.fstat(fd)
    return (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()
            and not st.st_mode & 0o077
            and (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) == expected)
fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
try:
    head = os.read(fd, 20) if correct() else b''
    valid = correct() and head[:16] == b'SQLite format 3\0' and head[18:] == b'\x01\x01'
finally:
    os.close(fd)
sys.exit(0 if valid else 1)
"""


def _rollback_format(path, expected):
    # Even mode=ro can create files when opening a WAL database. Check the
    # SQLite file header's read and write versions BEFORE opening SQLite.
    # The native provider uses rollback mode. Changing journal format must
    # happen only under the native maintenance lock, outside this request.
    if os.name == "posix":
        payload = " ".join(map(str, expected)).encode("ascii") + b"\n" + os.fsencode(path)
        if not os.path.isabs(sys.executable) or len(payload) > 8192:
            raise Unavailable
        probe = subprocess.run([sys.executable, "-IBS", "-c", _HEADER_PROBE], input=payload, env={}, cwd="/",
                               close_fds=True, shell=False, timeout=2,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if probe.returncode != 0:
            raise Unavailable
    elif os.name == "nt":
        with path.open("rb", buffering=0) as stream:
            if _signature(os.fstat(stream.fileno())) != expected:
                raise Unavailable
            head = stream.read(20)
        if head[:16] != b"SQLite format 3\0" or head[18:] != b"\x01\x01":
            raise Unavailable
    else:
        raise Unavailable
    if _identity(path) != expected:
        raise Unavailable


def _stamp(value):
    if type(value) is str and _STAMP.fullmatch(value):
        try:
            datetime.fromisoformat(value)
            return value
        except ValueError:
            pass
    return ""


def _safe(value, limit):
    if type(value) is not str or len(value) > limit:
        return ""
    clean = value.replace("\n", " ").replace("\r", " ").replace("\t", " ")
    return clean if clean.isprintable() and not _SENSITIVE.search(clean) else ""


def _capture(provider, allowed, row):
    platform, api, item, author, handle, name, created, captured, text, url, digest = row
    kind = allowed.get(api)
    if (not kind or type(item) is not str or not _stamp(captured) or type(digest) is not str
            or not re.fullmatch("[a-fA-F0-9]{64}", digest)):
        return None
    handle = _safe(handle, 120)
    author = author if type(author) is str else ""
    if platform == "X":
        if not _NUMBER.fullmatch(item):
            return None
        author = author if _NUMBER.fullmatch(author) else ""
        handle = handle if re.fullmatch("[A-Za-z0-9_]{1,15}", handle) else ""
        if not handle or url != f"https://x.com/{handle}/status/{item}":
            url = ""
    else:
        author = author if re.fullmatch(r"UC[A-Za-z0-9_-]{22}", author) else ""
        if kind == "Video":
            if not _VIDEO.fullmatch(item):
                return None
            if url != "https://www.youtube.com/watch?v=" + item:
                url = ""
        else:
            if not re.fullmatch("[A-Za-z0-9_-]{6,63}", item):
                return None
            if type(url) is not str or not re.fullmatch(
                    r"https://www\.youtube\.com/watch\?v=[A-Za-z0-9_-]{11}&lc=" + re.escape(item), url):
                url = ""
    # Canonical URLs are inert citation text only. A stored content hash may
    # cover the native row and raw payload, not this excerpt or a file.
    citation = [provider, api, f"{kind} {item}"]
    if author:
        citation.append("Account " + author)
    citation.extend(("Captured UTC " + captured, "Stored content hash " + digest))
    if url:
        citation.append(url)
    excerpt = _safe(text, 32768)
    return Capture(provider, platform, api, kind, item, author, handle, _safe(name, 150), _stamp(created),
                   captured, excerpt[:_TEXT], url, digest, " · ".join(citation),
                   bool(text) and (not excerpt or len(excerpt) > _TEXT))


def _authorize(action, table, column, database, source):
    if source is None and (action == sqlite3.SQLITE_SELECT or (
            action == sqlite3.SQLITE_READ and database == "main" and column in _COLUMNS.get(table, ()))):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _prepare(db, deadline):
    steps = 0

    def stop():
        nonlocal steps
        steps += 100
        return steps > _STEPS or time.monotonic() >= deadline

    db.set_progress_handler(stop, 100)
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 512 * 1024)
    db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("BEGIN")
    # The first schema read takes a shared lock, held across all lookups.
    for table, expected in _COLUMNS.items():
        info = db.execute(f"PRAGMA main.table_list({table})").fetchone()
        if not info or info[:3] != ("main", table, "table") or info[4]:
            raise Unavailable
        fields = db.execute(f"PRAGMA main.table_xinfo({table})").fetchall()
        if (not expected <= {col[1] for col in fields if col[6] == 0}
                or [(col[1], col[2].upper()) for col in fields if col[5]] != [("id", "INTEGER")]):
            raise Unavailable
    if not db.in_transaction or db.execute("PRAGMA main.journal_mode").fetchone() != ("delete",):
        raise Unavailable
    db.set_authorizer(_authorize)


def _grant(can_run, plugin):
    try:
        value = can_run(plugin)
        if type(value) is bool:
            return value
    except Exception:
        pass
    raise PermissionError("Unverified source grant")


def _read(db, deadline, can_run):
    _prepare(db, deadline)
    seen, results, grants = set(), [], {}
    for match_id, item, run in db.execute(_MATCHES, (LIMIT,)):
        if time.monotonic() >= deadline or any(type(n) is not int or n <= 0 for n in (match_id, item, run)):
            raise Unavailable
        if item in seen:
            continue
        # Never choose an older permitted run after a newer failed or
        # disallowed match. Historical matches point at the same mutable row.
        seen.add(item)
        origin = db.execute(_RUN, (run,)).fetchone()
        if not origin or origin[2] != "ok" or origin[:2] not in _SOURCES:
            continue
        provider, plugin = origin[:2]
        if plugin not in grants:
            grants[plugin] = _grant(can_run, plugin)
        if not grants[plugin]:
            continue
        platform, allowed = _SOURCES[provider, plugin]
        # One or two reviewed API labels per plugin. Do not project an
        # unrelated provider's fields, even if a link is malformed.
        row = db.execute(_ITEM, (item, platform, next(iter(allowed)), next(reversed(allowed)))).fetchone()
        if row and row[0] == platform:
            capture = _capture(provider, allowed, row)
            if capture:
                results.append(capture)
    return Review(tuple(results)), grants


def lookup(scope, *, authorize, can_run) -> Review:
    """Read only an already verified protected owner's existing normalized store.

    authorize() must check the active request, owner, scope, checker and login,
    force scope.check(), and return the native private_path('osint_cache.db').
    can_run(plugin_key) applies the active native module policy. No path, actor
    or search term may be resolved from browser input.
    """
    if not callable(can_run):
        raise PermissionError("Missing source policy")
    check = _guard(scope, authorize)
    path = check()
    try:
        try:
            before = _identity(path)
            result, grants = Review(()), {}
            if before:
                deadline = time.monotonic() + _SECONDS
                _rollback_format(path, before)
                uri = path.as_uri() + "?mode=ro&cache=private"
                with closing(sqlite3.connect(uri, uri=True, timeout=0)) as db:
                    if _identity(path) != before:
                        raise Unavailable
                    result, grants = _read(db, deadline, can_run)
                    if _identity(path) != before:
                        raise Unavailable
                if time.monotonic() >= deadline:
                    raise Unavailable
            if any(_grant(can_run, key) is not decision for key, decision in grants.items()):
                raise PermissionError("Source grant changed")
        finally:
            check()
        if _identity(path) != before:
            raise Unavailable
    except PermissionError:
        raise PermissionError("Access unavailable") from None
    except (sqlite3.Error, OSError, subprocess.SubprocessError, ValueError, Unavailable):
        raise Unavailable("Retained material is unavailable") from None
    return result
