"""Owner-bound metadata from a published copy of the normalized OSINT cache.

The host selects one private, closed release and authorizes the actor. This
reader never opens a live workspace or invokes a provider or a native reader.
"""

from pathlib import Path
import re

from . import retained
from .case_reference import DIGEST, Reference, encode
from .module_api import Batch, Field, Report
from .module_bundles import OSINT
from .module_snapshot import Snapshot


TOOLS = OSINT.tools
_SEARCH, _DETAIL = TOOLS
_WINDOW = 100
_LIMIT = 25
_PLATFORM = ("", "X", "YouTube")
_REPORTS = (
    Report(_SEARCH, "Retained captures",
           "Search your newest 100 match records for eligible X and YouTube captures. "
           "Match order can differ from the source and capture dates. "
           "An account match alone cannot establish identity.",
           (Field("platform", "Platform", "Only approved providers are available.", False, 7,
                  (("", "All platforms"), ("X", "X"), ("YouTube", "YouTube"))),
            Field("account", "Account", "Optional · Enter at least two characters of a handle, name or account ID.",
                  False, 120))),
    Report(_DETAIL, "Capture details",
           "Look up one local item from the same 100 newest matches. "
           "Repeated captures can replace an item. Earlier versions may be unavailable.",
           (Field("item_id", "Item ID", "Use the local Item ID from Retained captures.", maximum=19),)),
)

# Frozen intersection of the reviewed User and Admin capabilities in
# osint-tool/access.py. Do not expand this automatically when a provider,
# admin feature or additional query module becomes available.
_METHODS = {
    "x_recent_search": "Recent posts",
    "x_conversation_replies_scan": "Conversation replies",
    "x_full_archive_search": "Full archive search",
    "x_user_timeline_scan": "Account timeline",
    "youtube_keyword_search": "Video search",
    "youtube_channel_scan": "Channel scan",
    "youtube_video_comments_scan": "Video comments",
}
_COLUMNS = {
    "item_matches": frozenset(("id", "item_id", "query_run_id")),
    "query_runs": frozenset(("id", "provider", "plugin_key", "status")),
    "osint_items": frozenset(("id", "platform", "source_api", "platform_item_id", "author_id",
                              "author_handle", "author_display_name", "created_at", "captured_at_utc", "content_hash")),
}
# SQLite resolves _rowid_ to the id column only in the native INTEGER PRIMARY
# KEY layout. Other row names are deliberately outside the SQL allowlist.
_MATCHES = "SELECT id,item_id,query_run_id FROM item_matches ORDER BY _rowid_ DESC LIMIT ?"
_RUN = "SELECT provider,plugin_key,status FROM query_runs WHERE _rowid_=?"
# The two empty literals replace body and URL inputs for the pure validator.
# Do not project even canonical URLs, excerpts, provider terms or native JSON.
_ITEM = """SELECT platform,source_api,platform_item_id,author_id,author_handle,author_display_name,
                  created_at,captured_at_utc,'','',content_hash
           FROM osint_items WHERE _rowid_=? AND platform COLLATE BINARY=?
           AND source_api COLLATE BINARY IN (?,?)"""
_HEADERS = ("Item ID", "Platform", "Kind", "Platform item ID", "Handle", "Display name",
            "Account ID", "Source timestamp (UTC)", "Captured (UTC)", "Provider", "API", "Recorded SHA-256")
_DETAIL_HEADERS = _HEADERS + ("Capture method", "History", "Checksum scope")
_UNKNOWN = "Unknown"


def _label(value):
    """Only plain public-facing labels. Never match against a redacted field."""
    value = retained._safe(value, 150).strip()
    if (not value or not re.fullmatch(r"@?[\w&'’() .-]+", value)
            or re.search(r"\.\w|\d{7,}", value)):
        return ""
    return value


def _filters(tool, values):
    if (type(tool) is not str or type(values) is not dict
            or any(type(v) is not str or not v.isprintable() for v in values.values())):
        raise ValueError("Invalid capture criteria")
    if tool == _DETAIL and set(values) == {"item_id"}:
        key = values["item_id"]
        if re.fullmatch("[1-9][0-9]{0,18}", key) and int(key) < 2**63:
            return int(key), "", ""
    if tool == _SEARCH and values.keys() <= {"platform", "account"}:
        platform = values.get("platform", "")
        term = values.get("account", "").strip()
        if (platform in _PLATFORM and len(values.get("account", "")) <= 120
                and (not term or len(term) >= 2 and any(c.isalnum() for c in term)
                     and (_label(term) == term or re.fullmatch("[0-9]{2,20}", term)))):
            return None, platform, term.casefold()
    raise ValueError("Invalid capture criteria")


def _lookup(db, key, run):
    origin = db.execute(_RUN, (run,)).fetchone()
    if not origin or origin[2] != "ok" or origin[1] not in _METHODS:
        return None
    provider, plugin = origin[:2]
    source = retained._SOURCES.get((provider, plugin))
    if source is None:
        return None
    platform, allowed = source
    row = db.execute(_ITEM, (key, platform, next(iter(allowed)), next(reversed(allowed)))).fetchone()
    if row and row[0] == platform:
        capture = retained._capture(provider, allowed, row)
        if capture and retained._safe(capture.platform_item_id, 63):
            return capture, plugin
    return None


def _read(db, item_id, platform, term):
    # item_matches has no index by item. Limit the read before any filters,
    # including exact lookup. Old matches still point at the mutable latest
    # item, so a denied or failed last writer shadows every older match.
    seen = set()
    for match, key, run in db.execute(_MATCHES, (_WINDOW,)):
        if any(type(v) is not int or v <= 0 for v in (match, key, run)):
            raise RuntimeError("Capture metadata unavailable")
        if key in seen or item_id is not None and key != item_id:
            continue
        seen.add(key)
        verified = _lookup(db, key, run)
        if not verified:
            continue
        capture, plugin = verified
        if platform and platform != capture.platform:
            continue
        handle, name = _label(capture.author_handle), _label(capture.author_display_name)
        if not term or any(term in field.casefold() for field in (handle, name, capture.author_id)):
            yield key, capture, plugin, handle, name


def _projection(scope, tool, key, capture, plugin, handle, name):
    method = _METHODS[plugin]
    account = capture.author_id or _UNKNOWN
    source_time = capture.created_at or _UNKNOWN
    stamp = capture.captured_at_utc
    digest = capture.content_hash.lower()
    description = f"{capture.kind} {capture.platform_item_id}"
    locator = f"{tool} · {capture.provider} · {capture.source_api} · {description}"
    detail = (f"Item ID {key} · Account ID {account} · Capture method {method} · Source timestamp · {source_time}. "
              "The recorded hash describes a capture. Later captures can replace the item. "
              "An account does not establish identity.")
    reference = Reference("osint", scope, f"{capture.platform} · {description}", locator,
                          f"Captured UTC {stamp}", digest, stamp, detail)
    encode(reference)
    values = (str(key), capture.platform, capture.kind, capture.platform_item_id, handle or _UNKNOWN,
              name or _UNKNOWN, account, source_time, stamp, capture.provider, capture.source_api, digest)
    if tool == _DETAIL:
        values += (method, "Latest retained item only",
                   "Stored content hash. The capture may include material beyond this metadata.")
    return values, reference


class CaptureReports:
    reports = _REPORTS

    def __init__(self, database: Path, release_id: str, scope: str):
        if type(scope) is not str or not DIGEST.fullmatch(scope):
            raise ValueError("Invalid capture owner")
        self.scope = scope
        self.snapshot = Snapshot(database, release_id)

    def release(self):
        return self.snapshot.release()

    def run(self, tool, values):
        args = _filters(tool, values)
        rows, references = [], []
        partial = False
        with self.snapshot.open(set(_COLUMNS), columns=_COLUMNS) as db:
            for result in _read(db, *args):
                if len(rows) >= _LIMIT:
                    # This is a limit on eligible hits only. Never reveal the
                    # number of inaccessible matches in the search window.
                    partial = True
                    break
                row, reference = _projection(self.scope, tool, *result)
                rows.append(row)
                references.append(reference)
        headers = _DETAIL_HEADERS if tool == _DETAIL else _HEADERS
        return Batch(headers, tuple(rows), tuple(references), partial)
