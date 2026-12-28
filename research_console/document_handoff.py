"""Single-use POST handoff from a Console preview to its protected viewer.

Give each source a fresh private runtime directory and key. Only its issuer
and its download worker share them. Never back up or restore a ticket spool.
The browser sees a random token, and the spool contains no user, session,
file name, query, document text or reusable browser token.
"""
from contextlib import closing
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from time import monotonic, sleep, time
from urllib.parse import urlsplit

from werkzeug.wrappers import Response

from .access import APP_ID, valid_origin
from .case_reference import DIGEST, DOCUMENTS
from .document_reference import _BLOCK, _TARGETS
from .document_search import Hit, Index
from .finance_edge import _cookie
from .finance_wire import TOKEN, actor_ok, require
from .module_ingress import ADMISSION, checked_grants, protected


_LIFETIME = 30
_MAX_PENDING = 1024
_HEADERS = {
    "Cache-Control": "private, no-store",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; sandbox",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "X-Accel-Buffering": "no",
}


def _private(path, *, directory):
    info = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path
            and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    if directory:
        require(stat.S_ISDIR(info.st_mode))
    else:
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    if os.name == "posix":
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600))
    return info.st_dev, info.st_ino


class Tickets:
    """One bounded, transient, cross-process spool per collection."""

    def __init__(self, source, root, key, *, clock=time):
        require(source in DOCUMENTS and type(key) is bytes and len(key) == 32 and callable(clock))
        self.source, self._key, self._clock = source, key, clock
        self._path = Path(root) / (source + ".tickets")
        self._folder = _private(self._path.parent, directory=True)
        try:
            os.close(os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            pass
        self._file = _private(self._path, directory=False)
        with closing(self._connect()) as db:
            db.execute("CREATE TABLE IF NOT EXISTS pending (id BLOB PRIMARY KEY, issued INTEGER NOT NULL, "
                       "metadata BLOB NOT NULL, signature BLOB NOT NULL) WITHOUT ROWID")

    def _connect(self):
        require(_private(self._path.parent, directory=True) == self._folder
                and _private(self._path, directory=False) == self._file)
        db = sqlite3.connect(self._path.as_uri() + "?mode=rw", uri=True, timeout=1)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA secure_delete=ON")
        return db

    def _sign(self, actors, identifier, issued, metadata):
        require(APP_ID in actors and self.source in actors)
        console, grant = actors[APP_ID], actors[self.source]
        require(actor_ok(list(console)) and actor_ok(list(grant))
                and console[0] == grant[0] and console[2] != grant[2])
        body = json.dumps(["document-download-v1", self.source, console, grant, issued],
                          separators=(",", ":")).encode("ascii")
        return hmac.digest(self._key, identifier + body + metadata, "sha256")

    def issue(self, actors, hit, digest):
        require(type(hit) is Hit and hit.source == self.source and hit.available
                and type(digest) is str and DIGEST.fullmatch(digest))
        token = secrets.token_urlsafe(32)
        identifier = sha256(token.encode("ascii")).digest()
        issued = int(self._clock())
        metadata = json.dumps([hit.stamp, hit.identifier, hit.size, hit.mime, digest],
                              separators=(",", ":")).encode("ascii")
        require(len(metadata) <= 512)
        signature = self._sign(actors, identifier, issued, metadata)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM pending WHERE issued<=? OR issued>?", (issued - _LIFETIME, issued))
            require(db.execute("SELECT count(*) FROM pending").fetchone()[0] < _MAX_PENDING)
            db.execute("INSERT INTO pending VALUES (?,?,?,?)", (identifier, issued, metadata, signature))
        return token

    def claim(self, actors, token):
        require(type(token) is str and TOKEN.fullmatch(token))
        identifier = sha256(token.encode("ascii")).digest()
        # Commit the atomic claim before validation or I/O. A failed attempt
        # consumes its ticket, even across competing workers and restarts.
        with closing(self._connect()) as db, db:
            row = db.execute("DELETE FROM pending WHERE id=? RETURNING issued, metadata, signature",
                             (identifier,)).fetchone()
        require(row is not None)
        issued, metadata, signature = row
        require(type(issued) is int and issued <= self._clock() < issued + _LIFETIME
                and type(metadata) is bytes and len(metadata) <= 512 and type(signature) is bytes
                and hmac.compare_digest(signature, self._sign(actors, identifier, issued, metadata)))
        stamp, document, size, mime, digest = json.loads(metadata)
        suffix = "pdf" if mime == "application/pdf" else "txt"
        hit = Hit(self.source, tuple(stamp), document, "document." + suffix, "", "", size, mime)
        require(hit.available and DIGEST.fullmatch(digest))
        return hit, digest


def protected_download(*, origin, manager, console, proxy_key, index, tickets, bytes_per_second=0,
                       rejection=None):
    """Mount on one viewer only. Its TLS gateway must reject query strings,
    ranges and extra request headers before forwarding the fixed POST route.

    Optional per-transfer pacing is off at zero. Positive rates allow one
    initial block and never accumulate credit while waiting on a slow client.
    At least one block per second bounds each wait before the next grant check.
    A trusted rejection callback may render a fixed recovery page.
    """
    require(valid_origin(origin) and valid_origin(console)
            and urlsplit(console).hostname == urlsplit(origin).hostname
            and (urlsplit(console).port or 443) != (urlsplit(origin).port or 443)
            and isinstance(index, Index) and type(tickets) is Tickets and index.source == tickets.source
            and type(bytes_per_second) is int and (bytes_per_second == 0 or _BLOCK <= bytes_per_second < 2**63)
            and (rejection is None or callable(rejection))
            and origin == manager + ":" + str(_TARGETS[tickets.source][1]))
    source = tickets.source

    def refuse(env, respond):
        data = (b"Download unavailable. If access changed, choose Open full search in the Console. "
                b"Then return to Document search and request a new download.")
        kind = "text/plain"
        if rejection is not None:
            try:
                reply = rejection()
                require(isinstance(reply, Response) and reply.mimetype in ("text/plain", "text/html")
                        and not reply.is_streamed and not reply.direct_passthrough)
                # Never forward callback cookies, redirects or attachment headers.
                data, kind = reply.get_data(), reply.mimetype
            except Exception:
                pass
        return Response(data, status=403, headers=_HEADERS, mimetype=kind)(env, respond)

    def download(env, respond):
        def current():
            actors = checked_grants(env[ADMISSION], (source,))
            require(source in actors)
            return actors

        def recheck():
            index.check(actors[source], hit.stamp)
            require(current() == actors)

        try:
            require(env.get("REQUEST_METHOD") == "POST" and env.get("PATH_INFO") == "/documents/download"
                    and env.get("HTTP_ORIGIN") == console and env.get("CONTENT_LENGTH") == "50"
                    and env.get("CONTENT_TYPE") == "application/x-www-form-urlencoded")
            body = env["wsgi.input"].read(50)
            require(re.fullmatch(rb"ticket=[A-Za-z0-9_-]{43}", body))
            actors = current()
            hit, digest = tickets.claim(actors, body[7:].decode("ascii"))
            data = index.original(actors[source], hit, digest)
            require(len(data) == hit.size and hmac.compare_digest(sha256(data).hexdigest(), digest))
            recheck()
        except Exception:
            return refuse(env, respond)

        def blocks():
            # A withdrawn stream ends short of the advertised size. Never
            # substitute an HTML error, or release the next buffered block.
            next_block = None
            for start in range(0, len(data), _BLOCK):
                try:
                    if next_block is not None:
                        delay = next_block - monotonic()
                        if delay > 0:
                            sleep(delay)
                    recheck()
                except Exception:
                    return
                if bytes_per_second:
                    next_block = monotonic() + _BLOCK / bytes_per_second
                yield data[start:start + _BLOCK]

        headers = _HEADERS | {"Content-Length": str(hit.size), "Accept-Ranges": "none",
                              "Content-Disposition": f'attachment; filename="{hit.title}"'}
        return Response(blocks(), headers=headers, content_type="application/octet-stream")(env, respond)

    ingress = protected(download, origin=origin, manager=manager, proxy_key=proxy_key)

    def endpoint(env, respond):
        # Scope cookies are issued on login and on launch. A grant added after
        # login can be present in the Console before its viewer has a cookie.
        # Replace just this missing-cookie denial with a generic recovery hint.
        if (env.get("REQUEST_METHOD") == "POST" and env.get("PATH_INFO") == "/documents/download"
                and not env.get("QUERY_STRING")):
            try:
                if _cookie(env.get("HTTP_COOKIE", "")) is None:
                    return refuse(env, respond)
            except ValueError:
                pass  # Let the common guard reject malformed or ambiguous cookies.
        return ingress(env, respond)

    return endpoint
