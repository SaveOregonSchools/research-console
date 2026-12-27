"""Signed-in Console directory. Forward X-RC-Directory-Nonce unchanged.

The exact endpoint has its own service authentication instead of the browser
hooks. Every other request still runs the original WSGI application unchanged.
"""

from contextlib import closing
import re
from uuid import UUID

from flask import Response, abort, current_app, g, jsonify, request
from werkzeug.exceptions import HTTPException

from . import recheck
from .store import apps_in_new_tabs


PATH = "/usermgr/api/console-directory"
CONSOLE = "research-console"
MOUNTS = {
    "irs990": "/irs990/",
    "cfor": "/cfor/",
    "legiview": "/legiview/",
    "edscanner": "/edscanner/",
    "osint": "/osint/",
    "legiview-search": "/legiview-search/",
    "filestore": "/sist2-api/",
}


def _directory(store):
    if (request.remote_addr not in ("127.0.0.1", "::1")
            or not (request.is_secure or request.headers.get("X-Forwarded-Proto") == "https")
            or "https://" + request.host.lower() != current_app.config["ORIGIN"]
            or request.script_root or request.method != "POST" or request.query_string
            or request.environ.get("RAW_URI", PATH) != PATH
            or not 1 <= (request.content_length or 0) <= 1024
            or "Transfer-Encoding" in request.headers or "Content-Encoding" in request.headers):
        abort(403)
    nonce = request.headers.get("X-RC-Directory-Nonce", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", nonce):
        abort(403)
    # The built-in check rejects browser cookies and Origin, verifies the
    # exact four-field JSON contract and validates the per-app Bearer key.
    recheck.authenticate_service()
    owner = g.recheck["user_id"]
    try:
        uid = UUID(owner)
    except ValueError:
        abort(403)
    if g.recheck["app_id"] != CONSOLE or not uid.int or str(uid) != owner:
        abort(403)
    ports = current_app.config["APP_PORTS"]
    if not ports or "/research-console/" not in ports:
        abort(403)
    with closing(store.open()) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        g.db = db
        try:
            # Look up exactly this login's active Console session, role,
            # registration, enrollment and idle window in the same snapshot.
            if recheck.active_path() != "/research-console/":
                abort(403)
            user = db.execute("SELECT username, manager FROM account_access WHERE id=?",
                              (owner,)).fetchone()
            if not user or user["manager"] not in (0, 1):
                abort(403)
            grants = db.execute("""
                SELECT a.id, a.path FROM apps a JOIN grants r ON r.app_id=a.id
                WHERE r.user_id=? AND r.role IN ('User','Admin') AND a.status='active'
            """, (owner,))
            assigned = {row["id"]: ports[row["path"]] for row in grants
                        if row["path"] in ports and MOUNTS.get(row["id"]) == row["path"]}
            return jsonify(version=1, nonce=nonce, username=user["username"],
                           manager=bool(user["manager"]), new_tabs=apps_in_new_tabs(db, owner),
                           console_port=ports["/research-console/"], modules=assigned)
        finally:
            g.pop("db", None)


def install(app, store, *, enabled=True):
    """Enable the machine-only endpoint before serving any requests."""
    if enabled is False:
        return app
    if (enabled is not True or "rc_directory" in app.extensions
            or any(rule.rule == PATH for rule in app.url_map.iter_rules())):
        raise ValueError("Unexpected directory configuration")
    original = app.wsgi_app

    def dispatch(environ, start_response):
        if environ.get("PATH_INFO") != PATH:
            return original(environ, start_response)
        try:
            # Match the real application context for recheck's configuration.
            # No browser dispatch, redirect, cookie handling or idle renewal.
            with app.request_context(environ):
                response = _directory(store)
        except HTTPException as exc:
            response = Response(status=exc.code if exc.code in (400, 401, 403, 413, 415) else 503)
        except Exception:
            response = Response(status=503)
        response.headers.update({
            "Cache-Control": "private, no-store",
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        })
        return response(environ, start_response)

    app.extensions["rc_directory"] = True
    app.wsgi_app = dispatch
    return app
