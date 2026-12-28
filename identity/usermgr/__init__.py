"""Research Console's identity boundary. Keep the existing SSO protocol."""

import json
import os
import re
import secrets
from datetime import UTC, datetime
from urllib.parse import urlsplit

import sqlcipher3 as sql
from flask import Flask, abort, g, render_template, request
from werkzeug.exceptions import HTTPException

from .store import Problem, Store, digest, now

COOKIE = "__Host-usermgr"
SCOPED_COOKIE = "__Secure-usermgr"
IDLE = 30 * 60
LIFETIME = 12 * 3600
SETUP = 10 * 60


def _app_ports(raw, manager_port):
    from .apps import valid_path

    if raw is None:
        return None

    def unique_paths(pairs):
        if len(dict(pairs)) != len(pairs):
            raise Problem("Duplicate path in USERMGR_APP_PORTS.")
        return dict(pairs)

    try:
        ports = json.loads(raw, object_pairs_hook=unique_paths)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise Problem("USERMGR_APP_PORTS must be a JSON object of paths and ports.") from exc
    if not isinstance(ports, dict) or not ports:
        raise Problem("USERMGR_APP_PORTS must contain at least one path and port.")
    used = {manager_port}
    for path, port in ports.items():
        if not valid_path(path):
            raise Problem("Invalid or reserved application path in USERMGR_APP_PORTS.")
        if type(port) is not int or not 1 <= port <= 65535 or port in used:
            raise Problem("USERMGR_APP_PORTS requires a distinct valid port for each service.")
        used.add(port)
    return ports


def create_app(store=None, origin=None):
    from . import apps, auth, manage, operations, recheck

    store = store or Store.configured()
    origin = (origin or os.getenv("USERMGR_ORIGIN", "")).rstrip("/").lower()
    if not re.fullmatch(r"https://[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?", origin):
        raise Problem("Set USERMGR_ORIGIN to the exact HTTPS origin, without a path.")
    try:
        manager_port = urlsplit(origin).port
    except ValueError as exc:
        raise Problem("Invalid port.") from exc
    if manager_port == 0:
        raise Problem("Invalid port.")
    ports = _app_ports(os.getenv("USERMGR_APP_PORTS"), manager_port or 443)
    site = os.getenv("RC_SITE_443", "0")
    if site not in ("0", "1") or (site == "1" and
            (manager_port is not None or not ports or apps.ROUTES[apps.CONSOLE] not in ports)):
        raise Problem("RC_SITE_443 requires 0 or 1 and a bare HTTPS origin with scoped Console ports when enabled.")
    cookie_name = SCOPED_COOKIE if ports else COOKIE
    hashes = recheck.parse_hashes(os.getenv("USERMGR_RECHECK_HASHES"))
    store.prepare_extensions(idle=IDLE)
    app = Flask(__name__, static_url_path="/usermgr/static")
    app.config.update(
        MAX_CONTENT_LENGTH=16384,
        MAX_FORM_MEMORY_SIZE=16384,
        MAX_FORM_PARTS=100,
        ORIGIN=origin,
        APP_PORTS=ports,
        RC_SITE_443=site == "1",
        CONSOLE_HOME=site == "1",
        RECHECK_HASHES=hashes,
        DEMO=False,
    )
    for bp in (auth.bp, manage.bp, apps.bp, operations.bp):
        app.register_blueprint(bp)
    app.jinja_env.globals.update(rc_assigned=apps.console_assigned, rc_kind=apps.kind,
                                 rc_icon=apps.icon)

    @app.template_filter("stamp")
    def timestamp(value):
        return (
            datetime.fromtimestamp(value, UTC).strftime("%d %b %Y · %H:%M UTC")
            if value
            else "Never"
        )

    @app.before_request
    def begin():
        local = request.remote_addr in ("127.0.0.1", "::1")
        tls = request.is_secure or (local and request.headers.get("X-Forwarded-Proto") == "https")
        if not tls or "https://" + request.host.lower() != origin:
            abort(400)
        if request.path.startswith("/internal/") and (not local or request.method != "GET"):
            abort(403)
        if request.endpoint in (None, "static"):
            return
        if request.endpoint == "apps.revalidate":
            recheck.authenticate_service()
        elif request.endpoint == "apps.register":
            if request.headers.get("Origin"):
                abort(403)
        elif request.endpoint != "apps.health":
            raw = request.cookies.get(cookie_name, "")
            if not re.fullmatch(r"[A-Za-z0-9_-]{43}", raw):
                raw = ""
            g.csrf = digest("form/" + raw)
            if request.method == "POST" and (
                not raw
                or request.headers.get("Origin") != origin
                or request.mimetype != "application/x-www-form-urlencoded"
                or not secrets.compare_digest(
                    request.form.get("csrf", "").encode(), g.csrf.encode()
                )
            ):
                abort(403)
            if not raw and not request.path.startswith("/internal/"):
                raw = secrets.token_urlsafe(32)
                g.new_cookie = raw
                g.csrf = digest("form/" + raw)
            g.session_id = digest(raw)
        try:
            g.db = store.open()
        except (Problem, OSError) as exc:
            return db_error(exc)
        if request.endpoint in ("apps.health", "apps.revalidate"):
            return
        # Serialize validation, privilege changes and token consumption together.
        g.db.execute("BEGIN IMMEDIATE")
        g.user = g.setup = None
        if request.endpoint == "apps.register":
            return
        at = now()
        row = g.db.execute(
            """
            SELECT u.*,s.setup_secret,s.seen,s.expires
            FROM sessions s JOIN account_access u ON u.id=s.user_id
            WHERE s.digest=? AND u.enabled AND s.expires>? AND s.seen>?
        """,
            (g.session_id, at, at - IDLE),
        ).fetchone()
        if row:
            if row["setup_secret"] and not row["enrolled"]:
                g.setup = row
            elif row["setup_secret"] is None and row["enrolled"]:
                g.user = row
                if row["seen"] <= at - 60:
                    g.db.execute("UPDATE sessions SET seen=? WHERE digest=?", (at, g.session_id))

    @app.before_request
    def menu_signout():
        # A navigation is never itself a logout. Only an explicit, same-origin
        # user click may submit the protected form automatically. GET, prefetch,
        # cross-site links and robots cannot consume sessions.
        if (request.endpoint == "auth.confirm_signout" and request.method == "GET"
                and g.get("user") and not request.args
                and request.headers.get("Sec-Fetch-User") == "?1"
                and request.headers.get("Sec-Fetch-Site") == "same-origin"
                and request.headers.get("Sec-Fetch-Mode") == "navigate"
                and request.headers.get("Sec-Fetch-Dest") == "document"
                and not request.headers.get("Purpose") and not request.headers.get("Sec-Purpose")):
            g.logout_nonce = secrets.token_urlsafe(24)

    @app.after_request
    def finish(response):
        cookies = {}
        if response.status_code < 400:
            if "new_cookie" in g:
                cookies["/usermgr/" if ports else "/"] = g.new_cookie
                if ports and not g.new_cookie:
                    cookies.update(dict.fromkeys(ports, ""))  # Clear all configured scopes.
                elif ports and "signed_in_uid" in g:
                    # Clear any previous login's copies on unassigned paths.
                    allowed = {app["path"] for app in apps.assigned_apps(g.signed_in_uid)}
                    for path in ports:
                        cookies[path] = g.new_cookie if path in allowed else ""
            elif ports and "launch_path" in g:
                # The launch view verified this login and the current grant.
                # Reuse the very same cookie without rotating the login or its expiry.
                cookies[g.launch_path] = request.cookies[cookie_name]
        if "db" in g and g.db.in_transaction:
            if response.status_code < 400 or (
                g.get("record_failure") and response.status_code in (401, 403)
            ):
                g.db.commit()
            else:
                g.db.rollback()
        for path, value in cookies.items():
            response.set_cookie(
                cookie_name,
                value,
                path=path,
                secure=True,
                httponly=True,
                samesite="Lax",
                max_age=0 if not value else None,
            )
        response.headers.update(
            {
                "Cache-Control": "private, no-store",
                "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self' data:; "
                "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                # Browsers can send Origin: null for form POSTs under no-referrer.
                "Referrer-Policy": "same-origin",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            }
        )
        if g.get("logout_nonce") and response.status_code == 200:
            response.headers["Content-Security-Policy"] += "; script-src 'nonce-" + g.logout_nonce + "'"
        return response

    @app.teardown_request
    def close(_error):
        if "db" in g:
            g.db.close()

    def error(code, message):
        if request.path.startswith(("/internal/", "/usermgr/api/")):
            return {"error": message}, code
        return render_template("error.html", code=code, message=message), code

    @app.errorhandler(Problem)
    def validation(exc):
        return error(400, str(exc))

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return error(exc.code, exc.description)

    @app.errorhandler(sql.Error)
    def db_error(_exc):
        app.logger.error("Account database unavailable. Check storage and permissions.")
        return error(503, "Research Console sign-in is unavailable. Access has been paused.")

    return app
