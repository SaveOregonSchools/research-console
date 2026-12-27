"""App registration and the trusted proxy's request-time authorization hook."""

import re
import secrets
from urllib.parse import urlsplit

from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    redirect,
    render_template,
    render_template_string,
    request,
    url_for,
)

from .auth import manager_required
from .manager_directory import CONSOLE, MOUNTS
from .recheck import active_path, session_handle, valid_app_id
from .store import Problem, apps_in_new_tabs, audit, digest, now

bp = Blueprint("apps", __name__)
TOKEN_TTL = 900
ROUTES = {CONSOLE: "/research-console/", **MOUNTS}
RESERVED = {path: name for name, path in ROUTES.items()}
# Only built-in mounts have a reviewed public alias. Document collections and
# other registrations retain their independently protected service origins.
SITE_MODULES = frozenset((CONSOLE, "irs990", "cfor", "legiview", "edscanner", "osint"))


def kind(app_id):
    if app_id == CONSOLE:
        return "Console"
    if app_id in ("filestore", "legiview-search"):
        return "Document search"
    return "Module" if app_id in MOUNTS else "Connected app"


def icon(app_id):
    if app_id in MOUNTS:
        return app_id
    return "dashboard" if app_id == CONSOLE else "grid"


def console_assigned():
    if not g.get("user") or not g.get("db"):
        return False
    if "rc_visible" not in g:
        access = grant(CONSOLE)
        g.rc_visible = bool(access and access["path"] == ROUTES[CONSOLE])
    return g.rc_visible


def check_pair(app_id, path):
    if ROUTES.get(app_id, path) != path or RESERVED.get(path, app_id) != app_id:
        raise Problem("Use the reserved module ID with its matching path.")


def valid_path(path):
    return bool(re.fullmatch("/[a-z0-9][a-z0-9_-]{0,63}/", path)) and path not in {
        "/usermgr/",
        "/internal/",
    }


def configured(path):
    ports = current_app.config["APP_PORTS"]
    return ports is None or path in ports


def require_configured(path):
    if not configured(path):
        raise Problem("Configure this path and its HTTPS port in USERMGR_APP_PORTS first.")


def app_name(name):
    if (
        not isinstance(name, str)
        or not 1 <= len(name.strip()) <= 80
        or not name.strip().isprintable()
    ):
        raise Problem("Use a printable app name of 1–80 characters.")
    return name.strip()


def reserve(db, app_id, path, name=None):
    check_pair(app_id, path)
    if not valid_app_id(app_id):
        raise Problem(
            "Use 2–48 lowercase letters, digits or hyphens. Start with a letter and avoid reserved IDs."
        )
    if not valid_path(path):
        raise Problem(
            "Use a single lowercase app path such as /reports/. UserMgr and internal paths are reserved."
        )
    if db.execute("SELECT 1 FROM apps WHERE id=? OR path=?", (app_id, path)).fetchone():
        raise Problem("This app ID or path is already in the registry.")
    token = secrets.token_urlsafe(32) if name is None else None
    db.execute(
        "INSERT INTO apps(id,name,path,status,token,expires) VALUES(?,?,?,?,?,?)",
        (
            app_id,
            app_id if token else app_name(name),
            path,
            "invited" if token else "pending",
            digest(token) if token else None,
            now() + TOKEN_TTL if token else None,
        ),
    )
    return token


@bp.post("/usermgr/api/register")
def register():
    match = re.fullmatch(r"Bearer ([A-Za-z0-9_-]{43})", request.headers.get("Authorization", ""))
    if not match:
        abort(401)
    data = request.get_json()
    if (
        not isinstance(data, dict)
        or set(data) != {"app_id", "name", "path"}
        or not all(isinstance(v, str) and v.isprintable() for v in data.values())
    ):
        abort(400)
    name = app_name(data["name"])
    require_configured(data["path"])
    updated = g.db.execute(
        """
        UPDATE apps SET name=?,status='pending',token=NULL,expires=NULL
        WHERE id=? AND path=? AND status='invited' AND token=? AND expires>?
    """,
        (name, data["app_id"], data["path"], digest(match[1]), now()),
    )
    if not updated.rowcount:
        abort(403)
    audit(g.db, "connector", "Submitted registration", data["app_id"])
    return {**data, "name": name, "status": "pending"}, 201


@bp.route("/usermgr/apps", methods=["GET", "POST"])
@manager_required
def registry():
    if request.method == "POST":
        app_id = request.form["app_id"].strip()
        path = request.form["path"].strip()
        require_configured(path)
        manual = request.form.get("method") == "manual"
        token = reserve(g.db, app_id, path, request.form.get("name", "") if manual else None)
        audit(g.db, g.user["username"], "Added app" if manual else "Issued app token", app_id)
        if token:
            return render_template("secret.html", token=token, app_id=app_id, path=path)
        return redirect(url_for("apps.registry"), 303)
    apps = g.db.execute("""
        SELECT a.*, (SELECT count(*) FROM grants WHERE app_id=a.id) AS members
        FROM apps a ORDER BY name COLLATE NOCASE
    """).fetchall()
    ports = current_app.config["APP_PORTS"]
    used = {a["path"] for a in apps}
    available = None if ports is None else [
        dict(path=path, port=port, app_id=RESERVED.get(path, ""))
        for path, port in sorted(ports.items()) if path not in used
    ]
    return render_template("apps.html", apps=apps, now=now(), available_paths=available)


@bp.post("/usermgr/apps/<app_id>")
@manager_required
def change(app_id):
    action = request.form["action"]
    if action == "cancel":
        result = g.db.execute(
            "DELETE FROM apps WHERE id=? AND status IN ('invited','pending')", (app_id,)
        )
        event = "Canceled registration"
    elif action in ("enable", "disable", "approve"):
        before, after = {
            "enable": ("disabled", "active"),
            "disable": ("active", "disabled"),
            "approve": ("pending", "active"),
        }[action]
        if after == "active":
            row = g.db.execute("SELECT path FROM apps WHERE id=?", (app_id,)).fetchone()
            if row:
                require_configured(row["path"])
                check_pair(app_id, row["path"])
        result = g.db.execute(
            "UPDATE apps SET status=? WHERE id=? AND status=?", (after, app_id, before)
        )
        event = "Disabled app" if after == "disabled" else "Enabled app"
    else:
        abort(400)
    if not result.rowcount:
        abort(409, "The registration changed. Reload the registry.")
    audit(g.db, g.user["username"], event, app_id)
    return redirect(url_for("apps.registry"), 303)


@bp.get("/usermgr/")
def home():
    if current_app.config["RC_SITE_443"] and console_assigned():
        # Use the grant-checked launch to repair a missing scoped cookie and
        # bound any retries. No session token or return URL enters the link.
        return redirect(url_for("apps.launch", app_id=CONSOLE), 303)
    return connections()


@bp.get("/usermgr/connections")
def connections():
    if g.setup:
        return redirect(url_for("auth.setup"), 303)
    if not g.user:
        return redirect(url_for("auth.login"), 303)
    uid = g.user["id"]
    return render_template(
        "home.html", apps=assigned_apps(uid), new_tabs=apps_in_new_tabs(g.db, uid)
    )


def assigned_apps(uid):
    apps = g.db.execute(
        """SELECT a.*,r.role FROM grants r JOIN apps a ON a.id=r.app_id
                          WHERE r.user_id=? AND a.status='active' ORDER BY a.name COLLATE NOCASE""",
        (uid,),
    ).fetchall()
    return [app for app in apps if configured(app["path"])]


def grant(app_id):
    if not g.user:
        return None
    access = g.db.execute(
        """SELECT a.path,a.name,r.role FROM grants r JOIN apps a ON a.id=r.app_id
                           WHERE user_id=? AND a.id=? AND a.status='active'""",
        (g.user["id"], app_id),
    ).fetchone()
    return access if access and configured(access["path"]) else None


@bp.get("/usermgr/launch/<app_id>")
def launch(app_id):
    if not g.user:
        return redirect(url_for("auth.login", app=app_id), 303)
    access = grant(app_id)
    if not access:
        abort(403, "You do not have access to this application.")
    path = access["path"]
    ports = current_app.config["APP_PORTS"]
    if ports:
        if request.method == "HEAD":
            return "", 204
        origin = current_app.config["ORIGIN"]
        if current_app.config["RC_SITE_443"] and app_id in SITE_MODULES:
            if path != ROUTES[app_id]:
                abort(403)
            target = origin + path
        else:
            target = f"https://{urlsplit(origin).hostname}:{ports[path]}{path}"
        # An app path cookie is invisible here. Repair just this path on each
        # authorized launch. Bound automatic navigation independently of cookies.
        g.launch_path = path
        attempt = g.db.execute(
            """INSERT INTO pending_launches(session_digest,user_id,app_id) VALUES(?,?,?)
               ON CONFLICT(session_digest,app_id) DO NOTHING""",
            (g.session_id, g.user["id"], app_id),
        )
        if not attempt.rowcount:
            return render_template("launch_retry.html", name=access["name"], target=target)
        if request.args.get("handoff") == "1":
            return render_template_string(
                """<!doctype html>
                <html lang="en"><head><meta charset="utf-8">
                <link rel="icon" href="{{ url_for('static', filename='workspace-v1.svg' if config.get('CONSOLE_HOME') else 'logo.svg') }}" type="image/svg+xml">
                <meta http-equiv="refresh" content="0;url={{ target }}">
                <meta name="viewport" content="width=device-width,initial-scale=1">
                <title>Opening Research Console</title></head>
                <body><a href="{{ target }}">Continue</a></body></html>""",
                target=target,
            )
        return redirect(target, 303)
    return redirect(path, 303)


@bp.get("/internal/check/<app_id>")
def check(app_id):
    app = g.db.execute("SELECT * FROM apps WHERE id=?", (app_id,)).fetchone()
    uri = request.headers.get("X-Original-URI", "").partition("?")[0]
    if not app or not configured(app["path"]) or not uri.startswith(app["path"]):
        return "", 403
    at = now()
    if (app["last_check"] or 0) < at - 60:
        g.db.execute("UPDATE apps SET last_check=? WHERE id=?", (at, app_id))
        g.record_failure = True  # Retain evidence of proxy checks even on a denial.
    if app["status"] != "active":
        return "", 403
    if not g.user:
        return "", 401
    access = grant(app_id)
    if not access:
        return "", 403
    if current_app.config["APP_PORTS"] and uri == access["path"]:
        # Only the authorized landing request confirms delivery. An unrelated
        # asset, a background recheck or another login must not reset the guard.
        g.db.execute(
            "DELETE FROM pending_launches WHERE session_digest=? AND app_id=?",
            (g.session_id, app_id),
        )
    return (
        "",
        204,
        {
            "X-UserMgr-Id": g.user["id"],
            "X-UserMgr-App": app_id,
            "X-UserMgr-Role": access["role"],
            "X-UserMgr-Session": session_handle(app_id),
        },
    )


@bp.post("/usermgr/api/revalidate", provide_automatic_options=False)
def revalidate():
    path = active_path()
    if not path or not configured(path):
        abort(403)
    return "", 204, {"X-UserMgr-Result": "active"}


@bp.get("/usermgr/health")
def health():
    return {"service": "usermgr", "status": "up"}
