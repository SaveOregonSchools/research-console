"""Combined installer only. Protected external viewers have no discovery or indexing API."""
from contextlib import closing
import re

from flask import Blueprint, abort, current_app, g, redirect, render_template, request, url_for

from deploy.console_install import documents, prepare as op
from deploy.single_host import profile
from . import apps
from .auth import manager_required
from .store import Problem, apps_in_new_tabs, audit


bp = Blueprint("libraries", __name__, url_prefix="/usermgr")
PROTOCOL = "rc-recheck/v1"
LIMIT = 32
# Installed only by explicit operator approval. App availability, grants and
# session invalidation keep using the account service's existing transactions.
TABLE = """
CREATE TABLE IF NOT EXISTS document_viewers (
    id TEXT PRIMARY KEY, origin TEXT NOT NULL, port INTEGER UNIQUE NOT NULL,
    root_id TEXT UNIQUE NOT NULL, protocol TEXT NOT NULL, recheck_sha256 TEXT UNIQUE NOT NULL,
    retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0,1))
)
"""
FIELDS = ("id", "origin", "port", "root_id", "protocol", "recheck_sha256")
IMMUTABLE = """
CREATE TRIGGER IF NOT EXISTS preserve_viewer_binding
BEFORE UPDATE ON document_viewers
WHEN OLD.retired OR NEW.retired<>1 OR OLD.id<>NEW.id OR OLD.origin<>NEW.origin
     OR OLD.port<>NEW.port OR OLD.root_id<>NEW.root_id OR OLD.protocol<>NEW.protocol
     OR OLD.recheck_sha256<>NEW.recheck_sha256
BEGIN SELECT RAISE(ABORT,'Viewer bindings are permanent'); END
"""
TOMBSTONE = """
CREATE TRIGGER IF NOT EXISTS preserve_viewer_history
BEFORE DELETE ON document_viewers
BEGIN SELECT RAISE(ABORT,'Viewer IDs cannot be reused'); END
"""


def reserved(value):
    return value.startswith("docs-")


def read(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='document_viewers'").fetchone():
        return {}
    return {r["id"]: dict(r) for r in db.execute("SELECT * FROM document_viewers ORDER BY id")}


def validate(db, policy, rows):
    op.require(len(rows) <= LIMIT and (not rows or
               (policy.get("site_443") is True and policy["sample"] is None)), "Review site and viewer count.")
    used_ports = set(policy["ports"].values()) | set(documents.PORTS.values())
    used_keys = {policy["directory"], *policy.get("documents", {}).get("pins", {}).values()}
    roots = set(documents.NAMES)
    for key, row in rows.items():
        op.require(set(row) == {*FIELDS, "retired"} and type(key) is str
                   and re.fullmatch("docs-[a-z0-9][a-z0-9-]{0,42}", key)
                   and not key.endswith("-feed") and row["origin"] == policy["origin"]
                   and row["protocol"] == PROTOCOL and row["retired"] in (0, 1),
                   "Review the permanent collection ID, site and viewer protocol.")
        path, port = "/" + key + "/", row["port"]
        root, pin = row["root_id"], op.pin(row["recheck_sha256"])
        op.require(type(root) is str and re.fullmatch("[a-z][a-z0-9-]{1,47}", root)
                   and root not in roots and pin not in used_keys
                   and type(port) is int and 8600 <= port <= 8699 and port not in used_ports
                   and path not in policy["ports"], "Use separate collections, ports and credentials.")
        roots.add(root)
        used_ports.add(port)
        used_keys.add(pin)
        for app in db.execute("SELECT id,path,status FROM apps WHERE id=? OR path=?", (key, path)):
            op.require(app["id"] == key and app["path"] == path and app["status"] != "invited"
                       and (not row["retired"] or app["status"] == "disabled"),
                       "The registration does not match the protected viewer.")


def configured(store, policy):
    """Validate without installing a schema extension, including on recovery verification."""
    with closing(store.open()) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        rows = read(db)
        validate(db, policy, rows)
    store.viewer_policy = policy
    store.viewer_bindings = rows
    return rows


def prepare(store, path):
    """Trusted local command only. A browser cannot submit a path, port, URL or credential."""
    profile.plain(path, private=True)
    profile.private_acl([path])
    obj = op.parse(profile.read(path, 2048, private=True))
    op.require(set(obj) == {*FIELDS, "schema"} and type(obj["schema"]) is int and obj.pop("schema") == 1
               and type(obj["id"]) is str, "Use one approved viewer descriptor.")
    key = obj["id"]
    with store.transaction() as db:
        rows = read(db)
        op.require(key not in rows and not db.execute("SELECT 1 FROM apps WHERE id=? OR path=?",
                   (key, "/" + key + "/")).fetchone(), "Use an unused permanent ID and route.")
        validate(db, store.viewer_policy, rows | {key: obj | {"retired": 0}})
        db.execute(TABLE)
        db.execute(IMMUTABLE)
        db.execute(TOMBSTONE)
        db.execute("""INSERT INTO document_viewers(id,origin,port,root_id,protocol,recheck_sha256)
                      VALUES(:id,:origin,:port,:root_id,:protocol,:recheck_sha256)""", obj)
        audit(db, "console", "Prepared protected viewer", key)


def available():
    """Only live decisions on the very same binding as the current worker's configuration."""
    if "approved_viewers" not in g:
        baseline = current_app.extensions["viewer_bindings"]
        ports = current_app.config["APP_PORTS"]
        hashes = current_app.config["RECHECK_HASHES"]
        g.approved_viewers = {
            key: row for key, row in read(g.db).items()
            if not row["retired"] and row == baseline.get(key)
            and ports.get("/" + key + "/") == row["port"] and hashes.get(key) == row["recheck_sha256"]
        }
    return g.approved_viewers


def guard():
    if request.endpoint == "apps.registry" and request.method == "POST":
        if reserved(request.form.get("app_id", "").strip()) or reserved(request.form.get("path", "").strip(" /")):
            abort(409, "Submit a prepared viewer in Document collections.")
    elif request.endpoint in ("apps.check", "apps.launch", "apps.revalidate", "apps.change"):
        service = request.endpoint == "apps.revalidate"
        key = g.recheck["app_id"] if service else request.view_args["app_id"]
        if not reserved(key):
            return
        if request.endpoint == "apps.change" and request.form.get("action") in ("disable", "cancel"):
            return
        if service and not g.db.in_transaction:
            g.db.execute("BEGIN")
        if key not in available() or not g.db.execute("SELECT 1 FROM apps WHERE id=? AND path=?",
                                                      (key, "/" + key + "/")).fetchone():
            abort(403)
        # The original endpoint now independently checks the session and grant.


def labels():
    if not g.get("user"):
        return {}
    rows = g.db.execute("""SELECT a.id,a.name,a.path FROM apps a LEFT JOIN grants r
                           ON r.app_id=a.id AND r.user_id=?
                           WHERE a.id IN ('filestore','legiview-search')
                           AND (? OR (r.role IS NOT NULL AND a.status='active'))""",
                        (g.user["id"], g.user["manager"]))
    return {r["id"]: r["name"] for r in rows if r["path"] == documents.MOUNTS[r["id"]]}


@bp.get("/libraries")
def directory():
    if not g.user:
        return redirect(url_for("auth.login"), 303)
    uid = g.user["id"]
    items = [row for row in apps.assigned_apps(uid)
             if documents.MOUNTS.get(row["id"]) == row["path"]
             or (row["id"] in available() and row["path"] == "/" + row["id"] + "/")]
    return render_template("libraries.html", items=items, new_tabs=apps_in_new_tabs(g.db, uid))


def choices():
    rows = {r["id"]: dict(r) for r in g.db.execute("SELECT id,path,name,status FROM apps")}
    extra = read(g.db)
    items = {}
    for key in (*documents.NAMES, *extra):
        entry = rows.get(key)
        path = documents.MOUNTS.get(key, "/" + key + "/")
        builtin = key in documents.NAMES
        if builtin and (not entry or not apps.configured(path)):
            continue
        if entry and entry["path"] != path:
            abort(409, "Check the registered document route.")
        spec = extra.get(key)
        state = entry["status"] if entry else "prepared"
        if spec and spec["retired"]:
            state = "retired"
        elif spec and key not in available():
            state = "unavailable"
        # Reject stale forms even after a rename or a change in Module registry.
        revision = op.digest(op.canonical([entry, spec, state]))
        items[key] = dict(key=key, label=entry["name"] if entry else key, state=state, builtin=builtin,
                          path=path, port=current_app.config["APP_PORTS"].get(path), revision=revision)
    return items


def change(items):
    action, key = request.form.get("action"), request.form.get("key")
    fields = {"csrf", "action", "key", "revision"}
    if action in ("register", "rename"):
        fields.add("label")
    elif action == "retire":
        fields.add("confirm")
    elif action not in ("pause", "activate"):
        abort(400)
    if (request.files or request.args or set(request.form) != fields or key not in items
            or any(len(request.form.getlist(k)) != 1 for k in fields)):
        abort(400)
    item = items[key]
    state = item["state"]
    if (request.form["revision"] != item["revision"] or state in ("retired", "unavailable")
            or (item["builtin"] and action != "rename")):
        abort(409, "Reload the collection and review its current status.")
    if action in ("register", "rename"):
        name = apps.app_name(request.form["label"])
        if any(r["name"].casefold() == name.casefold() for r in
               g.db.execute("SELECT name FROM apps WHERE id<>?", (key,))):
            raise Problem("Choose a distinct collection name.")
        if action == "register" and state == "prepared":
            apps.reserve(g.db, key, item["path"], name)
        elif action == "rename" and state in ("active", "disabled", "pending"):
            g.db.execute("UPDATE apps SET name=? WHERE id=?", (name, key))
        else:
            abort(409)
    elif action == "activate" and state in ("pending", "disabled"):
        g.db.execute("UPDATE apps SET status='active' WHERE id=?", (key,))
    elif action == "pause" and state == "active":
        # The existing database triggers clear this viewer's open handles and launches only.
        g.db.execute("UPDATE apps SET status='disabled' WHERE id=?", (key,))
    elif action == "retire" and state == "disabled" and request.form["confirm"] == key:
        g.db.execute("UPDATE document_viewers SET retired=1 WHERE id=?", (key,))
    else:
        abort(409, "Pause the collection before retirement and confirm its permanent ID.")
    audit(g.db, g.user["username"], "Document collection " + action, key)
    return redirect(url_for("libraries.manage"), 303)


@bp.route("/collections", methods=("GET", "POST"))
@manager_required
def manage():
    items = choices()
    if request.method == "POST":
        return change(items)
    return render_template("manage_libraries.html", items=list(items.values()))


def install(app, store):
    app.extensions["viewer_bindings"] = store.viewer_bindings
    app.register_blueprint(bp)
    app.before_request(guard)
    app.jinja_env.globals.update(library_labels=labels, rc_kind=lambda key:
                                 "Document search" if reserved(key) else apps.kind(key))
