"""Account-manager views. No engine, container, filesystem or download target from a request."""
import json
import os
from pathlib import Path
import re
import socket
import stat
import time

from flask import Blueprint, abort, g, jsonify, redirect, render_template, request, url_for

from . import apps, component_checks
from .auth import manager_required
from .store import audit

bp = Blueprint("operations", __name__, url_prefix="/usermgr")
COLLECTIONS = {"filestore": "Document library", "legiview-search": "Legislative documents"}
SOCKET = "/run/rc-operations.sock"
CACHE = Path("/var/lib/rc-operations/status.json")
TRIALS = {verb + "-" + key for verb in ("stage", "test") for key in ("browsertrix", "search")}
COMMANDS = {"inventory", "releases", *TRIALS, *("publish-" + key for key in COLLECTIONS)}
TRIAL_RESULTS = {
    "none": "Ready for review",
    "running": "Request in progress. Refresh this page to check the result.",
    "staged": "Download verified. The live version is unchanged.",
    "download": "Download or verification failed. Check free space and registry access before retrying.",
    "verification": "Recheck the image and available space. A fresh download is required.",
    "baseline": "The installed version did not complete the synthetic test. The candidate was not run.",
    "candidate": "The installed version passed. The candidate could not complete the same test.",
    "passed": "Both versions passed the synthetic test. Review the remaining checks before any upgrade.",
    "expired": "The test window expired. Reverify the image before testing again.",
}
TRIAL_BLOCKS = {
    "release": "The approved version needs a matching release check less than seven days old. "
               "A changed upstream version or tag requires a new review.",
    "busy": "Wait for backup or publication to finish and refresh inventory.",
    "baseline": "Installed components do not match the reviewed test environment.",
    "": "",
}
RESULTS = {"queued": "Request accepted. Refresh this page shortly to see the result.",
           "busy": "A check is in progress or was just requested. Try again later.",
           "unavailable": "The operations service is unavailable. No automatic retry was requested.",
           "registered": "Registration submitted for review. Assign access separately after approval.",
           "invalid": "The offline report could not be read. Check its format and release dates."}


def enabled():
    return os.name == "posix" and os.getenv("RC_OPERATIONS") == "1"


def snapshot():
    if not enabled():
        return {}
    try:
        fd = os.open(CACHE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if (info.st_uid != 0 or info.st_nlink != 1 or info.st_mode != stat.S_IFREG | 0o640
                    or info.st_size > 65536 or CACHE.resolve(strict=True) != CACHE):
                return {}
            obj = json.loads(f.read(65537))
        if (type(obj) is dict and obj.get("schema") == 1 and type(obj.get("observed")) is int
                and type(obj.get("inventory")) is dict and type(obj.get("collections")) is dict):
            return obj
    except (ValueError, OSError, RecursionError):
        pass
    return {}


def enqueue(action):
    if action not in COMMANDS or not enabled():
        return "unavailable"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(1.5)
            stream.connect(SOCKET)
            stream.sendall((action + "\n").encode("ascii"))
            stream.shutdown(socket.SHUT_WR)
            reply = stream.recv(32)
            return {b"queued\n": "queued", b"busy\n": "busy"}.get(reply, "unavailable")
    except OSError:
        return "unavailable"


def form(*keys):
    if (set(request.form) != {"csrf", "action", *keys} or request.files
            or any(len(request.form.getlist(k)) != 1 for k in request.form)):
        abort(400)


def submit(action, page):
    result = enqueue(action)
    audit(g.db, g.user["username"], "Operations request " + result, action)
    return redirect(url_for("operations." + page, result=result), 303)


def fresh(state):
    return bool(state and 0 <= time.time() - state["observed"] < 600)


def trials(state):
    """Only fixed public fields from the host service enter the report and forms."""
    rows = {}
    data = state.get("labs")
    if type(data) is not dict:
        return rows
    for key in ("browsertrix", "search"):
        row = data.get(key)
        if type(row) is not dict:
            continue
        if not (all(type(row.get(k)) is str and re.fullmatch("sha256:[0-9a-f]{64}", row[k])
                    for k in ("manifest", "image", "config"))
                and type(row.get("version")) is str and re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){2}", row["version"])
                and all(type(row.get(k)) is int and 0 <= row[k] <= 253402300799 for k in ("staged", "tested"))
                and type(row.get("result")) is str and row["result"] in TRIAL_RESULTS
                and type(row.get("blocked")) is str and row["blocked"] in TRIAL_BLOCKS):
            continue
        expected = ("test-" if row["staged"] and row["result"] != "expired" else "stage-") + key
        action = expected if row.get("action") == expected and not row["blocked"] else ""
        rows[key] = dict(version=row["version"], image=row["image"], manifest=row["manifest"], config=row["config"],
                         result=row["result"], blocked=row["blocked"], staged=row["staged"], tested=row["tested"],
                         action=action)
    return rows


@bp.route("/documents", methods=("GET", "POST"))
@manager_required
def documents():
    state = snapshot()
    records = {row["id"]: dict(row) for row in g.db.execute("""
        SELECT a.id, a.path, a.status,
          (SELECT count(*) FROM grants WHERE app_id=a.id) AS members,
          (SELECT role FROM grants WHERE app_id=a.id AND user_id=?) AS role
        FROM apps a WHERE a.id IN ('filestore','legiview-search')""", (g.user["id"],))}
    items = []
    for key, label in COLLECTIONS.items():
        current = records.get(key, {})
        row = state.get("collections", {}).get(key, {})
        prepared = apps.configured(apps.ROUTES[key])
        assigned = current.get("status") == "active" and current.get("path") == apps.ROUTES[key]
        items.append(dict(key=key, label=label, registration=current, configured=prepared, status=row,
                          may_publish=bool(prepared and assigned and current.get("role") == "Admin"
                                           and fresh(state) and row.get("pending") is True
                                           and row.get("ready") is True and not state.get("blocked"))))
    if request.method == "POST":
        action = request.form.get("action")
        if action == "inventory":
            form()
            return submit(action, "documents")
        if action not in ("register", "publish"):
            abort(400)
        form("source")
        source = request.form["source"]
        if source not in COLLECTIONS:
            abort(400)
        item = next(v for v in items if v["key"] == source)
        if action == "register":
            if item["registration"] or not item["configured"]:
                abort(409)
            apps.reserve(g.db, source, apps.ROUTES[source], item["label"])
            audit(g.db, g.user["username"], "Submitted document registration", source)
            return redirect(url_for("operations.documents", result="registered"), 303)
        if not item["may_publish"]:
            abort(403)
        return submit("publish-" + source, "documents")
    return render_template("documents.html", collections=items, state=state, available=enabled(),
                           fresh=fresh(state), notice=RESULTS.get(request.args.get("result")))


@bp.route("/updates", methods=("GET", "POST"))
@manager_required
def updates():
    state = snapshot()
    catalog = state.get("catalog")
    inventory = state.get("inventory", {})
    labs = trials(state)
    offline = False
    notice = RESULTS.get(request.args.get("result"))
    if request.method == "POST":
        action = request.form.get("action")
        if action in ("releases", "inventory"):
            form()
            return submit(action, "updates")
        if action in TRIALS:
            form("manifest")
            trial = labs.get(action.split("-", 1)[1], {})
            if not (enabled() and fresh(state) and state.get("blocked") is False
                    and trial.get("action") == action and request.form["manifest"] == trial["manifest"]):
                abort(409)
            return submit(action, "updates")
        if action != "offline":
            abort(400)
        form("catalog")
        try:
            catalog = component_checks.load_offline(request.form["catalog"].encode("utf-8"))
            offline = True
        except ValueError:
            notice = RESULTS["invalid"]
    try:
        rows = component_checks.report(inventory, catalog)
    except (ValueError, TypeError, KeyError):
        rows = component_checks.report({}, None)
        notice = "The recorded catalog is unavailable. Request a new check."
    if state.get("crawler_hold") is True:
        for row in rows:
            if row["key"] == "browsertrix":
                row.update(state="review", compatibility="The installed reader rejected the CDXJ index "
                           "in a synthetic capture. Verify archive support before upgrading.",
                           action="Repeat the isolated capture and reader checks after fixing index support.")
    if request.method == "GET" and request.args.get("export") == "catalog":
        if not catalog or catalog.get("offline") is not False:
            abort(404)
        response = jsonify(component_checks.validate_catalog(catalog))
        response.headers["Content-Disposition"] = 'attachment; filename="component-catalog.json"'
        return response
    if request.method == "GET" and request.args.get("export") == "json":
        response = jsonify(schema=1, observed=state.get("observed"), components=rows, trials=labs)
        response.headers["Content-Disposition"] = 'attachment; filename="component-review.json"'
        return response
    return render_template("updates.html", rows=rows, state=state, available=enabled(), offline=offline,
                           labs=labs, trial_results=TRIAL_RESULTS, trial_blocks=TRIAL_BLOCKS,
                           fresh=fresh(state), notice=notice, collections=COLLECTIONS)
