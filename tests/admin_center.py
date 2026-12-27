"""Run python -IB tests/admin_center.py [--browser] with the identity dependencies.

All users, sessions, keys, app grants and route configurations are disposable.
A Chromium run uses intercepted WSGI requests over stdio, without a listener.
"""
import argparse
from contextlib import chdir
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from threading import Timer
from unittest.mock import patch
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
IDENTITY = ROOT / "identity"
ORIGIN = "https://accounts.invalid"
HOME = "/usermgr/"
LOGIN, CENTER, USERS, REGISTRY, ACCOUNT, ACTIVITY = (
    HOME + s for s in ("login", "administration", "users", "apps", "account", "audit"))
FACTOR = ACCOUNT + "/two-step"
CSRF = re.compile(r'name="csrf" value="([^"]+)"')
FRESH = "/fresh-index/"


def restrict(root):
    def audit(event, args):
        if event in ("socket.connect", "socket.getaddrinfo", "socket.bind", "socket.sendto",
                     "os.system", "subprocess.Popen"):
            raise PermissionError("Offline test")
        if event == "open" and not isinstance(args[0], int):
            path = Path(os.fsdecode(args[0]))
            if path.name.startswith(".env") or (
                    args[2] & (os.O_CREAT | os.O_WRONLY | os.O_RDWR | os.O_TRUNC)
                    and not path.resolve().is_relative_to(root)):
                raise PermissionError("Only disposable account fixtures")
    sys.addaudithook(audit)


def page(client, path, status=200):
    reply = client.get(path, base_url=ORIGIN)
    assert reply.status_code == status, (path, reply.status_code)
    assert reply.cache_control.no_store and "form-action 'self'" in reply.headers["Content-Security-Policy"]
    assert "<script" not in reply.text and "UserMgr" not in reply.text
    return reply.text


def post(client, endpoint, source, status=303, *, origin=ORIGIN, **fields):
    data = dict(csrf=CSRF.search(source)[1]) | fields
    reply = client.post(endpoint, base_url=ORIGIN, data=data, headers={"Origin": origin})
    assert reply.status_code == status and reply.cache_control.no_store, (endpoint, reply.status_code)
    return reply


def fixture(root):
    sys.path.insert(0, str(IDENTITY))
    import usermgr
    from usermgr import apps, auth
    from usermgr.store import Store, create_user, keygen

    assert Path(usermgr.__file__).resolve() == IDENTITY / "usermgr/__init__.py"
    key = root / "vault/synthetic.key"
    keygen(key)
    store = Store(root / "data/synthetic.db", key)
    people = {"operator": store.initialize("operator")[0]}
    password = secrets.token_urlsafe(32)
    encoded = auth.hasher.hash(password)
    with store.transaction() as db:
        for name in ("reader", "curator"):
            people[name] = create_user(db, name)[0]
        db.execute("UPDATE users SET password=?,factor='',invitation=NULL,expires=NULL", (encoded,))
        for name, path in apps.ROUTES.items():
            if name != "edscanner":
                db.execute("INSERT INTO apps(id,name,path,status) VALUES(?,?,?,?)",
                           (name, "Example " + name, path, "disabled" if name == "irs990" else "active"))
        db.execute("INSERT INTO apps(id,name,path,status) VALUES('sample','Reports & <records>','/sample/','active')")
        for user, app_id, role in (("operator", "research-console", "User"), ("reader", "filestore", "User"),
                                   ("reader", "irs990", "User"), ("curator", "cfor", "Admin"),
                                   ("curator", "sample", "User")):
            db.execute("INSERT INTO grants VALUES(?,?,?)", (people[user], app_id, role))

    paths = (*apps.ROUTES.values(), "/sample/", "/invite/", FRESH)
    os.environ["USERMGR_APP_PORTS"] = json.dumps({p: 9000 + i for i, p in enumerate(paths)})
    app = usermgr.create_app(store, ORIGIN)
    app.config.update(TESTING=True, SERVER_NAME="accounts.invalid", PREFERRED_URL_SCHEME="https")
    for name in app.jinja_env.list_templates():
        app.jinja_env.get_template(name)

    def login(name):
        client = app.test_client()
        html = page(client, LOGIN)
        assert "Research Console" in html and "workspace-v1.css" in html
        post(client, LOGIN, html, username=name, password=password)
        return client

    return app, people, password, login


def verify(app, people, password, login):
    import pyotp
    from usermgr import auth

    owner = login("operator")
    ordinary, admin = login("reader"), login("curator")
    for path in (CENTER, USERS, ACTIVITY, REGISTRY):
        page(app.test_client(), path, 303)
        page(ordinary, path, 403)
        page(admin, path, 403)
    landing = page(owner, CENTER)
    assert "Administration center" in landing and "pending approval" not in landing
    assert "Administration center" not in page(admin, HOME)
    assert "Reports &amp; &lt;records&gt;" in page(admin, HOME)
    assert "/launch/research-console" in page(owner, HOME)
    assert "/launch/research-console" not in page(ordinary, HOME)
    reader = USERS + "/" + people["reader"]
    for who in (owner, ordinary, admin):
        details = page(who, ACCOUNT)
        assert details.index('id="two-factor"') < details.index("Navigation preferences")
        assert 'value="start_2fa"' in details
    details = page(owner, ACCOUNT)
    post(owner, ACCOUNT, details, 403, action="start_2fa", csrf="invalid")
    post(owner, ACCOUNT, details, action="start_2fa")
    setup = page(owner, FACTOR)
    otp = pyotp.TOTP(re.search(r'id="factor">([^<]+)', setup)[1])
    now = auth.now()
    post(owner, FACTOR, setup, action="enable", current=password, otp=otp.at(now))
    assert "Turn off two-step verification" in page(owner, ACCOUNT)
    assert "2FA on" in page(owner, USERS + "/" + people["operator"])
    with patch.object(auth, "now", return_value=now + 30):
        post(owner, FACTOR, page(owner, FACTOR), action="disable", current=password, otp=otp.at(now + 30))
    assert "Two-step verification is off." in page(owner, ACCOUNT)
    registry = page(owner, REGISTRY)
    assert "SIST2" in registry and "/fresh-index/" in registry and 'value="edscanner" readonly' in registry
    rejected = dict(method="manual", name="Rejected", path=FRESH, app_id="wrong")
    post(owner, REGISTRY, registry, 403, csrf="invalid", **rejected)
    post(owner, REGISTRY, registry, 403, origin="https://other.invalid", **rejected)
    post(admin, REGISTRY, page(admin, ACCOUNT), 403, **rejected)
    post(owner, REGISTRY, registry, 400, **(rejected | {"path": "/edscanner/"}))
    post(owner, REGISTRY, registry, 400, **(rejected | {"app_id": "edscanner"}))
    assert 'data-registration="wrong"' not in page(owner, REGISTRY)
    invitation = post(owner, REGISTRY, registry, 200, method="token", app_id="connector", path="/invite/")
    token = re.search(r'<code class="secret">([^<]+)', invitation.text)[1]
    submitted = dict(path="/invite/", name="Example connector", app_id="connector")
    for expected in (201, 403):
        api = app.test_client().post(HOME + "api/register", base_url=ORIGIN, json=submitted,
                                     headers={"Authorization": "Bearer " + token})
        assert api.status_code == expected
    pending = page(owner, REGISTRY)
    assert token not in pending and "1 pending approval" in page(owner, CENTER)
    new_form = page(owner, USERS + "/new")
    assert 'name="grant" value="connector"' not in new_form
    new = post(owner, USERS + "/new", new_form, 200, username="new-colleague",
               action="save", grant="sample")
    code = re.search(r'<code class="secret">([^<]+)', new.text)[1]
    assert "24 hours" in new.text and "new-colleague" in page(owner, USERS)
    assert all(code not in page(owner, path) for path in (USERS, ACTIVITY, REGISTRY))
    manager_view = page(owner, USERS + "/" + people["operator"])
    assert 'value="reset"' not in manager_view and 'value="disable"' not in manager_view
    post(owner, REGISTRY + "/connector", pending, action="cancel")
    assert "/launch/filestore" in page(ordinary, HOME) and "/launch/legiview-search" not in page(ordinary, HOME)
    page(ordinary, HOME + "launch/legiview-search", 403)
    row = page(owner, reader)
    assert 'name="grant" value="irs990" checked' in row
    assert 'name="grant" value="filestore" checked' in row
    assert 'name="grant" value="legiview-search" checked' not in row
    version = re.search(r'name="version" value="([0-9]+)"', row)[1]
    changes = dict(action="save", version=version, grant=["irs990", "legiview-search"])
    post(owner, reader, row, **changes)
    post(owner, reader, row, 409, **changes)
    assert "/launch/filestore" not in page(ordinary, HOME) and "/launch/legiview-search" in page(ordinary, HOME)
    page(ordinary, HOME + "launch/filestore", 403)
    post(owner, REGISTRY + "/legiview-search", registry, action="disable")
    assert "/launch/legiview-search" not in page(ordinary, HOME)
    assert 'name="grant" value="legiview-search" checked' in page(owner, reader)
    post(owner, REGISTRY + "/legiview-search", registry, action="enable")
    assert "/launch/legiview-search" in page(ordinary, HOME)
    log = page(owner, ACTIVITY)
    assert "Revoked access" in log and "Granted User" in log and token not in log and password not in log
    print("PASS account manager boundaries, invitations, 2FA changes, protected registration, audit, independent searches and preserved grants")


def exercise(process, lab):
    app, people, _, login = lab
    reader = USERS + "/" + people["reader"]
    users = {"visitor": app.test_client(), "operator": login("operator"), "reader": login("reader")}
    client = users["visitor"]
    allowed = {LOGIN, HOME, CENTER, REGISTRY, USERS, ACCOUNT, ACTIVITY, reader,
               REGISTRY + "/fresh-index", HOME + "static/style.css", HOME + "static/workspace-v1.css",
               HOME + "static/workspace-v1.svg"}
    def reply(value):
        process.stdin.write(json.dumps(value) + "\n")
        process.stdin.flush()

    reply(dict(origin=ORIGIN, reader=reader))
    complete = False
    for line in process.stdout:
        msg = json.loads(line)
        if msg == {"complete": True}:
            complete = True
            break
        if "role" in msg:
            client = users[msg["role"]]
            reply({})
            continue
        target = urlsplit(msg["url"])
        assert msg["url"].startswith(ORIGIN + HOME) and target.path in allowed and not target.fragment
        assert not target.query or target.path == USERS and target.query == "q=reader"
        if msg["method"] == "POST":
            assert client is users["operator"] and target.path in (reader, REGISTRY, REGISTRY + "/fresh-index")
            assert msg["origin"] == ORIGIN
            result = client.post(target.path, base_url=ORIGIN, data=msg["data"],
                                 headers={"Origin": ORIGIN}, content_type="application/x-www-form-urlencoded")
            assert result.status_code == 303 and result.location in {REGISTRY, USERS}
            # Chromium cannot intercept the second hop of an offline 303.
            # Follow just this verified, local GET in the same synthetic jar.
            result = client.get(result.location, base_url=ORIGIN)
            assert result.status_code == 200
        else:
            assert msg["method"] == "GET" and not msg["data"]
            result = client.get(target.path, base_url=ORIGIN, query_string=target.query)
            assert result.status_code == 200, (target.path, result.status_code)
        # Each synthetic role has its own cookie jar in the WSGI harness.
        assert result.cache_control.no_store
        headers = {k: v for k, v in result.headers if k.lower() != "set-cookie"}
        reply(dict(status=result.status_code, headers=headers, body=result.get_data(as_text=True)))
    assert process.wait(timeout=10) == 0 and complete
    assert 'name="grant" value="irs990" checked' in page(users["operator"], reader)
    assert "Granted Admin" in page(users["operator"], ACTIVITY)
    page(users["reader"], CENTER, 403)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", action="store_true")
    parser.add_argument("--executable", type=Path)
    args = parser.parse_args()
    if not __debug__ or not sys.flags.isolated or not sys.flags.dont_write_bytecode:
        raise SystemExit("Use python -IB with the identity requirements")
    cache = Path.home() / "AppData/Local/ms-playwright"
    binary = args.executable or max(cache.glob("chromium-*/chrome-win64/chrome.exe"), default=None)
    node = shutil.which("node")
    if args.browser and (not node or not binary or not binary.is_file()):
        raise SystemExit("Install Node, Playwright and Chromium or use --executable")
    base = ROOT / ".local"
    base.mkdir(exist_ok=True)
    assert base.resolve(strict=True) == base
    with tempfile.TemporaryDirectory(dir=base, prefix=".rc-admin-") as temp, chdir(temp):
        env = {k: v for k, v in os.environ.items()
               if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "PROGRAMFILES"}}
        env.update(TEMP=temp, TMP=temp, TMPDIR=temp, HOME=temp, USERPROFILE=temp, APPDATA=temp, LOCALAPPDATA=temp,
                   PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD="1")
        process = None
        if args.browser:
            command = [node, Path(__file__).with_suffix(".cjs").resolve(), binary.resolve()]
            process = subprocess.Popen(command, cwd=temp, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       text=True, encoding="utf-8")
            timer = Timer(120, process.kill)
            timer.start()
        try:
            restrict(Path(temp))
            with patch.dict(os.environ, env, clear=True), patch.object(tempfile, "tempdir", temp):
                lab = fixture(Path(temp))
                verify(*lab)
                if process:
                    exercise(process, lab)
        finally:
            if process:
                timer.cancel()
                process.stdin.close()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                process.stdout.close()


if __name__ == "__main__":
    main()
