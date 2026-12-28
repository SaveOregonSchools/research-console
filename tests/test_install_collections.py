"""Fictional combined installations. No actual service listener, credential or document."""
from contextlib import closing, redirect_stdout
from io import StringIO
import os
import re
import sqlite3
import sys
import time
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from deploy.console_install import bundle, documents, prepare as op
from deploy.single_host import profile
import test_accounts_proxy as edge
import test_install_documents as fixtures


MANAGE = "/usermgr/collections"
DIRECTORY = "/usermgr/libraries"
SITE = "https://training.invalid"
ONE, TWO = "docs-county", "docs-minutes"


def token(key):
    return (key * 43)[:43]


def descriptor(key=ONE, port=8601):
    return dict(schema=1, id=key, origin=SITE, root_id="index-" + key, port=port,
                protocol="rc-recheck/v1", recheck_sha256=op.digest(token(key).encode()))


class Portable(TestCase):
    def test_package_and_edge_allow_only_reviewed_routes(self):
        for name in ("identity/usermgr/libraries.py", "docs/Configurable-collections.md",
                     "identity/usermgr/templates/libraries.html", "identity/usermgr/templates/manage_libraries.html"):
            self.assertIn(name, bundle.OPERATIONS)
            self.assertTrue(bundle.source(name))
        for path in (MANAGE, DIRECTORY):
            for method in ("GET", "HEAD"):
                self.assertEqual(edge.decision(method, path, config=edge.SITE), 0)
            self.assertNotEqual(edge.decision("GET", path + "?url=other", config=edge.SITE), 0)
        self.assertEqual(edge.decision("POST", MANAGE, edge.FORM, config=edge.SITE), 0)
        self.assertNotEqual(edge.decision("POST", DIRECTORY, edge.FORM, config=edge.SITE), 0)
        self.assertNotEqual(edge.decision("POST", MANAGE, edge.FORM | {"Origin": SITE}, config=edge.SITE), 0)


class Site(TestCase):
    # Reuse the real first-install flow and schema. The disposable database uses
    # SQLite here. The separate installed-environment rehearsal checks SQLCipher.
    setUpClass = classmethod(fixtures.Accounts.setUpClass.__func__)
    setUp = fixtures.Accounts.setUp
    invoke = fixtures.Accounts.invoke
    current = fixtures.Accounts.current
    grants = fixtures.Accounts.grants
    connect = fixtures.Accounts.connect

    def approval(self, value):
        path = self.parent / (str(uuid4()) + ".json")
        profile.write_new(path, op.canonical(value))
        return path

    def command(self, value):
        path = self.approval(value)
        args = ["setup_console.py", "add-viewer", "--state", str(self.state), "--keys", str(self.keys),
                "--viewer", str(path)]
        # Only replace the CLI's process controls. Filesystem owner checks
        # still use the real test identity on Linux.
        process = SimpleNamespace(name=os.name, path=os.path, environ=os.environ,
                                  geteuid=lambda: 1000, umask=lambda _: None)
        with patch.object(sys, "argv", args), patch.object(self.setup, "os", process), \
                redirect_stdout(StringIO()) as text:
            self.setup.main()
        self.assertNotIn(value["recheck_sha256"], text.getvalue())

    def start(self):
        self.store, origin = self.setup.load(self.state, self.keys, verify=True)
        self.app = self.setup.application(self.store, origin=origin)
        self.app.testing = True
        self.client = self.app.test_client(use_cookies=False)

    def identities(self):
        self.users = {}
        now = int(time.time())
        with self.store.transaction() as db:
            manager = db.execute("SELECT id FROM users WHERE manager=1").fetchone()[0]
            db.execute("UPDATE users SET password='fixture',factor='',invitation=NULL,expires=NULL WHERE id=?",
                       (manager,))
            self.users["manager"] = manager
            for user in ("reader", "other"):
                self.users[user] = str(uuid4())
                db.execute("INSERT INTO users(id,username,password,factor) VALUES(?,?,'fixture','')",
                           (self.users[user], user))
            for user, uid in self.users.items():
                db.execute("INSERT INTO sessions VALUES(?,?,?,?,?,NULL)",
                           (op.digest(token(user).encode()), uid, now, now, now + 1800))

    def request(self, path, data=None, user="manager", headers=None, status=200):
        values = {}
        if user:
            values["Cookie"] = "__Secure-usermgr=" + token(user)
        if data is not None:
            values["Origin"] = SITE
            data = {"csrf": op.digest(("form/" + token(user)).encode()), **data}
        result = self.client.open(path, method="POST" if data is not None else "GET", data=data,
                                  base_url=SITE, headers=values | (headers or {}))
        self.assertEqual(result.status_code, status, path)
        return result

    def form(self, key, action, **values):
        raw = self.request(MANAGE).get_data(as_text=True)
        tag = r'name="key" value="' + re.escape(key) + r'">\s*<input type="hidden" name="revision" value="([a-f0-9]{64})"'
        return dict(key=key, action=action, revision=re.search(tag, raw)[1], **values)

    def change(self, key, action, status=303, **values):
        return self.request(MANAGE, self.form(key, action, **values), status=status)

    def assign(self, *keys):
        uid = self.users["reader"]
        with closing(self.store.open()) as db:
            version = db.execute("SELECT version FROM users WHERE id=?", (uid,)).fetchone()[0]
        self.request("/usermgr/users/" + uid, dict(action="save", version=str(version), grant=list(keys)), status=303)

    def issue(self, key, status=204):
        path = documents.MOUNTS.get(key, "/" + key + "/")
        result = self.request("/internal/check/" + key, user="reader", headers={"X-Original-URI": path}, status=status)
        return result.headers.get("X-UserMgr-Session")

    def recheck(self, key, handle, status=204, secret=None):
        if key in documents.NAMES:
            secret = (self.keys / "documents" / (key + "-recheck")).read_text()
        reply = self.client.post("/usermgr/api/revalidate", base_url=SITE,
                                 headers={"Authorization": "Bearer " + (secret or token(key))},
                                 json=dict(app_id=key, user_id=self.users["reader"], role="User", session_id=handle))
        self.assertEqual(reply.status_code, status)

    def ready(self):
        self.connect(fixtures.BOTH)
        self.command(descriptor())
        self.command(descriptor(TWO, 8602))
        self.start()
        self.identities()
        for key, name in ((ONE, "County collection"), (TWO, "Minutes collection")):
            self.change(key, "register", label=name)
            self.change(key, "activate")

    def test_no_default_sources_or_discovery_and_training_stays_isolated(self):
        self.setup.init(self.state, self.keys, "training.invalid", "setup-user", sample=True)
        self.start()
        self.identities()
        self.assertIn(b"No viewers configured", self.request(MANAGE).data)
        self.assertIn(b"No document searches available", self.request(DIRECTORY).data)
        self.assertNotIn("/docs-county/", self.app.config["APP_PORTS"])
        with self.assertRaises(op.Refused):
            self.command(descriptor())
        with closing(self.store.open()) as db:
            self.assertFalse(db.execute("SELECT 1 FROM sqlite_master WHERE name='document_viewers'").fetchone())

    def test_prepared_viewer_without_either_builtin_and_no_implicit_access(self):
        self.setup.init(self.state, self.keys, "training.invalid", "setup-user", modules=("cfor",))
        self.command(descriptor())
        self.start()
        self.identities()
        self.assertIn(MANAGE.encode(), self.request("/usermgr/documents").data)
        self.assertIn(DIRECTORY.encode(), self.request("/usermgr/connections").data)
        self.assertNotIn(b"Built-in connection", self.request(MANAGE).data)
        self.request(DIRECTORY, user=None, status=303)
        self.request(MANAGE, user="other", status=403)
        form = self.form(ONE, "register", label="County collection")
        self.request(MANAGE, form, user="reader", status=403)
        self.request(MANAGE, form | {"csrf": "invalid"}, status=403)
        self.request(MANAGE, form | {"path": "/other/"}, status=400)
        self.request(MANAGE, form, headers={"Origin": "https://other.invalid"}, status=403)
        for key in (ONE, "alias"):
            self.request("/usermgr/apps", dict(method="manual", name="other", app_id=key, path="/" + ONE + "/"),
                         status=409)
        self.request(MANAGE, form, status=303)
        self.request(MANAGE, form, status=409)
        self.change(ONE, "activate")
        self.assertEqual(self.grants(), {("research-console", "User")})
        self.assertNotIn(b"County collection", self.request(DIRECTORY).data)
        self.request("/usermgr/launch/" + ONE, status=403)
        self.assign(ONE)
        target = self.request("/usermgr/launch/" + ONE, user="reader", status=303)
        self.assertEqual(target.location, SITE + ":8601/docs-county/")
        self.assertIn("Path=/docs-county/", target.headers["Set-Cookie"])
        self.assertNotIn(b"County collection", self.request(DIRECTORY, user="other").data)
        self.assertIn(b"County collection", self.request(DIRECTORY, user="reader").data)

    def test_invalid_reused_or_cross_site_bindings_cannot_be_imported(self):
        policy = self.connect(fixtures.BOTH)
        self.command(descriptor())
        self.start()
        for fields in ({"origin": "https://other.invalid"}, {"url": "/other/"}, {"protocol": "unknown"},
                       {"port": 8444}, {"port": 8601}, {"port": True}, {"root_id": "index-" + ONE},
                       {"id": ONE}, {"id": "docs-../../secret"}, {"id": "legiview-search"},
                       {"recheck_sha256": policy["directory"]}, {"recheck_sha256": descriptor()["recheck_sha256"]},
                       {"recheck_sha256": policy["documents"]["pins"]["filestore-recheck"]}):
            with self.subTest(fields=tuple(fields)), self.assertRaises(op.Refused):
                self.setup.libraries.prepare(self.store, self.approval(descriptor(TWO, 8602) | fields))
        with closing(self.store.open()) as db:
            self.assertEqual(set(self.setup.libraries.read(db)), {ONE})

    def test_independent_revocation_rename_reactivation_and_permanent_retirement(self):
        self.ready()
        self.assign(ONE, TWO, *fixtures.BOTH)
        old = self.issue(ONE)
        retained = {key: self.issue(key) for key in (TWO, *fixtures.BOTH)}
        self.recheck(ONE, old)
        self.recheck(ONE, old, 403, secret=token(TWO))
        self.change(ONE, "rename", label="Revised county")
        self.change(TWO, "rename", label="REVISED COUNTY", status=400)
        self.change("filestore", "rename", label="District records")
        self.assertIn(b"District records", self.request(DIRECTORY, user="reader").data)
        self.assertIn(b"Revised county", self.request("/usermgr/connections", user="reader").data)
        self.assertEqual(self.issue(ONE), old)
        self.assign(TWO, *fixtures.BOTH)
        self.recheck(ONE, old, 403)
        self.assign(ONE, TWO, *fixtures.BOTH)
        self.recheck(ONE, old, 403)
        new = self.issue(ONE)
        self.assertNotEqual(new, old)
        self.change(ONE, "pause")
        self.recheck(ONE, new, 403)
        self.issue(ONE, 403)
        self.assertNotIn(b"Revised county", self.request(DIRECTORY, user="reader").data)
        self.change(ONE, "activate")
        self.recheck(ONE, new, 403)
        self.issue(ONE)
        self.change(ONE, "pause")
        self.change(ONE, "retire", status=409, confirm="wrong-id")
        self.change(ONE, "retire", confirm=ONE)
        self.request("/usermgr/apps/" + ONE, dict(action="enable"), status=403)
        self.start()
        self.assertNotIn(ONE, self.app.config["RECHECK_HASHES"])
        self.request("/usermgr/apps/" + ONE, dict(action="enable"), status=403)
        self.request("/usermgr/launch/" + ONE, user="reader", status=403)
        with self.assertRaises(op.Refused):
            self.command(descriptor())
        for key, handle in retained.items():
            self.recheck(key, handle)
            self.assertEqual(self.issue(key), handle)
        with closing(self.store.open()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM sessions").fetchone()[0], 3)
            self.assertEqual(db.execute("SELECT count(*) FROM grants WHERE app_id=?", (ONE,)).fetchone()[0], 1)
            self.assertTrue(db.execute("SELECT 1 FROM audit WHERE event='Document collection retire'").fetchone())

    def test_changed_binding_refuses_open_handle_and_preserves_other_search(self):
        self.ready()
        self.assign(ONE, TWO)
        old, other = self.issue(ONE), self.issue(TWO)
        with self.store.transaction() as db:
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("UPDATE document_viewers SET port=8699 WHERE id=?", (ONE,))
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("DELETE FROM document_viewers WHERE id=?", (ONE,))
        # Even a stale worker must reject a mismatched live binding.
        self.app.extensions["viewer_bindings"][ONE]["port"] = 8699
        self.recheck(ONE, old, 403)
        self.request("/usermgr/launch/" + ONE, user="reader", status=403)
        self.recheck(TWO, other)
        self.assertNotIn(b"County collection", self.request(DIRECTORY, user="reader").data)
        self.assertIn(b"Minutes collection", self.request(DIRECTORY, user="reader").data)
