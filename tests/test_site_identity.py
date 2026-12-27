"""In-process browser routes. Disposable accounts, no listeners or live stores."""
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch


ORIGIN = "https://console.invalid"
HOME = "/usermgr/"
CONSOLE = "research-console"
LAUNCH = HOME + "launch/"
CONNECTIONS = HOME + "connections"
COOKIE = "__Secure-usermgr"
PORTS = {"/research-console/": 8453, "/irs990/": 8446, "/cfor/": 8447,
         "/edscanner/": 8450, "/legiview/": 8451, "/osint/": 8452,
         "/sist2-api/": 8444, "/legiview-search/": 8445, "/other/": 8460}


class SiteIdentity(TestCase):
    @classmethod
    def setUpClass(cls):
        # The normal report-only test environment has no account dependencies.
        # Exercise the actual account schema and request hooks with a disposable
        # SQLite store. Credential verification itself is covered by the HTTPS lab.
        cls.enterClassContext(patch.dict(sys.modules, sqlcipher3=sqlite3, argon2=Mock(),
                                        pyotp=Mock(), qrcode=Mock()))
        from identity.usermgr import apps, auth, console, store
        cls.console, cls.store = console, store
        cls.routes = dict(apps.ROUTES, other="/other/")
        cls.enterClassContext(patch.object(auth, "verify_password", return_value=True))
        cls.enterClassContext(patch.object(auth, "otp_step", return_value=1))

    def setUp(self):
        self.enterContext(patch.dict(os.environ, RC_SITE_443="1", RC_CLEAR_NATIVE_COOKIES="0",
                                     USERMGR_APP_PORTS=json.dumps(PORTS),
                                     USERMGR_RECHECK_HASHES=json.dumps({CONSOLE: "1" * 64})))
        filename = Path(self.enterContext(TemporaryDirectory())) / "synthetic.db"

        def opened():
            db = sqlite3.connect(filename, isolation_level=None)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            return db

        self.fixture = Mock(open=opened)
        self.db = self.enterContext(closing(opened()))
        self.db.executescript(self.store.SCHEMA + self.store.EXTENSIONS + self.store.ACCOUNT_ACCESS)
        self.db.execute("INSERT INTO users(id,username,password,factor) VALUES('u','member','test','')")
        for name, path in self.routes.items():
            self.db.execute("INSERT INTO apps(id,name,path,status) VALUES(?,?,?,'active')", (name, name, path))
            self.db.execute("INSERT INTO grants VALUES('u',?,'User')", (name,))
        self.client = self.console.application(self.fixture, origin=ORIGIN).test_client()

    def get(self, path, **options):
        return self.client.get(path, base_url=ORIGIN, **options)

    def submit(self, path, **data):
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', self.get(path).text)[1]
        return self.client.post(path, base_url=ORIGIN, headers={"Origin": ORIGIN}, data=dict(data, csrf=csrf))

    def login(self, **options):
        return self.submit(HOME + "login", username="member", password="fixture", **options)

    def cookie(self, path):
        return self.client.get_cookie(COOKIE, domain="console.invalid", path=path)

    def confirm(self, app, path):
        # The protected gateway passes only the matching path cookie.
        proxy = self.client.application.test_client(use_cookies=False)
        return proxy.get("/internal/check/" + app, base_url=ORIGIN, headers={
            "X-Original-URI": path, "Cookie": COOKIE + "=" + self.cookie(self.routes[app]).value})

    def test_default_login_and_signed_in_home(self):
        self.assertEqual(self.get(HOME).location, HOME + "login")
        self.assertEqual(self.get(CONNECTIONS).location, HOME + "login")
        response = self.login()
        self.assertEqual(response.location, LAUNCH + CONSOLE + "?handoff=1")
        handoff = self.get(response.location)
        self.assertIn('content="0;url=' + ORIGIN + '/research-console/"', handoff.text)
        self.assertIn("form-action 'self'", handoff.headers["Content-Security-Policy"])
        self.assertEqual(self.confirm(CONSOLE, "/research-console/").status_code, 204)
        self.assertEqual(self.get(HOME + "login").location, HOME)
        self.assertEqual(self.get(HOME).location, LAUNCH + CONSOLE)
        self.assertEqual(self.get(LAUNCH + CONSOLE).location, ORIGIN + "/research-console/")
        self.assertIn('href="' + CONNECTIONS + '"', self.get(HOME + "account").text)
        self.assertIn('href="' + LAUNCH + 'cfor"', self.get(CONNECTIONS).text)
        self.assertEqual(self.get(HOME + "administration").status_code, 403)

    def test_launch_scopes_and_delivery_guard_across_all_registrations(self):
        self.login()
        self.assertIsNone(self.cookie("/"))
        session = self.cookie(HOME).value
        for module, path in self.routes.items():
            with self.subTest(module=module):
                expected = ORIGIN + (":" + str(PORTS[path]) if PORTS[path] in (8444, 8445, 8460) else "") + path
                self.client.delete_cookie(COOKIE, domain="console.invalid", path=path)
                uri = LAUNCH + module
                self.assertEqual(self.client.head(uri, base_url=ORIGIN).status_code, 204)
                self.assertIsNone(self.cookie(path))
                launch = self.get(uri)
                self.assertEqual((launch.status_code, launch.location), (303, expected))
                self.assertEqual(len(launch.headers.getlist("Set-Cookie")), 1)
                cookie = self.cookie(path)
                self.assertEqual(cookie.value, session)
                self.assertTrue(cookie.secure and cookie.http_only and cookie.same_site == "Lax")
                self.assertEqual(self.confirm(module, path + "asset").status_code, 204)
                retry = self.get(uri)
                self.assertIn('href="' + expected + '"', retry.text)
                self.assertIn('href="' + CONNECTIONS + '"', retry.text)
                self.assertNotIn('http-equiv="refresh"', retry.text)
                self.assertEqual(self.confirm(module, path).status_code, 204)
                self.assertIn('content="0;url=' + expected + '"', self.get(uri + "?handoff=1").text)
        self.assertEqual(self.cookie(HOME).value, session)
        self.assertEqual(self.db.execute("SELECT count(*) FROM sessions").fetchone()[0], 1)

    def test_challenge_finishes_before_explicit_module_handoff(self):
        self.db.execute("UPDATE users SET factor='trial'")
        response = self.login(app="cfor")
        self.assertEqual(response.location, HOME + "login/code")
        self.assertIsNone(self.cookie("/cfor/"))
        self.assertEqual(self.get(HOME).location, HOME + "login")
        response = self.submit(response.location, otp="123456")
        self.assertEqual(response.location, LAUNCH + "cfor?handoff=1")
        self.assertIn('content="0;url=' + ORIGIN + '/cfor/"', self.get(response.location).text)

    def test_no_console_grant_retains_connections_and_manager_access(self):
        self.db.execute("DELETE FROM grants WHERE app_id IN ('research-console','filestore')")
        self.db.execute("UPDATE users SET manager=1")
        self.assertEqual(self.login().location, HOME)
        page = self.get(HOME)
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(LAUNCH + CONSOLE, page.text)
        self.assertIsNone(self.cookie("/research-console/"))
        self.assertEqual(self.get(HOME + "administration").status_code, 200)
        self.assertEqual(self.get(LAUNCH + CONSOLE).status_code, 403)
        self.assertEqual(self.get(LAUNCH + "filestore").status_code, 403)
        self.assertEqual(self.get(LAUNCH + "legiview-search").location, ORIGIN + ":8445/legiview-search/")
        self.assertEqual(self.get(LAUNCH + "irs990").location, ORIGIN + "/irs990/")

    def test_revocation_between_home_and_launch_blocks_redirect(self):
        self.login()
        response = self.get(HOME)
        self.db.execute("UPDATE apps SET status='disabled' WHERE id=?", (CONSOLE,))
        self.assertEqual(self.get(response.location).status_code, 403)
        self.assertEqual(self.get(HOME).status_code, 200)
        self.assertEqual(self.confirm(CONSOLE, "/research-console/").status_code, 403)

    def test_preserve_legacy_mode_and_existing_signed_in_session(self):
        with patch.dict(os.environ, RC_SITE_443="0"):
            old = self.console.application(self.fixture, origin=ORIGIN).test_client()
        new, self.client = self.client, old
        self.login()
        self.assertEqual(self.get(HOME).status_code, 200)
        self.assertEqual(self.get(LAUNCH + CONSOLE).location, ORIGIN + ":8453/research-console/")
        old_handle = self.confirm(CONSOLE, "/research-console/").headers["X-UserMgr-Session"]
        new.set_cookie(COOKIE, self.cookie(HOME).value, domain="console.invalid", path=HOME, secure=True)
        self.client = new
        self.assertEqual(self.get(HOME).location, LAUNCH + CONSOLE)
        self.assertEqual(self.get(LAUNCH + CONSOLE).location, ORIGIN + "/research-console/")
        self.assertEqual(self.confirm(CONSOLE, "/research-console/").headers["X-UserMgr-Session"], old_handle)

    def test_invalid_modes_fail_closed(self):
        for mode, origin in (("1", ORIGIN + ":9000"), ("1", ORIGIN + ":443"), ("true", ORIGIN)):
            with patch.dict(os.environ, RC_SITE_443=mode), self.assertRaises(self.store.Problem):
                self.console.application(self.fixture, origin=origin)
        with patch.dict(os.environ, USERMGR_APP_PORTS='{"/other/":8460}'), self.assertRaises(self.store.Problem):
            self.console.application(self.fixture, origin=ORIGIN)
