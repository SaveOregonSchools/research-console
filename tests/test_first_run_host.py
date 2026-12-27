"""Fresh account creation and final checks using only disposable local fixtures."""
from contextlib import closing, contextmanager
from io import BytesIO, StringIO
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from deploy.console_install import prepare as op
from deploy.single_host import profile
from identity import first_run as host


@contextmanager
def installer(raw, pin, *, out_tty=True, err_tty=True):
    """Use an actual installer pipe, without displaying or persisting an invitation."""
    read, write = os.pipe()
    with os.fdopen(read, "r", encoding="ascii") as stdin:
        with os.fdopen(write, "wb") as sender:
            if len(raw) <= 4096:
                sender.write(raw)
            else:
                # The malformed oversized case would block a small pipe.
                stdin = SimpleNamespace(isatty=stdin.isatty, fileno=stdin.fileno, buffer=BytesIO(raw))
        stdout, stderr = StringIO(), StringIO()
        stdout.isatty = lambda: out_tty
        stderr.isatty = lambda: err_tty
        cli_os = SimpleNamespace(name=os.name, fstat=os.fstat, geteuid=lambda: 1, umask=Mock())
        with patch.multiple(sys, argv=["first_run.py", pin], stdin=stdin, stdout=stdout, stderr=stderr), \
                patch.object(host, "os", cli_os):
            yield stdout, stderr


class FirstAccount(TestCase):
    @classmethod
    def setUpClass(cls):
        # The report-only suite has no native account wheels. Use the actual
        # schema with a synthetic SQLite connection. The installer rehearsal
        # separately checks SQLCipher and the installed Python processes.
        cls.enterClassContext(patch.dict(sys.modules, sqlcipher3=sqlite3, argon2=Mock(),
                                        pyotp=Mock(), qrcode=Mock()))
        cls.enterClassContext(patch.object(sys, "path", [str(host.HERE), *sys.path]))
        import setup_console
        cls.setup = setup_console

    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.home, self.state, self.keys, self.proxy = (self.parent / p for p in ("console", "site", "keys", "proxy"))
        self.home.mkdir(mode=0o700)
        kit = self.home / "ResearchConsole.pyz"
        kit.write_bytes(b"inert release")
        self.pin = op.digest(kit.read_bytes())
        self.plan = dict(home=str(self.home), state=str(self.state), keys=str(self.keys), proxy=str(self.proxy),
                         host="training.invalid", admin="setup-user", modules=["irs990", "cfor"],
                         sources={}, sample=True, sample_grants=False)
        self.enterContext(patch.dict(os.environ))
        for mod in (host, self.setup):
            self.enterContext(patch.multiple(mod, ROOT=self.home, HERE=self.home / "identity"))

        def fixture(store, *, init=False):
            self.assertEqual(store.path, self.state / "accounts/users.db")
            db = sqlite3.connect(store.path, isolation_level=None)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            return db

        self.enterContext(patch.object(self.setup.Store, "open", fixture))
        self.enterContext(patch.object(profile, "private_acl"))
        self.calls = self.enterContext(patch.object(op, "invoke", side_effect=self.invoke))
        self.enterContext(patch.object(op, "current", self.current))

    def invoke(self, command, message):
        if command[2] == "install":
            candidate = self.home / "candidate"
            candidate.mkdir(mode=0o700)
            self.assertEqual(command[command.index("--modules")+1:], self.plan["modules"])
            (candidate / op.RECEIPT).write_bytes(b"fictional receipt")
        if command[2] == "render":
            self.assertEqual(command[-1], self.proxy)
            self.proxy.mkdir(mode=0o700)
            profile.write_new(self.proxy / "nginx.conf", b"fictional include")

    def current(self, path, receipt, *, active):
        self.assertFalse(active)
        self.assertEqual(path, self.home / "candidate")
        self.assertEqual(receipt, op.digest(b"fictional receipt"))
        return (dict(kit=self.pin, action="install", previous=None), op.parse(op.read(self.state / "host.json")),
                {key: dict(state="enabled") for key in self.plan["modules"]})

    def grants(self):
        with closing(sqlite3.connect(self.state / "accounts/users.db")) as db:
            rows = set(db.execute("SELECT app_id, role FROM grants"))
            self.assertEqual(len(rows), db.execute("SELECT count(*) FROM audit WHERE event='Granted User'").fetchone()[0])
            return rows

    def test_trial_without_opt_in_starts_with_only_console(self):
        result = host.install(self.plan, self.pin)
        self.assertEqual(self.grants(), {("research-console", "User")})
        self.assertEqual(result["sample"], op.digest(op.read(self.state / "rc-fictional/fictional.json")))
        self.assertEqual([c.args[0][2] for c in self.calls.call_args_list],
                         ["verify", "install", "verify", "check", "render"])
        self.assertFalse((self.proxy / "nginx-key.conf").exists())
        self.assertNotIn(result["code"], repr(self.calls.call_args_list))
        for file in self.state.rglob("*"):
            if file.is_file():
                self.assertNotIn(result["code"].encode(), file.read_bytes())

    def test_training_only_user_roles_and_no_second_initialization(self):
        self.plan["sample_grants"] = True
        result = host.install(self.plan, self.pin)
        self.assertEqual(self.grants(), {(k, "User") for k in ("research-console", "irs990", "cfor")})
        store, _ = self.setup.load(self.state, self.keys)
        with store.transaction() as db:
            db.execute("DELETE FROM grants WHERE app_id='cfor'")
        with self.assertRaises(op.Refused):
            host._review_account(self.setup, self.state, self.keys, self.plan, result["code"])
        with self.assertRaises(op.Refused):
            host.install(self.plan, self.pin)
        with closing(store.open()) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM grants WHERE app_id='cfor'").fetchone())

    def test_real_mode_selects_only_declared_publications_and_no_source_grants(self):
        source = self.parent / "fiction.db"
        from onboarding_fixture import build
        build("cfor", source)
        before = source.read_bytes()
        self.plan.update(modules=["cfor"], sample=False, sources={"cfor": dict(path=str(source), label="demo-1")})
        result = host.install(self.plan, self.pin)
        self.assertIsNone(result["sample"])
        self.assertEqual(self.grants(), {("research-console", "User")})
        self.assertEqual(op.parse(op.read(self.state / "host.json"))["sources"], self.plan["sources"])
        self.assertFalse((self.state / "rc-fictional").exists())
        self.assertEqual(source.read_bytes(), before)

    def test_reject_unconfirmed_or_cross_mode_seed_before_writes(self):
        for options in (dict(sample_grants=True, modules=("cfor",)), dict(sample=True, sample_grants=1),
                        dict(sample_grants=True, sample=1), dict(sample=True, sample_grants="yes"),
                        dict(sample=1), dict(sample=True, sources={}), dict(modules=("irs990",), sources={})):
            with self.subTest(options=options), self.assertRaises((op.Refused, ValueError)):
                self.setup.init(self.state, self.keys, self.plan["host"], self.plan["admin"], **options)
            self.assertFalse(self.state.exists() or self.keys.exists())

    def test_wrong_kit_and_reused_candidate_refused_up_front(self):
        with self.assertRaises(op.Refused):
            host.install(self.plan, "0" * 64)
        (self.home / "candidate").mkdir(mode=0o700)
        with self.assertRaises(op.Refused):
            host.install(self.plan, self.pin)
        self.calls.assert_not_called()
        self.assertFalse(self.state.exists() or self.keys.exists())

    def test_pipe_to_account_and_receipt(self):
        self.plan["sample_grants"] = True
        with installer(op.canonical(self.plan), self.pin) as (out, err):
            self.assertEqual(host.main(), 0)
        self.assertFalse(err.getvalue())
        lines = out.getvalue().splitlines()
        self.assertIn("Host receipt SHA-256 " + op.digest(b"fictional receipt"), lines)
        self.assertIn("Fictional data SHA-256 " + op.digest(op.read(self.state / "rc-fictional/fictional.json")), lines)
        host._review_account(self.setup, self.state, self.keys, self.plan, lines[-1])

    def test_late_check_failure_withholds_invitation(self):
        with installer(op.canonical(self.plan), self.pin) as (out, err), \
                patch.object(op, "current", side_effect=op.Refused("Changed candidate.")):
            self.assertEqual(host.main(), 1)
        self.assertTrue((self.state / "accounts/users.db").is_file())
        self.assertEqual(out.getvalue(), "")
        self.assertIn("HOLD Changed candidate.", err.getvalue())
        with self.assertRaises(op.Refused):
            host.install(self.plan, self.pin)


class PrivateTerminal(TestCase):
    def execute(self, raw, *, terminal=True, err_tty=True, failure=False):
        value = dict(receipt="a"*64, code="secret-test-code", sample=None)
        err = RuntimeError(value["code"]) if failure else None
        with installer(raw, "b"*64, out_tty=terminal, err_tty=err_tty) as (stdout, stderr), \
                patch.object(host, "install", return_value=value, side_effect=err) as install:
            result = host.main()
        return result, stdout.getvalue(), stderr.getvalue(), install.called

    def test_activation_output_is_private_bounded_and_after_success_only(self):
        plan = op.canonical(dict(admin="operator", host="training.invalid", sample_grants=False, sample=False))
        for raw, tty in ((plan, False), (plan + b"\n", True), (b" " * 16385, True), (b'{"x":1,"x":1}', True)):
            code, out, err, called = self.execute(raw, terminal=tty)
            self.assertEqual(code, 1)
            self.assertFalse(called)
            self.assertNotIn("secret-test-code", out + err)
        self.assertFalse(self.execute(plan, err_tty=False)[3])
        with installer(plan, "b"*64), Path(__file__).open("rb") as redirected, patch.object(sys, "stdin", redirected):
            self.assertFalse(host.terminal())
        code, out, err, called = self.execute(plan, failure=True)
        self.assertEqual(code, 1)
        self.assertTrue(called)
        self.assertNotIn("secret-test-code", out + err)
        code, out, err, called = self.execute(plan)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertTrue(called)
        self.assertIn("https://training.invalid/usermgr/activate", out)
        self.assertEqual(out.count("secret-test-code"), 1)
        self.assertEqual(out.splitlines()[-1], "secret-test-code")
