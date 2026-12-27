"""Offline supervisor checks. The isolated install rehearsal exercises real workers."""
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
from subprocess import TimeoutExpired
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import MagicMock, Mock, call, patch

from deploy.console_install import workers as w


class GuidedSite(TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = self.base / "console"
        self.state = self.base / "site"
        self.proxy = self.base / "proxy"
        self.keys = self.base / "separate" / "keys"
        self.target = self.root / "candidate"
        for directory in (self.root, self.state, self.proxy, self.keys.parent, self.keys, self.target):
            directory.mkdir(mode=0o700)
        self.enterContext(patch.object(w, "ROOT", self.root))
        self.enterContext(patch.object(w, "_installed"))
        self.enterContext(patch.object(w.profile, "private_acl"))
        self.enterContext(patch.object(w.profile, "nginx", return_value=b"proxy"))
        self.invoke = self.enterContext(patch.object(w.op, "invoke"))
        kit = b"inert kit"
        self.sha = w.op.digest(kit)
        self.receipt = "a" * 64
        self.record = dict(action="install", previous=None, kit=self.sha)
        token = self.state / "proxy.key"
        self.host = dict(origin="https://site.invalid", manager="https://site.invalid", port=15250,
                         proxy_file=str(token), directory_file=str(self.state / "directory.key"),
                         installation="synthetic", cases=str(self.state / "cases"), sources={})
        self.current = self.enterContext(patch.object(w.op, "current", return_value=(self.record, self.host, {})))
        self.cfg = dict(self.host, release=str(self.target / "release"), manifest="b"*64)
        self.enterContext(patch.object(w.profile, "load", return_value=self.cfg))
        w.profile.write_new(self.root / "ResearchConsole.pyz", kit)
        w.profile.write_new(self.state / "host.json", w.op.canonical(self.host))
        w.profile.write_new(self.proxy / "nginx.conf", b"proxy")
        w.profile.write_new(token, b"x" * 43)
        w.profile.write_new(self.proxy / "nginx-key.conf", b"proxy_set_header X-RC-Proxy " + b"x"*43 + b";\n")

    def verify(self):
        return w.preflight(self.sha, self.receipt, self.keys)

    def test_preflight_checks_both_accounts_and_selected_host_without_launch(self):
        self.assertEqual(self.verify(), self.cfg)
        self.assertEqual(self.current.call_args_list, 2 * [call(self.target, self.receipt, active=False)])
        account, report = [item.args[0] for item in self.invoke.call_args_list]
        self.assertEqual(account, ["-IB", self.root / "identity/setup_console.py", "verify",
                                   "--state", self.state, "--keys", self.keys])
        self.assertEqual(report, ["-IB", self.root / "deploy/console_install/prepare.py", "check",
                                  "--kit", self.root / "ResearchConsole.pyz", "--sha256", self.sha,
                                  "--target", self.target, "--pin", self.receipt])

    def test_kit_profile_and_proxy_drift_stop_before_start(self):
        with self.assertRaises(w.op.Refused):
            w.preflight("c"*64, self.receipt, self.keys)
        with self.assertRaises(w.op.Refused):
            w.preflight(self.sha, self.receipt, self.state)
        with patch.dict(self.record, previous={"other": 1}), self.assertRaises(w.op.Refused):
            self.verify()
        with patch.dict(self.cfg, origin="https://other.invalid"), self.assertRaises(w.op.Refused):
            self.verify()
        with patch.dict(self.host, port=9000), self.assertRaises(w.op.Refused):
            self.verify()
        key = self.proxy / "nginx-key.conf"
        key.write_bytes(b"changed credential")
        with self.assertRaisesRegex(w.op.Refused, "Proxy files"):
            self.verify()
        key.unlink()
        with self.assertRaisesRegex(w.op.Refused, "stage the proxy key"):
            self.verify()
        self.invoke.assert_not_called()

    def test_reject_real_site_and_changed_training_manifest(self):
        policy = self.state / "identity.json"
        w.profile.write_new(policy, w.op.canonical({"sample": None}))
        with patch.object(w, "_start") as start, self.assertRaisesRegex(w.op.Refused, "training site"):
            w._pair(self.cfg, self.keys, lambda: False)
        start.assert_not_called()
        sample = self.state / "rc-fictional"
        sample.mkdir(mode=0o700)
        manifest = sample / "fictional.json"
        w.profile.write_new(manifest, b"demo")
        policy.write_bytes(w.op.canonical({"sample": w.op.digest(b"demo")}))
        cfg = dict(self.cfg, sources={key: {} for key in ("irs", "union", "cfor")})
        w._training(cfg, self.state)
        manifest.write_bytes(b"changed")
        with self.assertRaises(w.op.Refused):
            w._training(cfg, self.state)

    def test_training_environment_filters_proxies_and_ambient_configuration(self):
        cert = self.base / "training.crt"
        w.profile.write_new(cert, b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n")
        ambient = {"SSL_CERT_FILE": str(cert), "SSL_CERT_DIR": "other", "RC_SITE_443": "0",
                   "PYTHONPATH": "unsafe", "USERMGR_APP_PORTS": "unsafe", "HTTPS_PROXY": "unsafe"}
        with patch.dict(os.environ, ambient, clear=True), patch.object(w.sys, "platform", "linux"):
            self.assertEqual(w._environment(False), {})
            self.assertEqual(w._environment(True), {"SSL_CERT_FILE": str(cert)})
            cert.write_bytes(b"unexpected")
            with self.assertRaises(w.op.Refused):
                w._environment(True)


class WorkerLifecycle(TestCase):
    def setUp(self):
        self.output = self.enterContext(redirect_stdout(StringIO()))
        self.enterContext(patch.object(w.time, "sleep"))
        self.start = self.enterContext(patch.object(w, "_start"))
        self.training = self.enterContext(patch.object(w, "_training"))
        self.available = self.enterContext(patch.object(w, "_available"))
        self.enterContext(patch.object(w, "_environment", return_value={}))
        self.verify = self.enterContext(patch.object(w, "preflight", return_value={}))

    def test_partial_startup_stops_only_the_child_we_started(self):
        first = Mock()
        self.start.side_effect = [first, OSError]
        with self.assertRaises(OSError):
            w.supervise("kit", "pin", None, lambda: False)
        first.stdin.close.assert_called_once()
        first.wait.assert_called_once()
        first.kill.assert_not_called()

    def test_occupied_port_never_starts_workers(self):
        self.available.side_effect = w.op.Refused("occupied")
        with self.assertRaises(w.op.Refused):
            w.supervise("kit", "pin", None, lambda: False)
        self.start.assert_not_called()

    def test_probes_only_loopback_with_no_credentials_and_require_unsigned_denial(self):
        cfg = dict(origin="https://trial.invalid", manager="https://trial.invalid")
        account, report = MagicMock(), MagicMock()
        for connection, status in ((account, 200), (report, 403)):
            response = connection.getresponse.return_value.__enter__.return_value
            response.status = status
            response.getheader.side_effect = {"Cache-Control": "no-store"}.get
            response.read.return_value = b'{"service":"usermgr","status":"up"}'
        with patch.object(w, "HTTPConnection", side_effect=[account, report]) as connect:
            self.assertTrue(w._ready(cfg))
            self.assertEqual(connect.call_args_list, [call("127.0.0.1", 5190, timeout=2),
                                                       call("127.0.0.1", 15250, timeout=2)])
        for connection, authority in ((account, "trial.invalid"), (report, "trial.invalid:8453")):
            self.assertEqual(connection.putheader.call_args_list,
                             [call("Host", authority), call("Connection", "close")])
            connection.close.assert_called_once()
        response.status = 200
        with patch.object(w, "HTTPConnection", side_effect=[account, report]):
            self.assertFalse(w._ready(cfg))
        account.getresponse.return_value.__enter__.return_value.getheader.side_effect = {"Set-Cookie": "x"}.get
        with patch.object(w, "HTTPConnection", side_effect=[account]):
            self.assertFalse(w._ready(cfg))

    def test_failed_workers_are_reaped_and_rechecked_with_a_finite_budget(self):
        children = [Mock() for _ in range(6)]
        self.start.side_effect = children
        with self.assertRaisesRegex(w.op.Refused, "limit"):
            w.supervise("kit", "pin", None, lambda: False)
        self.assertEqual(self.verify.call_count, 3)
        self.assertNotIn(w.READY, self.output.getvalue())
        for child in children:
            child.stdin.close.assert_called_once()
            child.wait.assert_called_once()

    def test_normal_interrupt_closes_both_pipes_and_waits_without_restarting(self):
        pair = [Mock(), Mock()]
        for child in pair:
            child.poll.return_value = None
        self.start.side_effect = pair
        with patch.object(w, "_ready", return_value=True):
            w.supervise("kit", "pin", None, lambda: w.READY in self.output.getvalue())
        self.assertEqual(self.verify.call_count, 1)
        self.assertIn(w.READY, self.output.getvalue())
        for child in pair:
            child.stdin.close.assert_called_once()
            child.wait.assert_called_once()
            child.kill.assert_not_called()

    def test_stuck_worker_is_killed_after_timeout(self):
        child = Mock()
        child.wait.side_effect = [TimeoutExpired("child", 15), 0]
        w._stop([child])
        child.kill.assert_called_once()
        self.assertEqual(child.wait.call_count, 2)
