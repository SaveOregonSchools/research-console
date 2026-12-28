"""Offline service plans never activate a site or include a private credential."""
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import patch

from deploy.console_install import prepare as op, services as plan


class ServicePlan(TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.home = self.base / "console"
        self.args = SimpleNamespace(listen="127.0.0.1", allow=["127.0.0.1/32"],
                                    pin="b"*64, sha256="a"*64, keys=None, proxy_user=None,
                                    edge_root=None, output=self.base / "review",
                                    certificate=self.base / "cert.crt", private_key=self.base / "cert.key")
        self.cfg = dict(manager="https://example.invalid", origin="https://example.invalid", sources={})
        self.enterContext(patch.object(plan, "ROOT", self.home))
        self.enterContext(patch.object(plan.profile, "private_acl"))
        self.validate = self.enterContext(patch.object(plan.workers, "preflight", return_value=self.cfg))
        self.enterContext(patch.object(plan.documents, "verify", return_value=()))
        self.pair = self.enterContext(patch.object(plan, "tls", wraps=plan.tls))

    def test_private_listeners_and_client_ranges_only(self):
        self.assertEqual(plan.networks(self.args.listen, self.args.allow), (self.args.listen, self.args.allow))
        for ip, nets in (("0.0.0.0", ["0.0.0.0/0"]), ("127.0.0.1", []), ("::1", ["::1/128"]),
                         ("127.0.0.1", ["127.0.0.1/32"]*2), ("127.0.0.1", ["127.0.0.2/32"]),
                         ("127.0.0.1", ["0.0.0.0/0"]), ("127.0.0.1", ["127.0.0.1/32;"]),
                         ("203.0.113.1", ["203.0.113.0/24"])):
            with self.assertRaises(op.Refused):
                plan.networks(ip, nets)
        self.assertFalse(self.args.output.exists())

    def test_no_output_on_bad_key_or_unchecked_site(self):
        for path in (self.args.certificate, self.args.private_key):
            path.touch(mode=0o600)
            path.write_bytes(b"inert fixture")
        with self.assertRaisesRegex(op.Refused, "TLS"):
            plan.configure(self.args)
        self.validate.side_effect = op.Refused("incorrect receipt")
        with self.assertRaisesRegex(op.Refused, "receipt"):
            plan.configure(self.args)
        self.assertFalse(self.args.output.exists())

    def test_reject_aliases_commands_and_taken_directories(self):
        self.pair.return_value = None
        for relative in ("console/sub", "site", "proxy", "keys/new", "cert.key"):
            self.args.output = self.base / relative
            with self.assertRaises(ValueError):
                plan.configure(self.args)
        self.args.output = self.base / "review"
        for path in ("dir%u", "test$key", "foo;return 200", 'quote"here', "name\nx"):
            self.args.private_key = self.base / path
            with self.assertRaises((op.Refused, ValueError)):
                plan.configure(self.args)
        self.args.private_key = self.base / "key.pem"
        self.args.output.mkdir(mode=0o700)
        with self.assertRaises(op.Refused):
            plan.configure(self.args)
        self.assertEqual(list(self.args.output.iterdir()), [])

    def test_local_plan_does_not_include_secrets_or_start_services(self):
        self.pair.return_value = None
        names = plan.configure(self.args)
        self.assertEqual(names, ["https.conf", "network.txt"])
        body = (self.args.output / "https.conf").read_text()
        self.assertEqual(body.count("ssl_protocols TLSv1.2 TLSv1.3;"), 2)
        for requirement in ("127.0.0.1:443 ssl default_server", "ssl_reject_handshake on",
                            "server_name example.invalid;", "default 0;", "127.0.0.1/32 1;",
                            "if ($rc_allowed = 0)", "proxy/nginx.conf"):
            self.assertIn(requirement, body)
        self.assertNotIn("8453", body)
        self.assertNotIn("proxy_set_header", body)
        self.assertNotIn(self.args.pin, body)
        self.assertNotIn(self.args.sha256, body)
        self.assertEqual(list(self.base.iterdir()), [self.args.output])
        with self.assertRaises(op.Refused):
            plan.configure(self.args)

    def test_managed_include_uses_final_protected_paths(self):
        self.args.edge_root = self.base / "protected"
        self.pair.return_value = None
        self.cfg["sources"] = {"cfor": {"path": str(self.args.edge_root / "data.db")}}
        with self.assertRaises(ValueError):
            plan.configure(self.args)
        self.cfg["sources"].clear()
        with patch.object(plan.profile, "nginx", return_value=b"fixed routes") as routes:
            self.assertEqual(plan.configure(self.args), ["https.conf", "network.txt", "nginx.conf"])
        routes.assert_called_once_with(self.cfg, self.args.edge_root / "nginx-key.conf")
        self.assertFalse(self.args.edge_root.exists())
        body = (self.args.output / "https.conf").read_text()
        self.assertIn("protected/fullchain.pem", body)
        self.assertIn("protected/nginx.conf", body)
        self.assertNotIn("cert.key", body)

    def test_firewall_scoped_to_private_ports_and_site(self):
        batch = plan.firewall("127.0.0.1", ["127.0.0.1/32"], 1000, 33).decode()
        self.assertTrue(batch.splitlines()[1].startswith("create table "))
        for required in ("iifname != \"lo\"", "tcp dport 443 ip saddr != { 127.0.0.1/32 } drop",
                         "tcp dport 5190 meta skuid != { 1000, 33 } drop",
                         "tcp dport 15250 meta skuid != 33 drop"):
            self.assertIn(required, batch)
        self.assertNotRegex(batch, "flush|delete|8453|844[4567]")

    def test_both_workers_require_filter_before_boot(self):
        guard = plan.filter_unit().decode()
        self.assertIn("After=nftables.service", guard)
        self.assertIn("RemainAfterExit=yes", guard)
        self.assertIn("ExecStartPre=/usr/sbin/nft --check --file /etc/research-console/restrict.nft", guard)
        self.assertIn("ExecStart=/usr/sbin/nft --file /etc/research-console/restrict.nft", guard)
        self.assertNotRegex(guard, "ExecStop|flush|delete")
        for report in (True, False):
            service = plan.unit(self.home, self.base / "keys", 1000, report, self.args.private_key,
                                self.args.sha256, self.args.pin).decode()
            self.assertIn("Requires=research-console-filter.service", service)
            self.assertIn("After=network.target research-console-filter.service", service)

    @skipUnless(sys.platform == "linux", "systemd configuration")
    def test_separate_services_deny_report_access_to_accounts(self):
        import pwd
        root = Path("/srv/apps/console")
        keys = Path("/srv/separate/keys")
        tls = Path("/srv/private/tls.key")
        cfg = dict(release=str(root / "candidate/release"), cases="/srv/apps/site/cases",
                   proxy_file="/srv/apps/site/client/proxy.key", directory_file="/srv/apps/site/client/directory.key",
                   sources={})
        with patch.object(pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=33)), \
                patch.object(os, "geteuid", return_value=1000):
            def render(home):
                return plan.linux_files(cfg, home, keys, "127.0.0.1", ["127.0.0.1/32"], "web", tls,
                                        self.args.sha256, self.args.pin)

            with self.assertRaises(op.Refused):
                render(Path("/tmp/console"))
            results = render(root)
        self.assertEqual(results["research-console-filter.service"], plan.filter_unit())
        accounts = results["research-console-accounts.service"].decode()
        reports = results["research-console-reports.service"].decode()
        for unit in (accounts, reports):
            self.assertIn("User=1000", unit)
            self.assertIn("ProtectSystem=strict", unit)
            self.assertIn("Restart=on-failure", unit)
            self.assertIn("SocketBindDeny=any", unit)
            self.assertIn("-/srv/private/tls.key", unit)
            self.assertIn(" /proc ", unit)
            self.assertNotIn("/usr/bin/env", unit)
            self.assertNotIn("/usr/bin/test", unit)
            self.assertIn("os.execve(", unit)
        self.assertIn("setup_console.py verify", accounts)
        self.assertIn("ReadWritePaths=/srv/apps/site/accounts", accounts)
        self.assertIn("ReadWritePaths=/srv/apps/site/cases", reports)
        self.assertIn("/srv/apps/site/accounts/users.db /srv/separate/keys/usermgr.key /srv/apps/site/cases", reports)
        self.assertIn("/srv/separate/keys /srv/apps/site/accounts", reports)
        self.assertIn("prepare.py verify", reports)
        self.assertIn("--pin " + self.args.pin, reports)
        self.assertNotIn("setup_console.py serve", reports)
