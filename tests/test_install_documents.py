"""Fictional fresh sites. No real viewer, host socket, key or grant store."""
from contextlib import closing, redirect_stdout
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4
from zipfile import ZipFile

from flask import Flask, g, render_template
from werkzeug.test import Client

from deploy.console_install import document_client, documents as docs, prepare as op, services, wizard
from deploy.single_host import profile, serve
from identity import first_run
from research_console import module_ingress
from research_console.module_access import ModuleAccess
from research_console.module_host import _UI
import onboarding_fixture
import test_first_run_host as account_suite

BOTH = tuple(docs.NAMES)
SITE = "https://console.invalid"


class Guided(TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.enterContext(patch.object(profile, "private_acl"))
        self.enterContext(patch.object(docs, "supported", return_value=True))
        self.data = self.base / "campaign.db"
        onboarding_fixture.build("cfor", self.data)

    def interview(self, option, *last):
        lines = ["3", option, "2", str(self.data), "Fictional", str(self.base),
                 "", "console.invalid", "first-manager", *last]
        with patch("builtins.input", side_effect=lines), redirect_stdout(StringIO()) as output:
            plan = wizard.collect()
        self.assertIn("separate permission required", output.getvalue())
        return plan

    def test_three_choices_without_writes(self):
        for selected, expected in (("1", BOTH[:1]), ("2", BOTH[1:]), ("both", BOTH)):
            plan = self.interview(selected, "INSTALL")
            self.assertEqual(plan["documents"], list(expected))
            self.assertEqual(plan["modules"], ["cfor"])
            self.assertFalse(plan["sample"] or plan["sample_grants"])
        self.assertIsNone(self.interview("both", ""))
        self.assertEqual(list(self.base.iterdir()), [self.data])

    def test_editing_to_training_clears_connections(self):
        plan = self.interview("both", "1", "1", "console.invalid", "first-manager", "no", "INSTALL")
        self.assertTrue(plan["sample"])
        self.assertNotIn("documents", plan)
        with self.assertRaises(op.Refused):
            wizard.validate(plan | {"documents": list(BOTH)})

    def test_reject_invalid_and_non_linux_selection(self):
        for names in ([], ["filestore", "filestore"], list(reversed(BOTH)), ["legiview"], ["../viewer"],
                      ["filestore", 5], "both", None):
            with self.assertRaises(op.Refused):
                docs.selection(names)
        with patch.object(docs, "supported", return_value=False), self.assertRaises(op.Refused):
            docs.selection(BOTH)


class Accounts(TestCase):
    # Reuse the guided installer's private disposable account fixture, including
    # its real registration schema. No production worker or proxy is started.
    setUpClass = classmethod(account_suite.FirstAccount.setUpClass.__func__)
    setUp = account_suite.FirstAccount.setUp
    invoke = account_suite.FirstAccount.invoke
    current = account_suite.FirstAccount.current
    grants = account_suite.FirstAccount.grants

    def connect(self, names):
        self.enterContext(patch.object(docs, "supported", return_value=True))
        source = self.parent / "campaign.db"
        onboarding_fixture.build("cfor", source)
        self.plan.update(modules=["cfor"], sample=False,
                         sources={"cfor": dict(path=str(source), label="demo-1")}, documents=list(names))
        first_run.install(self.plan, self.pin)
        self.assertEqual(self.grants(), {("research-console", "User")})
        self.assertEqual(docs.verify(self.state, self.keys), names)
        return op.parse(op.read(self.state / "identity.json"))

    def test_active_registrations_and_disjoint_keys_never_create_source_access(self):
        result = self.connect(BOTH)
        self.assertEqual(set(json.loads(os.environ["USERMGR_RECHECK_HASHES"])), {"research-console", *BOTH})
        self.assertEqual(len(set(result["documents"]["pins"].values())), 9)
        with closing(sqlite3.connect(self.state / "accounts/users.db")) as db:
            rows = dict(db.execute("SELECT id,path FROM apps WHERE status='active'"))
            self.assertEqual({k: rows[k] for k in BOTH}, docs.MOUNTS)
        root = self.keys / "documents"
        self.assertEqual(len(list(root.iterdir())), 12)
        for name in result["documents"]["pins"]:
            self.assertNotIn((root / name).read_bytes(), op.read(self.state / "identity.json"))
        (root / "filestore-rpc").write_bytes((root / "legiview-search-rpc").read_bytes())
        with self.assertRaises(op.Refused):
            docs.verify(self.state, self.keys)

    def test_legislative_only_and_tamper_refusal(self):
        result = self.connect(BOTH[1:])
        self.assertNotIn("/sist2-api/", result["ports"])
        self.assertFalse(any("filestore" in p.name for p in (self.keys / "documents").iterdir()))
        with self.assertRaises(op.Refused):
            docs.rechecks(result | {"ports": dict(result["ports"], **{"/legiview-search/": 8444})})
        proxy = self.keys / "documents/proxy.conf"
        proxy.write_bytes(b"unreviewed")
        with self.assertRaises(op.Refused):
            docs.verify(self.state, self.keys)

    def test_plan_requires_system_services_and_intact_account_state(self):
        self.connect(BOTH[:1])
        args = SimpleNamespace(listen="127.0.0.1", allow=["127.0.0.1/32"], keys=None, proxy_user=None,
                               sha256=self.pin, pin=self.pin)
        self.enterContext(patch.object(services, "ROOT", self.home))
        self.enterContext(patch.object(services.workers, "preflight", return_value={}))
        with self.assertRaisesRegex(op.Refused, "require Linux system services"):
            services.configure(args)
        (self.state / "identity.json").unlink()
        with self.assertRaises(FileNotFoundError):
            services.configure(args)


class ClientIntegration(TestCase):
    def setUp(self):
        self.enterContext(patch.object(docs, "supported", return_value=True))

    def test_independent_routes_and_no_credential_output(self):
        for selected in (BOTH, BOTH[:1], BOTH[1:]):
            result = docs.edge_files(SITE, selected)
            unit = docs.web_unit(SITE, selected)
            self.assertNotIn(b"rc-doc-case", unit)
            self.assertNotIn(b"usermgr.key", unit)
            for raw in result.values():
                self.assertNotIn(b"x" * 43, raw)
                self.assertNotIn(b"proxy_set_header X-RC-Proxy", raw)
                self.assertIn(b'include "/etc/research-console/document-keys/', raw)
            for key in BOTH:
                route = f"/pilot/module/{key}/search".encode()
                self.assertEqual(key in selected, route in result["documents.conf"])
                self.assertEqual(key in selected, (key + "-rpc:").encode() in unit)
                name = key + "-download.conf"
                self.assertEqual(key in selected, name in result)
                if key in selected:
                    peer, = set(BOTH) - {key}
                    self.assertNotIn(peer.encode(), result[name])
                    self.assertIn(f"console.invalid:{docs.PORTS[key]}".encode(), result[name])
                    self.assertIn((docs.MOUNTS[key] + "documents/download").encode(), result[name])

    def test_client_read_access_requires_both_console_and_individual_source(self):
        keys = {"proxy": "a" * 43, "filestore-rpc": "b" * 43, "filestore-issuer": "c" * 43}
        app = Client(document_client.client(SITE, BOTH[:1], keys.__getitem__), use_cookies=False)
        owner = str(uuid4())
        login = {"research-console": [owner, "User", "d" * 43]}
        path = "/pilot/module/filestore/search"
        headers = {"X-RC-Proxy": keys["proxy"], "Cookie": "__Secure-usermgr=" + "e" * 43}
        with patch.object(module_ingress, "current_grants", return_value=login) as checks:
            self.assertEqual(app.get(path, base_url=SITE, headers=headers).status_code, 403)
            checks.return_value = {**login, "filestore": [owner, "User", "f" * 43]}
            page = app.get(path, base_url=SITE, headers=headers)
            self.assertEqual(page.status_code, 200)
            self.assertNotIn(b"legiview-search", page.data)
            self.assertEqual(app.get("/pilot/module/legiview-search/search", base_url=SITE,
                                     headers=headers).status_code, 403)
            checks.return_value = {"filestore": [owner, "User", "f" * 43]}
            self.assertEqual(app.get(path, base_url=SITE, headers=headers).status_code, 403)

    def test_document_scope_not_supplied_by_browser_or_training(self):
        page = {"REQUEST_METHOD": "GET", "HTTP_HOST": "console.invalid", "PATH_INFO": "/",
                "REQUEST_URI": "/", "REMOTE_ADDR": "127.0.0.1"}
        self.assertTrue(serve.accepts(page, SITE, {"/": False}))
        self.assertFalse(serve.accepts({**page, serve.DOCUMENTS: BOTH}, SITE, {"/": False}))
        with self.assertRaises(ValueError):
            serve.guard(None, SITE, {"/": False}, sample=True, documents=BOTH)
        wrapped = serve.guard(lambda env, start: env, SITE, {"/": False}, documents=BOTH[1:])
        self.assertEqual(wrapped(page, None)[serve.DOCUMENTS], BOTH[1:])

    def test_reader_links_intersect_installed_and_authorized(self):
        app = Flask("research_console")
        ui = _UI(ModuleAccess(frozenset(), username="fictional"), SITE)
        for selected, granted in ((BOTH, BOTH[:1]), (BOTH[1:], BOTH), ((), BOTH), (BOTH, ())):
            with app.test_request_context("/", environ_overrides={serve.DOCUMENTS: selected}):
                g.profile = ModuleAccess(frozenset(granted), username="fictional")
                page = render_template("modules/host.html", ui=ui, section="dashboard", title="Dashboard")
                for key in BOTH:
                    self.assertEqual(f"/pilot/module/{key}/search" in page, key in selected and key in granted)

    def test_restrict_only_dedicated_document_delivery_and_web_uids(self):
        body = services.firewall("127.0.0.1", ["127.0.0.1/32"], 1111, 1112, document_uids=(1113, 1114))
        self.assertIn(b"5190 meta skuid != { 1111, 1112, 1113, 1114 } drop", body)
        self.assertIn(b"meta skuid { 1113, 1114 } drop", body)
        self.assertIn(b"15250 meta skuid != 1112 drop", body)
        for bad in ((1112,), (1111,), (0,), (1113, 1113)):
            with self.assertRaises(op.Refused):
                services.firewall("127.0.0.1", [], 1111, 1112, document_uids=bad)

    def unix_users(self):
        names = ["www-data", "rc-doc-web", *(f"rc-doc-{k}-{role}" for k in BOTH
                                            for role in ("reader", "delivery"))]
        users = {name: SimpleNamespace(pw_name=name, pw_uid=1000+i, pw_gid=2000+i, pw_shell="/bin/false")
                 for i, name in enumerate(names)}
        names.extend(f"rc-doc-{k}-{r}" for k in BOTH for r in ("read", "issue"))
        groups = {name: SimpleNamespace(gr_gid=2000+i, gr_mem=[]) for i, name in enumerate(names)}
        self.enterContext(patch.dict(sys.modules,
                                     pwd=SimpleNamespace(getpwnam=users.__getitem__, getpwall=users.values),
                                     grp=SimpleNamespace(getgrnam=groups.__getitem__)))
        self.enterContext(patch.object(os, "getgrouplist", lambda name, gid: [gid], create=True))
        return users, groups

    def test_plans_all_three_unix_service_selections_in_isolation(self):
        users, _ = self.unix_users()
        self.enterContext(patch.object(sys, "platform", "linux"))
        self.enterContext(patch.object(os, "geteuid", return_value=900, create=True))
        self.enterContext(patch.object(services, "safe", side_effect=lambda p: p.as_posix()))
        cfg = dict(origin=SITE, release="/srv/site/software", cases="/srv/site/cases",
                   proxy_file="/srv/site/client/proxy.key", directory_file="/srv/site/client/directory.key",
                   sources={})
        for selected in (BOTH, BOTH[:1], BOTH[1:]):
            plan = services.linux_files(cfg, Path("/srv/sites/console"), Path("/srv/separate/keys"),
                                        "127.0.0.1", ["127.0.0.1/32"], "www-data", Path("/srv/tls/key"),
                                        "a" * 64, "b" * 64, searches=selected)
            self.assertIn(b"ListenStream=/run/rc-documents.sock", plan["rc-doc-web.socket"])
            self.assertIn(os.fsencode(Path("/srv/separate/keys/documents")), plan["research-console-accounts.service"])
            self.assertIn(("--documents " + " ".join(selected)).encode(), plan["research-console-reports.service"])
            for key in BOTH:
                uid = users["rc-doc-" + key + "-delivery"].pw_uid
                self.assertEqual(str(uid).encode() in plan["restrict.nft"], key in selected)
                self.assertEqual(key + "-download.conf" in plan, key in selected)
                self.assertEqual(f"rc-doc-{key}-read.socket".encode() in plan["rc-doc-web.service"], key in selected)

    def test_reject_overlapping_credentials_and_unix_groups(self):
        users, groups = self.unix_users()
        self.assertEqual(docs.identities(BOTH, 900, "www-data"), [1001, 1003, 1005])
        with self.assertRaises(op.Refused):
            docs.identities(BOTH, 1002, "www-data")
        with self.assertRaises(op.Refused):
            docs.identities(BOTH, 900, "unrecognized")
        group = groups["rc-doc-filestore-read"]
        group.gr_mem.append("other")
        with self.assertRaises(op.Refused):
            docs.identities(BOTH, 900, "www-data")
        group.gr_mem.clear()
        users["other"] = SimpleNamespace(pw_name="other", pw_gid=group.gr_gid)
        with self.assertRaises(op.Refused):
            docs.identities(BOTH, 900, "www-data")

    def test_client_tree_handles_empty_markers_without_overwriting(self):
        target = Path(self.enterContext(TemporaryDirectory())).resolve() / "client"
        files = {"packages/first/py.typed": b"", "document_client.py": b"# offline"}
        docs.write_runtime(target, files)
        self.assertEqual({name: (target / name).read_bytes() for name in files}, files)
        with self.assertRaises(FileExistsError):
            docs.write_runtime(target, files)

    def test_offline_dependencies_reject_corrupt_or_ambiguous_files(self):
        home = Path(self.enterContext(TemporaryDirectory())).resolve()
        pins = home / "deploy/console_install/wheels.sha256"
        wheel = home / "wheels/synthetic.whl"
        for path in (pins, wheel):
            path.parent.mkdir(parents=True, exist_ok=True)
        self.enterContext(patch("deploy.document_readers.site_web.payload", return_value={}))
        (pins.parent / "document_client.py").write_text("pass")
        for name in ("../outside.py", "/outside.py", "path/dummy.py"):
            data = BytesIO()
            with ZipFile(data, "w") as archive:
                archive.writestr(name, b"pass")
            wheel.write_bytes(data.getvalue())
            pins.write_text(f"{op.digest(data.getvalue())}  synthetic.whl\n")
            if name.startswith("path/"):
                self.assertEqual(docs.runtime(home)["packages/" + name], b"pass")
            else:
                with self.assertRaises(op.Refused):
                    docs.runtime(home)
        wheel.write_bytes(b"different")
        with self.assertRaises(op.Refused):
            docs.runtime(home)
