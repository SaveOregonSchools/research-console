"""Single-origin framework exercised entirely with inert test adapters."""
from dataclasses import replace
from html import unescape
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from werkzeug.test import Client

from research_console import module_host
from research_console.module_api import Batch, Field, Report, observation
from research_console.module_registry import Module, Registry
from research_console.module_ingress import ADMISSION, MOUNT
from test_specialist_save import FILING, PAYMENT


ORIGIN = "https://console.invalid:8453"
BASE = ORIGIN + MOUNT
CONSOLE = "research-console"


class Fake:
    generation = "snapshot-1"

    def __init__(self, name, fields):
        self.fields = fields
        tool = fields["locator"].split(" · ")[0]
        self.module = Module(name, "Demo " + name, "1.0.0", name, (tool,))
        self.reports = (Report(tool, "Fictional report", "A report", (Field("term", "Name", "Two letters"),)),)
        self.description = "Fictional " + name
        self.path = "/module/" + name + "/" + tool
        self.queries = []

    def release(self):
        return self.generation

    def run(self, tool, values):
        self.queries.append((tool, values))
        return Batch(("Reported name",), ((values["term"],),), (observation(self.module.grant, self.fields),))


class HostLab(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.site, self.owner = str(uuid4()), str(uuid4())
        self.irs, self.cfor = Fake("irs990", FILING), Fake("cfor", PAYMENT)
        self.roles = {CONSOLE: "Admin", "irs990": "User"}
        self.session = "A"
        self.checks = []
        self.mount(self.irs, self.cfor)

    def mount(self, *adapters):
        self.registry = Registry(self.root / "registry", tuple(a.module for a in adapters))
        if not self.registry.root.exists():
            self.registry.initialize()
        self.cases = self.root / "cases"
        self.cases.mkdir(mode=0o700, exist_ok=True)
        self.app = module_host.create_host(origin=ORIGIN, manager="https://console.invalid",
                                           installation=self.site, registry=self.registry,
                                           case_root=self.cases, adapters=adapters)
        self.client = Client(self.app, use_cookies=False)

    def grants(self, sources):
        self.checks.append(sources)
        return {s: [self.owner, self.roles[s], handle * 43] for s, handle in
                ((CONSOLE, self.session), ("irs990", "B"), ("cfor", "C"))
                if s in self.roles and (s == CONSOLE or s in sources)}

    def fetch(self, path, data=None, status=200, origin=ORIGIN):
        env = {ADMISSION: self.grants}
        if data is not None:
            env["HTTP_ORIGIN"] = origin
        response = self.client.open(path, base_url=BASE, method="GET" if data is None else "POST",
                                    data=data, environ_overrides=env)
        self.assertEqual(response.status_code, status, response.text[:90])
        self.assertTrue(response.cache_control.no_store)
        self.assertNotIn("Set-Cookie", response.headers)
        self.assertNotIn(self.owner, response.text)
        self.assertNotIn("B" * 43, response.text)
        return response.text

    def form(self, page, action, nth=0, **extra):
        matches = re.findall('name="action" value="' + action + r'">\s*<input type="hidden" name="ticket" value="([^"]+)"', page)
        self.assertGreater(len(matches), nth, page[:180])
        return dict(action=action, ticket=matches[nth], **extra)

    def results(self, adapter, term="Demo"):
        form = self.form(self.fetch(adapter.path), "run", term=term)
        return self.fetch(adapter.path, form)

    def review(self, adapter):
        return self.fetch(adapter.path, self.form(self.results(adapter), "review"))


class Host(HostLab):
    def test_empty_registry_admin_has_no_implicit_grant_or_legacy_links(self):
        self.assertNotIn("Demo irs990", self.fetch("/"))
        self.fetch(self.irs.path, status=404)
        self.registry.install("irs990", "1.0.0")
        del self.roles["irs990"]
        self.fetch(self.irs.path, status=404)
        self.assertNotIn(self.irs.path, self.fetch("/tools"))
        self.assertFalse(self.irs.queries)
        self.assertFalse(list(self.cases.iterdir()))
        self.assertNotIn("cfor", {s for request in self.checks for s in request})

    def test_single_install_csv_review_restart_and_reopen(self):
        self.registry.install("irs990", "1.0.0")
        self.assertIn("Demo irs990", self.fetch("/"))
        self.assertIn(self.irs.path, self.fetch("/module/irs990"))
        self.assertIn(self.irs.path, self.fetch("/tools"))
        self.assertNotIn(":8446", self.fetch("/tools"))
        page = self.results(self.irs, "=3+2")
        csv = self.fetch(self.irs.path, self.form(page, "download"))
        self.assertEqual(csv, "Reported name\r\n'=3+2\r\n")
        review = self.fetch(self.irs.path, self.form(page, "review"))
        self.assertIn(FILING["title"], unescape(review))
        self.assertFalse(list(self.cases.iterdir()))
        save = self.form(review, "save", title="Sample <case>")
        self.assertIn("Evidence saved", self.fetch(self.irs.path, save))
        self.fetch(self.irs.path, save, 403)
        self.mount(self.irs)
        listing = self.fetch("/cases")
        self.assertIn("Sample &lt;case&gt;", listing)
        case = self.fetch("/cases", self.form(listing, "open"))
        self.assertIn(FILING["locator"], case)
        self.assertIn(FILING["locator"], self.fetch("/cases", self.form(case, "print")))
        self.assertEqual(len(self.irs.queries), 1)
        self.assertNotIn("cfor", {s for request in self.checks for s in request})

    def test_other_owner_or_changed_login_role_origin_release_or_registration(self):
        self.registry.install("irs990", "1.0.0")
        save = self.form(self.review(self.irs), "save", title="Hidden")
        for key, value in (("owner", str(uuid4())), ("session", "Z")):
            with patch.object(self, key, value):
                self.fetch(self.irs.path, save, 403)
        with patch.dict(self.roles, irs990="Admin"):
            self.fetch(self.irs.path, save, 403)
        self.fetch(self.irs.path, save, 403, "https://other.invalid")
        with patch.object(self.irs, "generation", "snapshot-2"):
            self.fetch(self.irs.path, save, 403)
        self.registry.disable("irs990")
        self.fetch(self.irs.path, save, 404)
        self.registry.enable("irs990")
        self.fetch(self.irs.path, save, 403)
        self.assertFalse(list(self.cases.iterdir()))

    def test_mixed_case_locks_and_unrelated_remains_after_module_disable(self):
        self.registry.install("irs990", "1.0.0")
        for title in ("Mixed case", "Independent case"):
            self.fetch(self.irs.path, self.form(self.review(self.irs), "save", title=title))
        self.registry.install("cfor", "1.0.0")
        self.roles["cfor"] = "User"
        review = self.review(self.cfor)
        target = re.search(r'option value="([0-9a-f]{32})">Mixed case', review)[1]
        self.fetch(self.cfor.path, self.form(review, "save", case_id=target))
        listing = self.fetch("/cases")
        with patch.object(self, "owner", str(uuid4())):
            self.assertNotIn("Mixed case", self.fetch("/cases"))
            self.fetch("/cases", self.form(listing, "open"), 403)
        self.registry.disable("cfor")
        listing = self.fetch("/cases")
        self.assertNotIn("Mixed case", listing)
        self.assertIn("Independent case", listing)
        self.registry.enable("cfor")
        self.assertIn("Mixed case", self.fetch("/cases"))
        del self.roles["irs990"]
        self.assertNotIn("Mixed case", self.fetch("/cases"))

    def test_query_changes_during_read_and_invalid_form(self):
        self.registry.install("irs990", "1.0.0")
        form = self.form(self.fetch(self.irs.path), "run", term="Public")
        self.fetch(self.irs.path, dict(form, role="Admin"), 403)
        self.assertFalse(self.irs.queries)
        run = self.irs.run

        def change(*args):
            batch = run(*args)
            del self.roles["irs990"]
            return batch

        with patch.object(self.irs, "run", change):
            form = self.form(self.fetch(self.irs.path), "run", term="Suppressed")
            self.assertNotIn("Suppressed", self.fetch(self.irs.path, form, 403))

    def test_expiry_and_unknown_inputs(self):
        self.registry.install("irs990", "1.0.0")
        with patch.object(module_host, "monotonic", return_value=0):
            form = self.form(self.fetch(self.irs.path), "run", term="term")
        with patch.object(module_host, "monotonic", return_value=301):
            self.fetch(self.irs.path, form, 403)
        self.fetch("/cases?x=1", status=403)
        self.fetch("/static/other.css", status=404)
        self.fetch("/module/irs990/unknown", status=404)
        self.assertFalse(self.irs.queries)

    def test_grant_alias_fails_at_configuration(self):
        self.irs.module = replace(self.irs.module, grant="cfor")
        with self.assertRaises(ValueError):
            self.mount(self.irs)
