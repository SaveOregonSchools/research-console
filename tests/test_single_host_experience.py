"""Question and case entry points use only this request's authorized reports."""
from dataclasses import replace
from html.parser import HTMLParser
import unittest

from flask import Flask, render_template

from research_console.module_access import ModuleAccess
from research_console.module_bundles import EXPANDED
from research_console.module_catalog import Group, Module, Tool
from research_console.module_host import _UI
from test_module_host import HostLab


RENDERER = Flask("research_console")


class Links(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.targets = {}
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            values = dict(attrs)
            self.targets.setdefault(values["href"], []).append(values)


def sample(section, modules=EXPANDED, *, new_tabs=False):
    """A render-only installation with explicit report configuration and no readers."""
    cards = tuple(Module(m.module_id, m.title, "Sample reports", m.module_id, (
        Group("Reports", tuple(Tool(key, key.replace("_", " ").title(), "", "") for key in m.tools)),
    )) for m in modules)
    access = ModuleAccess(frozenset(m.app_id for m in cards), username="fictional.reviewer", new_tabs=new_tabs)
    ui = _UI(access, "https://modules.invalid", installed=cards)
    with RENDERER.app_context():
        return render_template("modules/host.html", section=section, ui=ui,
                               title="Dashboard" if section == "dashboard" else "Research guide")


class AuthorizedStarts(HostLab):
    def test_authorized_guidance_never_opens_data_or_starts_a_case(self):
        self.registry.install("irs990", "1.0.0")
        for route in ("/", "/guide"):
            page = self.fetch(route)
            self.assertIn("Who did a nonprofit pay?", page)
            self.assertIn(self.irs.path, page)
            self.assertNotIn("/combined", page)
            self.assertNotIn("olms_vendors_paid", page)
            self.assertNotIn("<form", page)
            self.assertIn('href="/research-console/cases"', page)
        del self.roles["irs990"]
        for route in ("/", "/guide"):
            page = self.fetch(route)
            self.assertNotIn(self.irs.path, page)
            self.assertNotIn("Who did a nonprofit pay?", page)
            self.assertIn("No research modules available", page)
            self.assertNotIn("Save to private case", page)
            self.assertIn('href="/research-console/cases"', page)
            self.assertNotIn("data-quick-directory", page)
        self.assertFalse(self.irs.queries)
        self.assertFalse(list(self.cases.iterdir()))

    def test_no_assumed_tool_for_partial_module(self):
        self.registry.install("cfor", "1.0.0")
        self.roles["cfor"] = "User"
        for route in ("/", "/guide"):
            page = self.fetch(route)
            self.assertNotIn("contributor_payee_search", page)
            self.assertNotIn("data-start-report", page)
            self.assertNotIn("data-question", page)
            self.assertIn('href="/research-console/tools"', page)
        self.assertIn(self.cfor.path, self.fetch("/tools"))


class SingleHostGuide(unittest.TestCase):
    def test_tool_finder_has_each_enabled_report_once(self):
        for modules in (EXPANDED, EXPANDED[2:], (EXPANDED[0],), ()):
            with self.subTest(modules=[m.module_id for m in modules]):
                page = sample("dashboard", modules, new_tabs=True)
                links = [a for group in Links(page).targets.values() for a in group if "data-quick-item" in a]
                self.assertCountEqual([a["href"] for a in links],
                                      [f"/research-console/module/{m.module_id}/{key}"
                                       for m in modules for key in m.tools])
                self.assertTrue(all(a.get("target") == "_blank" for a in links))
                self.assertEqual("data-quick-directory" in page, bool(modules))
                self.assertNotIn("Specialist tool", page)

    def test_exact_installed_forms_and_tab_preference(self):
        page = sample("guide", new_tabs=True)
        urls = Links(page).targets
        expected = {"irs990/ngo_contractors_out", "irs990/olms_vendors_paid", "cfor/contributor_payee_search",
                    "cfor/outside_money", "legiview/bills", "edscanner/districts", "osint/captures"}
        reports = {"/research-console/module/" + suffix for suffix in expected}
        self.assertEqual(reports, {url for url in urls if "/module/" in url and url.count("/") == 4})
        for url in reports:
            link, = urls[url]
            self.assertEqual(link["target"], "_blank")
            self.assertEqual(set(link["rel"].split()), {"noreferrer", "noopener"})
        self.assertTrue(all("target" not in link for link in urls["/research-console/combined"]))
        self.assertFalse(any("?" in url or "/pilot" in url or "/finance" in url for url in urls))
        self.assertNotIn("<form", page)

    def test_joint_start_requires_both_name_paths_and_committee_roles(self):
        dashboard = sample("dashboard")
        self.assertLess(dashboard.index("data-start-report"), dashboard.index("rc-mod-title"))
        self.assertLess(dashboard.index("data-start-cases"), dashboard.index("rc-mod-title"))
        self.assertEqual(dashboard.count("data-start-cases"), 1)
        self.assertIn("Follow name", sample("guide"))
        for key in ("people_lookup_v2", "contributor_payee_search", "committee_statement_history"):
            modules = tuple(replace(m, tools=tuple(k for k in m.tools if k != key)) for m in EXPANDED)
            for section in ("dashboard", "guide"):
                with self.subTest(key=key, section=section):
                    page = sample(section, modules)
                    self.assertNotIn("/combined", page)
                    self.assertNotIn("Follow name", page)
                    self.assertNotIn("data-start-report", page)
                    self.assertNotIn("/" + key, page)

    def test_any_single_module_has_one_authorized_start(self):
        for m in EXPANDED:
            with self.subTest(source=m.module_id):
                dashboard = sample("dashboard", (m,))
                starts = [link for links in Links(dashboard).targets.values() for link in links
                          if "data-start-report" in link]
                start, = starts
                self.assertIn(start["href"], {f"/research-console/module/{m.module_id}/{key}" for key in m.tools})
                self.assertIn(start["href"], Links(sample("guide", (m,))).targets)
                self.assertNotIn("target", start)
                self.assertNotIn("/combined", dashboard)
