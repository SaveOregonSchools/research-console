"""Exercise the signed-in finance app offline, with no listener or source databases."""

import base64
from dataclasses import replace
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from flask import Response
from werkzeug.datastructures import MultiDict

from research_console.finance_web import create_finance
from research_console.finance_wire import APPS, CONSOLE, validate
from research_console.records import Record


ORIGIN = "https://finance.invalid:8453"
BASE = ORIGIN + "/research-console/"
PROXY = "P" * 43
TITLE = "Private follow-up"
IRS = Record("irs", "IRS-v1", "F1", "contractor", "person", "Casey Example",
             "OR", "Sample Fund", "2024", "Tax year", 12500000, "F1",
             "F1 / Part VII", (("Filename", "F1.xml"),))
CFOR = Record("cfor", "CFOR-v1", "T45", "payee", "individual", "Casey Example",
              "OR", "Sample Committee", "2024-03-21", "Transaction date", 12345,
              "T45", "Transaction 45", (("Committee", "C1"),))


class FinanceWeb(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        user = str(uuid4())
        self.grants = {CONSOLE: [user, "User", "A" * 43], "irs990": [user, "Admin", "B" * 43],
                       "cfor": [user, "User", "C" * 43]}
        self.scopes = {"irs": [IRS.release, "a" * 64, "b" * 64],
                       "cfor": [CFOR.release, "c" * 64, "d" * 64]}
        self.rows = {"irs": [IRS], "cfor": [CFOR]}
        self.failures = {}
        self.checks = []
        self.searches = []
        self.after_search = None
        app = create_finance(origin=ORIGIN, manager="https://finance.invalid",
                             installation=str(uuid4()), proxy=PROXY, key="K" * 43,
                             root=self.root, console_check=lambda actor: self.check(CONSOLE, actor),
                             readers=self.reader)
        self.client = app.test_client(use_cookies=False)
        self.client.environ_base.clear()  # Gateway never forwards a browser user agent.

    def check(self, name, actor):
        self.checks.append((name, actor))
        self.assertEqual(actor, self.grants[name])
        if name in self.failures:
            raise self.failures[name]("private failure details")

    def reader(self, source, actor, search=None, scope=None):
        self.check(APPS[source], actor)
        current = self.scopes[source].copy()
        if search is None:
            return current, []
        self.assertEqual(scope, current)
        validate(search, source)
        self.searches.append((source, search))
        if self.after_search:
            self.after_search()
        start = search["offset"]
        return current, self.rows[source][start:start + 26]

    def request(self, data=None, *, path="/finance", base=BASE, **headers):
        grants = base64.urlsafe_b64encode(json.dumps(self.grants).encode()).decode()
        sent = {"X-RC-Proxy": PROXY, "X-RC-Grants": grants}
        if data is not None:
            sent["Origin"] = ORIGIN
        sent.update(headers)
        return self.client.open(path, base_url=base, headers=sent, data=data,
                                method="GET" if data is None else "POST")

    def field(self, page, name, pattern='[^"]+'):
        match = re.search(f'name="{name}" value="({pattern})"', page)
        self.assertIsNotNone(match, f"Missing field {name}")
        return match[1]

    def form(self, page, action, **fields):
        if action == "export" and 'name="full_copy"' in page:
            fields.setdefault("full_copy", "all")
        return {"state": self.field(page, "state"), "csrf": self.field(page, "csrf"),
                "action": action, **fields}

    def page(self, previous=None, action=None, **fields):
        response = self.request(self.form(previous, action, **fields) if previous else None)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.cache_control.no_store)
        self.assertNotIn("Set-Cookie", response.headers)
        return response.get_data(as_text=True)

    def search(self):
        return self.page(self.page(), "search", term="  Casey   Example ", source="irs", role="")

    def saved(self):
        hits = self.search()
        return self.page(hits, "save", ref=self.field(hits, "ref"), title=TITLE)

    def denied(self, response, status=403):
        self.assertEqual(response.status_code, status)
        self.assertTrue(response.cache_control.no_store)
        self.assertNotIn("Content-Disposition", response.headers)
        for text in (TITLE, IRS.name, CFOR.counterparty, "private failure details", "csrf"):
            self.assertNotIn(text, response.get_data(as_text=True))

    def test_admission_requires_gateway_and_all_three_distinct_same_user_grants(self):
        for headers in ({"X-RC-Proxy": ""}, {"X-RC-Proxy": "Q" * 43}, {"X-RC-Grants": "bad"},
                        {"Cookie": "session=untrusted"}, {"X-User": "admin"}):
            self.denied(self.request(**headers))
        self.denied(self.request(base=ORIGIN))
        self.denied(self.request(base=BASE.replace("8453", "8454")))
        self.denied(self.request(path="/finance?name=x"))
        for name in tuple(self.grants):
            with patch.dict(self.grants):
                del self.grants[name]
                self.denied(self.request())
        for actor in ([str(uuid4()), "Admin", "B" * 43],
                      [self.grants[CONSOLE][0], "User", "A" * 43]):
            with patch.dict(self.grants, {"irs990": actor}):
                self.denied(self.request())
        self.assertEqual(self.checks, [])
        self.page()
        for entry in self.grants.items():
            self.assertGreaterEqual(self.checks.count(entry), 2)

    def test_unindexed_spelling_does_not_look_like_a_source_outage(self):
        for source in ("cfor", "both"):
            page = self.page(self.page(), "search", term="李华", source=source, role="")
            self.assertIn("CFOR needs a spelling", page)
        self.assertFalse(self.searches)
        self.page(self.page(), "search", term="李华", source="irs", role="")
        self.assertTrue(self.searches)

    def pair(self):
        case = self.saved()
        left = self.field(case, "ref", "[0-9a-f]{32}")
        cfor = self.page(case, "pivot", ref=left)
        both = self.page(cfor, "save", ref=self.field(cfor, "ref", "[0-9a-f]{64}"))
        right = next(x for x in re.findall('name="ref" value="([0-9a-f]{32})"', both) if x != left)
        return both, left, right

    def test_compare_uses_saved_snapshot_preserves_search_and_changes_nothing(self):
        self.rows["cfor"] = [replace(CFOR, name='Casey <Example> & "Company"')]
        both, first, second = self.pair()
        self.assertIn('class="case-chronology"', both)
        self.assertIn('class="case-comparison"', both)
        before = self.request(self.form(both, "export")).json
        self.searches.clear()
        self.rows["cfor"] = [replace(CFOR, name="Next release name")]
        compared = self.page(both, "compare", left=first, right=second)
        self.assertEqual(self.searches, [])
        self.assertNotIn("Next release name", compared)
        self.assertNotIn('Casey <Example>', compared)
        for field in ("Casey &lt;Example&gt; &amp;", "Filed name", "Date meaning", "Year only",
                      'href="#citation-2"', "Reported expenditure", "$125,000.00", "$123.45"):
            self.assertIn(field, compared)
        self.assertEqual(before, self.request(self.form(compared, "export")).json)
        self.assertIn("Next release name", self.page(compared, "back"))

    def test_connections_use_one_owner_snapshot_and_restore_previous_search(self):
        self.rows["irs"] = [replace(IRS, name="Casey <Example>", counterparty="Firm & Fund",
                                    details=(("Filer EIN", "002345678"), ("Filing ID", "F1"),
                                             ("Filing", "Canonical")))]
        case = self.saved()
        before = self.request(self.form(case, "export")).json
        self.searches.clear()
        self.rows["irs"] = [replace(IRS, name="Another release")]
        result = self.page(case, "connections", source="irs", role="contractor", decision="unresolved")
        self.assertFalse(self.searches)
        network = result.split('id="connections"', 1)[1].split('id="chronology"', 1)[0]
        for fragment in ("Firm &amp; Fund", "Casey &lt;Example&gt;", "002345678", "Reports contractor",
                         "$125,000.00", "Year only", 'value="contractor" selected', "Tax year"):
            self.assertIn(fragment, network)
        self.assertEqual(network.count('href="#citation-1"'), 4)
        by_name = network.split('class="flow-names"', 1)[1].split('class="flow-timeline"', 1)[0]
        for fragment in ("The same spelling does not establish identity.", "One citation",
                         "Casey &lt;Example&gt;", "Firm &amp; Fund", "002345678", "From filer",
                         "Tax year", "Unresolved", 'href="#citation-1"'):
            self.assertIn(fragment, by_name)
        self.assertNotIn("<form", by_name)
        self.assertNotIn("Across sources", by_name)
        self.assertNotIn("Casey <Example>", result)
        self.assertNotIn("Another release", result)
        self.assertEqual(before, self.request(self.form(result, "export")).json)
        self.assertIn("Another release", self.page(result, "back"))

    def test_connections_require_an_open_case_and_strict_available_filters(self):
        base = dict(source="", role="", decision="")
        case = self.saved()  # Legacy citation with no usable filer ID.
        self.assertIn("No saved citations qualify", self.page(case, "connections", **base))
        self.denied(self.request(self.form(self.page(), "connections", **base)))
        form = self.form(case, "connections", **base)
        for extra in (dict(role="contractor"), dict(source="irs"), dict(decision="excluded"),
                      dict(case_id="a" * 32), dict(term="anything"), dict(role="X" * 512)):
            self.denied(self.request({**form, **extra}))
        self.denied(self.request(MultiDict([*form.items(), ("source", "")])))
        self.denied(self.request({k: v for k, v in form.items() if k != "decision"}))

    def test_connections_recheck_every_grant_before_rendered_results_leave(self):
        from research_console.finance_connections import connections
        form = self.form(self.saved(), "connections", source="", role="", decision="")
        for grant in self.grants:
            def revoke(*args, **kwargs):
                result = connections(*args, **kwargs)
                self.failures[grant] = PermissionError
                return result
            with self.subTest(grant=grant), patch("research_console.finance_web.connections", revoke):
                self.denied(self.request(form))
            self.failures.clear()

    def screen_example(self):
        from test_finance_screen import _contractor, _expense
        self.rows["irs"] = [replace(_contractor(i, f"Casey {i}"), release=IRS.release) for i in range(4)]
        self.rows["cfor"] = [replace(_expense(121), name="Casey <Vale>", release=CFOR.release)]
        self.searches.clear()
        page = self.search()
        self.assertEqual([s for s, query in self.searches], ["irs"])
        form = self.form(page, "payee_screen", page_ref=self.field(page, "page_ref"))
        self.searches.clear()
        return form

    def test_payee_check_is_explicit_limited_and_reuses_normal_pagination_and_search(self):
        form = self.screen_example()
        result = self.request(form)
        self.assertEqual(result.status_code, 200)
        text = result.get_data(as_text=True)
        self.assertTrue(result.cache_control.no_store)
        self.assertEqual([query for s, query in self.searches if s == "cfor"],
                         [dict(term=f"Casey {i}", role="payee", offset=0) for i in range(3)])
        self.assertNotIn("Casey <Vale>", text)
        self.assertIn("Casey &lt;Vale&gt;", text)
        self.assertIn("Partial coverage", text)
        self.assertIn("Not checked in this group.", text)
        self.assertIn("Distinct transactions</dt><dd>1", text)
        self.assertIn("Checking names 1–3 of 4", text)
        next_page = self.page(text, "payee_screen", page_ref=self.field(text, "page_ref"))
        self.assertIn("Checking name 4 of 4", next_page)
        self.assertIn("Check previous names", next_page)
        self.assertNotIn("Check next names", next_page)
        self.assertEqual(self.searches[-1], ("cfor", dict(term="Casey 3", role="payee", offset=0)))
        self.assertEqual(self.field(next_page, "page_ref"), form["page_ref"])
        selected = self.field(text.split('id="payee-screen"', 1)[1], "ref")
        payees = self.page(text, "payee_results", ref=selected)
        self.assertEqual(self.searches[-1], ("cfor", dict(term="Casey 0", role="payee", offset=0)))
        self.assertNotIn('id="payee-screen"', payees)
        self.assertIn("Check campaign payees", self.page(payees, "back"))

    def test_payee_check_denies_tamper_page_drift_foreign_owners_and_stale_grants(self):
        from research_console.finance_screen import screen
        form = self.screen_example()
        self.denied(self.request({**form, "role": "payee"}))
        self.denied(self.request({**form, "page_ref": "0" * 64}), 409)
        self.denied(self.request(MultiDict([*form.items(), ("page_ref", "a")])))
        self.rows["irs"].reverse()
        self.denied(self.request(form), 409)
        self.assertFalse(any(s == "cfor" for s, query in self.searches))
        self.rows["irs"].reverse()
        with patch.dict(self.grants):
            uid = str(uuid4())
            self.grants.update({k: [uid, role, session] for k, (_, role, session) in self.grants.items()})
            self.denied(self.request(form))
        for grant in self.grants:
            def revoke(*args, **kwargs):
                result = screen(*args, **kwargs)
                self.failures[grant] = PermissionError
                return result
            with self.subTest(grant=grant), patch("research_console.finance_web.screen", revoke):
                self.denied(self.request(form))
            self.failures.clear()
        self.scopes["cfor"][0] = "another-release"
        self.denied(self.request(form))

    def test_compare_rejects_out_of_scope_refs_and_duplicate_fields(self):
        both, first, second = self.pair()
        unrelated = self.field(self.saved(), "ref", "[0-9a-f]{32}")
        self.assertNotEqual(second, unrelated)
        for other, status in ((unrelated, 404), ("0" * 32, 404), ("bad", 403), ("", 403)):
            self.denied(self.request(self.form(both, "compare", left=first, right=other)), status)
        self.assertIn("Choose two different citations.", self.page(both, "compare", left=first, right=first))
        body = self.form(both, "compare", left=first, right=second)
        self.denied(self.request(MultiDict([*body.items(), ("left", unrelated)])))
        self.denied(self.request(dict(body, case_id="f" * 32)))
        self.denied(self.request(self.form(self.page(), "compare", left=first, right=second)))

    def test_compare_rechecks_all_grants_before_delivery(self):
        from research_console.finance_compare import case_view
        both, left, right = self.pair()
        form = self.form(both, "compare", left=left, right=right)
        for source in self.grants:
            def revoke(*args):
                view = case_view(*args)
                self.failures[source] = PermissionError
                return view
            with self.subTest(source=source), patch("research_console.finance_web.case_view", revoke):
                self.denied(self.request(form))
            self.failures.clear()

    def test_search_save_both_directions_review_and_export(self):
        case = self.saved()
        self.assertIn("$125,000.00", case)
        self.assertNotIn(CFOR.counterparty, case)
        saved_ref = self.field(case, "ref", "[0-9a-f]{32}")
        cfor = self.page(case, "pivot", ref=saved_ref)
        self.assertEqual(self.searches[-1], ("cfor", dict(term=IRS.name, role="", offset=0)))
        self.assertIn(CFOR.locator, cfor)
        self.assertIn("$123.45", cfor)
        hit_ref = self.field(cfor, "ref", "[0-9a-f]{64}")
        both = self.page(cfor, "save", ref=hit_ref)
        duplicate = self.page(both, "save", ref=hit_ref)
        irs = self.page(duplicate, "pivot", ref=hit_ref)
        self.assertEqual(self.searches[-1], ("irs", dict(term=CFOR.name, role="", offset=0)))
        back = self.page(irs, "back")
        self.assertEqual(self.searches[-1][0], "cfor")
        review = dict(ref=saved_ref, decision="supported", version="1",
                      note="Independent evidence <example> & date")
        reviewed = self.page(back, "review", **review)
        self.assertIn("Independent evidence &lt;example&gt; &amp; date", reviewed)
        self.denied(self.request(self.form(back, "review", **review)), 409)
        export = self.request(self.form(reviewed, "export"))
        self.assertEqual(export.status_code, 200)
        self.assertTrue(export.cache_control.no_store)
        self.assertIn("attachment", export.headers["Content-Disposition"])
        self.assertEqual(export.json["format"], "Research Console citations v1")
        case = export.json["case"]
        self.assertEqual((case["title"], case["count"]), (TITLE, 2))
        items = {item["source"]: item for item in case["items"]}
        self.assertEqual(items["irs"]["digest"], IRS.digest)
        self.assertEqual(items["irs"]["version"], 2)
        self.assertEqual(items["irs"]["note"], review["note"])
        self.assertEqual(items["irs"]["decision"], "supported")
        self.assertEqual(items["cfor"]["decision"], "unresolved")
        self.assertEqual(items["cfor"]["locator"], CFOR.locator)
        for _, _, handle in self.grants.values():
            self.assertNotIn(handle, export.get_data(as_text=True))

    def test_combined_query_role_filter_and_independent_pagination(self):
        self.rows["irs"] = [replace(IRS, key=f"F{i}", locator=f"Filing [{i}]") for i in range(27)]
        hits = self.page(self.page(), "search", term="  Casey   Example ", source="both", role="payee")
        self.assertCountEqual(self.searches, [
            ("irs", dict(term=IRS.name, role="", offset=0)),
            ("cfor", dict(term=IRS.name, role="payee", offset=0))])
        self.assertIn("Filing [24]", hits)
        self.assertNotIn("Filing [25]", hits)
        self.assertIn(CFOR.locator, hits)
        more = self.page(hits, "more", target="irs")
        self.assertIn("Filing [25]", more)
        self.assertNotIn("Filing [24]", more)
        self.assertIn(CFOR.locator, more)
        self.assertTrue(all(query["offset"] == 0 for name, query in self.searches if name == "cfor"))
        self.denied(self.request(self.form(more, "more", target="cfor")))
        self.assertIn("Filing [24]", self.page(more, "back"))

    def test_csrf_origin_duplicate_extra_forged_and_expired_fields(self):
        form = self.form(self.page(), "create", title=TITLE)
        self.denied(self.request(form, Origin="https://elsewhere.invalid"))
        self.denied(self.request(form, Origin=""))
        for invalid in ({"csrf": ""}, {"csrf": "0" * 64}, {"state": form["state"] + "."},
                        {"owner": str(uuid4())}, {"action": "update"}, {"title": "x" * 16385}):
            self.denied(self.request({**form, **invalid}))
        duplicate = MultiDict(form)
        duplicate.add("title", "other")
        self.denied(self.request(duplicate))
        with patch("itsdangerous.TimestampSigner.get_timestamp", return_value=1):
            expired = self.form(self.page(), "create", title=TITLE)
        self.denied(self.request(expired))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_form_binding_to_each_grant_and_source_scope(self):
        form = self.form(self.page(), "create", title=TITLE)
        for app, (user, role, handle) in self.grants.copy().items():
            for changed in ([user, role, "N" * 43], [user, "Admin" if role == "User" else "User", handle]):
                with self.subTest(app=app, role=changed[1]), patch.dict(self.grants, {app: changed}):
                    self.denied(self.request(form))
        for source, scope in self.scopes.copy().items():
            with patch.dict(self.scopes, {source: ["v2", *scope[1:]]}):
                self.denied(self.request(form))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_private_cases_bound_to_owner_and_workspace_across_logins(self):
        saved = self.saved()
        export = self.form(saved, "export")
        closed = self.page(saved, "close")
        case_id = self.field(closed, "case_id")
        files = list(self.root.iterdir())
        other = str(uuid4())
        admin = {app: [other, "Admin", actor[2]] for app, actor in self.grants.items()}
        different_workspace = {"cfor": [CFOR.release, "e" * 64, "d" * 64]}
        for change in (patch.dict(self.grants, admin), patch.dict(self.scopes, different_workspace)):
            with change:
                self.denied(self.request(export))
                fresh = self.page()
                self.assertNotIn(TITLE, fresh)
                self.denied(self.request(self.form(fresh, "open", case_id=case_id)), 404)
                self.assertEqual(list(self.root.iterdir()), files)
        self.grants[CONSOLE][2] = "Z" * 43
        self.denied(self.request(export))
        reopened = self.page(self.page(), "open", case_id=case_id)
        self.assertIn(TITLE, reopened)
        self.assertIn(IRS.locator, reopened)

    def test_changed_search_hit_and_revocation_before_save_never_write(self):
        hits = self.search()
        action = self.form(hits, "save", ref=self.field(hits, "ref"), title=TITLE)
        self.denied(self.request({**action, "ref": "a" * 64}), 409)
        for updated in (replace(IRS, active=False), replace(IRS, amount_cents=1)):
            with patch.dict(self.rows, {"irs": [updated]}):
                self.denied(self.request(action), 409)
        self.after_search = lambda: self.failures.update(cfor=PermissionError)
        self.denied(self.request(action))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_grant_withdrawn_or_scope_changed_after_search_discards_results(self):
        form = self.form(self.page(), "search", term=IRS.name, source="irs", role="")
        for name in self.grants:
            with self.subTest(app=name), patch.dict(self.failures):
                self.after_search = lambda: self.failures.update({name: PermissionError})
                self.denied(self.request(form))
                self.assertIn(name, self.failures)
        self.after_search = lambda: self.scopes.update(cfor=[CFOR.release, "e" * 64, "d" * 64])
        self.denied(self.request(form))

    def test_buffered_export_rechecks_grants_workspace_and_availability(self):
        form = self.form(self.saved(), "export")
        for name, failure, expected in (
                (CONSOLE, PermissionError, 403), ("irs990", PermissionError, 403),
                ("cfor", PermissionError, 403), ("cfor", OSError, 503), ("workspace", None, 403)):
            with self.subTest(name=name, failure=failure), patch.dict(self.failures), patch.dict(self.scopes):
                def build(*args, **kwargs):
                    response = Response(*args, **kwargs)
                    if response.mimetype == "application/json":
                        if name == "workspace":
                            self.scopes["cfor"] = [CFOR.release, "f" * 64, "d" * 64]
                        else:
                            self.failures[name] = failure
                    return response

                with patch("research_console.finance_web.Response", side_effect=build):
                    response = self.request(form)
                self.assertTrue(self.failures or self.scopes["cfor"][1] == "f" * 64)
                self.denied(response, expected)
        self.assertEqual(self.request(form).json["case"]["count"], 1)

    def test_outage_never_looks_like_empty_or_partial_results(self):
        for app in self.grants:
            with patch.dict(self.failures, {app: OSError}):
                self.denied(self.request(), 503)
        form = self.form(self.page(), "search", term=IRS.name, source="both", role="")
        self.after_search = lambda: self.failures.update(cfor=OSError)
        self.denied(self.request(form), 503)
        self.assertEqual(self.searches[0][0], "irs")
