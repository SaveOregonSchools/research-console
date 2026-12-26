"""Signed finance forms, fictional source sessions and private disposable case files."""

from dataclasses import asdict, replace
from hashlib import sha256
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from research_console import case_reference as refs, finance_cases, finance_web
from research_console.case_session import Evidence
from research_console.module_access import ModuleAccess
import test_finance_web as web


DOC = "0000007b.00000001"
URL = "https://finance.invalid:8445/legiview-search/f/" + DOC
OBSERVED = "2026-12-24T10:00:00Z"
PRIVATE = "Private source failure details"


class EvidenceWeb(unittest.TestCase):
    def setUp(self):
        self.f = f = web.FinanceWeb()
        self.addCleanup(f.doCleanups)
        f.setUp()
        uid = f.grants[web.CONSOLE][0]
        self.keys = {s: char * 43 for s, char in zip(refs.SOURCES, "VWXYZ", strict=True)}
        f.grants.update({s: [uid, "User", char * 43] for s, char in zip(refs.SOURCES, "DEFGH", strict=True)})
        self.blocked = set()
        self.scopes = {s: "public" for s in refs.SOURCES}
        self.scopes["osint"] = "f" * 64
        self.epochs = {"filestore": "1" * 32, "legiview-search": "2" * 32}
        self.calls = []
        self.files = {s: refs.Reference(
            s, "public", f"Document {DOC}", f"{s} · Document {DOC} · Bytes 0–56 inclusive",
            "Generation 20261224-060000 · Scan 0000007b", sha256(s.encode()).hexdigest(),
            OBSERVED, "Fictional file observation") for s in refs.DOCUMENTS}
        self.now = time.time()
        self.broker = Evidence(self.keys, transport=self.transport, clock=lambda: self.now)
        # Advancing the test clock exercises expiry synchronously on the next action.
        self.enterContext(patch.object(self.broker, "_schedule", return_value=None))
        self.installation = str(uuid4())
        self.connect()

    def connect(self, directory=None, *, relationships=False):
        f = self.f
        app = finance_web.create_finance(
            origin=web.ORIGIN, manager="https://finance.invalid", installation=self.installation,
            proxy=web.PROXY, key="K" * 43, root=f.root, console_check=lambda a: f.check(web.CONSOLE, a),
            readers=f.reader, evidence=self.broker, directory=directory, relationships=relationships)
        f.client = app.test_client(use_cookies=False)
        f.client.environ_base.clear()

    def transport(self, key, source, actor, document=""):
        self.assertEqual(key, self.keys[source])
        self.assertEqual(actor, self.f.grants[source])
        self.calls.append((source, document))
        if source in self.blocked:
            raise PermissionError(PRIVATE)
        if document:
            self.assertEqual(document, DOC)
            return self.scopes[source], self.epochs[source], self.files[source]
        return self.scopes[source], self.epochs.get(source, ""), None

    def code(self, source="legiview", **changes):
        item = refs.Reference(source, self.scopes[source], "Fictional " + source, "Item 82",
                              "Revision 1", "d" * 64, OBSERVED, "Private background")
        return refs.issue(replace(item, **changes), self.f.grants[source], self.keys[source])

    def empty(self, title=web.TITLE):
        return self.f.page(self.f.page(), "create", title=title)

    def pins(self):
        return {p.name: sha256(p.read_bytes()).digest() for p in self.f.root.iterdir() if p.is_file()}

    def review(self, page, source, value=None):
        before = self.pins()
        self.assertTrue(before)
        if source in refs.PANELS:
            code = value or self.code(source)
            preview = self.f.page(page, "review_reference", reference=code)
            self.assertNotIn(code, preview)
        else:
            preview = self.f.page(page, "review_document", collection=source, document=value or DOC)
        self.assertEqual(before, self.pins())
        receipt = self.f.field(preview, "receipt", "[A-Za-z0-9_-]{43}")
        return preview, self.f.form(preview, "save_reference", receipt=receipt)

    def save(self, form):
        response = self.f.request(form)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.cache_control.no_store)
        self.assertNotIn(form["receipt"], response.text)
        self.assertNotIn('name="receipt"', response.text)
        self.assertNotIn('role="alert"', response.text)
        return response.text

    def reject(self, form):
        before = self.pins()
        response = self.f.request(form)
        self.assertIn(response.status_code, (200, 403))
        self.assertTrue(response.cache_control.no_store)
        self.assertNotIn("Content-Disposition", response.headers)
        self.assertNotIn(PRIVATE, response.text)
        self.assertNotIn('name="receipt"', response.text)
        if response.status_code == 200:
            self.assertIn('role="alert"', response.text)
        if "reference" in form:
            self.assertNotIn(form["reference"], response.text)
        self.assertEqual(before, self.pins())

    def download(self, page, action="export"):
        response = self.f.request(self.f.form(page, action))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.cache_control.no_store)
        self.assertIn("attachment", response.headers["Content-Disposition"])
        for private in (*self.keys.values(), *(a[2] for a in self.f.grants.values()),
                        self.scopes["osint"], "RC1.", PRIVATE):
            self.assertNotIn(private, response.text)
        return response

    def test_reference_only_case_escapes_preview_and_exports_from_the_saved_snapshot(self):
        page = self.empty()
        title = "Retained <script> & example"
        preview, form = self.review(page, "osint", self.code("osint", title=title))
        self.assertIn("Retained &lt;script&gt; &amp; example", preview)
        self.assertNotIn(title, preview)
        self.assertNotIn(self.scopes["osint"], preview)
        saved = self.save(form)
        self.assertIn('name="full_copy"', saved)
        self.assertNotIn(self.scopes["osint"], saved)
        self.reject(form)
        self.f.denied(self.f.request(self.f.form(saved, "export", full_copy="")))
        data = self.download(saved).json
        self.assertEqual(data["format"], "Research Console citations v2")
        case = data["case"]
        self.assertEqual((case["items"], case["count"], case["reference_count"]), ([], 0, 1))
        row, = case["references"]
        self.assertEqual((row["source"], row["title"], row["observed"]), ("osint", title, OBSERVED))
        self.assertFalse({"ref", "scope"} & row.keys())
        report = self.download(saved, "report").text
        self.assertIn("no financial citations", report)
        self.assertIn("Retained &lt;script&gt; &amp; example", report)
        self.assertNotIn(title, report)
        self.assertFalse(self.f.searches)

    def test_financial_case_with_all_five_sources_keeps_counts_and_searches_separate(self):
        f = self.f
        page = f.saved()
        original = self.download(page).json
        self.assertEqual(original["format"], "Research Console citations v1")
        stale = f.form(page, "export")
        for source in refs.SOURCES:
            preview, form = self.review(page, source, URL if source == "legiview-search" else None)
            self.assertIn(DOC if source in refs.DOCUMENTS else "Fictional " + source, preview)
            page = self.save(form)
        f.denied(f.request(stale), 409)
        self.assertEqual([p for p in self.calls if p[1]], [(s, DOC) for s in refs.DOCUMENTS for _ in range(2)])
        self.calls.clear()
        case = self.download(page).json["case"]
        self.assertEqual(case["items"], original["case"]["items"])
        self.assertEqual((case["count"], case["reference_count"]), (1, 5))
        self.assertEqual(tuple(r["source"] for r in case["references"]), refs.SOURCES)
        for row in case["references"]:
            self.assertFalse({"scope", "ref"} & row.keys())
            if row["source"] in self.files:
                expected = asdict(self.files[row["source"]])
                expected.pop("scope")
                self.assertEqual({key: row[key] for key in expected}, expected)
        report = self.download(page, "report").text
        self.assertIn("5 historical references", report)
        self.assertIn(web.IRS.name, report)
        reopened = f.page(f.page(), "open", case_id=case["id"])
        self.assertEqual(self.download(reopened).json["case"], case)
        self.assertFalse(any(doc for _, doc in self.calls))

    def test_document_change_or_new_admission_invalidates_a_pending_save(self):
        page = self.empty()
        source = "filestore"
        initial = self.files[source]
        for change in (dict(digest="0" * 64), dict(version="Another generation"),
                       dict(locator=initial.locator + " changed"), dict(detail="Other length")):
            _, form = self.review(page, source)
            with patch.dict(self.files, {source: replace(initial, **change)}):
                self.reject(form)
            self.reject(form)
        _, form = self.review(page, source)
        with patch.dict(self.epochs, {source: "a" * 32}):
            self.reject(form)
        self.reject(form)
        _, form = self.review(page, source)
        self.files[source] = replace(initial, observed="2026-12-24T10:00:20Z")
        saved = self.save(form)
        row, = self.download(saved).json["case"]["references"]
        self.assertEqual(row["observed"], OBSERVED)

    def test_only_the_selected_collection_and_an_exact_document_id_reach_the_reader(self):
        page = self.empty()
        for source, doc in (("filestore", URL), ("legiview", DOC), ("legiview-search", DOC.upper()),
                            ("legiview-search", URL + "?id=5"), ("legiview-search", URL + "#page=1"),
                            ("legiview-search", URL.replace("finance.invalid", "other.invalid")),
                            ("legiview-search", URL.replace("/f/", "/t/")), ("filestore", "../" + DOC)):
            self.reject(self.f.form(page, "review_document", collection=source, document=doc))
        with patch.dict(self.f.grants):
            del self.f.grants["legiview-search"]
            self.f.grants["legiview"] = [self.f.grants[web.CONSOLE][0], "Admin", "I" * 43]
            self.reject(self.f.form(self.empty("No search grant"), "review_document",
                                    collection="legiview-search", document=DOC))
        self.assertFalse(any(doc for _, doc in self.calls))

    def test_forged_foreign_or_wrong_scope_panel_code_never_creates_a_receipt(self):
        page = self.empty()
        code = self.code()
        actor = self.f.grants["legiview"]
        forged = code[:-1] + ("B" if code[-1] == "A" else "A")
        with patch.dict(self.f.grants, {"legiview": [str(uuid4()), *actor[1:]]}):
            foreign = self.code()
        for invalid in ("not-a-code", forged, foreign, self.code("osint", scope="0" * 64)):
            self.reject(self.f.form(page, "review_reference", reference=invalid))
        with patch.dict(self.f.grants, {"legiview": [*actor[:2], "Q" * 43]}):
            self.reject(self.f.form(self.empty("New login"), "review_reference", reference=code))

    def test_receipt_is_bound_to_case_and_expiry(self):
        first, second = self.empty(), self.empty("Elsewhere")
        _, form = self.review(first, "edscanner")
        self.reject(self.f.form(second, "save_reference", receipt=form["receipt"]))
        self.now += 60
        self.reject(form)

    def test_cancel_invalidates_a_back_button_confirmation(self):
        _, form = self.review(self.empty(), "legiview")
        before = self.pins()
        self.save(dict(form, action="cancel_reference"))
        self.reject(form)
        self.assertEqual(before, self.pins())

    def test_successful_duplicate_consumes_receipt_even_without_a_case_change(self):
        page = self.save(self.review(self.empty(), "edscanner")[1])
        prior = self.download(page).json
        _, form = self.review(page, "edscanner")
        saved = self.save(form)
        self.assertIn("already saved", saved)
        self.assertEqual(self.download(saved).json, prior)
        self.reject(form)

    def test_preview_and_save_require_original_login_csrf_and_closed_form_fields(self):
        f = self.f
        page = self.empty()
        request = f.form(page, "review_reference", reference=self.code())
        for change in (dict(csrf=""), dict(collection="filestore"), dict(case_id="0" * 32)):
            self.reject({**request, **change})
        preview, form = self.review(page, "legiview")
        for change in (dict(csrf=""), dict(receipt="a" * 43), dict(reference=self.code("osint"))):
            self.reject({**form, **change})
        actor = f.grants["legiview"]
        with patch.dict(f.grants, {"legiview": [*actor[:2], "L" * 43]}):
            self.reject(form)
            reopened = f.page(f.page(), "open", case_id=f.field(f.page(), "case_id"))
            self.reject(f.form(reopened, "save_reference", receipt=form["receipt"]))
        uid = str(uuid4())
        with patch.dict(f.grants, {app: [uid, *actor[1:]] for app, actor in f.grants.items()}):
            self.reject(form)
            self.assertNotIn(web.TITLE, f.page())
            self.assertNotIn("Fictional legiview", f.page())
        self.assertIn("Fictional legiview", preview)

    def test_file_comparison_and_fixed_sources_never_send_private_details(self):
        import re
        f = self.f
        listing = ModuleAccess(frozenset({"irs990", "cfor", *refs.SOURCES}), username="case.owner")
        self.connect(lambda *_: listing)
        page = self.empty()
        self.files["filestore"] = replace(self.files["filestore"], digest=self.files["legiview-search"].digest)
        for source in refs.SOURCES:
            page = self.save(self.review(page, source)[1])
        self.assertIn("Same file checksum across sources", page)
        self.assertIn('href="#reference-4"', page)
        self.assertIn('href="#reference-5"', page)
        urls = re.findall(r'<details class="ref-source">.*?<a href="([^"]+)" rel="noreferrer noopener"', page, re.S)
        self.assertEqual(urls, ["https://finance.invalid" + path for path in (
            ":8451/legiview/documents", ":8450/edscanner/school-boards/meetings", ":8452/osint/resources",
            "/usermgr/launch/filestore", "/usermgr/launch/legiview-search")])
        report = self.download(page, "report").text
        self.assertIn("Same file checksum across sources", report)
        self.assertNotIn('href=', report)
        self.assertNotIn("finance.invalid", report)
        listing = ModuleAccess(frozenset({"irs990", "cfor", "filestore"}), username="case.owner")
        key = self.download(page).json["case"]["id"]
        reopened = f.page(f.page(), "open", case_id=key)
        self.assertEqual(reopened.count('class="ref-source"'), 1)
        self.assertIn('href="https://finance.invalid/usermgr/launch/filestore"', reopened)
        self.blocked.add("legiview-search")
        self.assertNotIn("Same file checksum", f.page())
        f.denied(f.request(f.form(reopened, "report")), 404)

    def test_directory_summary_and_library_never_count_hidden_references(self):
        f = self.f
        # A directory entry alone never permits a case, even if it outlasts the source grant.
        listing = ModuleAccess(frozenset({"irs990", "cfor", *refs.SOURCES}), username="case.owner")
        self.connect(lambda *_: listing)
        page = self.save(self.review(self.empty(), "filestore")[1])
        page = self.save(self.review(page, "legiview-search")[1])
        independent = "Other evidence"
        self.save(self.review(self.empty(independent), "legiview")[1])
        self.calls.clear()
        for denied in (None, "filestore", "legiview-search"):
            self.blocked = {denied} if denied else set()
            menu = f.request(path="/finance/summary")
            library = f.request(path="/finance/cases")
            self.assertEqual((menu.status_code, library.status_code), (200, 200))
            self.assertTrue(menu.cache_control.no_store and library.cache_control.no_store)
            expected = {independent: 1}
            if not denied:
                expected[web.TITLE] = 2
            self.assertEqual({item["title"]: item["count"] for item in menu.json["cases"]}, expected)
            self.assertIn(independent, library.text)
            self.assertEqual(web.TITLE in library.text, not denied)
            self.assertEqual("2 source references" in library.text, not denied)
            self.assertNotIn("nonfinancial", library.text)
            for text in (menu.text, library.text):
                self.assertNotIn(DOC, text)
                self.assertNotIn(PRIVATE, text)
        self.assertFalse(any(doc for _, doc in self.calls))

    def test_dependency_loss_hides_title_finance_and_downloads_but_spares_unrelated_case(self):
        f = self.f
        page = f.saved()
        for source in ("osint", "legiview-search"):
            page = self.save(self.review(page, source)[1])
        key = self.download(page).json["case"]["id"]
        independent = "Independent investigation"
        self.empty(independent)
        for source in ("osint", "legiview-search", "workspace"):
            self.blocked = {source}
            self.scopes["osint"] = ("0" if source == "workspace" else "f") * 64
            menu = f.page()
            self.assertIn(independent, menu)
            for hidden in (web.TITLE, web.IRS.name, "Fictional osint", DOC, PRIVATE):
                self.assertNotIn(hidden, menu)
            for request in (f.form(menu, "open", case_id=key), f.form(page, "report"), f.form(page, "export")):
                response = f.request(request)
                self.assertIn(response.status_code, (403, 404))
                f.denied(response, response.status_code)
                for hidden in (DOC, PRIVATE, "Fictional osint"):
                    self.assertNotIn(hidden, response.text)

    def test_loss_after_insert_or_during_report_withholds_the_result(self):
        preview, form = self.review(self.empty(), "legiview")
        append = finance_cases.Cases._append_reference

        def withdraw_after_insert(*args):
            append(*args)
            self.blocked.add("legiview")

        with patch.object(finance_cases.Cases, "_append_reference", withdraw_after_insert):
            self.reject(form)
        self.assertIn("legiview", self.blocked)
        self.blocked.clear()
        self.reject(form)
        page = self.save(self.review(preview, "legiview")[1])
        render = finance_web.render_report

        def revoke(*args, **kwargs):
            report = render(*args, **kwargs)
            self.blocked.add("legiview")
            return report

        with patch.object(finance_web, "render_report", revoke):
            response = self.f.request(self.f.form(page, "report"))
            self.f.denied(response)
            self.assertNotIn("Fictional legiview", response.text)
