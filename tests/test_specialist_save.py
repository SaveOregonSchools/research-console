"""Protected specialist selections and disposable owner cases, without an HTTP listener."""

import re
import unittest
from unittest.mock import patch
from uuid import uuid4

from werkzeug.datastructures import MultiDict

from research_console import case_reference as refs, finance_cases, finance_web
from research_console.module_access import ModuleAccess
import test_evidence_web as lab
import test_finance_web as web


ORIGINS = {"irs990": "https://finance.invalid:8446", "cfor": "https://finance.invalid:8447"}
KEYS = {"irs990": "I" * 43, "cfor": "J" * 43}
FILING = dict(title="Fictional specialist <result> & contractor",
              locator="ngo_contractors_out · Filer EIN 000000001 · Filing ID F1",
              version="Report observation · Tax year 2024",
              detail="Reported contractor compensation · $125,000.00")
PAYMENT = dict(title="Fictional specialist payee",
               locator="transactions_search · Filer ID 310 · Transaction ID 22",
               version="Report observation · Transaction date 2024-05-21",
               detail="Reported expenditure · $600.00")


class SpecialistSave(unittest.TestCase):
    def setUp(self):
        self.lab = lab.EvidenceWeb()
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()
        self.f = self.lab.f
        self.directory = ModuleAccess(frozenset({*KEYS, *refs.SOURCES}), username="case.owner")
        self.connect()

    def connect(self, keys=KEYS):
        f = self.f
        app = finance_web.create_finance(
            origin=web.ORIGIN, manager="https://finance.invalid", installation=self.lab.installation,
            proxy=web.PROXY, key="K" * 43, root=f.root, console_check=lambda actor: f.check(web.CONSOLE, actor),
            readers=f.reader, evidence=self.lab.broker, directory=lambda *_: self.directory,
            relationships=True, specialists=keys)
        f.client = app.test_client(use_cookies=False)
        f.client.environ_base.clear()

    def issue(self, source="irs990", *, key=None, actor=None):
        fields = FILING if source == "irs990" else PAYMENT
        with patch.object(refs.time, "time", return_value=self.lab.now):
            return refs.issue_result(source, fields, actor or self.f.grants[source], key or KEYS[source])

    def preview(self, source="irs990", code=None):
        before = self.lab.pins()
        code = code or self.issue(source)
        response = self.f.request({"selection": code}, Origin=ORIGINS[source])
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.cache_control.no_store)
        self.assertNotIn("Set-Cookie", response.headers)
        self.assertNotIn("Location", response.headers)
        for text in (code, 'name="selection"', 'name="receipt"', *KEYS.values(), lab.PRIVATE,
                     *(a[2] for a in self.f.grants.values())):
            self.assertNotIn(text, response.text)
        self.assertIn((FILING if source == "irs990" else PAYMENT)["locator"], response.text)
        self.assertIn("cancel_specialist", response.text)
        self.assertEqual(before, self.lab.pins())
        return response.text

    def denied(self, data, statuses=(403, 409), **headers):
        before = self.lab.pins()
        response = self.f.request(data, **headers)
        self.assertIn(response.status_code, statuses)
        self.f.denied(response, response.status_code)
        for text in ("Fictional specialist", "Fictional osint", "Filer EIN 000000001",
                     "Private background", lab.PRIVATE, *KEYS.values()):
            self.assertNotIn(text, response.text)
        self.assertEqual(before, self.lab.pins())

    def test_issuer_keys_must_be_complete_distinct_and_reserved_for_their_source(self):
        for keys in (dict(irs990=KEYS["irs990"]), dict(KEYS, osint="T" * 43),
                     *(dict(KEYS, cfor=key) for key in
                       ("invalid", KEYS["irs990"], web.PROXY, "K" * 43, self.lab.keys["filestore"]))):
            with self.assertRaises(PermissionError):
                self.connect(keys)

    def test_both_reports_enter_a_case_after_confirmation_and_export_only_the_saved_observation(self):
        f = self.f
        irs = self.preview()
        self.assertFalse(self.lab.pins())
        self.assertIn("Fictional specialist &lt;result&gt; &amp; contractor", irs)
        self.assertNotIn(FILING["title"], irs)
        page = f.page(irs, "new_specialist", title=web.TITLE)
        first = self.lab.download(page).json["case"]
        self.assertEqual((first["title"], first["count"], first["reference_count"]), (web.TITLE, 0, 1))
        cfor = self.preview("cfor")
        self.assertIn(web.TITLE, cfor)
        saved = f.page(cfor, "save_specialist", case_id=first["id"])
        self.denied(f.form(saved, "export", full_copy=""))
        result = self.lab.download(saved).json
        self.assertEqual(result["format"], "Research Console citations v2")
        case = result["case"]
        self.assertEqual((case["id"], case["reference_count"], case["items"]), (first["id"], 2, []))
        report = self.lab.download(saved, "report").text
        self.assertIn("Fictional specialist &lt;result&gt; &amp; contractor", report)
        self.assertNotIn(FILING["title"], report)
        for row, source, fields in zip(case["references"], ("irs990", "cfor"), (FILING, PAYMENT), strict=True):
            self.assertEqual(row["source"], source)
            self.assertEqual({k: row[k] for k in fields}, fields)
            self.assertTrue(row["observed"])
            self.assertRegex(row["digest"], r"^[0-9a-f]{64}$")
            self.assertFalse({"ref", "scope", "selection", "receipt"} & row.keys())
            self.assertIn(fields["locator"], report)
        self.assertFalse(f.searches)
        self.assertFalse(self.lab.calls)

    def test_closed_handoff_requires_the_correct_protected_origin_and_one_selection(self):
        self.lab.empty()
        code = self.issue()
        for origin in ("", "null", web.ORIGIN, ORIGINS["cfor"], ORIGINS["irs990"] + "/",
                       "http://finance.invalid:8446", "https://foreign.invalid:8446"):
            with self.subTest(origin=origin):
                self.denied({"selection": code}, (403,), Origin=origin)
        for data in ({"selection": code, "action": "create", "title": web.TITLE},
                     {"selection": code, "case_id": "d" * 32}, {"selection": self.lab.code()},
                     MultiDict([("selection", code)] * 2), {"selection": "invalid"},
                     self.f.form(self.f.page(), "create", title="Foreign form")):
            self.denied(data, (403,), Origin=ORIGINS["irs990"])
        self.preview(code=code)

    def test_signature_requires_the_issuing_account_role_login_and_independent_key(self):
        for source, origin in ORIGINS.items():
            uid, role, login = self.f.grants[source]
            switched = "Admin" if role == "User" else "User"
            for actor in ([str(uuid4()), role, login], [uid, switched, login], [uid, role, "L" * 43]):
                self.denied({"selection": self.issue(source, actor=actor)}, (403,), Origin=origin)
            other = next(key for name, key in KEYS.items() if name != source)
            self.denied({"selection": self.issue(source, key=other)}, (403,), Origin=origin)
            code = self.issue(source)
            forged = code[:-1] + ("B" if code[-1] == "A" else "A")
            self.denied({"selection": forged}, (403,), Origin=origin)
            self.preview(source, code)

    def test_confirm_is_closed_same_origin_csrf_bound_and_separate_from_regular_forms(self):
        f = self.f
        regular = f.page()
        page = self.preview()
        form = f.form(page, "new_specialist", title=web.TITLE)
        for change in (dict(csrf=""), dict(csrf=f.field(regular, "csrf")), dict(case_id="0" * 32),
                       dict(receipt="L" * 43), dict(selection=self.issue()), dict(action="create")):
            self.denied({**form, **change}, (403,))
        self.denied(MultiDict([*form.items(), ("title", web.TITLE)]), (403,))
        self.denied(form, (403,), Origin=ORIGINS["irs990"])
        self.denied(f.form(regular, "new_specialist", title=web.TITLE), (403,))
        self.assertFalse(self.lab.pins())

    def test_separate_nonces_single_preview_and_cancel_invalidate_back_button(self):
        f = self.f
        code, another = self.issue(), self.issue()
        self.assertNotEqual(code, another)
        page = self.preview(code=code)
        save = f.form(page, "new_specialist", title=web.TITLE)
        self.denied({"selection": code}, Origin=ORIGINS["irs990"])
        f.page(page, "cancel_specialist")
        self.denied(save)
        self.denied({"selection": code}, Origin=ORIGINS["irs990"])
        self.assertFalse(self.lab.pins())
        second = self.preview(code=another)
        self.assertNotEqual(save["state"], f.field(second, "state"))
        f.page(second, "new_specialist", title=web.TITLE)
        self.denied(f.form(second, "new_specialist", title="Replay"))
        self.denied({"selection": another}, Origin=ORIGINS["irs990"])

    def test_expired_or_future_code_and_overdue_confirmation_never_write(self):
        now = self.lab.now
        for delta in (-refs.LIFETIME - 1, 10):
            self.lab.now = now + delta
            code = self.issue()
            self.lab.now = now
            self.denied({"selection": code}, (403,), Origin=ORIGINS["irs990"])
        self.lab.now = now - refs.LIFETIME + 3
        code = self.issue()
        self.lab.now = now
        save = self.f.form(self.preview(code=code), "new_specialist", title=web.TITLE)
        self.lab.now += 5
        self.denied(save)
        self.assertFalse(self.lab.pins())

    def test_expiring_or_evicting_a_confirmation_cannot_renew_its_original_code(self):
        f = self.f
        code = self.issue()
        review = self.preview(code=code)
        self.lab.now += 180
        self.denied(f.form(review, "new_specialist", title=web.TITLE))
        self.denied({"selection": code}, Origin=ORIGINS["irs990"])
        old = self.issue()
        oldest = self.preview(code=old)
        for _ in range(4):
            latest = self.preview("cfor")
        self.denied(f.form(oldest, "new_specialist", title=web.TITLE))
        self.denied({"selection": old}, Origin=ORIGINS["irs990"])
        self.assertFalse(self.lab.pins())
        saved = f.page(latest, "new_specialist", title=web.TITLE)
        reference, = self.lab.download(saved).json["case"]["references"]
        self.assertEqual(reference["source"], "cfor")

    def test_picker_distinguishes_same_title_cases_and_requires_an_explicit_authorized_id(self):
        f = self.f
        first = self.lab.download(f.saved()).json["case"]["id"]
        second = self.lab.download(f.saved()).json["case"]["id"]
        self.assertNotEqual(first, second)
        for invalid in ("", "e" * 32):
            preview = self.preview()
            self.assertIn('value="" selected disabled', preview)
            self.assertIn(f'value="{first}"', preview)
            self.assertIn(f'value="{second}"', preview)
            self.denied(f.form(preview, "save_specialist", case_id=invalid))
        saved = f.page(self.preview(), "save_specialist", case_id=first)
        self.assertEqual(self.lab.download(saved).json["case"]["id"], first)
        other = f.page(f.page(), "open", case_id=second)
        self.assertNotIn("references", self.lab.download(other).json["case"])

    def test_duplicate_titles_are_disambiguated_before_dashboard_limit_and_only_for_visible_cases(self):
        f = self.f
        first, second = "1" * 26 + "abcdef", "2" * 26 + "abcdef"
        with patch.object(finance_cases.secrets, "token_hex", return_value=first):
            self.lab.empty()
        self.lab.empty("Independent")
        self.lab.empty("Different lead")
        with patch.object(finance_cases.secrets, "token_hex", return_value=second):
            self.lab.empty()
        menu = f.request(path="/finance/summary").json["cases"]
        self.assertEqual(len(menu), 3)
        self.assertNotIn(first, {row["id"] for row in menu})
        self.assertEqual(menu[0]["id"], second)
        self.assertEqual([row["title"] for row in menu[1:]], ["Different lead", "Independent"])
        preview = self.preview()
        labels = dict(re.findall(r'<option value="([0-9a-f]{32})">([^<]+) · 0 saved</option>', preview))
        self.assertNotEqual(labels[first], labels[second])
        self.assertEqual(labels[second], menu[0]["title"])
        library = f.request(path="/finance/cases").text
        for key in (first, second):
            self.assertRegex(labels[key], r"^Case [A-F0-9]{6}(-2)? · Private follow-up$")
            self.assertIn(f'<strong data-library-text>{labels[key]}</strong>', library)
            self.assertNotIn(key, labels[key])
        self.assertNotIn(" · abcdef</option>", preview)
        saved = f.page(preview, "save_specialist", case_id=first)
        self.assertIn(f"<h1><bdi>{labels[first]}</bdi></h1>", saved)
        self.assertIn("1 saved item · 0 excluded", saved)
        self.assertIn("all citations, references and decisions", saved)
        exported = self.lab.download(saved).json["case"]
        self.assertEqual((exported["id"], exported["title"]), (first, web.TITLE))
        self.assertNotIn(labels[first], self.lab.download(saved, "report").text)
        current = f.request(path="/finance/summary").json["cases"][0]
        self.assertEqual((current["id"], current["title"]), (first, labels[first]))
        library = f.request(path="/finance/cases").text
        self.assertIn("1 source reference", library)
        self.assertNotIn("nonfinancial", library)
        self.lab.save(self.lab.review(saved, "osint")[1])
        self.lab.blocked.add("osint")
        for page in (self.preview(), f.request(path="/finance/cases").text,
                     f.request(path="/finance/summary").text):
            self.assertIn(web.TITLE, page)
            self.assertNotIn(first, page)
            self.assertNotIn(labels[first], page)
            self.assertNotIn(labels[second], page)

    def test_display_code_collision_is_resolved_independently_of_order(self):
        rows = [dict(id="b" * 32, title="North   Coast"), dict(id="a" * 32, title="NORTH Coast")]
        with patch.object(finance_web.hashlib, "sha256") as digest:
            digest.return_value.hexdigest.return_value = "123abc" + "0" * 58
            labels = finance_web._display_cases(rows)
            self.assertEqual(finance_web._display_cases(rows[::-1]), labels[::-1])
        self.assertEqual([row["title"] for row in labels],
                         ["Case 123ABC-2 · North   Coast", "Case 123ABC · NORTH Coast"])
        self.assertEqual([row["title"] for row in rows], ["North   Coast", "NORTH Coast"])

    def test_duplicate_snapshot_and_later_observation_are_distinct_from_form_replay(self):
        f = self.f
        saved = f.page(self.preview(), "new_specialist", title=web.TITLE)
        first = self.lab.download(saved).json["case"]
        review = self.preview()
        unchanged = f.page(review, "save_specialist", case_id=first["id"])
        self.assertEqual(self.lab.download(unchanged).json["case"], first)
        self.denied(f.form(review, "save_specialist", case_id=first["id"]))
        self.lab.now += 2
        later = f.page(self.preview(), "save_specialist", case_id=first["id"])
        old, new = self.lab.download(later).json["case"]["references"]
        self.assertEqual(old, first["references"][0])
        self.assertEqual(old["digest"], new["digest"])
        self.assertNotEqual(old["observed"], new["observed"])

    def test_only_authorized_cases_in_the_reviewed_listing_can_receive_the_result(self):
        f = self.f
        page = f.saved()
        key = self.lab.download(page).json["case"]["id"]
        mixed = self.lab.save(self.lab.review(page, "osint")[1])
        self.lab.blocked.add("osint")
        restricted = self.preview()
        self.assertNotIn(web.TITLE, restricted)
        self.lab.blocked.clear()
        self.denied(f.form(restricted, "save_specialist", case_id=key))
        current = self.preview()
        self.assertIn(web.TITLE, current)
        self.lab.save(self.lab.review(mixed, "legiview")[1])
        self.denied(f.form(current, "save_specialist", case_id=key))

    def test_confirmation_rechecks_owner_workspace_grants_and_login(self):
        f = self.f
        form = f.form(self.preview(), "new_specialist", title=web.TITLE)
        for app in (web.CONSOLE, "irs990", "cfor"):
            with patch.dict(f.grants, {app: [*f.grants[app][:2], "L" * 43]}):
                self.denied(form, (403,))
            with patch.dict(f.failures, {app: PermissionError}):
                self.denied(form, (403,))
        uid = str(uuid4())
        with patch.dict(f.grants, {app: [uid, *actor[1:]] for app, actor in f.grants.items()}):
            self.denied(form, (403,))
        with patch.dict(f.scopes, {"cfor": [web.CFOR.release, "e" * 64, "d" * 64]}):
            self.denied(form, (403,))
        self.assertFalse(self.lab.pins())

    def test_post_insert_grant_loss_rolls_back_and_prevents_reusing_the_confirmation(self):
        f = self.f
        original = self.lab.download(f.saved()).json["case"]
        append = finance_cases.Cases._append_reference
        for app in (web.CONSOLE, "irs990", "cfor"):
            form = f.form(self.preview(), "save_specialist", case_id=original["id"])
            calls = []

            def revoke_after_append(vault, db, *args):
                append(vault, db, *args)
                self.assertTrue(db.in_transaction)
                self.assertEqual(db.execute("SELECT count(*) FROM case_references").fetchone()[0], 1)
                calls.append(app)
                f.failures[app] = PermissionError

            with self.subTest(app=app), patch.dict(f.failures), \
                    patch.object(finance_cases.Cases, "_append_reference", revoke_after_append):
                self.denied(form, (403,))
            self.assertEqual(calls, [app])
            self.denied(form)
        reopened = f.page(f.page(), "open", case_id=original["id"])
        self.assertEqual(self.lab.download(reopened).json["case"], original)

    def test_revocation_after_render_hides_preview_and_case_choices(self):
        self.lab.empty()
        render = finance_web.render_template
        calls = []

        def revoke_after_render(*args, **kwargs):
            body = render(*args, **kwargs)
            self.assertIn(FILING["locator"], body)
            self.assertIn(web.TITLE, body)
            calls.append(True)
            self.f.failures["cfor"] = PermissionError
            return body

        with patch.object(finance_web, "render_template", revoke_after_render):
            self.denied({"selection": self.issue()}, (403,), Origin=ORIGINS["irs990"])
        self.assertEqual(calls, [True])

    def test_report_observation_can_be_linked_without_creating_an_extra_payment_or_name_lead(self):
        f = self.f
        prior = self.lab.download(f.saved()).json["case"]
        f.searches.clear()
        page = f.page(self.preview("cfor"), "save_specialist", case_id=prior["id"])
        library = f.request(path="/finance/cases").text
        self.assertIn("1 financial citation · 1 source reference", library)
        self.assertIn("2 saved items · 0 excluded", page)
        self.assertNotIn("nonfinancial", library)
        pair = f.page(page, "pair", left="C1", right="R1")
        self.assertIn(PAYMENT["locator"], pair)
        log = f.page(pair, "relate", kind="context", decision="unresolved", note="Check reported dates.")
        self.assertIn(PAYMENT["title"], f.page(log, "explore"))
        self.denied(f.form(log, "case_lead", slot="R1", target="irs"))
        data = f.request(f.form(log, "export", full_copy="all")).json
        self.assertEqual(data["format"], "Research Console citations v3")
        case = data["case"]
        self.assertEqual(case["items"], prior["items"])
        self.assertEqual((case["count"], case["reference_count"]), (1, 1))
        link, = case["links"]
        self.assertEqual({link["left"], link["right"]}, {"Citation 1", "Reference 1"})
        self.assertFalse(f.searches)

    def test_distinct_names_in_one_return_never_make_an_automatic_connection(self):
        f = self.f
        first = f.page(self.preview(), "new_specialist", title="Shared parent filing")
        case = self.lab.download(first).json["case"]
        fields = dict(FILING, title="Different fictional payee")
        code = refs.issue_result("irs990", fields, f.grants["irs990"], KEYS["irs990"])
        second = f.page(self.preview(code=code), "save_specialist", case_id=case["id"])
        self.assertIn('id="saved-report"', second)
        self.assertIn("Review relationship", second)
        self.assertIn("0 connected records", f.page(second, "explore"))
        self.assertIn("Summary SHA-256", self.lab.download(second, "report").text)
        reports = f.page(second, "case_reports")
        self.assertIn('href="https://finance.invalid:8446/irs990/query/ngo_contractors_out"', reports)
        self.assertIn("Different fictional payee", reports)

    def test_disabled_handoff_keeps_the_compatible_reader(self):
        f = self.f
        page = f.page(self.preview(), "new_specialist", title=web.TITLE)
        original = self.lab.download(page).json
        key = original["case"]["id"]
        pending = f.form(self.preview("cfor"), "save_specialist", case_id=key)
        self.connect(None)
        self.denied({"selection": self.issue()}, (403,), Origin=ORIGINS["irs990"])
        self.denied(pending)
        reopened = f.page(f.page(), "open", case_id=key)
        self.assertEqual(self.lab.download(reopened).json, original)
        self.assertIn(FILING["locator"], self.lab.download(reopened, "report").text)
