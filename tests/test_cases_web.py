"""Use only HTML forms, new client sessions and per-test synthetic accounts."""

import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import identities
from research_console import access, sources


FILING = "/record/irs/A/F1"
CONTRIBUTION = "/record/cfor/A/102"
PAYMENT = "/record/cfor/A/103"
TITLE = "Fictional contractor inquiry"
NOTE = "Compare the two Vale names"


class Page(HTMLParser):
    """Read link destinations, hidden form controls and case selection values."""

    def __init__(self, text):
        super().__init__()
        self.text = text
        self.links = {}
        self.forms = {}
        self.options = set()
        self.form = None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "a" and "href" in fields:
            self.links[urlsplit(fields["href"]).path] = fields["href"]
        if tag == "form":
            self.form = self.forms.setdefault(fields.get("action", ""), {})
        if tag == "input" and self.form is not None:
            name = fields.get("name")
            if name == "source" and "checked" in fields:
                self.form.setdefault(name, []).append(fields["value"])
            elif fields.get("type") == "hidden" or name in ("text", "year", "limit"):
                self.form[name] = fields.get("value", "")
        if tag == "option" and "value" in fields:
            self.options.add(fields["value"])

    def handle_endtag(self, tag):
        if tag == "form":
            self.form = None


class CaseWeb(unittest.TestCase):
    origin = {"Origin": identities.ORIGIN}

    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(access, "LOCAL_ROOT", Path(temp).resolve() / "accounts"))
        self.client = self.browser()

    def browser(self, account="demo"):
        return identities.browser(account)

    def page(self, url, client=None):
        response = (client or self.client).get(url)
        self.assertEqual(response.status_code, 200, url)
        return Page(response.text)

    def submit(self, action, data, client=None):
        response = (client or self.client).post(action, data=data, headers=self.origin)
        self.assertEqual(response.status_code, 303, action)
        return response.location

    def pivot(self, page, record, source):
        form = page.forms["/search"]
        self.assertEqual(form["origin_record"], record.removeprefix("/record/"))
        self.assertEqual(form["source"], [source])
        self.assertEqual(form["text"], sources.NAME)
        self.assertEqual(form["year"], "2024")
        return self.submit("/search", form | dict(kind="person", role="", mode="exact"))

    def save_form(self, record, case="", title="", note="", client=None):
        view = self.page(record, client)
        if case:
            self.assertIn(case, view.options)
        hidden = view.forms[record + "/save"]
        self.assertTrue(hidden["proof"])
        return hidden | dict(case=case, title=title, note=note)

    def save(self, record, **fields):
        return self.submit(record + "/save", self.save_form(record, **fields))

    def new_case(self):
        url = self.save(FILING, title=TITLE, note=NOTE)
        self.assertTrue(url.startswith("/cases/"))
        return url, url.rsplit("/", 1)[1]

    def test_forward_reverse_and_back_preserve_origin_and_history(self):
        filing = self.page(FILING)
        for value in ("North Example Fund", "$125,000.00", "Portland", "Consulting"):
            self.assertIn(value, filing.text)
        url = self.pivot(filing, FILING, "cfor")
        forward = self.page(url)
        self.assertIn("North Example Fund", forward.text)
        self.assertEqual({key for key in forward.links if key.startswith("/record/cfor/")},
                         {CONTRIBUTION, PAYMENT, "/record/cfor/A/104", "/record/cfor/A/S1"})
        self.assertNotIn("$100.00", forward.text)
        target = forward.links[CONTRIBUTION]
        self.assertEqual(parse_qs(urlsplit(target).query)["back"], [url.rsplit("/", 1)[1]])
        contribution = self.page(target)
        for value in ("101", "$100.00", "$125.00"):
            self.assertIn(value, contribution.text)
        reverse = self.page(self.pivot(contribution, CONTRIBUTION, "irs"))
        self.assertIn("Committee 77", reverse.text)
        self.assertIn(FILING, reverse.links)
        self.assertIn("/record/irs/A/F2", reverse.links)
        self.assertIn("West Example Fund", reverse.text)
        with patch.object(sources, "search", side_effect=AssertionError("Unexpected replay")):
            restored = self.page(contribution.links[url])
            self.assertIn(PAYMENT, restored.links)
            self.assertIn("North Example Fund", restored.text)

    def test_search_context_cannot_be_copied_or_attached_to_an_unrelated_record(self):
        results = self.pivot(self.page(FILING), FILING, "cfor")
        target = self.page(results).links[CONTRIBUTION]
        self.assertEqual(self.client.application.test_client().get(target).status_code, 410)
        wrong_record = "/record/cfor/A/105?" + urlsplit(target).query
        self.assertEqual(self.client.get(wrong_record).status_code, 404)
        action = CONTRIBUTION + "/save"
        fields = self.page(target).forms[action] | {"title": TITLE, "note": NOTE}
        stripped = self.client.post(action, data=fields | {"back": ""}, headers=self.origin)
        self.assertEqual(stripped.status_code, 403)
        url = self.submit(action, fields)
        self.assertIn(NOTE, self.page(url).text)
        # Only 102 was saved. Its search provenance identifies the IRS anchor.
        self.client.authority.set_grants({"cfor"})
        self.assert_hidden(self.client, url, record=CONTRIBUTION)
        self.client.authority.set_grants({"irs", "cfor"})
        self.assertIn(NOTE, self.page(url).text)

    def test_multi_source_search_scope_is_private_even_for_one_saved_hit(self):
        form = self.page("/").forms["/search"]
        results = self.submit("/search", form | dict(kind="person", role="", mode="exact",
                                                      text=sources.NAME, source=["irs", "cfor"]))
        target = self.page(results).links[FILING]
        action = FILING + "/save"
        fields = self.page(target).forms[action] | {"title": TITLE, "note": NOTE}
        url = self.submit(action, fields)
        self.assertIn(NOTE, self.page(url).text)
        self.client.authority.set_grants({"irs"})
        self.assert_hidden(self.client, url)

    def test_history_link_keeps_origin_dependency(self):
        results = self.pivot(self.page(FILING), FILING, "cfor")
        current = self.page(self.page(results).links[CONTRIBUTION])
        history = "/record/cfor/A/101"
        source = self.page(current.links[history])
        fields = source.forms[history + "/save"]
        self.assertTrue(fields["back"])
        saved = self.submit(history + "/save", fields | {"title": TITLE, "note": NOTE})
        self.assertIn(TITLE, self.page(saved).text)
        self.client.authority.set_grants({"cfor"})
        self.assert_hidden(self.client, saved, record=CONTRIBUTION)

    def test_contradictory_case_selection_and_title_rejected(self):
        url, key = self.new_case()
        fields = self.save_form(PAYMENT, case=key + "@1", title="New case instead")
        response = self.client.post(PAYMENT + "/save", data=fields, headers=self.origin)
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("$600.00", self.page(url).text)

    def test_repeat_save_is_idempotent_and_notes_stay_with_each_case(self):
        url, key = self.new_case()
        self.assertEqual(self.save(FILING, case=key + "@1", note="Duplicate note"), url)
        first = self.page(url)
        self.assertIn(TITLE, first.text)
        self.assertIn(NOTE, first.text)
        self.assertNotIn("Duplicate note", first.text)
        self.assertIn(key + "@1", self.page(FILING).options)
        other = self.save(FILING, title="Separate question", note="Independent note")
        self.assertNotEqual(other, url)
        self.assertIn("Independent note", self.page(other).text)
        self.assertNotIn(NOTE, self.page(other).text)
        self.assertNotIn("Independent note", self.page(url).text)

    def test_stale_revision_cannot_overwrite_a_later_save(self):
        url, key = self.new_case()
        stale = self.save_form(PAYMENT, case=key + "@1", note="Stale note")
        self.assertEqual(self.save(CONTRIBUTION, case=key + "@1"), url)
        self.assertIn(key + "@2", self.page(PAYMENT).options)
        response = self.client.post(PAYMENT + "/save", data=stale, headers=self.origin)
        self.assertEqual(response.status_code, 409)
        current = self.page(url)
        self.assertIn("$125.00", current.text)
        self.assertNotIn("Stale note", current.text)
        self.assertNotIn("$600.00", current.text)

    def assert_hidden(self, client, url, record=FILING):
        for path, status in ((url, 404), ("/cases", 200), ("/", 200), (record, 200)):
            response = client.get(path)
            self.assertEqual(response.status_code, status, path)
            for detail in (TITLE, NOTE, urlsplit(url).path.rsplit("/", 1)[1]):
                self.assertNotIn(detail, response.text)

    def test_restart_keeps_case_and_other_account_cannot_discover_or_modify_it(self):
        url, key = self.new_case()
        self.assertIn(TITLE, self.page("/cases").text)
        other = self.browser("second")
        self.assert_hidden(other, url)
        forged = self.save_form(CONTRIBUTION, client=other) | {"case": key + "@1"}
        response = other.post(CONTRIBUTION + "/save", data=forged, headers=self.origin)
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(TITLE, response.text)
        reopened = self.browser()
        self.assertIn(NOTE, self.page(url, reopened).text)
        self.assertIn(key + "@1", self.page(FILING, reopened).options)

    def test_entire_mixed_case_is_hidden_until_regrant_and_old_form_stays_invalid(self):
        url, key = self.new_case()
        self.save(CONTRIBUTION, case=key + "@1")
        pending = self.save_form(PAYMENT, case=key + "@2")
        self.client.authority.set_grants({"irs"})
        self.assert_hidden(self.client, url)
        self.assertEqual(self.client.get(CONTRIBUTION).status_code, 404)
        clean = self.save(FILING, title="Independent filings")
        self.assertIn("Independent filings", self.page(clean).text)
        self.assertNotIn(TITLE, self.page("/cases").text)
        self.client.authority.set_grants({"irs", "cfor"})
        self.assertIn(NOTE, self.page(url).text)
        denied = self.client.post(PAYMENT + "/save", data=pending, headers=self.origin)
        self.assertIn(denied.status_code, (403, 410))
        self.assertEqual(self.save(PAYMENT, case=key + "@2"), url)

    def test_save_proof_is_bound_to_browser_and_record(self):
        action = FILING + "/save"
        fields = self.save_form(FILING, title=TITLE)
        other = self.client.application.test_client()
        copied = fields | {"csrf": self.save_form(FILING, client=other)["csrf"]}
        for response in (
            other.post(action, data=copied, headers=self.origin),
            self.client.post(CONTRIBUTION + "/save", data=fields, headers=self.origin),
            self.client.post(action, data=fields | {"proof": ""}, headers=self.origin),
        ):
            self.assertIn(response.status_code, (403, 410))
        self.assertNotIn(TITLE, self.page("/cases").text)
