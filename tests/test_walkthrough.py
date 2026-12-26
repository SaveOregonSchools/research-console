"""Repeat the acceptance story via local forms, including the final downloads."""

import csv
import io
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

import identities
from research_console import access
from test_cases_web import Page


class Reason(HTMLParser):
    """Read the literal text that the confirmation form is about to post."""

    def __init__(self, html):
        super().__init__()
        self.active = False
        self.text = ""
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        if tag == "textarea" and dict(attrs).get("name") == "reason":
            self.active = True

    def handle_endtag(self, tag):
        if tag == "textarea":
            self.active = False

    def handle_data(self, data):
        if self.active:
            self.text += data


def describe(line):
    if "--walkthrough" in sys.argv:
        print(line, flush=True)


class Walkthrough(unittest.TestCase):
    new_browser = staticmethod(identities.browser)

    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(access, "LOCAL_ROOT", Path(temp).resolve() / "accounts"))
        self.browser = self.new_browser()

    def view(self, url):
        response = self.browser.get(url)
        self.assertEqual(response.status_code, 200, urlsplit(url).path)
        return Page(response.text)

    def submit(self, action, data, status=303):
        response = self.browser.post(action, data=data, headers={"Origin": identities.ORIGIN})
        self.assertEqual(response.status_code, status, urlsplit(action).path)
        return response

    def search(self, page, **changes):
        form = page.forms["/search"] | {"kind": "person", "mode": "exact", "role": ""} | changes
        response = self.submit("/search", form)
        self.assertNotIn("Vale", response.location)
        return self.view(response.location)

    def save(self, url, *, new=False):
        page = self.view(url)
        action = urlsplit(url).path + "/save"
        data = page.forms[action]
        if new:
            data.update(case="new", title="North Example Fund review", note="Check contractor identity")
        else:
            selections = [value for value in page.options if value.startswith(self.key + "@")]
            self.assertEqual(len(selections), 1)
            data.update(case=selections[0])
        destination = urlsplit(self.submit(action, data).location).path
        if new:
            self.key = destination.rsplit("/", 1)[1]
            self.case = destination
        self.assertEqual(destination, self.case)
        return self.view(destination)

    def report(self, path=None, fmt="json"):
        page = self.view(path or self.case)
        action, = [url for url in page.forms if url.endswith("/export")]
        return self.submit(action, page.forms[action] | {"format": fmt}, 200)

    def amounts(self, contributor, payee, path=None):
        result = self.report(path).get_json()
        for category, expected in [("contributor", contributor), ("payee", payee)]:
            self.assertEqual(result["attributed"][category]["amount_cents"], expected)
        return result

    def decide(self, index, status, evidence, reason, *, adoption=False):
        page = self.view(self.case)
        if adoption:
            target = page.links[self.case + "/compare"]
        else:
            target, = [link for link in page.links if link.endswith("/citations/" + str(index))]
        form = self.view(target)
        action, = [url for url in form.forms if url.endswith("/adopt" if adoption else "/review")]
        fields = form.forms[action] | dict(reason=reason, evidence=evidence)
        if not adoption:
            fields["status"] = status
        preview = self.submit(action, fields, 200)
        confirmation = Page(preview.text).forms[action]
        confirmation["reason"] = Reason(preview.text).text
        self.assertEqual(confirmation["reason"], reason)
        self.assertEqual(confirmation["confirm"], "yes")
        self.assertEqual(self.submit(action, confirmation).location, self.case)

    def test_follow_review_correct_and_reopen(self):
        home = self.view("/")
        start = home.links["/record/irs/A/F1"]
        filing = self.view(start)
        self.assertIn("North Example Fund", filing.text)
        self.assertIn("$125,000.00", filing.text)
        forward = self.search(filing)
        candidates = {k.split("/")[-1]: v for k, v in forward.links.items()
                      if k.startswith("/record/cfor/")}
        self.assertEqual(set(candidates), {"102", "103", "104", "S1"})
        self.assertIn("Middle initial differs", forward.text)
        self.assertIn("Suffix differs", forward.text)
        self.assertNotIn("$100.00", forward.text)
        describe("F1 > CFOR: 102 and 104 contributed, 103 received a payment, S1 is a role.")
        describe("104 has a different initial, suffix and address. No identities auto-verified.")
        transaction = self.view(candidates["102"])
        self.assertIn("Superseded", transaction.text)
        self.assertIn("$100.00", transaction.text)
        reverse = self.search(transaction)
        irs = {k.split("/")[-1]: v for k, v in reverse.links.items() if k.startswith("/record/irs/")}
        self.assertEqual(set(irs), {"F1", "F2"})
        business = self.search(home, kind="business", text="Casey Vale LLC", source="cfor")
        self.assertIn("/record/cfor/A/105", business.links)
        self.assertNotIn("/record/cfor/A/103", business.links)
        describe("102 > IRS990: F1 contractor and F2 officer. Separate business inquiry found 105.")

        self.save(start, new=True)
        for url in (candidates["102"], candidates["103"], candidates["104"], candidates["S1"], irs["F2"]):
            self.save(url)
        unreviewed = self.amounts(None, None)
        self.assertEqual(unreviewed["revision"], 6)
        self.assertEqual(unreviewed["decisions"], [])
        self.decide(2, "verified", "V1", "V1 confirms the contributor.")
        self.decide(3, "verified", "V1", "V1 confirms the consulting payee.")
        self.decide(4, "rejected", "V2", "V2 documents a different person.")
        verified = self.amounts(12500, 60000)
        self.assertEqual([c["status"] for c in verified["evidence"][1:]],
                         ["verified", "verified", "rejected", "unresolved", "unresolved"])
        describe("V1 supports 102 and 103. V2 excludes 104. S1 and F2 remain unresolved.")
        describe("Release A: $125 contributed, $600 received. The $125,000 compensation stays separate.")
        self.decide(3, "unresolved", "", "Reconsider the consulting work.")
        self.amounts(12500, None)
        self.decide(3, "verified", "V1", "Reviewed V1 again.")
        prior = self.amounts(12500, 60000)
        self.assertEqual(len(prior["decisions"]), 5)
        self.assertEqual(prior["revision"], 11)
        prior_path = self.case + "/revisions/11"
        original = self.report().data
        describe("Reversing and restoring 103 removed and restored $600. Both reasons survive.")
        comparison = self.view(self.case + "/compare")
        self.assertIn("Current attribution withheld", comparison.text)
        self.assertIn("$140.00", comparison.text)
        self.decide(2, "verified", "V3", "V3 confirms the corrected contribution.", adoption=True)
        corrected = self.amounts(14000, 60000)
        self.assertEqual(corrected["revision"], 12)
        self.assertEqual(corrected["attributed"]["contributor"]["citations"], [7])
        describe("Release B: 106 withheld until V3. After adoption: $140 contributed, $600 received.")

        self.browser = self.new_browser()
        self.assertIn(self.case, self.view("/cases").links)
        self.assertEqual(self.report(prior_path).data, original)
        rows = list(csv.DictReader(io.StringIO(self.report(fmt="csv").text)))
        self.assertEqual([r["key"] for r in rows], ["F1", "102", "103", "104", "S1", "F2", "106"])
        self.assertEqual({r["key"] for r in rows if r["counted"] == "True"}, {"103", "106"})
        self.assertEqual(self.new_browser("second").get(self.case).status_code, 404)
        describe("Reopened after restart. Revision 11 JSON matched byte for byte.")
        describe("Revision 12 CSV: 7 citations, 2 counted transactions. Second account denied.")
