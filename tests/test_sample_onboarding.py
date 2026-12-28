"""First-use guidance is restricted to the verified fictional sample."""
from copy import deepcopy
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from werkzeug.test import Client

from deploy.single_host import serve
from research_console import sample_investigation as sample
import test_sample_investigation as lab


class TrainingSettings(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve() / "rc-fictional"
        self.cfg = sample.verify(self.root, sample.create(self.root))

    def test_only_complete_uuid_bound_training_profile_checks_files(self):
        self.assertTrue(serve.training(self.cfg))
        with patch.object(serve.profile, "plain", side_effect=AssertionError("opened a non-sample path")):
            for field in ("path", "label"):
                cfg = deepcopy(self.cfg)
                cfg["sources"]["union"][field] += "-other"
                self.assertFalse(serve.training(cfg))
            self.assertFalse(serve.training(dict(self.cfg, installation=str(uuid4()))))
            self.assertFalse(serve.training(dict(self.cfg, sources={})))
            self.assertFalse(serve.training(dict(self.cfg, sources=dict(self.cfg["sources"], osint={}))))

    def test_manifest_or_sample_bytes_changed(self):
        for name in ("fictional.json", "cfor.db"):
            path = self.root / name
            raw = path.read_bytes()
            path.chmod(0o600)
            with self.assertRaises(ValueError):
                serve.training(self.cfg)
            path.write_bytes(raw + b" ")
            path.chmod(0o400)
            with self.assertRaises(ValueError):
                serve.training(self.cfg)
            path.chmod(0o600)
            path.write_bytes(raw)
            path.chmod(0o400)


class TrainingDashboard(TestCase):
    def setUp(self):
        self.site = site = lab.Investigation()
        self.addCleanup(site.doCleanups)
        site.setUp()
        self.addCleanup(site.tearDown)
        self.app = site.client.application
        self.routes = {"/": False, lab.PEOPLE: True, lab.PAYMENTS: True}
        self.browser = Client(serve.guard(self.app, lab.ORIGIN, self.routes,
                                          sample=serve.training(site.settings)), use_cookies=False)

    def request(self, path="/", *, browser=None, status=200, **env):
        site = self.site
        defaults = dict(REMOTE_ADDR="127.0.0.1", HTTP_COOKIE="__Secure-usermgr=" + site.login,
                        HTTP_X_RC_PROXY=site.keys["proxy"])
        reply = (browser or self.browser).get(path, base_url=lab.ORIGIN, environ_overrides=defaults | env)
        self.assertEqual(reply.status_code, status)
        self.assertTrue(reply.cache_control.no_store)
        self.assertNotIn(str(site.root), reply.text)
        self.assertNotIn(site.login, reply.text)
        return reply.text

    def test_empty_forms_match_the_investigation_without_submitting_or_saving(self):
        with patch.object(serve.profile, "read", side_effect=AssertionError("re-read sample on request")):
            page = self.request()
            self.assertIn("Fictional training data", page)
            guide = page.split('<details class="mh-training">')[1].split("</details>")[0]
            links = re.findall('href="([^"]+)"', guide)
            self.assertEqual(links, ["/research-console" + path for path in (lab.PEOPLE, lab.PAYMENTS)])
            self.assertNotIn("<form", guide)
            for text in ("000000001", "2024", "F1", lab.PERSON, "Exact normalized name", "102", "103", "104",
                         "Follow name", "Save to private case"):
                self.assertIn(text, guide)
            for link in links:
                form = self.request(link.removeprefix("/research-console"))
                self.assertIn('name="action" value="run"', form)
                self.assertNotIn(lab.PERSON, form)
                self.assertNotIn("Try a first investigation", form)
        self.assertEqual(list((self.site.root.parent / "cases").iterdir()), [])

    def test_exercise_links_announce_only_real_new_tabs(self):
        access = lab.ModuleAccess
        for opened in (True, False):
            with patch.object(lab, "ModuleAccess", lambda modules, **kw: access(modules, new_tabs=opened, **kw)):
                guide = self.request().split('<details class="mh-training">')[1].split("</details>")[0]
                links = re.findall(r"<a\b.*?</a>", guide, re.S)
                self.assertEqual(len(links), 2)
                for link in links:
                    self.assertEqual('target="_blank"' in link, opened)
                    self.assertEqual("(opens in a new tab)" in link, opened)
                self.assertIn("reuse the same filters", guide)
                self.assertIn("opens a blank form", guide)

    def test_source_withdrawal_removes_that_part_of_the_exercise(self):
        grants = self.site.handles[self.site.owners[self.site.login]]
        campaign = grants.pop("cfor")
        irs = self.request()
        self.assertIn("filer EIN <strong>000000001</strong>", irs)
        self.assertNotIn("Exact normalized name", irs)
        self.assertNotIn(lab.PAYMENTS, irs)
        self.request(lab.PAYMENTS, status=404)
        grants.pop("irs990")
        none = self.request()
        self.assertIn("Fictional training data", none)
        self.assertNotIn("Try a first investigation", none)
        self.assertNotIn(lab.PERSON, none)
        grants["cfor"] = campaign
        finance = self.request()
        self.assertIn("Exact normalized name", finance)
        self.assertNotIn("filer EIN <strong>000000001</strong>", finance)
        self.assertNotIn(lab.PEOPLE, finance)
        self.request(lab.PEOPLE, status=404)

    def test_no_request_can_enable_training_or_bypass_login(self):
        normal = Client(serve.guard(self.app, lab.ORIGIN, self.routes), use_cookies=False)
        self.assertNotIn("Fictional training data", self.request(browser=normal))
        for fields in ({serve.TRAINING: True}, dict(HTTP_X_RC_TRAINING="1"), dict(QUERY_STRING="sample=1")):
            self.request(browser=normal, status=403, **fields)
        self.assertNotIn(lab.PERSON, self.request(status=403, HTTP_COOKIE=""))
