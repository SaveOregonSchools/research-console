"""Offline first investigation through the installed host contract, with simulated sign-ins."""

import csv
from html import unescape
from io import StringIO
import os
from pathlib import Path
import re
from secrets import token_urlsafe
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from werkzeug.test import Client

import build_module_host
from deploy.console_install import prepare
from deploy.single_host import profile
from research_console import module_ingress, module_server, sample_investigation as sample
from research_console.module_access import ModuleAccess
from research_console.module_bundles import EXPANDED
from research_console.module_registry import Registry
from research_console.outside_money import DEFAULTS
from test_module_host import CONSOLE, ORIGIN, HostLab


PERSON = "Casey R Vale Jr"
TITLE = "Fictional contractor review"
PEOPLE = "/module/irs990/people_lookup_v2"
PAYMENTS = "/module/cfor/contributor_payee_search"
OUTSIDE = "/module/cfor/outside_money"
MODULES = ("irs990", "cfor")


class Publications(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = self.parent / "rc-fictional"

    def test_only_a_new_private_destination_and_distinct_identities(self):
        for path in (Path("rc-fictional"), self.parent / "cases", self.parent / ".." / "rc-fictional"):
            with self.assertRaises(ValueError):
                sample.create(path)
        left = sample.create(self.root)
        with self.assertRaises(FileExistsError):
            sample.create(self.root)
        with self.assertRaises(ValueError):
            sample.remove(self.root, "0" * 64, stopped=True)
        with self.assertRaises(ValueError):
            sample.remove(self.root, left, stopped=False)
        settings = sample.verify(self.root, left)
        sample.remove(self.root, left, stopped=True)
        self.assertFalse(self.root.exists())
        right = sample.create(self.root)
        self.assertNotEqual(settings["installation"], sample.verify(self.root, right)["installation"])
        with self.assertRaises(ValueError):
            sample.remove(self.root, left, stopped=True)

    def test_cleanup_rejects_unrecognized_shared_moved_or_changed_files(self):
        pin = sample.create(self.root)
        sentinel = self.parent / "private-case"
        sentinel.write_bytes(b"independent")
        extra = self.root / "union.db-wal"
        extra.touch()
        with self.assertRaises(ValueError):
            sample.remove(self.root, pin, stopped=True)
        extra.unlink()
        copy = self.parent / "other" / self.root.name
        copy.mkdir(mode=0o700, parents=True)
        copy.parent.chmod(0o700)
        for item in self.root.iterdir():
            other = copy / item.name
            other.write_bytes(item.read_bytes())
            other.chmod(0o400)
        with self.assertRaises(ValueError):
            sample.remove(copy, pin, stopped=True)
        db = self.root / "union.db"
        # Some Windows sandboxes disallow creating hard links. Exercise
        # the actual verifier against simulated shared-file metadata.
        original = Path.lstat

        def shared(path):
            info = original(path)
            return SimpleNamespace(st_mode=info.st_mode, st_nlink=2) if path == db else info

        with patch.object(Path, "lstat", shared), self.assertRaisesRegex(ValueError, "unsafe file"):
            sample.remove(self.root, pin, stopped=True)
        db.chmod(0o600)
        db.write_bytes(b"changed publication")
        db.chmod(0o400)
        with self.assertRaises(ValueError):
            sample.remove(self.root, pin, stopped=True)
        self.assertEqual({p.name for p in self.root.iterdir()}, {"irs.db", "union.db", "cfor.db", "fictional.json"})
        self.assertEqual(sentinel.read_bytes(), b"independent")


class Investigation(unittest.TestCase):
    form = HostLab.form

    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = root / "rc-fictional"
        self.pin = sample.create(self.root)
        self.settings = sample.verify(self.root, self.pin)
        cases = root / "cases"
        cases.mkdir(mode=0o700)
        self.keys = {}
        for key in ("proxy", "directory"):
            self.keys[key] = token_urlsafe(32)
            file = root / key
            file.touch(mode=0o600)
            file.write_bytes(self.keys[key].encode("ascii"))
        config = dict(self.settings, origin=ORIGIN, manager="https://console.invalid", port=18253,
                      cases=str(cases), proxy_file=str(root / "proxy"), directory_file=str(root / "directory"))
        release = root / "release"
        prepare.inputs(config, MODULES, release)
        release.mkdir(mode=0o700)
        digest = build_module_host.package(release / "runtime")
        self.assertFalse((release / "runtime/research_console/sample_investigation.py").exists())
        (release / "READY").write_bytes(f"research-console/1 {digest}\n".encode("ascii"))
        registry = Registry(release / "registry", EXPANDED)
        registry.initialize()
        for module in EXPANDED:
            if module.module_id in MODULES:
                registry.install(module.module_id, module.version)
        self.environment = profile.environment(dict(config, manifest=digest, release=str(release)))
        self.owners = {token_urlsafe(32): str(uuid4()) for _ in range(2)}
        self.handles = {owner: {key: token_urlsafe(32) for key in (CONSOLE, *MODULES)}
                        for owner in self.owners.values()}
        self.login, self.second = self.owners
        self.enterContext(patch.object(module_ingress, "current_grants", self.grants))
        self.start()

    def start(self):
        with patch.dict(os.environ, self.environment, clear=True), \
                patch.object(module_server, "directory_client", return_value=self.directory):
            self.client = Client(module_server.application(), use_cookies=False)

    def grants(self, host, token, sources, *, landing):
        self.assertEqual(host, "console.invalid")
        self.assertEqual(set(sources), set(MODULES))
        owner = self.owners[token]
        return {key: [owner, "User", handle] for key, handle in self.handles[owner].items()}

    def directory(self, installation, actor):
        self.assertEqual(installation, self.settings["installation"])
        self.assertTrue(actor.valid())
        self.assertEqual(actor.session_id, self.handles[actor.user_id][CONSOLE])
        return ModuleAccess(frozenset(self.handles[actor.user_id].keys() - {CONSOLE}), username="fictional.user")

    def fetch(self, path, data=None, *, login=None, status=200):
        headers = {"X-RC-Proxy": self.keys["proxy"]}
        if login != "":
            headers["Cookie"] = "__Secure-usermgr=" + (login or self.login)
        if data is not None:
            headers["Origin"] = ORIGIN
        reply = self.client.open(path, base_url=ORIGIN, headers=headers, data=data,
                                 method="POST" if data is not None else "GET")
        self.assertEqual(reply.status_code, status, (path, reply.text[:90]))
        self.assertTrue(reply.cache_control.no_store)
        self.assertNotIn("Set-Cookie", reply.headers)
        for value in (*self.keys.values(), *self.owners, *self.owners.values(), str(self.root)):
            self.assertNotIn(value, reply.text)
        return reply.text

    def report(self, path, **criteria):
        page = self.fetch(path)
        query, = (part for part in re.findall(r"<form\b.*?</form>", page, re.S)
                  if 'name="action" value="run"' in part)
        fields = set(re.findall(r'\bname="(\w+)"', query)) - {"action", "ticket"}
        self.assertLessEqual(criteria.keys(), fields)
        return self.fetch(path, self.form(query, "run", **{key: criteria.get(key, "") for key in fields}))

    def csv(self, path, page, action="download"):
        return list(csv.DictReader(StringIO(self.fetch(path, self.form(page, action)))))

    def tearDown(self):
        self.assertEqual(sample.verify(self.root, self.pin), self.settings)

    def test_forward_ambiguity_history_reverse_and_private_case(self):
        self.fetch(PEOPLE, login="", status=403)
        self.assertIn("/combined", self.fetch("/"))
        anchor = self.report(PEOPLE, name="000000001", part_role="contractor", year="2024")
        filing, = self.csv(PEOPLE, anchor)
        self.assertEqual((filing["Filing ID"], filing["Filed name"], filing["Compensation"]),
                         ("F1", PERSON, "$125,000.00"))
        combined = self.fetch(PEOPLE, self.form(anchor, "follow"))
        for text in ("Starting record", "West Example Fund", "Casey T Vale Sr", "Treasurer", "only a lead"):
            self.assertIn(text, combined)
        review = self.fetch(PEOPLE, self.form(anchor, "review"))
        self.assertIn("Filing ID F1", review)
        self.assertNotIn(TITLE, self.fetch("/cases"))
        saved = self.form(review, "save", title=TITLE)
        self.assertIn("Evidence saved", self.fetch(PEOPLE, saved))
        self.fetch(PEOPLE, saved, status=403)

        current = self.report(PAYMENTS, name=PERSON, match="exact", year="2024")
        rows = self.csv(PAYMENTS, current)
        self.assertEqual(len(rows), 3)
        self.assertEqual({r["Transaction ID"]: (r["Role"], r["Amount"], r["Reported name"]) for r in rows},
                         {"102": ("Contributor", "$125.00", PERSON), "103": ("Payee", "$600.00", PERSON),
                          "104": ("Contributor", "$75.00", "Casey T Vale Sr")})
        index = next(n for n, r in enumerate(rows) if r["Transaction ID"] == "102")
        self.assertEqual(rows[index]["Original ID"], "101")
        history = "/module/cfor/amended_transaction_chains"
        chain = self.csv(history, self.report(history, transaction_id="102", original_id="101", filer_id="77"))
        self.assertEqual([(r["Transaction ID"], r["Version in release"], r["Amount"]) for r in chain],
                         [("102", "Current", "$125.00"), ("101", "Superseded", "$100.00")])
        review = self.fetch(PAYMENTS, self.form(current, "review", nth=index))
        self.assertIn("Transaction ID 102", review)
        case_id = re.search('option value="([0-9a-f]{32})">' + TITLE, review)[1]
        self.assertIn("Evidence saved", self.fetch(PAYMENTS, self.form(review, "save", case_id=case_id)))
        reverse = self.fetch(PAYMENTS, self.form(current, "follow", nth=index))
        for text in ("Starting record", "Transaction ID 102", "North Example Fund", "West Example Fund"):
            self.assertIn(text, reverse)
        exact = self.report(PEOPLE, name=PERSON, match="exact", year="2024")
        self.assertEqual([(row["Filing ID"], row["Role"]) for row in self.csv(PEOPLE, exact)],
                         [("F1", "contractor"), ("F2", "officer")])

        self.start()
        listing = self.fetch("/cases")
        self.assertIn(TITLE, listing)
        self.assertNotIn(TITLE, self.fetch("/cases", login=self.second))
        self.fetch("/cases", self.form(listing, "open"), login=self.second, status=403)
        case = self.fetch("/cases", self.form(self.fetch("/cases"), "open"))
        self.assertEqual(case.count("Summary SHA-256"), 2)
        for text in ("Filing ID F1", "Part VII B", "Payment date unknown", "Transaction ID 102",
                     "Original ID 101", "Source line 103", "$125.00", "Release fictional-irs-", "Release fictional-cfor-"):
            self.assertIn(text, unescape(case))
        self.assertNotIn("Casey T Vale Sr", case)
        del self.handles[self.owners[self.login]]["cfor"]
        self.fetch("/cases", self.form(case, "print"), status=403)
        self.assertNotIn(TITLE, self.fetch("/cases"))
        self.fetch(PAYMENTS, status=404)
        self.fetch("/combined", status=404)
        self.fetch(PEOPLE)

    def test_statement_business_union_and_separate_transfer(self):
        roles = "/module/cfor/committee_statement_history"
        row, = self.csv(roles, self.report(roles, name=PERSON, year="2024", title="Treasurer"))
        self.assertEqual((row["Committee ID"], row["Recorded role"], row["Effective"]),
                         ("77", "Treasurer", "2024-06-01 09:00"))
        business = self.report(PAYMENTS, name="Casey Vale LLC", match="exact", year="2024")
        row, = self.csv(PAYMENTS, business)
        self.assertEqual((row["Transaction ID"], row["Amount"]), ("105", "$900.00"))
        vendors = "/module/irs990/olms_vendors_paid"
        union = self.report(vendors, f_num="123456", year="2024")
        review = self.fetch(vendors, self.form(union, "review"))
        for text in ("Report ID 81", "Annual total $4,200.00", "Casey Vale LLC", "2024-06-30"):
            self.assertIn(text, review)
        values = dict(DEFAULTS, view="transfers", start_date="2024-06-04", end_date="2024-06-19")
        ranking = self.fetch(OUTSIDE, self.form(self.fetch(OUTSIDE), "pac_run", **values))
        row, = self.csv(OUTSIDE, ranking, "pac_csv")
        self.assertEqual((row["id"], row["gross"]), ("77", "$15,000.00"))
        trail = self.fetch(OUTSIDE, self.form(ranking, "pac_trail"))
        records = self.csv(OUTSIDE, trail, "pac_csv")
        self.assertLessEqual({"201", "202", "203"}, {r["transaction_id"] for r in records})
        self.assertIn("Fictional Sound Studio", trail)
        self.assertNotIn(TITLE, self.fetch("/cases"))
