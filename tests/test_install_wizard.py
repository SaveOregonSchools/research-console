"""First installation never doubles as an upgrade or source grant shortcut."""
from contextlib import redirect_stdout
from io import StringIO
from itertools import combinations
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from deploy.console_install import bootstrap, prepare as op, wizard
from deploy.single_host import profile
import onboarding_fixture


class WizardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.enterContext(patch.object(profile, "private_acl"))
        self.training = ["", str(self.root), "", "Console.Invalid", "Training-Manager", ""]

    def interview(self, entries):
        output = StringIO()
        with redirect_stdout(output), patch("builtins.input", side_effect=entries):
            plan = wizard.collect()
        self.review = output.getvalue()
        return plan

    def publications(self):
        result = {}
        for key in profile.SOURCES:
            path = self.root / (key + ".db")
            onboarding_fixture.build(key, path)
            result[key] = dict(path=str(path), label="demo")
        return result

    def test_training_requires_explicit_source_grants_and_final_confirmation(self):
        plan = self.interview([*self.training, "install", "INSTALL"])
        self.assertEqual(plan["modules"], ["irs990", "cfor"])
        self.assertTrue(plan["sample"])
        self.assertFalse(plan["sample_grants"])
        self.assertEqual(plan["admin"], "training-manager")
        self.assertEqual(plan["host"], "console.invalid")
        self.assertIn("Research Console only", self.review)
        self.assertIn("Type INSTALL exactly", self.review)
        self.assertTrue(self.interview([*self.training[:-1], "yes", "INSTALL"])["sample_grants"])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_cancel_back_eof_and_interrupt_do_not_write(self):
        for answers in ([":back"], ["", ":cancel"], [*self.training, ""], [*self.training, ":back", ":cancel"],
                        [*self.training, EOFError], ["2", KeyboardInterrupt]):
            self.assertIsNone(self.interview(answers))
            self.assertIn("cancelled", self.review)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_choose_again_after_review_resets_training_permissions(self):
        path = self.publications()["cfor"]["path"]
        plan = self.interview([*self.training[:-1], "yes", "1", "2", "2", path, "other",
                               "console.invalid", "new-manager", "INSTALL"])
        self.assertFalse(plan["sample"] or plan["sample_grants"])
        self.assertEqual(plan["admin"], "new-manager")
        self.assertEqual(plan["sources"], {"cfor": {"path": path, "label": "other"}})
        with self.assertRaises(op.Refused):
            wizard.validate(dict(plan, sample_grants=True))

    def test_destination_occupied_during_review_reopens_storage_only(self):
        replacement = self.root / "fresh"
        replacement.mkdir(mode=0o700)

        def input_lines():
            yield from self.training
            (self.root / "site").mkdir(mode=0o700)
            yield "INSTALL"
            yield str(replacement)
            yield ""
            yield "INSTALL"

        plan = self.interview(input_lines())
        self.assertEqual(plan["state"], str(replacement / "site"))
        self.assertEqual(self.review.count("1 of 3"), 1)
        self.assertEqual(self.review.count("2 of 3"), 2)
        self.assertEqual(list(replacement.iterdir()), [])

    def test_existing_state_nested_roots_and_late_collisions_are_refused(self):
        plan = self.interview([*self.training, "INSTALL"])
        Path(plan["home"]).mkdir(mode=0o700)
        with self.assertRaises(op.Refused):
            wizard.validate(plan)
        wizard.validate(plan, installed=True)
        state = Path(plan["state"])
        state.mkdir(mode=0o700)
        protected = state / "identity.json"
        protected.write_bytes(b"existing identity")
        with self.assertRaises(op.Refused):
            wizard.validate(plan, installed=True)
        with self.assertRaises(op.Refused):
            wizard.validate(dict(plan, state=str(state / "new")), installed=True)
        self.assertEqual(protected.read_bytes(), b"existing identity")
        self.assertEqual(list(state.iterdir()), [protected])

    def test_exact_publications_for_all_nonempty_module_combinations(self):
        plan = self.interview([*self.training, "INSTALL"])
        files = self.publications()
        for count in range(1, 6):
            for subset in combinations(range(1, 6), count):
                modules = wizard.selection(", ".join(map(str, subset)))
                sources = {k: files[k] for k, m in profile.SOURCES.items() if m in modules}
                chosen = dict(plan, sample=False, modules=modules, sources=sources)
                wizard.validate(chosen)
                with self.assertRaises(op.Refused):
                    wizard.validate(dict(chosen, sources={k: v for k, v in sources.items() if k != next(iter(sources))}))
        self.assertEqual(wizard.selection("ALL"), list(wizard.MODULES))
        self.assertEqual(wizard.selection("3 1"), ["irs990", "legiview"])
        for invalid in ("0", "", "2,2", "1,2,6", "1,,3", "2,", "01", "ALL,3", "legiview"):
            with self.assertRaises(op.Refused):
                wizard.selection(invalid)

    def test_storage_and_identity_boundaries(self):
        plan = self.interview([*self.training, "INSTALL"])
        for change in (dict(keys=plan["state"]), dict(proxy=plan["home"]), dict(state="relative"),
                       dict(admin="bad name"), dict(host="host.invalid/path"), dict(host="host.invalid:443"),
                       dict(host="127.0.0.1"),
                       dict(modules=["irs990"]), dict(extra=True), dict(sample_grants=1), dict(sources={"x": 1})):
            with self.assertRaises(op.Refused):
                wizard.validate(dict(plan, **change))
        profile.private_acl.side_effect = ValueError("unsafe")
        with self.assertRaises(op.Refused):
            wizard.validate(plan)

    def test_pending_proxy_cannot_become_an_installation_parent(self):
        plan = self.interview([*self.training, "INSTALL"])
        preview = self.root / "nginx.conf"
        preview.write_bytes(b"pending")
        with self.assertRaisesRegex(op.Refused, "existing installations"):
            wizard.validate(plan)
        self.assertEqual(list(self.root.iterdir()), [preview])
        self.assertEqual(preview.read_bytes(), b"pending")

    def test_refuse_unsafe_wrong_or_recognizable_training_publications(self):
        sources = self.publications()
        campaign = sources["cfor"]
        path = Path(campaign["path"])
        for item in (dict(campaign, label="../new"), dict(campaign, path="relative")):
            with self.assertRaises(op.Refused):
                wizard._publication("cfor", item)
        with self.assertRaises(op.Refused):
            wizard._publication("osint", dict(sources["osint"], label="other"))
        if os.name == "posix":
            (Path(sources["osint"]["path"]) / ".osint-release").chmod(0o400)
            with self.assertRaises(op.Refused):
                wizard._publication("osint", sources["osint"])
        path.write_bytes(b"not a database" * 30)
        with self.assertRaisesRegex(op.Refused, "SQLite"):
            wizard._publication("cfor", campaign)
        Path(sources["irs"]["path"] + "-wal").touch()
        with self.assertRaises(op.Refused):
            wizard._publication("irs", sources["irs"])
        (self.root / "fictional.json").touch()
        with self.assertRaisesRegex(op.Refused, "training"):
            wizard._publication("union", sources["union"])

    def test_redirected_terminal_or_report_only_bundle_cannot_start_setup(self):
        with patch.object(bootstrap, "unpack") as unpack:
            with self.assertRaisesRegex(op.Refused, "combined installer"):
                bootstrap.guided({})
            values = {name: b"example" for name in (bootstrap.ACCOUNTS, "identity/first_run.py",
                                                     "deploy/console_install/wizard.py")}
            for redirected in ("stdin", "stdout", "stderr"):
                streams = {n: Mock(isatty=Mock(return_value=n != redirected)) for n in ("stdin", "stdout", "stderr")}
                with patch.multiple(bootstrap.sys, **streams), self.assertRaisesRegex(op.Refused, "private interactive"):
                    bootstrap.guided(values)
            unpack.assert_not_called()
