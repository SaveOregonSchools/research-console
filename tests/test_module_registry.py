"""Module selection is local versioned configuration, never an account grant."""

import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import manage_modules
from research_console import module_registry as modules
from research_console.module_registry import Module, Registry


FIRST = Module("fiction", "Fictional report", "1.2.3", "source-one", ("sample_one", "sample-two"))
SECOND = Module("archive", "Archive", "2.1.0", "source-two", ("sample_one",))
BUNDLE = (FIRST, SECOND)


class ModuleRegistry(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve(strict=True)
        self.root = self.base / "modules"
        self.registry = Registry(self.root, BUNDLE)
        self.file = self.root / "rc-module-fiction.json"

    def install(self):
        self.registry.initialize()
        return self.registry.install(FIRST.module_id, FIRST.version)

    def test_empty_by_default_and_revisions_read_across_independent_hosts(self):
        operator = self.registry
        host = Registry(self.root, BUNDLE)
        self.assertEqual(host.active(), ())
        self.assertFalse(self.root.exists())
        operator.initialize()
        self.assertEqual([s.state for s in host.status()], ["available", "available"])
        self.assertEqual(list(self.root.iterdir()), [])
        with self.assertRaises(FileExistsError):
            operator.initialize()
        first = operator.install("fiction", FIRST.version)
        self.assertEqual(host.snapshot(), ((FIRST, first.revision),))
        self.assertEqual(first, operator.enable("fiction"))
        self.assertEqual(host.revision("fiction"), first.revision)
        self.assertNotIn(first.revision, str(host.active()))
        second = operator.install("archive", SECOND.version)
        self.assertEqual(host.active(), BUNDLE)
        disabled = operator.disable("fiction")
        self.assertEqual(operator.disable("fiction"), disabled)
        self.assertEqual(host.snapshot(), ((SECOND, second.revision),))
        for key in ("fiction", "unknown", "../archive", ["archive"]):
            with self.assertRaises(PermissionError):
                host.revision(key)
        restored = operator.enable("fiction")
        self.assertEqual(len({first.revision, disabled.revision, restored.revision}), 3)
        self.assertEqual(host.snapshot(), ((FIRST, restored.revision), (SECOND, second.revision)))
        self.assertTrue(all("grant" in json.loads(p.read_bytes()) for p in self.root.iterdir()))

    def test_descriptor_validation_and_explicit_compatible_version(self):
        for change in (dict(module_id=".."), dict(module_id="MixedCase"),
                       dict(module_id="unknown/path"), dict(module_id="research-console"),
                       dict(title="  Leading"), dict(title="Example\nOther"),
                       dict(api=True), dict(api=0), dict(grant="research-console"),
                       dict(grant=""), dict(grant="unknown.py"), dict(version="1"),
                       dict(version="1.01.2"), dict(tools=()), dict(tools=["query"]),
                       dict(tools=("same", "same")), dict(tools=("bad/path",))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                replace(FIRST, **change)
        for catalog in ((FIRST, FIRST), (FIRST, "unreviewed.py"), list(BUNDLE)):
            with self.assertRaises(ValueError):
                Registry(self.root, catalog)
        self.registry.initialize()
        for identifier, version in (("archive", "latest"), ("fiction", None),
                                    ("https://invalid.example", "1.0.0"), ("../source", "1.0.0"),
                                    ("unknown", "1.0.0"), ("fiction", "2.0.0")):
            with self.assertRaises(ValueError):
                self.registry.install(identifier, version)
        for change in (self.registry.disable, self.registry.enable):
            with self.assertRaises(ValueError):
                change("fiction")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_version_api_grant_and_tool_drift_withhold_only_one_module(self):
        first = self.install()
        self.registry.install("archive", SECOND.version)
        original = self.file.read_bytes()
        for changed in (replace(FIRST, version="1.3.0"), replace(FIRST, api=2),
                        replace(FIRST, tools=("one",)), replace(FIRST, grant="source-two")):
            host = Registry(self.root, (changed, SECOND))
            self.assertEqual(host.status()[0].state, "incompatible")
            self.assertEqual(host.active(), (SECOND,))
            with self.assertRaises(ValueError):
                host.install(changed.module_id, changed.version)
            with self.assertRaises(ValueError):
                host.enable("fiction")
            self.assertEqual(self.file.read_bytes(), original)
        self.assertEqual(self.registry.revision("fiction"), first.revision)
        self.assertEqual(Registry(self.root, (SECOND,)).active(), (SECOND,))
        self.assertEqual(Registry(self.root, ()).active(), ())

    def test_no_import_discovery_or_repair_of_unrecognized_input(self):
        self.install()
        self.registry.install("archive", SECOND.version)
        original = self.file.read_bytes()
        (self.root / "unreviewed.py").write_text("raise AssertionError()")
        (self.root / "rc-module-new.json").write_bytes(original)
        self.assertEqual(self.registry.active(), BUNDLE)
        for raw in (b"", b"{", b"\xff", b"null", b"[" * 16000,
                    b"{}" * 10000, b'{"module":"fiction","state":"enabled"}',
                    b'{"state":"disabled",' + original[1:],
                    b'{"loader":"unreviewed.py",' + original[1:],
                    original.replace(b'"api":1', b'"api":true'),
                    original.replace(b'"grant":"source-one"', b'"grant":"source-two"')):
            self.file.write_bytes(raw)
            self.assertEqual(self.registry.active(), (SECOND,))
            with self.assertRaises(ValueError):
                self.registry.install(FIRST.module_id, FIRST.version)
            with self.assertRaises(ValueError):
                self.registry.disable("fiction")
            self.assertEqual(self.file.read_bytes(), raw)

    def test_failure_before_atomic_replace_leaves_prior_selection(self):
        before = self.install()
        original = self.file.read_bytes()

        def fail(temp, path):
            self.assertEqual(self.registry.status()[0], before)
            self.assertEqual(temp.parent, path.parent)
            self.assertEqual(json.loads(temp.read_bytes())["state"], "disabled")
            with self.assertRaises(RuntimeError):
                self.registry.disable("fiction")
            raise OSError("interrupted")

        with patch.object(modules.os, "replace", side_effect=fail), self.assertRaises(OSError):
            self.registry.disable("fiction")
        self.assertEqual(self.registry.status()[0], before)
        self.assertEqual(self.file.read_bytes(), original)
        self.assertEqual(list(self.root.iterdir()), [self.file])

    def test_no_relative_roots_shared_files_or_duplicate_install(self):
        for root in ("untyped", Path("."), Path(self.root.anchor), self.base / ".." / "escaped"):
            with self.assertRaises(ValueError):
                Registry(root, BUNDLE)
        self.install()
        self.registry.disable("fiction")
        with self.assertRaises(ValueError):
            self.registry.install("fiction", FIRST.version)
        self.assertEqual(self.registry.active(), ())
        self.registry.enable("fiction")
        other = self.base / "private-file"
        original = self.file.read_bytes()
        os.link(self.file, other)
        self.assertEqual(self.registry.active(), ())
        with self.assertRaises(ValueError):
            self.registry.disable("fiction")
        self.assertEqual(other.read_bytes(), original)

    @unittest.skipUnless(os.name == "posix", "Unix permissions and links")
    def test_links_and_untrusted_writes_fail_closed(self):
        self.install()
        other = self.base / "outside"
        self.file.rename(other)
        self.file.symlink_to(other)
        self.assertEqual(self.registry.active(), ())
        other.unlink()
        with self.assertRaises(ValueError):
            self.registry.install("fiction", FIRST.version)
        self.assertTrue(self.file.is_symlink())
        self.file.unlink()
        self.registry.install("fiction", FIRST.version)
        self.file.chmod(0o666)
        self.assertEqual(self.registry.active(), ())
        self.file.chmod(0o644)
        replacement = self.base / "different"
        self.root.rename(replacement)
        self.root.symlink_to(replacement, target_is_directory=True)
        self.assertEqual(self.registry.active(), ())
        with self.assertRaises(PermissionError):
            self.registry.disable("fiction")
        self.root.unlink()
        replacement.rename(self.root)
        self.root.chmod(0o777)
        self.assertEqual(self.registry.active(), ())
        with self.assertRaises(PermissionError):
            self.registry.disable("fiction")

    def cli(self, *args, code=0):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            result = manage_modules.main(["--root", str(self.root), *args], catalog=BUNDLE)
        self.assertEqual(result, code)
        return output.getvalue()

    def test_operator_workflow_changes_only_the_module_selection(self):
        private = self.base / "private"
        private.mkdir()
        sentinel = private / "existing"
        sentinel.write_bytes(b"fictional workspace")
        self.cli("status", code=1)
        self.cli("init")
        self.assertIn("fiction  1.2.3  available", self.cli("status"))
        self.cli("install", "fiction", "0.0.1", code=1)
        self.assertIn("enabled", self.cli("install", "fiction", "1.2.3"))
        self.assertEqual(self.registry.active(), (FIRST,))
        output = self.cli("status")
        self.assertIn("grant=source-one", output)
        self.assertIn("tools=sample_one,sample-two", output)
        self.assertNotIn(self.registry.revision("fiction"), output)
        self.assertIn("disabled", self.cli("disable", "fiction"))
        self.assertIn("enabled", self.cli("enable", "fiction"))
        self.file.write_bytes(b"bad")
        self.assertIn("invalid", self.cli("status", code=1))
        self.assertEqual(list(private.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_bytes(), b"fictional workspace")
