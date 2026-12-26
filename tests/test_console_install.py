"""Local staging checks only. No installer subprocesses, service or source reads."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo
import stat

from deploy.console_install import bootstrap, bundle, prepare as op
from research_console.module_bundles import EXPANDED
from research_console.module_registry import _encode


class Preparation(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.output = self.tmp / "candidate"
        self.cfg = dict(origin="https://fixture.invalid:8453", manager="https://fixture.invalid",
                        installation="571cf639-0d5b-4b70-83da-700e93c601e5", port=18253,
                        cases=str(self.tmp / "cases"), proxy_file=str(self.tmp / "proxy"),
                        directory_file=str(self.tmp / "directory"), sources={
                            key: dict(label=key, path=str(self.tmp / key)) for key in
                            ("irs", "union", "cfor", "legiview", "edscanner", "osint")})

    def test_default_complete_host_and_explicit_subsets(self):
        self.assertEqual(set(op.MODULES), {m.module_id for m in EXPANDED})
        options = op.arguments(["install", "--kit", "kit", "--sha256", "0" * 64,
                                "--output", str(self.output), "--config", "demo"])
        self.assertEqual(options.modules, op.MODULES)
        op.inputs(self.cfg, options.modules, self.output)
        for module in op.MODULES:
            keys = ("irs", "union") if module == "irs990" else (module,)
            sub = dict(self.cfg, sources={key: self.cfg["sources"][key] for key in keys})
            op.inputs(sub, (module,), self.output)
            with self.assertRaises(op.Refused):
                op.inputs(self.cfg, (module,), self.output)

    def test_duplicate_keys_unknown_options_and_ambient_authority_refused(self):
        with self.assertRaises(op.Refused):
            op.parse(b'{"sources":{"cfor":{},"cfor":{}}}')
        for extra in (dict(secret="hidden"), dict(launch="script"), dict(sources={}), dict(port=True),
                      dict(cases=str(self.output / "nested")), dict(proxy_file=str(self.tmp)),
                      dict(directory_file="../private")):
            with self.assertRaises(op.Refused):
                op.inputs(dict(self.cfg, **extra), op.MODULES, self.output)
        for modules in ((), ("cfor", "cfor"), ("new",)):
            with self.assertRaises(op.Refused):
                op.inputs(self.cfg, modules, self.output)
        self.assertFalse(self.output.exists())

    def test_never_execute_a_mismatched_kit_or_pass_environment_secrets(self):
        source = self.tmp / "kit.pyz"
        source.write_bytes(b"test data")
        args = SimpleNamespace(kit=source, sha256="0" * 64)
        with patch.object(op.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as child, \
                patch.dict(op.os.environ, {"AUTH_TOKEN": "hidden", "RC_MODULE_CASES": "private"}):
            with self.assertRaises(op.Refused):
                op.kit(args, "catalog")
            child.assert_not_called()
            args.sha256 = op.digest(source.read_bytes())
            op.kit(args, "catalog")
            self.assertEqual(child.call_args.args[0], [op.sys.executable, "-IBS", source, "catalog"])
            self.assertTrue({"AUTH_TOKEN", "RC_MODULE_CASES"}.isdisjoint(child.call_args.kwargs["env"]))
            self.assertEqual(child.call_args.kwargs["stdout"], op.subprocess.DEVNULL)
            self.assertEqual(child.call_args.kwargs["stderr"], op.subprocess.DEVNULL)

    def build(self):
        release = self.output / "release"
        runtime = release / "runtime"
        registry = release / "registry"
        runtime.mkdir(parents=True)
        registry.mkdir()
        (runtime / "SHA256SUMS").write_bytes(b"manifest")
        self.profile = self.output / op.PROFILE
        self.profile.write_bytes(op.canonical(dict(self.cfg, release=str(release), manifest=op.digest(b"manifest"))))
        for module in EXPANDED:
            (registry / f"rc-module-{module.module_id}.json").write_bytes(_encode(module, "enabled", "a" * 32))
        proof = op.canonical(dict(format=op.FORMAT, action="install", kit="0" * 64, previous=None,
                                  selection=op.selections(registry), profile=op.digest(self.profile.read_bytes())))
        (self.output / op.RECEIPT).write_bytes(proof)
        self.pin = op.digest(proof)
        self.item = registry / "rc-module-irs990.json"

    def test_newer_disables_are_carried_forward_but_require_fresh_review(self):
        self.build()
        before = op.current(self.output, self.pin, active=False)
        self.item.write_bytes(_encode(EXPANDED[0], "disabled", "b" * 32))
        after = op.current(self.output, self.pin, active=True)
        self.assertEqual(after[2]["irs990"]["state"], "disabled")
        self.assertNotEqual(after[2], before[2])
        with self.assertRaises(op.Refused):
            op.current(self.output, self.pin, active=False)
        self.item.write_bytes(_encode(EXPANDED[0], "enabled", "c" * 32))
        with self.assertRaises(op.Refused):
            op.current(self.output, self.pin, active=True)

    def test_changed_grants_settings_or_receipt_never_select_a_release(self):
        self.build()
        original = self.item.read_bytes()
        self.item.write_bytes(original.replace(b'"grant":"irs990"', b'"grant":"cfor"'))
        with self.assertRaises(op.Refused):
            op.current(self.output, self.pin, active=True)
        self.item.write_bytes(original)
        with self.assertRaises(op.Refused):
            op.current(self.output, "f" * 64, active=True)
        self.profile.write_bytes(self.profile.read_bytes().replace(b"fixture.invalid", b"changed.invalid"))
        with self.assertRaises(op.Refused):
            op.current(self.output, self.pin, active=True)

    def test_no_rollback_without_a_predecessor_and_no_nested_installs(self):
        self.build()
        args = SimpleNamespace(output=self.tmp / "new", command="rollback", current=self.output,
                               current_pin=self.pin, sha256="a" * 64)
        with patch.object(op, "kit") as child:
            with self.assertRaises(op.Refused):
                op.prepare(args)
            self.assertFalse(args.output.exists())
            args.command, args.output = "install", self.output / "release" / "runtime" / "nested"
            with self.assertRaises(op.Refused):
                op.prepare(args)
            self.assertFalse(args.output.exists())
            child.assert_not_called()

    def test_bundle_refuses_extra_or_altered_members_before_unpacking(self):
        for i, (name, data) in enumerate((("safe.py", b"changed"), ("../moved", b"expected"),
                                         ("nested/../other", b"expected"), ("safe.py", b"expected"))):
            archive = self.tmp / f"sample-{i}.pyz"
            with ZipFile(archive, "x") as z:
                for key, raw in sorted({"__main__.py": b"ignored", name: data}.items()):
                    entry = ZipInfo(key)
                    entry.create_system = 3
                    entry.external_attr = (stat.S_IFREG | 0o644) << 16
                    z.writestr(entry, raw)
            reviewed = {name: op.digest(b"expected")}
            if name == "safe.py" and data == b"expected":
                self.assertEqual(bootstrap.contents(archive, reviewed), {name: data})
                reviewed = {"another.py": reviewed[name]}
            with self.assertRaises(op.Refused):
                bootstrap.contents(archive, reviewed)
        self.assertFalse(self.output.exists())

    def test_both_supported_platforms_are_pinned_and_change_requires_review(self):
        raw = bundle.source("deploy/console_install/wheels.sha256")
        files = bundle.pins(raw)
        self.assertEqual({f.split("-")[0] for f in files}, set(bundle.requirements()))
        self.assertEqual(sum("win_amd64" in f for f in files), 1)
        self.assertEqual(sum("manylinux" in f for f in files), 1)
        self.assertIn(bundle.requirements()["waitress"][2], files.values())
        with self.assertRaises(op.Refused):
            bundle.pins(raw + raw)
        with self.assertRaises(op.Refused):
            bundle.pins(raw.replace(b"blinker-", b"../blinker-"))
