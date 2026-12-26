"""Disposable registries only. Never consult an installed runtime or user database."""

from dataclasses import replace
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import release_selections as transfer
from research_console import module_registry as registry
from research_console.module_bundles import BUNDLED, EXPANDED, CFOR_REPORTS, IRS_REPORTS


_PRIOR = (replace(IRS_REPORTS, version="1.2.0", tools=IRS_REPORTS.tools[:-1]),
          replace(CFOR_REPORTS, version="1.4.0", tools=CFOR_REPORTS.tools[:-2]), *EXPANDED[2:])
_FAILURES = (ValueError, RuntimeError, OSError)


def _encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _installed(root, catalog, count):
    store = registry.Registry(root, catalog)
    store.initialize()
    for i, module in enumerate(catalog[:count]):
        store.install(module.module_id, module.version)
        if i % 2:
            store.disable(module.module_id)
    return store


class SelectionTransfer(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.base / "operator-selected"
        self.target = self.base / "next"
        self.file = self.source / "rc-module-irs990.json"

    def test_current_round_trip_read_only_fresh_revisions_disabled_and_absent(self):
        original = _installed(self.source, EXPANDED, 4)
        states = original.status()
        before = {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.source.iterdir()}
        with patch.object(registry, "_writer", side_effect=AssertionError):
            raw = transfer.capture(self.source)
            self.assertEqual(transfer.capture(self.source), raw)
            self.assertEqual(raw, _encode(json.loads(raw)))
            self.assertNotIn(str(self.base).encode(), raw)
            self.assertNotIn(self.source.name.encode(), raw)
            selected = transfer.decode(raw)
            self.assertEqual(selected, {s.module.module_id: (s.module.version, s.state) for s in states[:4]})
            transfer.prepare(self.target, selected)
        current = registry.Registry(self.target, EXPANDED)
        self.assertEqual(current.active(), original.active())
        self.assertEqual(len(list(self.target.iterdir())), 4)
        for old, new in zip(states, current.status(), strict=True):
            self.assertEqual((old.module, old.state), (new.module, new.state))
            if new.state != "available":
                self.assertNotEqual(old.revision, new.revision)
        self.assertEqual(before, {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.source.iterdir()})
        self.assertEqual(transfer.decode(transfer.capture(self.target)), selected)
        self.assertNotEqual(transfer.capture(self.target), raw)
        original.disable("irs990")
        original.enable("irs990")
        self.assertNotEqual(transfer.capture(self.source), raw)

    def test_empty_registry_and_full_installation(self):
        store = _installed(self.source, EXPANDED, 0)
        raw = transfer.capture(self.source)
        self.assertEqual(transfer.decode(raw), {})
        transfer.prepare(self.target, {})
        self.assertEqual(transfer.capture(self.target), raw)
        self.assertEqual(list(self.target.iterdir()), [])
        for module in EXPANDED:
            store.install(module.module_id, module.version)
        full = transfer.capture(self.source)
        self.assertLess(len(full), transfer.MAX_BYTES)
        self.assertEqual(len(transfer.decode(full)), len(EXPANDED))

    def test_prior_and_bundled_require_explicit_upgrade_preserve_states(self):
        for i, catalog in enumerate((_PRIOR, BUNDLED, (_PRIOR[0], BUNDLED[1], *EXPANDED[2:]))):
            source, target = self.base / f"old-{i}", self.base / f"next-{i}"
            original = _installed(source, catalog, 3)
            raw = transfer.capture(source)
            selected = transfer.decode(raw)
            self.assertEqual(selected["cfor"], (catalog[1].version, "disabled"))
            with self.assertRaises(ValueError):
                transfer.prepare(target, selected)
            self.assertFalse(target.exists())
            transfer.prepare(target, selected, upgrade=True)
            upgraded = registry.Registry(target, EXPANDED)
            self.assertEqual(upgraded.active(), (EXPANDED[0], EXPANDED[2]))
            self.assertEqual([s.state for s in upgraded.status()], [s.state for s in original.status()])
            self.assertEqual(transfer.capture(source), raw)

    def test_decode_rejects_malformed_noncanonical_and_unreviewed_descriptors(self):
        _installed(self.source, EXPANDED, 2)
        raw = transfer.capture(self.source)
        data = json.loads(raw)
        first, second = data["modules"]
        invalid = (b"", b"null", b"[" * 1100, b"\xff", b" " * (transfer.MAX_BYTES + 1), bytearray(raw),
                   raw[:-1], raw + b"\n", b'{"format":"x",' + raw[1:],
                   _encode(dict(data, format=True)), _encode(dict(data, location="path")),
                   _encode(dict(data, modules=[first, first])), _encode(dict(data, modules=[second, first])))
        for value in invalid:
            with self.assertRaises(ValueError):
                transfer.decode(value)
        for change in (dict(module="../cfor"), dict(module=["cfor"]), dict(grant="irs990"), dict(api=True),
                       dict(tools=first["tools"][1:]), dict(tools=first["tools"][::-1]),
                       dict(version="1.4.0"), dict(state="available"), dict(revision="X" * 32),
                       dict(extra="account"), dict(format=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                transfer.decode(_encode(dict(data, modules=[first | change, second])))

    def test_capture_rejects_mismatched_files_and_extra_fields_without_repairs(self):
        _installed(self.source, EXPANDED, 2)
        raw = self.file.read_bytes()
        for invalid in (raw.replace(b'"grant":"irs990"', b'"grant":"cfor"'),
                        raw.replace(b'"api":1', b'"api":true'), raw.replace(b'"version":"1.3.0"', b'"version":"1.2.0"'),
                        b'{"secret":"fictional",' + raw[1:], b'{"state":"enabled",' + raw[1:],
                        (self.source / "rc-module-cfor.json").read_bytes(), raw.rstrip(),
                        b" " * (registry._LIMIT + 1), b"{", b"null"):
            self.file.write_bytes(invalid)
            with self.assertRaises(_FAILURES):
                transfer.capture(self.source)
            self.assertEqual(self.file.read_bytes(), invalid)

    def test_locks_and_unexpected_files_or_directories_block_capture(self):
        _installed(self.source, EXPANDED, 1)
        for name in (".rc-module-write", ".rc-module-staged.tmp", "rc-module-unknown.json",
                     "personal.db", "rc-module-osint.json"):
            extra = self.source / name
            if name in (".rc-module-write", "rc-module-osint.json"):
                extra.mkdir()
            else:
                extra.write_bytes(b"unexpected")
            with self.assertRaises(_FAILURES):
                transfer.capture(self.source)
            self.assertTrue(extra.exists())
            extra.rmdir() if extra.is_dir() else extra.unlink()
        self.assertEqual(len(transfer.decode(transfer.capture(self.source))), 1)

    def test_never_overwrite_or_create_an_invalid_candidate(self):
        _installed(self.source, EXPANDED, 1)
        before = transfer.capture(self.source)
        with self.assertRaises(FileExistsError):
            transfer.prepare(self.source, transfer.decode(before))
        self.assertEqual(transfer.capture(self.source), before)
        for choices in (None, {"irs990": ["1.3.0", "enabled"]}, {"unknown": ("1.0.0", "enabled")},
                        {"irs990": ("1.3.0", "enabled"), "osint": ("1.0.0", "active")},
                        {"../irs990": ("1.3.0", "enabled")}, {"cfor": ("1.8.0", "disabled")}):
            with self.assertRaises(ValueError):
                transfer.prepare(self.target, choices, upgrade=True)
            self.assertFalse(self.target.exists())
        with self.assertRaises(ValueError):
            transfer.prepare(self.target, {}, upgrade=1)
        self.target.mkdir()
        with self.assertRaises(FileExistsError):
            transfer.prepare(self.target, {})

    def test_refuse_concurrent_selection_creation_without_overwriting(self):
        initialize = registry.Registry.initialize
        path = self.target / self.file.name

        def competing(candidate):
            initialize(candidate)
            path.write_bytes(b"already present")

        with patch.object(registry.Registry, "initialize", competing), self.assertRaises(FileExistsError):
            transfer.prepare(self.target, {"irs990": ("1.3.0", "enabled")})
        self.assertEqual(path.read_bytes(), b"already present")

    def test_capture_detects_file_and_directory_replacement(self):
        _installed(self.source, EXPANDED, 1)
        read = transfer._read

        def change(path, stamp):
            raw = read(path, stamp)
            self.file.write_bytes(_encode(dict(json.loads(raw), revision="b" * 32)))
            os.utime(self.file, ns=(self.file.stat().st_atime_ns, stamp[7]))
            return raw

        def switch(path, stamp):
            raw = read(path, stamp)
            self.source.rename(self.base / "previous")
            self.source.mkdir()
            self.file.write_bytes(raw)
            return raw

        for action in (change, switch):
            with patch.object(transfer, "_read", action), self.assertRaises(_FAILURES):
                transfer.capture(self.source)

    def test_local_only_paths_hardlinks_and_redirected_ancestors(self):
        for path in (Path("relative"), self.base / ".." / "escape", self.base / "alternate:stream",
                     Path(self.base.anchor), str(self.source)):
            with self.assertRaises(_FAILURES):
                transfer.capture(path)
            with self.assertRaises(_FAILURES):
                transfer.prepare(path, {})
        _installed(self.source, EXPANDED, 1)
        os.link(self.file, self.base / "another-name")
        with self.assertRaises(PermissionError):
            transfer.capture(self.source)
        lstat = Path.lstat

        def redirected(path):
            if path == self.base:
                return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
            return lstat(path)

        with patch.object(Path, "lstat", redirected), self.assertRaises(PermissionError):
            transfer.prepare(self.target, {})
        self.assertFalse(self.target.exists())

    @unittest.skipUnless(os.name == "posix", "Unix trust, modes and links")
    def test_symlinks_and_unsafe_modes(self):
        _installed(self.source, EXPANDED, 1)
        self.file.chmod(0o666)
        with self.assertRaises(PermissionError):
            transfer.capture(self.source)
        self.file.chmod(0o600)
        self.source.chmod(0o777)
        with self.assertRaises(PermissionError):
            transfer.capture(self.source)
        self.source.chmod(0o700)
        self.file.rename(self.base / "other")
        self.file.symlink_to(self.base / "other")
        with self.assertRaises(PermissionError):
            transfer.capture(self.source)
        self.target.symlink_to(self.source, target_is_directory=True)
        with self.assertRaises(PermissionError):
            transfer.prepare(self.target / "candidate", {})
        self.assertFalse((self.source / "candidate").exists())
