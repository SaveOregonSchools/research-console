"""Account option tests. No downloads, builds, package execution or live identity data."""

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4
from zipfile import ZipFile

from deploy.console_install import bootstrap, bundle, prepare as op


class AccountPackage(TestCase):
    def test_upgrade_reads_existing_rc2_observations_without_republication(self):
        import identity_upgrade_lab as lab
        with TemporaryDirectory() as folder:
            root, owner = Path(folder).resolve(), str(uuid4())
            lab.publish_capture(owner, root)
            original = lab.snapshot(root)
            lab.check_capture(owner, root)
            self.assertEqual(lab.snapshot(root), original)

    def test_bundle_names_are_distinct_regular_paths_on_both_platforms(self):
        bootstrap.validate_members((*bundle.COMBINED, "__main__.py", "wheels/x.whl", "wheels/y.whl"))
        for names in (("a.py", "a.py"), ("File", "file"), ("foo/a", "Foo/b"),
                      ("foo/file", "FOO"), ("folder", "folder/file"), ("foo.",), ("foo//file",),
                      ("../foo",), ("lib/COM1.py",), ("LPT9",), ("Nul/Foo",), ("docs/con.txt",)):
            with self.subTest(names=names), self.assertRaises(op.Refused):
                bootstrap.validate_members(names)

    def test_optional_only_and_fixed_source_inventory(self):
        self.assertEqual(len(bundle.pins(bundle.source(bundle.OPERATOR[-1]))), 10)
        self.assertEqual(bootstrap.limit({bootstrap.KIT: ""}), 16 * 1024**2)
        self.assertEqual(bootstrap.limit(bundle.IDENTITY), 32 * 1024**2)
        files = set(bundle.COMBINED)
        self.assertEqual(len(files), len(bundle.COMBINED))
        self.assertTrue({"identity/setup_console.py", "identity/usermgr/console.py",
                         "identity/usermgr/manager_directory.py", "research_console/sample_investigation.py",
                         "docs/Sample-investigation.md", "docs/Console-accounts.md"} <= files)
        self.assertNotIn("identity/usermgr/templates/sample.html", files)
        self.assertTrue({"deploy/console_install/document_client.py", "deploy/console_install/documents.py",
                         "identity/usermgr/operations.py", "identity/usermgr/component_checks.py",
                         "identity/usermgr/templates/documents.html", "identity/usermgr/templates/updates.html",
                         "research_console/document_web.py", "research_console/templates/document_search.html",
                         "deploy/document_readers/site_web.py", "docs/Document-install.md"} <= files)
        self.assertFalse(any(name.startswith(("deploy/operations_site/", "deploy/document_readers/site_policy"))
                             or "verify_account" in name for name in files))
        self.assertFalse(any("__pycache__" in n or "demo" in n or n.endswith(".db") for n in files))
        for name in files:
            if name.startswith("identity/usermgr/"):
                self.assertIn(name.rsplit(".", 1)[1], ("py", "html", "css", "svg"))
                self.assertTrue(bundle.source(name))

    def test_reader_export_has_only_viewer_routes_and_rejects_target_drift(self):
        from ast import literal_eval
        reference = "research_console/document_reference.py"
        web = "deploy/document_readers/site_web.py"
        raw = bundle.portable(reference, bundle.source(reference))
        self.assertEqual(raw, bundle.portable(reference, raw))
        selection = literal_eval(raw.split(b"_TARGETS = ", 1)[1].split(b"\n_HEX =", 1)[0].decode())
        self.assertEqual(selection, {
            "filestore": ("/sist2-api", 8444, None, None, None, None),
            "legiview-search": ("/legiview-search", 8445, None, None, None, None),
        })
        service = bundle.portable(web, bundle.source(web))
        self.assertEqual(service, bundle.portable(web, service))
        for name, changed in ((reference, raw.replace(b"8444", b"8445")),
                              (web, service.replace(b"/var/lib/osint", b"/var/lib/unreviewed"))):
            with self.subTest(name=name), self.assertRaises(op.Refused):
                bundle.portable(name, changed)

    def test_cross_platform_pins_and_shared_dependency_drift(self):
        pins = bundle.identity_pins()
        self.assertEqual(len(pins), 10)
        self.assertFalse(any(f.startswith("pillow-") for f in pins))
        self.assertEqual(sum(f.endswith("win_amd64.whl") for f in pins), 3)
        self.assertEqual(sum("manylinux" in f for f in pins), 3)
        self.assertEqual(sum(f.endswith("none-any.whl") for f in pins), 4)
        original = bundle.source
        for filename, term, replacement in (
                (bundle.IDENTITY_PINS, b"win_amd64", b"win_arm64"),
                (bundle.IDENTITY_PINS, b"cp314", b"cp313"),
                (bundle.IDENTITY_PINS, b"sqlcipher3-", b"sqlcipher3_other-"),
                ("identity/requirements.txt", b"Flask==", b"Flask==9"),
                ("identity/requirements.txt", b"qrcode==", b"qrcode==9")):
            def source(name):
                raw = original(name)
                return raw.replace(term, replacement) if name == filename else raw

            with self.subTest(filename=filename, term=term), patch.object(bundle, "source", source):
                with self.assertRaises(op.Refused):
                    bundle.identity_pins()

    def test_wheel_digest_before_open_and_checked_notice(self):
        file = "pyotp-2.12.5-py3-none-any.whl"
        with self.assertRaisesRegex(op.Refused, "digest"):
            bundle.identity_wheel(file, b"invalid archive", bundle.identity_pins()[file])

        def wheel(*, tag="py3-none-any", license_name="MIT", notice=b"sample notice"):
            buffer = BytesIO()
            base = "pyotp-2.12.5.dist-info/"
            with ZipFile(buffer, "w") as output:
                output.writestr(base + "METADATA", "Name: PyOTP\nVersion: 2.12.5\n"
                                f"License-Expression: {license_name}\nLicense-File: LICENSE\n")
                output.writestr(base + "WHEEL", f"Tag: {tag}\n")
                output.writestr(base + "licenses/LICENSE", notice)
            payload = buffer.getvalue()
            return bundle.identity_wheel(file, payload, op.digest(payload))

        self.assertEqual(wheel(), ("notices/pyotp-2.12.5/LICENSE", b"sample notice"))
        for changed in (dict(tag="cp313-cp313-win_amd64"), dict(license_name="other"), dict(notice=b"")):
            with self.assertRaises(op.Refused):
                wheel(**changed)
