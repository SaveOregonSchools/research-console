"""Account option tests. No downloads, builds, package execution or live identity data."""

from io import BytesIO
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from deploy.console_install import bootstrap, bundle, prepare as op


class AccountPackage(TestCase):
    def test_bundle_names_are_distinct_regular_paths_on_both_platforms(self):
        bootstrap.validate_members((*bundle.IDENTITY, "__main__.py", "wheels/x.whl", "wheels/y.whl"))
        for names in (("a.py", "a.py"), ("File", "file"), ("foo/a", "Foo/b"),
                      ("foo/file", "FOO"), ("folder", "folder/file"), ("foo.",), ("foo//file",),
                      ("../foo",), ("lib/COM1.py",), ("LPT9",), ("Nul/Foo",), ("docs/con.txt",)):
            with self.subTest(names=names), self.assertRaises(op.Refused):
                bootstrap.validate_members(names)

    def test_optional_only_and_fixed_source_inventory(self):
        self.assertEqual(len(bundle.pins(bundle.source(bundle.OPERATOR[-1]))), 10)
        self.assertEqual(bootstrap.limit({bootstrap.KIT: ""}), 16 * 1024**2)
        self.assertEqual(bootstrap.limit(bundle.IDENTITY), 32 * 1024**2)
        files = set(bundle.IDENTITY)
        self.assertEqual(len(files), len(bundle.IDENTITY))
        self.assertTrue({"identity/setup_console.py", "identity/usermgr/console.py",
                         "identity/usermgr/manager_directory.py", "research_console/sample_investigation.py",
                         "docs/Sample-investigation.md", "docs/Console-accounts.md"} <= files)
        self.assertNotIn("identity/usermgr/templates/sample.html", files)
        self.assertFalse(any("__pycache__" in n or "demo" in n or n.endswith(".db") for n in files))
        for name in files:
            if name.startswith("identity/usermgr/"):
                self.assertIn(name.rsplit(".", 1)[1], ("py", "html", "css", "svg"))
                self.assertTrue(bundle.source(name))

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
