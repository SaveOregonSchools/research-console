"""M227 offline contract. The separate single_host_lab uses a real expanded kit."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
from secrets import token_urlsafe
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4
from zipfile import ZipFile

from deploy.single_host import profile, serve
from research_console.module_bundles import EXPANDED
from research_console.module_registry import Registry


class WindowsFolderCheck(unittest.TestCase):
    def test_wizard_launches_helper_from_installer_without_extracting(self):
        from importlib.machinery import ModuleSpec
        from zipimport import zipimporter
        with TemporaryDirectory() as folder:
            archive = Path(folder).resolve() / "console candidate.pyz"
            with ZipFile(archive, "x") as package:
                package.writestr("deploy/single_host/profile.py", b"# fixture\n")
            spec = ModuleSpec(profile.__name__, zipimporter(str(archive)))
            source = archive / "deploy/single_host/profile.py"
            with patch.object(profile, "__file__", str(source)), patch.object(profile, "__spec__", spec), \
                    patch("subprocess.run") as run:
                run.return_value.returncode = 0
                run.return_value.stdout = b"verified"
                profile.check_windows_acl(["private folder"])
                command = run.call_args.args[0]
                self.assertEqual(command[1:3], ["-IBS", "-c"])
                self.assertEqual(command[-2:], [archive, "_private-acl"])
                self.assertNotIn("private folder", command[3])
                self.assertEqual(run.call_args.kwargs["timeout"], 60)
                self.assertEqual(json.loads(run.call_args.kwargs["input"]), ["private folder"])
                run.return_value.returncode = 1
                with self.assertRaises(ValueError):
                    profile.check_windows_acl(["private folder"])
            self.assertEqual(list(archive.parent.iterdir()), [archive])

    def test_bounded_cold_start_and_literal_paths(self):
        paths = ["Windows folder [1]", "example 'other'"]
        with patch("subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"verified"
            profile.check_windows_acl(paths)
            self.assertEqual(60, run.call_args.kwargs["timeout"])
            self.assertEqual(paths, json.loads(run.call_args.kwargs["input"]))
            self.assertEqual(run.call_args.args[0][1:], ["-IBS", Path(profile.__file__).resolve(), "_private-acl"])
            self.assertNotIn(paths[0], run.call_args.args[0])
            self.assertEqual(1, run.call_count)

    def test_failed_check_never_authorizes_and_does_not_leak_paths(self):
        import subprocess
        for failure in (subprocess.TimeoutExpired("private value", 60), OSError("private value"),
                        subprocess.CompletedProcess("private value", 1), subprocess.CompletedProcess("empty", 0)):
            with self.subTest(kind=type(failure)), patch("subprocess.run", side_effect=[failure]) as run:
                with self.assertRaises(ValueError) as error:
                    profile.check_windows_acl(["private value"])
                self.assertNotIn("private value", str(error.exception))
                self.assertEqual(1, run.call_count)
        with self.assertRaises(ValueError):
            profile.check_windows_acl([])

    def test_owner_and_all_access_rules_must_be_trusted(self):
        import struct

        def sid(authority, *parts):
            return bytes((1, len(parts))) + authority.to_bytes(6, "big") + struct.pack(f"<{len(parts)}I", *parts)

        def ace(who, kind=0, flags=0):
            return struct.pack("<BBHI", kind, flags, 8 + len(who), 1) + who

        def descriptor(*rules, owner=None, flags=0x8004):
            data = b"".join(rules)
            acl = struct.pack("<BBHHH", 2, 0, 8 + len(data), len(rules), 0) + data
            return struct.pack("<BBHIIII", 1, 0, flags, 20 + len(acl), 0, 0, 20) + acl + (owner or account)

        user = (5, 21, 11, 12, 13, 1101)
        account, everyone = sid(*user), sid(1, 0)
        trusted = (account, sid(5, 18), sid(5, 32, 544))
        for owner in trusted:
            profile._check_descriptor(descriptor(ace(everyone, kind=1), *(ace(x) for x in trusted),
                                                 ace(sid(3, 4)), owner=owner), user)
        good = descriptor(ace(account))
        for bad in (descriptor(), descriptor(ace(account), flags=0x8000), descriptor(ace(everyone)),
                    descriptor(ace(account), ace(everyone, flags=0x10)), descriptor(ace(account), owner=everyone),
                    descriptor(ace(account), owner=sid(3, 4)), descriptor(ace(account, kind=9)),
                    descriptor(ace(account[:-1])), good[:-1], good[:16] + bytes(4) + good[20:]):
            with self.assertRaises(ValueError):
                profile._check_descriptor(bad, user)


def write(path, raw):
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(raw)
    return path


class SingleHost(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.kit = self.root / "kit"
        self.runtime = self.kit / "runtime"
        package = self.runtime / "research_console"
        package.mkdir(parents=True)
        # Tiny inert selection for file-policy tests. No Python code executed.
        lines = []
        for name in ("__init__.py", "module_bundles.py", "module_server.py"):
            data = b"# fixture"
            write(package / name, data)
            lines.append(f"{sha256(data).hexdigest()}  research_console/{name}\n")
        manifest = "".join(lines).encode()
        digest = sha256(manifest).hexdigest()
        write(self.runtime / "SHA256SUMS", manifest)
        write(self.kit / "READY", ("research-console/1 " + digest + "\n").encode())
        self.registry = Registry(self.kit / "registry", EXPANDED)
        self.registry.initialize()
        for module in EXPANDED:
            self.registry.install(module.module_id, module.version)
        cases = self.root / "cases"
        cases.mkdir(mode=0o700)
        captures = self.root / "published"
        captures.mkdir(mode=0o700)
        write(captures / ".osint-release", b"rc-osint-v1:test\n")
        self.proxy = write(self.root / "proxy", token_urlsafe(32).encode())
        self.directory = write(self.root / "directory", token_urlsafe(32).encode())
        self.cfg = dict(release=str(self.kit), manifest=digest, installation=str(uuid4()),
                        origin="https://console.invalid:8453", manager="https://console.invalid",
                        proxy_file=str(self.proxy), directory_file=str(self.directory), cases=str(cases),
                        port=18253, sources={key: {"label": "test", "path": str(
                            captures if key == "osint" else write(self.root / (key + ".db"), b"x" * 100))}
                            for key in profile.SOURCES})
        self.file = write(self.root / "profile.json", profile.encode(self.cfg))

    @patch("subprocess.run")
    def test_complete_install_uses_only_registered_tool_paths(self, external):
        external.return_value.returncode = 0
        external.return_value.stdout = b"verified"
        cfg = profile.load(self.file)
        if os.name == "nt":
            external.assert_called_once()
            self.assertEqual(json.loads(external.call_args.kwargs["input"]),
                             [str(self.file), cfg["cases"], str(self.proxy), str(self.directory),
                              cfg["sources"]["osint"]["path"]])
            external.return_value.returncode = 1
            with self.assertRaisesRegex(ValueError, "private Windows ACL"):
                profile.load(self.file)
        else:
            external.assert_not_called()
        routes = profile.routes(cfg)
        for module in EXPANDED:
            base = "/module/" + module.module_id
            self.assertFalse(routes[base])
            self.assertEqual({path[len(base) + 1:] for path, post in routes.items()
                              if post and path.startswith(base + "/")}, set(module.tools))
        self.assertEqual(sum(routes.values()), 62)  # 60 tools, cases and combined
        self.assertEqual(len(routes), 75)
        for path in ("/pilot/", "/finance", "/static/irs-review.js", "/module/cfor/import"):
            self.assertNotIn(path, routes)
        env = profile.environment(cfg)
        self.assertEqual(env["RC_MODULE_REPORTS"], "expanded")
        self.assertEqual(env["RC_MODULE_CFOR_MODE"], "new")
        self.assertEqual(env["RC_MODULE_EDSCANNER_MODE"], "new")
        self.assertEqual(env["RC_MODULE_OSINT_MODE"], "published")
        self.assertNotIn("RC_REPORT_PILOT", env)
        self.assertNotIn("RC_IRS_PILOT", env)
        self.assertNotIn(self.proxy.read_text(), repr(env))
        self.assertNotIn(self.directory.read_text(), repr(env))

    def test_enabled_is_distinct_from_configured(self):
        sources = dict(self.cfg["sources"])
        del sources["union"]
        del sources["edscanner"]
        self.registry.disable("cfor")
        routes = profile.routes(dict(self.cfg, sources=sources))
        self.assertFalse(any("/olms_" in p or p.startswith(("/module/edscanner", "/module/cfor")) for p in routes))
        self.assertNotIn("/combined", routes)
        self.assertIn("/module/irs990/ngo_contractors_out", routes)
        self.assertFalse(any("/module/" in p for p in profile.routes(dict(self.cfg, sources={}))))

    def test_shared_site_pins_the_internal_registration_and_checks_browser_origin_first(self):
        cfg = dict(self.cfg, origin=self.cfg["manager"])
        self.assertNotIn("RC_SITE_443", profile.environment(self.cfg))
        env = profile.environment(cfg)
        self.assertEqual(env["RC_SITE_443"], "1")
        self.assertEqual(env["RC_ORIGIN"], self.cfg["origin"])
        self.assertEqual(env["RC_MANAGER_ORIGIN"], cfg["origin"])
        for changed in (dict(origin=cfg["manager"] + ":443"), dict(origin="https://other.invalid"),
                        dict(origin=cfg["manager"] + "/"), dict(port=8453)):
            with self.assertRaises(ValueError):
                profile.validate(dict(cfg, **changed))
        edge = self.root / "site"
        profile.render(cfg, edge)
        block = (edge / "nginx.conf").read_text(encoding="ascii")
        self.assertEqual(block.count("location / { return 404; }"), 1)
        self.assertEqual(block.count("proxy_pass_request_headers off;"), 4)
        self.assertEqual(block.count("proxy_set_header Authorization"), 1)
        self.assertIn("location ^~ /usermgr/api/ {", block)
        self.assertIn("if ($server_port != 443)", block)
        self.assertIn("location = /_rc_single_check {\n    internal;", block)
        self.assertNotRegex(block, r"return \d+ [^;]*:8453")
        reports = block.split("location ^~ /research-console/ {\n")[1]
        self.assertIn('if ($http_authorization != "") { return 403; }', reports)
        self.assertIn('if ($http_x_rc_directory_nonce != "") { return 403; }', reports)
        self.assertIn("proxy_hide_header Set-Cookie;", reports)
        self.assertIn("auth_request /_rc_single_check;", reports)
        self.assertIn("proxy_set_header Host console.invalid:8453;", reports)
        self.assertIn("proxy_set_header Origin $rc_report_origin;", reports)
        condition = re.search(r'if \(\$rc_single_post !~ "([^"]+)"\)', reports)
        self.assertLess(condition.start(), reports.index('set $rc_report_origin "https://console.invalid:8453"'))
        form = "POST|{}|application/x-www-form-urlencoded|90"
        self.assertRegex(form.format(cfg["origin"]), condition[1])
        for other in ("", "null", self.cfg["origin"], cfg["origin"] + ":8444", "https://other.invalid"):
            self.assertNotRegex(form.format(other), condition[1])
        action = re.search(r'if \(\$rc_single_action !~ "([^"]+)"\)', reports)[1]
        for path, post in profile.routes(cfg).items():
            self.assertEqual(bool(re.match(action, "POST|" + profile.MOUNT + path)), post)
        for source in ("/usermgr/login", "/research-console/cases?x=1", "/research-console/%63ases"):
            self.assertNotRegex("POST|" + source, action)

    def test_exact_registry_only_and_no_published_alias(self):
        reg = self.kit / "registry" / "rc-module-irs990.json"
        record = json.loads(reg.read_bytes())
        for change in (dict(grant="cfor"), dict(tools=["unknown"]), dict(state="disabled", api=2)):
            reg.write_bytes(profile.encode(dict(record, **change)))
            with self.assertRaises(ValueError):
                profile.validate(self.cfg)
        reg.write_bytes(profile.encode(record))
        (self.runtime / "research_console/module_server.py").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            profile.validate(self.cfg)

    def test_no_unreviewed_files_or_competing_profile_fields(self):
        write(self.runtime / "shadow.py", b"extra")
        with self.assertRaises(ValueError):
            profile.validate(self.cfg)
        self.file.write_bytes(b'{"manager":"a","manager":"b"}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            profile.load(self.file)

    def test_invalid_hosts_ports_tokens_and_path_intersections(self):
        for fields in ({"manager": "https://console.invalid:443"},
                       {"manager": "https://console.invalid\n"}, {"origin": "https://other.invalid:8453"},
                       {"origin": "https://console.invalid:8453/"}, {"origin": "https://console.invalid:8451"},
                       {"origin": "https://console.invalid:08453"}, {"port": 5190}, {"port": 8453},
                       {"port": 65536}, {"port": True}, {"installation": "a"},
                       {"directory_file": str(self.proxy)}, {"proxy_file": str(self.kit / "proxy")},
                       {"cases": str(self.root)}, {"cases": str(self.kit / "runtime")},
                       {"cases": str(self.root / "cases/../cases")}, {"cases": str(self.root / "published")},
                       {"sources": {"union": self.cfg["sources"]["union"]}}, {"debug": True},
                       {"manifest": "a" * 64}):
            with self.subTest(key=next(iter(fields))), self.assertRaises(ValueError):
                profile.validate(dict(self.cfg, **fields))
        for token in (self.directory.read_bytes(), b"*" * 43, b"x" * 42, b"x" * 43 + b"\n"):
            self.proxy.write_bytes(token)
            with self.assertRaises(ValueError):
                profile.validate(self.cfg)

    def test_snapshot_preflight_is_metadata_only_and_refuses_open_publication(self):
        write(self.root / "irs.db-wal", b"busy")
        with self.assertRaises(ValueError):
            profile.validate(self.cfg)
        sources = {"irs": self.cfg["sources"]["irs"], "cfor": self.cfg["sources"]["irs"]}
        with self.assertRaisesRegex(ValueError, "overlapping"):
            profile.validate(dict(self.cfg, sources=sources))

    @patch("subprocess.run")
    def test_route_render_separates_credentials_and_rotation(self, external):
        # The offline runner forbids child processes. The native rehearsal
        # exercises the real Windows permissions check in a private directory.
        external.return_value.returncode = 0
        external.return_value.stdout = b"verified"
        folder = self.root / "edge"
        profile.render(self.cfg, folder)
        path = folder / "nginx.conf"
        block = path.read_text(encoding="ascii")
        self.assertEqual(block.count("proxy_pass_request_headers off;"), 2)
        self.assertIn("proxy_pass http://127.0.0.1:18253/;", block)
        self.assertIn("auth_request /_rc_single_check;", block)
        allowed = re.search(r'if \(\$request_uri !~ "([^"]+)"\)', block)[1]
        for route in profile.routes(self.cfg):
            self.assertRegex(profile.MOUNT + route, allowed)
        for invalid in ("/module/irs990/ask_database/", "/guide?x=1", "/%67uide", "/combined/unrecognized",
                        "/pilot/module/cfor", "/static/modulesXcss"):
            self.assertNotRegex(profile.MOUNT + invalid, allowed)
        original = self.proxy.read_bytes()
        self.assertNotIn(original, path.read_bytes())
        self.assertFalse((folder / "nginx-key.conf").exists())
        with self.assertRaises(FileExistsError):
            profile.render(self.cfg, folder)
        if os.name == "nt":
            external.return_value.returncode = 1
            with self.assertRaisesRegex(ValueError, "private Windows ACL"):
                profile.stage_key(self.cfg, folder)
            self.assertFalse((folder / "nginx-key.conf").exists())
            self.assertEqual(json.loads(external.call_args.kwargs["input"]), [str(folder), str(self.proxy)])
            external.return_value.returncode = 0
        profile.stage_key(self.cfg, folder)
        with self.assertRaises(ValueError):
            profile.stage_key(self.cfg, folder)
        self.proxy.write_bytes(token_urlsafe(32).encode())
        next_folder = self.root / "next"
        profile.render(self.cfg, next_folder)
        profile.stage_key(self.cfg, next_folder)
        self.assertIn(original, (folder / "nginx-key.conf").read_bytes())
        self.assertNotIn(original, (next_folder / "nginx-key.conf").read_bytes())
        self.assertIn(self.proxy.read_bytes(), (next_folder / "nginx-key.conf").read_bytes())
        self.assertEqual(external.call_count, 3 if os.name == "nt" else 0)

    def test_written_configuration_must_match_before_secret_staging(self):
        folder = self.root / "edge"
        profile.render(self.cfg, folder)
        (folder / "nginx.conf").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            profile.stage_key(self.cfg, folder)
        self.assertFalse((folder / "nginx-key.conf").exists())
        with self.assertRaises(ValueError):
            profile.render(self.cfg, self.root / "cases/edge")
        with self.assertRaises(ValueError):
            profile.render(self.cfg, self.root / "$bad")

    def test_optional_source_offer_is_operator_supplied_and_release_bound(self):
        self.assertIsNone(profile.source_offer(self.root))
        kit = self.root / "ResearchConsole.pyz"
        with ZipFile(kit, "x") as archive:
            archive.writestr("runtime/SHA256SUMS", b"selected runtime")
        url = "https://releases.example.invalid/code/Console-v1.0-rc.2.zip"
        data = dict(url=url, sha256="0" * 64, kit_sha256=sha256(kit.read_bytes()).hexdigest())
        path = write(self.root / "source-offer.json", profile.encode(data))
        self.assertEqual(profile.source_offer(self.root), data)
        pin = sha256(b"selected runtime").hexdigest()
        self.assertEqual(profile.source_offer(self.root, manifest=pin), data)
        with self.assertRaisesRegex(ValueError, "runtime mismatch"):
            profile.source_offer(self.root, manifest="b" * 64)
        for change in [dict(url=u) for u in ("http://example.org/x.zip", "javascript:bad", "file:///site.zip",
                                             "https://me@example.org/x.zip", url + "?key=abc", url + "#pin",
                                             url.replace("/code/", "/../"), url.replace("/code/", "/%2f/"))] + [
                dict(sha256="bad"), dict(kit_sha256="b" * 64), dict(extra=True)]:
            path.write_bytes(profile.encode(data | change))
            with self.assertRaises(ValueError):
                profile.source_offer(self.root)
        path.write_bytes(b'{"url":"duplicate",' + profile.encode(data)[1:])
        with self.assertRaises(ValueError):
            profile.source_offer(self.root)

    def test_guard_filters_raw_paths_proxy_headers_and_nonbrowser_posts(self):
        routes = {"/cases": True, "/": False}
        origin = self.cfg["origin"]
        base = dict(REMOTE_ADDR="127.0.0.1", HTTP_HOST="console.invalid:8453", PATH_INFO="/",
                    REQUEST_URI="/", REQUEST_METHOD="GET")
        self.assertTrue(serve.accepts(base, origin, routes))
        self.assertFalse(serve.accepts({**base, serve.SOURCE: "injected"}, origin, routes))
        link = {"url": "https://example.invalid/source.zip"}
        app = serve.guard(lambda env, respond: env[serve.SOURCE], origin, routes, offer=link)
        self.assertEqual(app(base, None), link)
        self.assertNotIn(serve.SOURCE, base)
        for fields in (dict(HTTP_USER_AGENT="client"), dict(HTTP_FORWARDED="proxy"),
                       dict(HTTP_AUTHORIZATION="credential"), dict(HTTP_X_USERMGR_ROLE="Admin"),
                       dict(REMOTE_ADDR="::1"), dict(HTTP_HOST="console.invalid"),
                       dict(REQUEST_URI="/%2f"), dict(QUERY_STRING="a=1"), dict(SCRIPT_NAME="/"),
                       dict(CONTENT_LENGTH="1")):
            self.assertFalse(serve.accepts(dict(base, **fields), origin, routes))
        form = dict(base, PATH_INFO="/cases", REQUEST_URI="/cases", REQUEST_METHOD="POST",
                    HTTP_ORIGIN=origin, CONTENT_TYPE="application/x-www-form-urlencoded", CONTENT_LENGTH="8192")
        self.assertTrue(serve.accepts(form, origin, routes))
        for fields in (dict(PATH_INFO="/", REQUEST_URI="/"), dict(HTTP_ORIGIN="null"), dict(CONTENT_TYPE="text/plain"),
                       dict(CONTENT_LENGTH="0"), dict(CONTENT_LENGTH="8193"), dict(CONTENT_LENGTH="001")):
            self.assertFalse(serve.accepts(dict(form, **fields), origin, routes))

    @unittest.skipUnless(os.name == "posix", "POSIX private modes")
    def test_unsafe_mode_and_indirect_credential(self):
        self.proxy.chmod(0o644)
        with self.assertRaises(ValueError):
            profile.validate(self.cfg)
        self.proxy.chmod(0o600)
        duplicate = self.root / "other"
        duplicate.symlink_to(self.proxy)
        with self.assertRaises(ValueError):
            profile.validate(dict(self.cfg, proxy_file=str(duplicate)))

    def test_inherited_project_is_refused_before_factory_activation(self):
        with patch.dict(os.environ, RC_REPORT_PILOT="readonly"):
            with self.assertRaisesRegex(ValueError, "ambient"):
                serve.application(self.cfg)
