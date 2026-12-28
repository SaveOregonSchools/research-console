"""Fresh-service preparation and protected independent viewer. No actual account, engine or root activity."""
from hashlib import sha256
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

from werkzeug.test import Client

from deploy.console_install import (document_backend as backend, document_engine as engine,
                                    document_host as host, document_plan as plan, documents,
                                    prepare as op, services)
from research_console.document_search import Hit, Page


BOTH = host.SOURCES
ORIGIN = "https://console.invalid"


class Fresh(TestCase):
    def setUp(self):
        self.enterContext(patch.object(documents, "supported", return_value=True))

    def test_each_selection_has_exact_complete_inventory_and_no_sibling(self):
        for selected in (BOTH[:1], BOTH[1:], BOTH):
            files = {name: b"reviewed" for name in ("rc-doc-web.socket", "rc-doc-web.service",
                                                     "document-runtime.sha256")}
            files.update(documents.edge_files(ORIGIN, selected))
            files.update(plan.files(ORIGIN, "127.0.0.1", selected))
            self.assertEqual(set(files), host.expected(selected))
            inventory = host.manifest(plan.manifest(files, selected))
            self.assertEqual(inventory, {k: sha256(v).hexdigest() for k, v in files.items()})
            for key in BOTH:
                self.assertEqual(key in selected, f"{key}-viewer.conf" in files)
                self.assertEqual(key in selected, key.encode() in host.sysusers(selected))
            for key in selected:
                sibling, = set(BOTH) - {key}
                stem = "rc-doc-" + key + "-"
                for name, content in files.items():
                    if name.startswith((stem, key + "-")):
                        self.assertNotIn(sibling.encode(), content)
                web = files[key + "-viewer.conf"]
                self.assertIn(f"listen 127.0.0.1:{documents.PORTS[key]} ssl;".encode(), web)
                self.assertIn(f"location = {documents.MOUNTS[key]} ".encode(), web)
                self.assertIn(b"proxy_pass_request_headers off", web)
                self.assertIn(b"if ($rc_allowed = 0)", web)
                self.assertNotIn(b":9200", web)
                self.assertNotIn(b"/es ", web)
                self.assertNotIn(b"x" * 43, web)
                engine_unit = files[stem + "engine.service"]
                self.assertIn(b"PrivateNetwork=yes", engine_unit)
                self.assertIn(b"ProtectHostname=yes:localhost", engine_unit)
                self.assertIn(b"BindReadOnlyPaths=", engine_unit)
                self.assertNotIn(b"LoadCredential=", engine_unit)
                self.assertIn(("SocketGroup=" + stem + "reader").encode(), files[stem + "engine.socket"])
                self.assertIn(b"LoadCredential=recheck:", files[stem + "reader.service"])
                self.assertNotIn(b"LoadCredential=recheck:", files[stem + "delivery.service"])

    def test_invalid_collection_or_duplicate_rejected(self):
        for keys in ((), ("other",), BOTH[:1] * 2, tuple(reversed(BOTH))):
            with self.assertRaises(ValueError):
                host.sysusers(keys)
            with self.assertRaises(op.Refused):
                plan.files(ORIGIN, "127.0.0.1", keys)

    def test_existing_index_or_ticket_path_stops_fresh_setup(self):
        for source in BOTH:
            for name in ("rc-doc-" + source + "-engine", "rc-doc-" + source + "-tickets"):
                with patch.object(host.os.path, "lexists", side_effect=lambda p: p.name == name), \
                        self.assertRaises(ValueError):
                    host.fresh(BOTH)

    def test_malformed_manifest_never_supplies_an_install_path(self):
        for name in ("../app", "x/../y", "/root", "test//man", ".","x\\test", "x  y"):
            raw = ("a" * 64 + "  " + name + "\n").encode()
            with self.assertRaises(ValueError):
                host.manifest(raw)
        with self.assertRaises(ValueError):
            host.manifest((b"a" * 64 + b"  index\n") * 2)

    def test_explicit_selection_only_adds_selected_private_ports(self):
        for selected in (BOTH[:1], BOTH[1:], BOTH):
            files = {"restrict.nft": b"", "network.txt": b"", "https.conf": b""}
            runtime = {}
            with patch.object(op, "read", return_value=b"trusted"):
                plan.augment(files, selected, ORIGIN, "127.0.0.1", ["127.0.0.1/32"], runtime, Path("app"))
            self.assertEqual(set(runtime), {"document_backend.py", "document_engine.py"})
            for key, port in documents.PORTS.items():
                self.assertEqual(key in selected, str(port).encode() in files["restrict.nft"])
                self.assertEqual(key in selected, f"{key}-viewer.conf".encode() in files["https.conf"])
            self.assertNotIn(b"flush", files["restrict.nft"])
            self.assertNotIn(b"9200", files["restrict.nft"])

    def test_explicit_first_install_flag_requires_connection(self):
        args = SimpleNamespace(listen="127.0.0.1", allow=["127.0.0.1/32"], managed_documents=True,
                               keys=None, sha256="a" * 64, pin="b" * 64)
        with patch.object(services.workers, "preflight", return_value={}), \
                patch.object(services.documents, "verify", return_value=()):
            with self.assertRaisesRegex(op.Refused, "collections"):
                services.configure(args)

    def test_manifest_rejects_altered_plan_or_selected_sibling(self):
        hashes = {name: sha256(b"test").hexdigest() for name in host.expected(BOTH)}
        manifest = "".join(f"{v}  {k}\n" for k, v in hashes.items()).encode("ascii")
        with patch.object(host, "read", return_value=manifest):
            with self.assertRaises(ValueError):
                host.plan(BOTH[:1], sha256(manifest).hexdigest())

    def test_immutable_release_cannot_overwrite_existing_files(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "existing"
            path.write_bytes(b"previous")
            with self.assertRaises(FileExistsError):
                host.place(path, b"replacement", 0o400)
            self.assertEqual(path.read_bytes(), b"previous")

    def test_wrong_engine_pin_blocks_staging(self):
        with TemporaryDirectory() as tmp, patch.object(host, "STAGE", Path(tmp)), \
                patch.object(host, "trusted", side_effect=lambda p: p.stat()):
            folder = Path(tmp) / "tools"
            folder.mkdir()
            (folder / "sist2").write_bytes(b"unknown")
            with self.assertRaises(ValueError):
                host.artifacts()

    @skipUnless(os.name == "posix", "Private Unix snapshot metadata")
    def test_inventory_rejects_untrusted_writable_and_linked_inputs(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = root / "memo.txt"
            doc.write_text("demo")
            doc.chmod(0o400)
            self.assertEqual(engine.inventory(root, owner=os.getuid())[0], 1)
            doc.chmod(0o660)
            with self.assertRaises(ValueError):
                engine.inventory(root, owner=os.getuid())
            doc.chmod(0o400)
            (root / "other.txt").symlink_to(doc)
            with self.assertRaises(ValueError):
                engine.inventory(root, owner=os.getuid())

    def test_isolated_node_must_have_write_block_and_one_index(self):
        valid = [[{"index": "library"}], {"library": {"settings": {"index": {"blocks": {"write": "true"}}}}},
                 {"count": 1, "_shards": {"total": 1, "successful": 1, "failed": 0}}]
        with patch.object(engine, "call", side_effect=valid + [valid[-1]]):
            engine.inspect_index("library", 1, 3)
        for answers in ([[{"index": "other"}]], [valid[0], {"library": {
                "settings": {"index": {"blocks": {"write": "false"}}}}}], valid[:2] + [dict(valid[2], count=2)]):
            with patch.object(engine, "call", side_effect=answers), self.assertRaises(ValueError):
                engine.inspect_index("library", 1, 3)


class Viewer(TestCase):
    def setUp(self):
        self.actor = ["01234567-0123-4123-8123-123456789abc", "User", "a"*43]
        self.login = self.enterContext(patch.object(backend, "viewer_login", return_value=self.actor))
        stamp = ("auto-" + "1"*32, 1, 1, "2"*32, "3"*32)
        hit = Hit("filestore", stamp, "00000001.00000002", "Memo.txt", "<img>", "2021", 5, "text/plain")
        self.index = SimpleNamespace(source="filestore", search=Mock(return_value=Page((hit,), False, stamp)),
                                     check=Mock(), original=Mock(return_value=b"memo\n"))
        self.client = Client(backend.viewer(ORIGIN, self.index, "p"*43))
        self.base = ORIGIN + ":8444"
        self.headers = {"X-RC-Proxy": "p"*43}
        response = self.client.get("/documents", base_url=self.base, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        csrf = re.search(rb'name="csrf" value="([a-f0-9]+)"', response.data)[1].decode()
        self.form = dict(csrf=csrf, words="minutes", year="")

    def send(self, **extra):
        return self.client.post("/documents", data=self.form | extra, base_url=self.base,
                                headers=self.headers | {"Origin": self.base})

    def test_only_bounded_search_and_known_original(self):
        response = self.send()
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"&lt;img&gt;", response.data)
        self.assertNotIn(b"<img>", response.data)
        self.assertEqual(self.send(original="00000001.00000009").status_code, 403)
        self.index.original.assert_not_called()
        response = self.send(original="00000001.00000002")
        self.assertEqual(response.data, b"memo\n")
        self.assertEqual(response.content_type, "application/octet-stream")
        self.assertEqual(response.headers["Content-Security-Policy"], "sandbox")

    def test_sibling_forged_actions_and_malformed_query_denied(self):
        for extra in ({"csrf": "x"*64}, {"exact": "no"}, {"query": "raw expression"}, {"offset": 1},
                      {"year": "yesterday"}, {"words": "x"*121}):
            self.assertEqual(self.send(**extra).status_code, 403)
        for path, site in (("/documents", ORIGIN + ":8445"), ("/es", self.base),
                           ("/documents?filter=1", self.base)):
            self.assertEqual(self.client.get(path, base_url=site, headers=self.headers).status_code, 403)
        self.assertEqual(self.client.get("/documents", base_url=self.base).status_code, 403)
        self.index.search.assert_not_called()

    def test_changed_grant_or_revocation_before_release(self):
        self.login.side_effect = [self.actor, PermissionError()]
        self.assertEqual(self.send().status_code, 403)
        self.index.check.side_effect = PermissionError()
        self.login.side_effect = None
        self.assertEqual(self.send(original="00000001.00000002").status_code, 403)
