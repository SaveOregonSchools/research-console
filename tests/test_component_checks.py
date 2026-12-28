"""Offline release API fixtures and per-installation compatibility checks."""
from email.message import Message
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO
import json
from pathlib import Path
import ssl
from unittest import TestCase
from unittest.mock import Mock, patch

from research_console.document_compat import REHEARSED


def load_module():
    path = Path(__file__).resolve().parents[1] / "identity/usermgr/component_checks.py"
    spec = spec_from_file_location("component_checks", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checks = load_module()
NOW = 1800000000
SHA = "5" * 40
ETAG = 'W/"' + "8" * 64 + '"'
VERSION = {"sist2": "4.2.3", "elasticsearch": "8.19.17",
           "browsertrix": "1.14.3", "console": "1.0-rc.2"}


def release(tag="v4.2.3", **props):
    return dict(id=94, draft=False, prerelease=False, tag_name=tag,
                published_at="2026-01-20T12:34:56Z") | props


def ref(tag="v4.2.3", sha=SHA):
    return {"ref": "refs/tags/" + tag, "object": {"type": "commit", "sha": sha}}, "", False


def metadata(version="4.2.3", **props):
    return checks._record(NOW, version, complete=True, sha=SHA, release_id=1,
                          published=NOW - 50) | props


def online(**rows):
    return dict(schema=1, offline=False, results=rows)


class ComponentChecks(TestCase):
    def setUp(self):
        self.enterContext(patch.object(checks, "time", return_value=NOW))

    def test_report_matches_reader_policy_separately_for_each_collection(self):
        self.assertEqual(checks.REHEARSED, REHEARSED)
        pin = "sha256:" + "a" * 64
        inventory = {"filestore": VERSION, "legiview-search": {
            "sist2": {"version": "v4.2.3", "digest": pin},
            "elasticsearch": "8.19.18", "description": "do not transmit"},
            "browsertrix": {"version": "1.14.3", "details": "do not transmit"},
            "console": "v1.0-rc.2"}
        data = online(sist2=metadata(), elasticsearch=metadata("9.0.0"),
                      browsertrix=metadata("1.15.4"), console=metadata("1.0"))
        rows = checks.report(inventory, data)
        self.assertEqual(len(rows), 6)
        self.assertNotIn("do not transmit", json.dumps(rows))
        self.assertEqual(rows[0]["scope"], "filestore")
        self.assertIn("matches", rows[0]["compatibility"])
        self.assertIn("outside", rows[1]["candidate"])
        self.assertIn("Major Elasticsearch", rows[1]["action"])
        self.assertEqual(rows[2]["scope"], "legiview-search")
        self.assertIn("outside", rows[2]["compatibility"])
        self.assertEqual(rows[2]["digest"], pin)
        self.assertEqual(rows[3]["state"], "available")
        self.assertIn("WACZ", rows[4]["action"])
        self.assertIn("mounts only", rows[4]["candidate"])
        self.assertEqual(rows[5]["state"], "available")
        self.assertEqual(rows[5]["installed"], "1.0-rc.2")

    def test_incomplete_or_unrecognised_versions_cannot_inherit_compatibility(self):
        for source, expected in (({"sist2": "4.2.3"}, "Both search versions"),
                                 (VERSION | {"backend": "sqlite"}, "requires"),
                                 (VERSION | {"elasticsearch": "9.0.0"}, "outside")):
            rows = checks.report({"filestore": source})
            self.assertIn(expected, rows[0]["compatibility"])
            self.assertEqual(rows[0]["state"], "unknown")
        rows = checks.report({"sist2": {"version": "v4.2.3?private", "digest": "private"}},
                             online(sist2=metadata()))
        self.assertNotIn("private", json.dumps(rows[0]))
        self.assertEqual(rows[0]["state"], "unknown")

    def test_never_claim_current_from_stale_incomplete_unconfirmed_or_conflicting_data(self):
        for attrs in ({"checked_at": NOW - checks.STALE - 1, "published_at": NOW - checks.STALE - 2},
                      {"checked_at": NOW + 3600}, {"complete": False}, {"conflict": True},
                      {"error": "network"}, {"sha": ""}, {"source": "tags"}):
            row = checks.report(VERSION, online(sist2=metadata(**attrs)))[0]
            self.assertEqual(row["state"], "review", attrs)
        for tag, state in (("v4.2.3", "current"), ("4.2.1", "ahead"), ("4.10.0", "available")):
            self.assertEqual(checks.report(VERSION, online(sist2=metadata(tag)))[0]["state"], state)

    def test_offline_import_normalises_records_but_never_permits_online_cache_reuse(self):
        exported = online(sist2=metadata(etag=ETAG))
        decoded = checks.load_offline(json.dumps(exported).encode())
        self.assertTrue(decoded["offline"])
        self.assertFalse(decoded["results"]["sist2"]["etag"])
        self.assertFalse(decoded["results"]["sist2"]["complete"])
        self.assertEqual(checks.report(VERSION, decoded)[0]["state"], "review")
        supplied = {"schema": 1, "checked_at": NOW, "versions": {"browsertrix": "v1.15.4"}}
        notice = checks.load_offline(json.dumps(supplied).encode())
        self.assertIn("Offline metadata", checks.report(VERSION, notice)[2]["warning"])
        with patch.object(checks, "_fetch", side_effect=TimeoutError) as fetch:
            result = checks.discover(decoded)
        self.assertEqual(fetch.call_count, 4)
        self.assertTrue(all(call.args[2] == "" for call in fetch.call_args_list))
        self.assertFalse(result["results"]["sist2"]["tag"])

    def test_offline_import_rejects_extra_fields_unknown_sources_unsafe_tags_and_large_files(self):
        baseline = {"schema": 1, "checked_at": NOW, "versions": {"sist2": "4.2.3"}}
        rows = [baseline | {"versions": {key: value}} for key, value in (
            ("new", "1.2.3"), ("sist2", "1.0.0/.."), ("browsertrix", "1.2.3-beta.1"),
            ("sist2", "1.02.3"), ("sist2", True))]
        rows += [baseline | {"versions": {}}, baseline | {"url": "private"}, baseline | {"schema": True},
                 baseline | {"checked_at": NOW + 1000}, online(sist2=metadata(etag="\nX-Extra: secret")),
                 online(browsertrix=metadata(error="private"))]
        for raw in [json.dumps(r).encode() for r in rows] + [
                b'{"schema":1,"schema":1}', b"[" * 2000, b"\xff", b"NaN", b"." * (checks.LIMIT + 1)]:
            with self.assertRaises(ValueError):
                checks.load_offline(raw)

    def test_release_sorting_ignores_badges_dates_drafts_and_beta_tags(self):
        listing = [release("v4.2.1", published_at="2026-02-20T12:34:56Z"),
                   release("v4.2.3", body="private", html_url="https://invalid.invalid"),
                   release("v4.2.9", draft=True), release("5.0.0", prerelease=True),
                   release("v8.9.0-beta.1"), release("v4.2.4/unsafe")]
        with patch.object(checks, "_fetch", side_effect=[(listing, ETAG, False), ref()]):
            row = checks._refresh("sist2", checks._record())
        self.assertEqual(row["tag"], "v4.2.3")
        self.assertTrue(row["anomaly"])
        self.assertEqual(row["etag"], ETAG)
        self.assertNotIn("invalid.invalid", json.dumps(row))
        self.assertNotIn("private", json.dumps(row))

    def test_pagination_picks_later_candidate_and_stops_at_cap(self):
        listing = [([release("v1.14.3")], ETAG, True),
                   ([release("v1.15.4")], ETAG, False), ref("v1.15.4")]
        for cap, version, complete in ((2, "v1.15.4", True), (1, "v1.14.3", False)):
            responses = listing[:cap] + [ref(version)]
            with patch.object(checks, "_PAGES", cap), patch.object(checks, "_fetch", side_effect=responses) as fetch:
                row = checks._refresh("browsertrix", checks._record())
            self.assertEqual(row["tag"], version)
            self.assertEqual(row["complete"], complete)
            self.assertFalse(row["etag"])
            self.assertEqual(fetch.call_count, cap + 1)
            self.assertTrue(fetch.call_args_list[cap - 1].args[0].endswith("page=" + str(cap)))

    def test_conflicts_persist_through_304_and_repointed_tag(self):
        prior = metadata("v4.2.3", etag=ETAG)
        with patch.object(checks, "_fetch", side_effect=[(None, "", False), ref(sha="a" * 40)]) as fetch:
            updated = checks._refresh("sist2", prior)
        self.assertEqual(fetch.call_args_list[0].args[-1], ETAG)
        self.assertTrue(updated["conflict"])
        with patch.object(checks, "_fetch", side_effect=[(None, "", False), ref(sha="a" * 40)]):
            self.assertTrue(checks._refresh("sist2", updated)["conflict"])
        for listing in [[release(), release("4.2.3")], [release(id=33)]]:
            with patch.object(checks, "_fetch", side_effect=[(listing, "", False), ref()]):
                self.assertTrue(checks._refresh("sist2", prior)["conflict"])

    def test_stable_tags_are_fallback_only_if_release_metadata_absent(self):
        listings = [([], "", False), ([dict(name="v8.19.17", commit={"sha": SHA})], "", False)]
        with patch.object(checks, "_fetch", side_effect=listings):
            row = checks._refresh("elasticsearch", checks._record())
        self.assertEqual(row["source"], "tags")
        self.assertEqual(row["tag"], "v8.19.17")
        with patch.object(checks, "_fetch", return_value=([release("1.0-rc.2", prerelease=True)], "", False)):
            row = checks._refresh("console", checks._record())
        self.assertEqual(row["source"], "releases")
        self.assertFalse(row["tag"])

    def test_failed_checks_preserve_last_success_and_sanitise_error(self):
        cached = metadata("v4.2.3", etag=ETAG)
        for exc, code in ((ssl.SSLError("private"), "tls"), (TimeoutError(), "timeout"),
                          (ValueError("private"), "format"), (OSError("private"), "network"),
                          (checks._Failure("rate"), "rate")):
            with patch.object(checks, "_fetch", side_effect=exc):
                result = checks.discover(online(sist2=cached))
            self.assertEqual(result["results"]["sist2"], cached | {"error": code})
            self.assertFalse(result["results"]["console"]["checked_at"])
            self.assertNotIn("private", json.dumps(result))

    def test_failed_tag_lookup_cannot_confirm_a_version(self):
        with patch.object(checks, "_fetch", side_effect=[([release()], "", False), OSError("private")]):
            current = checks._refresh("sist2", checks._record())
        self.assertEqual(current["error"], "ref")
        self.assertEqual(checks.report(VERSION, online(sist2=current))[0]["state"], "review")

    def test_request_uses_fixed_https_target_and_ignores_untrusted_pagination_address(self):
        body = json.dumps([release()]).encode()
        client, response = self.transport(body)
        response.headers.add_header("Link", '<https://invalid.invalid>; rel="next"')
        self.assertEqual(checks._fetch("/repos/sist2app/sist2/releases", checks.monotonic() + 5),
                         ([release()], ETAG, True))
        self.assertEqual(client.call_args.args, ("api.github.com", 443))
        call = client.return_value.request.call_args
        self.assertEqual(call.args, ("GET", "/repos/sist2app/sist2/releases"))
        self.assertEqual(set(call.kwargs["headers"]), {"Accept", "Accept-Encoding", "Connection", "User-Agent"})
        client.return_value.close.assert_called_once()

    def transport(self, body=b"[]"):
        client = self.enterContext(patch.object(checks, "HTTPSConnection"))
        self.enterContext(patch.object(checks, "Timer"))
        self.enterContext(patch.dict(checks.os.environ, {"SSLKEYLOGFILE": ""}))
        self.enterContext(patch.object(checks.ssl, "create_default_context", return_value=Mock(
            verify_mode=ssl.CERT_REQUIRED, keylog_filename=None, check_hostname=True)))
        reply = client.return_value.getresponse.return_value.__enter__.return_value
        reply.headers = Message()
        reply.headers.add_header("Content-Type", "application/json")
        reply.headers.add_header("ETag", ETAG)
        reply.status = 200
        reply.read1.side_effect = BytesIO(body).read1
        return client, reply

    def test_limit_redirects_rate_errors_format_and_oversized_responses(self):
        for status, reason in ((302, "status"), (429, "rate")):
            client, reply = self.transport()
            reply.status = status
            with self.assertRaises(checks._Failure) as failure:
                checks._fetch("/repos/sist2app/sist2/releases", checks.monotonic() + 5)
            self.assertEqual(failure.exception.args, (reason,))
            client.return_value.request.assert_called_once()
        for raw in (b"x" * (checks._BYTES + 1), b'{"same": false, "same": true}'):
            client, reply = self.transport(raw)
            with self.assertRaises(ValueError):
                checks._fetch("/repos/sist2app/sist2/releases", checks.monotonic() + 5)
            client.return_value.close.assert_called_once()
