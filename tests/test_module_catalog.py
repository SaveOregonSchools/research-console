"""Offline catalog checks and an opt-in pass over the disposable Linux replicas."""

import re
import unittest
from urllib.parse import urlsplit

from research_console.catalog import DESTINATIONS
from research_console.module_catalog import (
    BY_ID, MODULES, campaign_review_url, osint_review_url, specialist_url, tool_url,
)


ORIGIN = "https://console.invalid"


class ModuleCatalog(unittest.TestCase):
    def test_osint_review_links_match_reviewed_capture_forms_and_owner_pages_only(self):
        from research_console.module_osint import _METHODS

        methods = {"x_recent_search", "x_conversation_replies_scan", "x_full_archive_search",
                   "x_user_timeline_scan", "youtube_keyword_search", "youtube_channel_scan",
                   "youtube_video_comments_scan"}
        self.assertEqual(set(_METHODS), methods)
        paths = {key: "query/" + key for key in methods | {"social_media_archive"}}
        paths.update(jobs="jobs", resources="resources#evidence-checklist")
        authorized = frozenset({"osint"})
        for key, path in paths.items():
            with self.subTest(key=key):
                self.assertEqual(osint_review_url(key, ORIGIN, authorized), ORIGIN + ":8452/osint/" + path)
                for grants in (None, {"osint"}, ["osint"], "osint", frozenset(),
                               frozenset({"research-console", "admin", "irs990", "cfor"})):
                    with self.assertRaises(ValueError):
                        osint_review_url(key, ORIGIN, grants)
                for origin in (None, "http://host", ORIGIN + ":8452", ORIGIN + "/", ORIGIN + "?query=test",
                               ORIGIN + "@other.invalid", ORIGIN + "#jobs"):
                    with self.assertRaises(ValueError):
                        osint_review_url(key, origin, authorized)

    def test_osint_review_rejects_parameters_actions_artifacts_and_unreviewed_forms(self):
        grants = frozenset({"osint"})
        for key in (None, ["jobs"], "jobs?refresh=0", "jobs/42/download", "resources#evidence-checklist",
                    "social_media_archive?operation=archive", "x_recent_search?account=someone",
                    "x_user_lookup", "bluesky_keyword_search", "osint_wayback_lookup", "capture_detail",
                    "run", "export", "export_jsonl", "raw_json_export", "archive_urls", "refresh",
                    "api/v1/social-profile-jobs", "../jobs", "https://other.invalid"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                osint_review_url(key, ORIGIN, grants)
        with self.assertRaises(ValueError):
            specialist_url("osint", "jobs", ORIGIN, grants)
        with self.assertRaises(ValueError):
            tool_url("osint", "social_media_archive", ORIGIN)

    def test_campaign_review_has_only_fixed_destinations_and_requires_its_own_grant(self):
        queries = ("saved_findings", "investigation_patterns", "rapid_transfers",
                   "contribution_clusters", "spending_review", "committee_activity_patterns",
                   "coordination_patterns", "oregon_law_review", "reporting_review")
        paths = {key: "query/" + key for key in queries}
        paths.update(investigations="investigations", outside_money="query/outside_money?mode=advanced")
        authorized = frozenset({"cfor"})
        for key, path in paths.items():
            with self.subTest(key=key):
                self.assertEqual(campaign_review_url(key, ORIGIN, authorized), ORIGIN + ":8447/cfor/" + path)
                for grants in (None, {"cfor"}, ["cfor"], "cfor", frozenset(),
                               frozenset({"research-console", "admin", "irs990"})):
                    with self.assertRaises(ValueError):
                        campaign_review_url(key, ORIGIN, grants)
                for origin in (None, "http://other", ORIGIN + ":8447", ORIGIN + "/", ORIGIN + "?name=A",
                               ORIGIN + "@other.invalid", ORIGIN + "#anchor"):
                    with self.assertRaises(ValueError):
                        campaign_review_url(key, origin, authorized)
        for key in (None, ["investigations"], "ask_database", "transactions_search", "refresh",
                    "investigations/123", "saved_findings?name=a", "outside_money?mode=advanced",
                    "../export", "https://other.invalid", "rapid_transfers#data"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                campaign_review_url(key, ORIGIN, authorized)

    def test_specialist_links_are_fixed_and_require_current_source_grant(self):
        for module, port, extra in (("irs990", 8446, "federal_lobbying"), ("cfor", 8447, "saved_findings")):
            for key in ("ask_database", extra):
                grants = frozenset({module})
                self.assertEqual(specialist_url(module, key, ORIGIN, grants),
                                 f"{ORIGIN}:{port}/{module}/query/{key}")
                with self.assertRaises(ValueError):
                    specialist_url(module, key, ORIGIN, frozenset({"research-console"}))
                for arg in (key + "?test", "../" + key, "admin"):
                    with self.assertRaises(ValueError):
                        specialist_url(module, arg, ORIGIN, grants)

    def test_groups_match_the_reviewed_destinations_without_grant_inheritance(self):
        self.assertEqual(len(MODULES), len(DESTINATIONS))
        self.assertEqual(set(BY_ID), {d.application.app_id for d in DESTINATIONS})
        for entry in DESTINATIONS:
            app_id = entry.application.app_id
            module = BY_ID[app_id]
            with self.subTest(module=app_id):
                self.assertEqual((module.app_id, module.icon), (app_id, app_id))
                self.assertTrue(module.title and module.summary and module.groups)
                self.assertTrue(all(g.title and g.tools for g in module.groups))
                self.assertEqual(len({item.key for item in module.tools}), len(module.tools))
                self.assertEqual(len({item.path for item in module.tools}), len(module.tools))
                for tool in module.tools:
                    self.assertTrue(tool.title and tool.summary)
                    self.assertTrue(tool.path.startswith(entry.mount))
                    self.assertRegex(tool.path, r"^/[a-z0-9-]+/(?:[a-z0-9_-]+(?:/[a-z0-9_-]+)*)?$")
                    url = urlsplit(tool_url(app_id, tool.key, ORIGIN))
                    self.assertEqual((url.scheme, url.hostname), ("https", "console.invalid"))
                    self.assertFalse(url.query or url.fragment or url.username or url.password)
                    if entry.app_recheck:
                        self.assertEqual((url.port, url.path), (entry.https_port, tool.path))
                    else:
                        self.assertEqual(tool.path, entry.mount)
                        self.assertEqual((url.port, url.path), (None, "/usermgr/launch/" + app_id))

    def test_union_records_share_only_the_irs_registration(self):
        unions, = [group for group in BY_ID["irs990"].groups if group.title == "Union reports"]
        self.assertTrue(all(tool.path.startswith("/irs990/query/olms_") for tool in unions.tools))
        self.assertEqual(
            tool_url("irs990", "people_lookup_v2", ORIGIN),
            ORIGIN + ":8446/irs990/query/people_lookup_v2",
        )
        self.assertEqual(
            tool_url("cfor", "contributor_payee_search", ORIGIN),
            ORIGIN + ":8447/cfor/query/contributor_payee_search",
        )
        self.assertEqual(
            tool_url("edscanner", "meetings", ORIGIN),
            ORIGIN + ":8450/edscanner/school-boards/meetings",
        )
        with self.assertRaises(TypeError):
            BY_ID["union"] = BY_ID["irs990"]

    def test_full_text_searches_are_separate_manager_launches(self):
        for app_id, path in (("filestore", "/sist2-api/"), ("legiview-search", "/legiview-search/")):
            tool, = BY_ID[app_id].tools
            self.assertEqual(tool.path, path)
            self.assertEqual(tool_url(app_id, tool.key, ORIGIN), ORIGIN + "/usermgr/launch/" + app_id)
        with self.assertRaises(ValueError):
            tool_url("legiview", "search", ORIGIN)

    def test_navigation_rejects_arbitrary_routes_aliases_and_parameters(self):
        for app_id, key in [
            ("cfor", "saved_findings"), ("cfor", "outside_money"), ("cfor", "refresh"),
            ("legiview", "collect_bill"), ("osint", "jobs"), ("osint", "refresh"),
            ("irs990", "data-import"), ("edscanner", "settings"), ("user", "search"),
            ("filestore-search", "search"), ("irs990", "olms_union_deep_dive?ein=sample"),
            ("cfor", "investigations/../export"), ("cfor", "https://other.invalid"),
            ("cfor", "people_lookup_v2"), (["cfor"], "investigations"), ("irs990", None),
        ]:
            with self.subTest(module=app_id, key=key), self.assertRaises(ValueError):
                tool_url(app_id, key, ORIGIN)
        for origin in [
            None, "", "http://host", "https://", ORIGIN + ":8447", ORIGIN + "/",
            ORIGIN + "?source=other", ORIGIN + "#extra", ORIGIN + "\\other",
            ORIGIN + "@other.invalid", ORIGIN + "..other", "https://-invalid", ORIGIN + "\n",
        ]:
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                tool_url("cfor", "investigations", origin)


def exercise(lab):
    """Check real GET forms at the test-only ports, without running a query."""
    anon = type(lab.first)(lab)
    for app_id in lab.native:
        origin = lab.origins[app_id]
        assert urlsplit(origin).hostname == "127.0.0.1"
        tools = BY_ID[app_id].tools
        for tool in tools:
            target = origin + tool.path
            assert target.startswith(lab.targets[app_id])
            anon.get(target, 401, spoof=True)
            for browser in (lab.first, lab.second):
                headers, page = browser.get(target, html=True)
                assert headers["Content-Type"].startswith("text/html"), tool.key
                assert "frame-ancestors 'none'" in headers["Content-Security-Policy"], tool.key
                if "/query/" in tool.path:
                    assert f'data-module="{tool.key}"'.encode() in page, tool.key
                    field = b"csrf" if app_id == "osint" else b"csrf_token"
                    assert re.search(rb'name="' + field + rb'"\s+value="[^"]+"', page), tool.key
        print("PASS", app_id, len(tools), "catalog links for User and Admin, signed-out requests denied")
