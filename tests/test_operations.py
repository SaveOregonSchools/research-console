"""Offline tests for the manager's operations boundary. No socket or account store."""
from contextlib import contextmanager
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from flask import Flask, g
from jinja2 import ChoiceLoader, DictLoader, FileSystemLoader

BASE = Path(__file__).resolve().parents[1] / "identity/usermgr"


@contextmanager
def fixture():
    name = "_operations_test"
    package = ModuleType(name)
    package.__path__ = [str(BASE)]
    apps = SimpleNamespace(ROUTES={"filestore": "/sist2-api/", "legiview-search": "/legiview-search/"},
                           configured=lambda path: path.startswith("/"), reserve=Mock())
    package.apps = apps
    audit = Mock()
    with patch.dict(sys.modules, {name: package, name + ".apps": apps,
                                 name + ".auth": SimpleNamespace(manager_required=lambda f: f),
                                 name + ".store": SimpleNamespace(audit=audit)}):
        spec = spec_from_file_location(name + ".operations", BASE / "operations.py")
        module = module_from_spec(spec)
        spec.loader.exec_module(module)
        app = Flask(__name__)
        app.register_blueprint(module.bp)
        app.testing = True
        source = "filestore"
        db = Mock()
        db.execute.return_value = [dict(id=source, path=apps.ROUTES[source], role="Admin", status="active")]
        state = dict(observed=100, inventory={}, collections={source: dict(ready=True, pending=True)})
        with patch.object(module, "snapshot", return_value=state), patch.object(module, "time") as clock:
            clock.time.return_value = 101

            @app.before_request
            def manager():
                g.db = db
                g.user = dict(id=9, username="manager")

            yield app.test_client(), module, state, db, audit


class Operations(TestCase):
    def test_disabled_and_invalid_actions_never_open_socket(self):
        with fixture() as (_, ops, *_rest), patch.object(ops, "enabled", return_value=False), \
                patch.object(ops.socket, "socket") as new:
            self.assertEqual(ops.enqueue("inventory"), "unavailable")
            self.assertEqual(ops.enqueue("publish-future"), "unavailable")
            new.assert_not_called()

    def test_approved_pending_publication_is_source_scoped(self):
        with fixture() as (client, ops, _, db, audit), patch.object(ops, "enqueue", return_value="queued") as send:
            form = dict(csrf="fixed", action="publish", source="filestore")
            resp = client.post("/usermgr/documents", data=form)
            self.assertEqual(resp.status_code, 303)
            send.assert_called_once_with("publish-filestore")
            audit.assert_called_once()
            for source in ("legiview-search", "other"):
                self.assertIn(client.post("/usermgr/documents", data=form | {"source": source}).status_code,
                              (400, 403))
            db.execute.return_value[0]["role"] = "User"
            self.assertEqual(client.post("/usermgr/documents", data=form).status_code, 403)
            self.assertEqual(send.call_count, 1)

    def test_stale_blocked_duplicated_and_unready_publish_denied(self):
        with fixture() as (client, ops, state, *_), patch.object(ops, "enqueue") as send:
            form = dict(csrf="fixed", action="publish", source="filestore")
            for changes in (dict(observed=-500), dict(blocked=True, observed=100), dict(blocked=False, collections={})):
                state.update(changes)
                self.assertEqual(client.post("/usermgr/documents", data=form).status_code, 403)
            for changes in (dict(source=["filestore", "legiview-search"]), dict(url="https://invalid.example/")):
                self.assertEqual(client.post("/usermgr/documents", data=form | changes).status_code, 400)
            send.assert_not_called()

    def test_registry_uses_reserved_path_and_never_grants(self):
        with fixture() as (client, ops, _, db, _):
            form = dict(csrf="fixed", action="register", source="legiview-search")
            self.assertEqual(client.post("/usermgr/documents", data=form).status_code, 303)
            ops.apps.reserve.assert_called_once_with(db, "legiview-search", "/legiview-search/",
                                                    "Legislative documents")
            self.assertEqual(client.post("/usermgr/documents", data=form | {"source": "filestore"}).status_code, 409)
            self.assertTrue(all(call.args[0].strip().startswith("SELECT") for call in db.execute.call_args_list))

    def test_crawler_reader_hold_applies_to_this_installation_only(self):
        with fixture() as (client, _, state, *_):
            state.update(inventory={"browsertrix": {"version": "1.14.3"}}, crawler_hold=True)
            def report():
                response = client.get("/usermgr/updates?export=json")
                self.assertEqual(response.status_code, 200)
                return {row["key"]: row for row in response.get_json()["components"]}
            held = report()
            self.assertEqual(held["browsertrix"]["state"], "review")
            self.assertIn("CDXJ", held["browsertrix"]["compatibility"])
            state["crawler_hold"] = False
            released = report()
            self.assertNotIn("CDXJ", released["browsertrix"]["compatibility"])
            self.assertEqual(held["sist2"], released["sist2"])

    def test_reports_exclude_extra_site_information_and_url_parameters(self):
        with fixture() as (client, ops, state, *_), patch.object(ops, "enqueue") as send:
            state.update(private="personal", inventory={"local_path": "personal"})
            result = client.get("/usermgr/updates?export=json")
            self.assertEqual(result.status_code, 200)
            self.assertNotIn(b"personal", result.data)
            self.assertEqual(client.get("/usermgr/updates?export=catalog").status_code, 404)
            self.assertEqual(client.post("/usermgr/updates", data=dict(
                csrf="fixed", action="releases", url="https://invalid.example/")).status_code, 400)
            send.assert_not_called()

    def test_only_fresh_reviewed_candidate_can_enter_trial(self):
        with fixture() as (client, ops, state, *_), patch.object(ops, "enabled", return_value=True), \
                patch.object(ops, "enqueue", return_value="queued") as send:
            manifest = "sha256:" + "a" * 64
            row = dict(version="1.15.6", image=manifest, manifest=manifest, config=manifest, staged=0, tested=0,
                       action="stage-browsertrix", result="none", blocked="", logs="private", root="/private")
            state.update(labs={"browsertrix": row}, blocked=False)
            data = dict(csrf="fixed", action="stage-browsertrix", manifest=manifest)
            for edits in (dict(action="test-browsertrix"), dict(action="stage-search"),
                          dict(manifest="sha256:" + "b" * 64), dict(action="install-browsertrix"),
                          dict(url="https://untrusted.invalid"), dict(action=["stage-browsertrix"] * 2)):
                self.assertIn(client.post("/usermgr/updates", data=data | edits).status_code, (400, 409))
            for changes in (dict(observed=-9999), dict(observed=100, blocked=True),
                            dict(blocked=False, labs={"browsertrix": row | {"blocked": "baseline"}})):
                state.update(changes)
                self.assertEqual(client.post("/usermgr/updates", data=data).status_code, 409)
            send.assert_not_called()
            state.update(labs={"browsertrix": row})
            self.assertEqual(client.post("/usermgr/updates", data=data).status_code, 303)
            send.assert_called_once_with("stage-browsertrix")
            response = client.get("/usermgr/updates?export=json")
            self.assertEqual(response.json["trials"]["browsertrix"]["version"], "1.15.6")
            self.assertNotIn("logs", response.json["trials"]["browsertrix"])
            self.assertNotIn("root", response.json["trials"]["browsertrix"])
            row.update(action="test-browsertrix", staged=101, result="staged")
            self.assertEqual(client.post("/usermgr/updates", data=data | {"action": "test-browsertrix"}).status_code, 303)
            send.assert_called_with("test-browsertrix")

    def test_trial_controls_are_visible_only_for_the_reviewed_online_plan(self):
        with fixture() as (client, ops, state, *_), patch.object(ops, "enabled", return_value=True):
            app = client.application
            app.jinja_loader = ChoiceLoader([
                DictLoader({"base.html": "{% macro csrf() %}token{% endmacro %}{% block body %}{% endblock %}"}),
                FileSystemLoader(str(BASE / "templates")),
            ])
            app.jinja_env.filters["stamp"] = str
            manifest = "sha256:" + "c"*64
            plan = dict(version="1.15.6", image=manifest, manifest=manifest, config=manifest, staged=0, tested=0,
                        action="stage-browsertrix", result="none", blocked="")
            state.update(labs={"browsertrix": plan}, blocked=False)
            page = client.get("/usermgr/updates").get_data(as_text=True)
            self.assertIn("Download for testing", page)
            self.assertNotIn("Run isolated test", page)
            plan.update(action="test-browsertrix", staged=100, result="staged")
            page = client.get("/usermgr/updates").get_data(as_text=True)
            self.assertIn("Run isolated test", page)
            self.assertNotIn("Download for testing", page)
            notice = '{"schema":1,"checked_at":1700000000,"versions":{"sist2":"4.2.3"}}'
            imported = client.post("/usermgr/updates", data=dict(csrf="fixed", action="offline", catalog=notice))
            self.assertNotIn(b"Test an update", imported.data)
            plan.update(blocked="baseline")
            page = client.get("/usermgr/updates").get_data(as_text=True)
            self.assertIn("Installed components", page)
            self.assertNotIn("Run isolated test", page)
