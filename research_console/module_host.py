"""Authenticated, single-origin module host for new installations only."""

import csv
from dataclasses import dataclass, replace
from hashlib import sha256
from io import StringIO
import json
import re
import secrets
from threading import BoundedSemaphore, Lock, Timer
from time import monotonic
from urllib.parse import urlsplit

from flask import Flask, Response, g, render_template, request, stream_with_context
from werkzeug.exceptions import HTTPException, TooManyRequests

from .access import APP_ID, Login, canonical_id, valid_origin
from .case_reference import SPECIALISTS, TOKEN, issue_result
from .finance_report import render_report
from .finance_wire import require
from .module_access import ModuleAccess
from .module_api import checked_batch, column_limit, validate
from .module_bundles import CFOR, CFOR_REPORTS, EDSCANNER, IRS_REPORTS, LEGIVIEW, OSINT
from .module_catalog import (Group, Module, Tool, MODULES, campaign_review_url,
                             education_collection_urls, osint_review_url, site_443, specialist_url, tool_url)
from .campaign_review import REVIEW_TOOLS, worksheet, compare_ids
from . import outside_host, outside_review, outside_trail
from .module_ingress import ADMISSION, MOUNT, checked_grants
from .module_links import empty_result, financial_names, leads, outside_links, prerequisites, related, testimony_names
from .module_vault import ModuleVault
from .relationships import KINDS, DECISIONS, Explorer
from .workspace import WorkspaceUI


_NAMES = (("irs990", "people_lookup_v2"), ("cfor", "contributor_payee_search"),
          ("cfor", "committee_statement_history"))
_FOLLOW = (*_NAMES, ("irs990", "ngo_contractors_out"), ("cfor", "transactions_search"))
_TESTIMONY = ("legiview", "documents")
_DESTINATIONS = (("irs990", "people_lookup_v2"), ("cfor", "contributor_payee_search"))
_RETURNABLE = (*_DESTINATIONS, ("cfor", "transactions_search"))
_EXTRA_IRS_FIELDS = frozenset(("state", "org_prefix", "filing_scope", "part_role",
                               "end_year", "payee_name", "type_class", "category", "min_amount",
                               "status", "min_days"))


@dataclass(frozen=True)
class _UI(WorkspaceUI):
    installed: tuple = ()
    module_cases: bool = True

    @property
    def mount(self):
        return MOUNT if self.module_cases else MOUNT + "/pilot"

    @property
    def modules(self):
        return self.installed

    @property
    def combined(self):
        if not self.module_cases:
            return False
        keys = {(m.app_id, t.key) for m in self.modules for t in m.tools}
        return all(pair in keys for pair in _NAMES)

    def link(self, key):
        if key == "account" and self.access.username:
            return MOUNT + "/account"
        if key == "combined" and self.combined:
            return MOUNT + "/combined"
        if key == "module_cases":
            return MOUNT + "/cases"
        if any(m.app_id == key for m in self.modules):
            return self.mount + "/module/" + key
        return super().link(key)

    def tool(self, module, tool):
        require(module in self.modules and tool in module.tools)
        return self.link(module.app_id) + "/" + tool.key

    def reopen(self, row):
        key = row["locator"].partition(" · ")[0]
        return next((self.tool(m, t) for m in self.modules if m.app_id == row["source"]
                     for t in m.tools if t.key == key), None)


def _card(adapter):
    module = adapter.module
    tools = tuple(Tool(t.key, t.title, t.summary, "") for t in adapter.reports
                  if t.key in getattr(adapter, "configured", module.tools))
    groups = []
    if module in (IRS_REPORTS, CFOR_REPORTS):
        # Reuse the familiar headings, but never a native URL or an uninstalled tool.
        remaining = {tool.key: tool for tool in tools}
        for source in MODULES:
            if source.app_id == module.module_id:
                for group in source.groups:
                    items = tuple(remaining.pop(t.key) for t in group.tools if t.key in remaining)
                    if items:
                        groups.append(Group(group.title, items))
        tools = tuple(remaining.values())
    if tools:
        groups.append(Group("Reports", tools))
    return Module(module.module_id, module.title, adapter.description, module.module_id, tuple(groups))


@dataclass(frozen=True, repr=False)
class _Testimony:
    field: str
    name: str
    source: str
    publications: tuple
    deadline: float
    origin: tuple | None = None


@dataclass(frozen=True, repr=False)
class _LinkedExport:
    receipt: _Testimony
    payload: object

    @property
    def deadline(self):
        return self.receipt.deadline


@dataclass(frozen=True, repr=False)
class _Lead:
    number: int
    columns: tuple[str, ...]
    row: tuple[str, ...]
    deadline: float


@dataclass(frozen=True, repr=False)
class _CaptureLink:
    version: str
    item: str
    deadline: float


@dataclass(frozen=True, repr=False)
class _Agenda:
    """Only public version identifiers survive the text search, never the phrase or excerpt."""
    district_id: str
    board_source_id: str
    meeting_id: str
    document_id: str
    version_id: str
    version_number: str
    deadline: float

    def locate(self, versions):
        from .education_files import _IDS
        candidates = [(i, row) for i, row in enumerate(versions, 1) if row["version_id"] == self.version_id]
        if len(candidates) == 1:
            number, row = candidates[0]
            if (row.get("text_extraction_status") == "extracted"
                    and all(row[key] == getattr(self, key) for key in _IDS)):
                return number
        return None


@dataclass(frozen=True, repr=False)
class _PreviewReceipt:
    version: str
    criteria: bytes
    result: bytes
    deadline: float


@dataclass(frozen=True, repr=False)
class _VendorRow:
    filters: tuple[tuple[str, str], ...]
    parent: bytes
    position: int
    deadline: float
    detail: bytes | None = None


@dataclass(frozen=True, repr=False)
class _Specialist:
    value: tuple
    deadline: float


@dataclass(frozen=True, repr=False)
class _Filters:
    revision: str
    pairs: tuple[tuple[str, str], ...]
    deadline: float


@dataclass(frozen=True, repr=False)
class _Revisit:
    record: str
    criteria: bytes
    deadline: float
    keys: tuple = ()


@dataclass(frozen=True, repr=False)
class _Search:
    pairs: tuple[tuple[str, str], ...]
    deadline: float


@dataclass(frozen=True, repr=False)
class _Return:
    path: str
    label: str
    ticket: str
    deadline: float


@dataclass(frozen=True, repr=False)
class _WithReturn:
    payload: object
    origin: _Return


_EXPIRING = (_Testimony, _PreviewReceipt, _CaptureLink, _Agenda, _Lead, _LinkedExport, _VendorRow,
             _Specialist, _Filters, _Revisit, _Search)


class _Forms:
    """One web worker. Random, opaque, session-bound POST receipts, no client snapshots."""
    def __init__(self):
        self.lock = Lock()
        self.pending = {}
        self.kept = {}
        self.scheduled = False

    def _expire(self, now):
        # A short testimony receipt can expire ahead of older report forms.
        for key in [k for k, entry in self.pending.items() if entry[0] <= now]:
            del self.pending[key]
        for key in [k for k, entry in self.kept.items() if entry.deadline <= now]:
            del self.kept[key]

    def _schedule(self):
        if (self.pending or self.kept) and not self.scheduled:
            timer = Timer(5, self._cleanup)
            timer.daemon = True
            timer.start()
            self.scheduled = True

    def _cleanup(self):
        with self.lock:
            self.scheduled = False
            self._expire(monotonic())
            self._schedule()

    def issue(self, action, payload=None, *, path=None, binding=None):
        with self.lock:
            now = monotonic()
            self._expire(now)
            if len(self.pending) >= 512:
                self.pending.pop(next(iter(self.pending)))
            key = secrets.token_urlsafe(32)
            deadline = payload.deadline if isinstance(payload, _EXPIRING) else now + 300
            self.pending[key] = (deadline, binding or g.binding, path or request.path, action, payload)
            self._schedule()
            return key

    def consume(self):
        form = request.form
        require(all(len(form.getlist(k)) == 1 for k in form))
        key = form.get("ticket", "")
        with self.lock:
            record = self.pending.get(key)
            if record is not None and isinstance(record[4], _EXPIRING):
                del self.pending[key]  # A failed handoff cannot be retried in another login.
            require(record is not None and record[0] > monotonic()
                    and record[1:4] == (g.binding, request.path, form.get("action")))
            self.pending.pop(key, None)
        return record[3], record[4]

    def filter_controls(self, selection):
        """Review and forget tickets hold a revision only. Never copy a saved selection into them."""
        with self.lock:
            now = monotonic()
            self._expire(now)
            current = self.kept.get((g.binding, request.path))
        controls = {}
        if current:
            reference = _Filters(current.revision, (), min(now + 300, current.deadline))
            controls["review"] = self.issue("review_filters", reference)
            controls["forget"] = self.issue("forget_filters", reference)
        if selection is not None:
            draft = _Filters(current.revision if current else "", tuple(selection.items()), now + 300)
            controls["keep"] = self.issue("keep_filters", draft)
        return controls

    def filters(self, action, ticket):
        """One selection per report, login, permission snapshot and publication."""
        key = g.binding, request.path
        with self.lock:
            now = monotonic()
            self._expire(now)
            current = self.kept.get(key)
            require(ticket.deadline > now and ticket.revision == (current.revision if current else ""))
            if action == "keep_filters":
                self.kept.pop(key, None)
                if len(self.kept) >= 128:
                    self.kept.pop(next(iter(self.kept)))
                current = _Filters(secrets.token_urlsafe(16), ticket.pairs, now + 1800)
                self.kept[key] = current
                self._schedule()
            require(current is not None)
            if action == "forget_filters":
                del self.kept[key]
                return {}
            return dict(current.pairs)


def _csv(batch, key, *, entire=False):
    def cell(value):
        # Preserve strings as data in spreadsheet programs.
        return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value
    output = StringIO(newline="")
    writer = csv.writer(output)
    for values in (batch.columns, *batch.rows):
        writer.writerow([cell(v) for v in values])
    suffix = "complete" if entire else "preview"
    return Response(output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{key}-{suffix}.csv"'})


def _complete_export(batch, tool, prefix):
    # Only the server can issue this receipt. Never send a truncated file as
    # a complete export, including on a changed prefix or changed snapshot.
    if batch.partial:
        return Response("More than 10,000 matches. Narrow the filters and run the report again.", 422)
    if (not 25 < len(batch.rows) <= 10000 or not 0 < len(batch.columns) <= column_limit(tool)
            or _stamp((batch.columns, batch.rows[:25])) != prefix
            or any(len(row) != len(batch.columns) for row in batch.rows)
            or any(type(v) is not str or len(v) > 4096 or "\0" in v
                   for row in (batch.columns, *batch.rows) for v in row)
            or sum(len(v.encode()) for row in batch.rows for v in row) > 16 * 1024**2):
        raise RuntimeError("Incomplete export")
    return _csv(batch, tool, entire=True)


def _fields(*expected):
    require(set(request.form) == {"action", "ticket", *expected})
    return {name: request.form[name] for name in expected}


def _stamp(items):
    return sha256(repr(items).encode()).digest()


def _statement(values):
    # HTML serializes textarea newlines as CRLF. Bind the receipt to the
    # canonical text while preserving literals and separating tokens.
    return {**values, "sql": values["sql"].replace("\r\n", "\n").replace("\r", "\n")}


def _legislative_request(columns, row):
    item = dict(zip(columns, row, strict=True))
    version = re.fullmatch(r"Archive version ([1-9][0-9]*) \(ID ([1-9][0-9]*)\)", item["Archive version"])
    size, digest = item["Downloaded bytes"], item["Recorded SHA-256"]
    if (not version or item["Version status"] != "downloaded" or item["Validation"] != "valid"
            or not re.fullmatch("[1-9][0-9]{0,7}", size) or int(size) > 32 * 1024**2
            or digest != "Unknown" and not re.fullmatch("[a-f0-9]{64}", digest)):
        return None
    return dict(document_id=item["LegiView document ID"], version_number=version[1], version_id=version[2],
                session=item["Session"], measure=item["Measure"], entity=item["OLIS entity"], source=item["Source ID"],
                size=size, digest="" if digest == "Unknown" else digest)


def create_host(*, origin, manager, installation, registry, case_root, adapters, directory=None,
                irs_pilot=False, report_pilot=False, report_keys=None, campaign_desk=False, irs_services=None,
                legislative_files=None, education_files=None, board_text=None, legislative_status=None,
                education_status=None, owner_jobs=False, campaign_status=None, filing_status=None):
    """Only a trusted WSGI edge can supply ADMISSION. There is no local login mode."""
    if (not valid_origin(origin) or not valid_origin(manager) or not canonical_id(installation)
            or urlsplit(manager).hostname != urlsplit(origin).hostname or urlsplit(manager).port
            or registry.root.resolve() == case_root.resolve()
            or directory is not None and not callable(directory)):
        raise ValueError("Invalid module host")
    if report_keys is not None:
        if (report_pilot is not True or irs_pilot or type(report_keys) is not dict
                or set(report_keys) != set(SPECIALISTS)
                or not all(type(v) is str and TOKEN.fullmatch(v) for v in report_keys.values())
                or len(set(report_keys.values())) != len(SPECIALISTS)):
            raise ValueError("Invalid specialist issuers")
        report_keys = report_keys.copy()
    catalog = {}
    for adapter in adapters:
        validate(adapter)
        if adapter.module.module_id in catalog:
            raise ValueError("Ambiguous module")
        catalog[adapter.module.module_id] = adapter
    if board_text is not None and not (
            report_pilot is True and "edscanner" in catalog and callable(education_files)
            and callable(board_text.search) and type(board_text.size) is int and 1 <= board_text.size <= 4):
        raise ValueError("Invalid board text configuration")
    if legislative_status is not None and not (
            report_pilot is True and "legiview" in catalog and callable(legislative_status)):
        raise ValueError("Invalid legislative status configuration")
    if education_status is not None and not (
            report_pilot is True and "edscanner" in catalog and callable(education_status)):
        raise ValueError("Invalid Education status configuration")
    if filing_status is not None and not (
            report_pilot is True and "irs990" in catalog and callable(filing_status)):
        raise ValueError("Invalid filing status reader")
    if campaign_status is not None and not (
            report_pilot is True and "cfor" in catalog and callable(campaign_status)):
        raise ValueError("Invalid campaign status reader")
    if type(owner_jobs) is not bool or owner_jobs and not (
            report_pilot is True and getattr(catalog.get("osint"), "personal_reports", False)):
        raise ValueError("Invalid archive jobs configuration")

    app = Flask(__name__, static_folder=None)
    app.config.update(MAX_CONTENT_LENGTH=8192, APPLICATION_ROOT=MOUNT, DEBUG=False)
    forms = _Forms()
    pac_index = outside_host.Index()
    # Leave worker capacity for regular forms and revocation checks.
    sql_slot = BoundedSemaphore(1)
    archive_export_slot = BoundedSemaphore(1)
    specialist_slot = BoundedSemaphore(1)

    def snapshot():
        return tuple((m, revision) for m, revision in registry.snapshot()
                     if m.module_id in catalog and m == catalog[m.module_id].module)

    def scopes():
        result = {}
        for m, _ in g.active:
            if m.grant not in g.grants:
                continue
            if report_pilot and m.module_id == "osint":
                # Other modules need no lookup of a personal OSINT directory.
                if request.endpoint == "asset":
                    if result:
                        continue
                elif ((request.view_args or {}).get("module_id") != "osint"
                      and request.path != "/static/osint-review.js"):
                    continue
            resolver = getattr(catalog[m.module_id], "access", None)
            try:
                result[m.module_id] = resolver(g.grants[m.grant]) if resolver else ("public", "")
            except Exception:
                # A sealed workspace or unavailable reader cannot grant access.
                continue
        return result

    def profile():
        # A directory response describes this login. It never supplies source grants.
        if directory is None or request.endpoint == "asset":
            return None
        owner, role, handle = g.grants[APP_ID]
        try:
            info = directory(installation, Login(owner, APP_ID, role, handle))
            if info is not None:
                # Validate the identity and navigation contract of the shared frame.
                WorkspaceUI(info, manager)
                if not info.username:
                    raise ValueError("Missing account name")
        except Exception:
            raise RuntimeError("Account directory unavailable") from None
        require(info is not None)
        return info

    def verify():
        require(snapshot() == g.active and checked_grants(g.check, g.sources) == g.grants
                and profile() == g.profile and scopes() == g.scopes)
        if "inventory" in g:
            require(registry.status() == g.inventory)
        for release, pin in g.pins.values():
            require(release() == pin)
        if "handoff_deadline" in g:
            require(monotonic() < g.handoff_deadline)

    @app.before_request
    def enter():
        require(request.scheme == "https" and "https://" + request.environ.get("HTTP_HOST", "") == origin
                and request.script_root == MOUNT and not request.query_string
                and not any(k.startswith("HTTP_") and k not in ("HTTP_ORIGIN", "HTTP_HOST")
                            for k in request.environ))
        if request.method == "POST":
            require(request.headers.get("Origin") == origin and 0 < (request.content_length or 0) <= 8192
                    and request.environ.get("CONTENT_LENGTH") == str(request.content_length)
                    and request.content_type == "application/x-www-form-urlencoded")
        else:
            require(request.method in ("HEAD", "GET") and not request.content_type
                    and request.environ.get("CONTENT_LENGTH") in (None, "", "0"))
        g.check = request.environ.get(ADMISSION)
        g.active = snapshot()
        g.sources = tuple(m.grant for m, _ in g.active)
        g.grants = checked_grants(g.check, g.sources)
        g.profile = profile()
        g.scopes = scopes()
        g.pins = {}
        identity = g.profile or ModuleAccess(frozenset(), new_tabs=False)
        g.binding = g.access = _stamp((installation, origin, g.active, sorted(g.grants.items()),
                                      identity.username, identity.manager, identity.new_tabs,
                                      sorted(identity.modules), g.scopes))
        g.available = {key: catalog[key] for key in g.scopes}
        g.ui = _UI(replace(identity, modules=frozenset(g.available)), manager,
                   finance=report_keys is not None and g.scopes.get("cfor", ("public",))[0] != "public",
                   module_cases=not (irs_pilot or report_pilot),
                   installed=tuple(_card(a) for a in g.available.values()))
        if irs_pilot or report_pilot:
            if irs_pilot:
                require(g.available.keys() == {"irs990"})
            else:
                require(g.available and g.available.keys() <= {"irs990", "cfor", "legiview", "edscanner", "osint"})
                if "osint" in g.available:
                    require(g.scopes["osint"][0] != "public" and getattr(g.available["osint"], "personal_reports", False))
                if "edscanner" in g.available:
                    require(g.scopes["edscanner"][0] != "public")
                if request.endpoint in ("overview", "report"):
                    require(request.view_args["module_id"] in g.available)
            if request.endpoint not in ("overview", "report", "asset", "irs_review"):
                raise LookupError()
            return  # This worker has no case vault, even for administrators.
        g.vault = ModuleVault(case_root, installation, g.grants[APP_ID][0],
                              permits=lambda source, scope: source in g.scopes and scope == g.scopes[source][0],
                              recheck=verify)

    @app.errorhandler(Exception)
    def failure(exc):
        if isinstance(exc, TooManyRequests):
            return Response("Another query is running. Reopen the report in a moment.", 429,
                            headers={"Retry-After": "3"})
        if isinstance(exc, PermissionError):
            # No request path, attempted query, user details or active session data.
            return Response(
                '<!doctype html><html lang="en"><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width,initial-scale=1">'
                '<title>Reopen your report · Research Console</title>'
                '<main><h1>Access unavailable</h1><p>This form may have expired or your access may have changed.</p>'
                f'<p><a href="{MOUNT}/" rel="noreferrer">Return to Research Console</a> '
                'to reopen the report. Check your entries before trying again.</p></main></html>', 403)
        if isinstance(exc, LookupError) or isinstance(exc, HTTPException) and exc.code == 404:
            return Response("Unavailable.", 404)
        if isinstance(exc, (ValueError, HTTPException)):
            return Response("Check the form and try again.", 400)
        return Response("Temporarily unavailable. Check your case before retrying a save.", 503)

    @app.after_request
    def protect(response):
        if response.status_code < 400:
            try:
                verify()
            except Exception as exc:
                response.close()
                response = failure(exc)
        response.headers.update({
            "Cache-Control": "private, no-store",
            "Referrer-Policy": "same-origin" if response.status_code == 200
                               and "Content-Disposition" not in response.headers else "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; "
                                       "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        })
        return response

    def page(section, title, **context):
        if report_pilot and section in g.available:
            key = getattr(context.get("spec"), "key", None)
            current = g.available[section]
            if current.module == IRS_REPORTS and key in (None, "lobbying_political_activity", "nonprofit_deep_dive"):
                context["lobbying"] = specialist_url(section, "federal_lobbying", manager, frozenset(g.available))
            if (current.module in (IRS_REPORTS, CFOR_REPORTS) and key is None
                    and "ask_database" in current.module.tools
                    and (section == "irs990" or g.scopes[section][0] != "public")):
                context["natural"] = specialist_url(section, "ask_database", manager, frozenset(g.available))
            if current.module == LEGIVIEW and key in (None, "documents", "document_versions"):
                context["original_documents"] = tool_url("legiview", "documents", manager)
            if (current.module == EDSCANNER and board_text is not None and key in (None, "board_documents")
                    and not current.labels.get("districts", "").endswith("-districts-only")):
                context["board_text_size"] = board_text.size
        if (report_pilot and section == "edscanner" and section in g.available
                and ("module" in context or getattr(context.get("spec"), "key", None) == "districts")):
            label = getattr(g.available[section], "labels", {}).get("districts", "")
            context["directory_only"] = label.endswith("-districts-only")
            context["education_links"] = education_collection_urls(
                manager, frozenset(g.available), g.grants[section][1])
        if report_pilot and section == "osint" and section in g.available:
            # No history is read on page load and no collection can be dispatched here.
            # Only a reviewed method can suggest a blank collection form.
            from .module_osint import _DETAIL_HEADERS, _METHODS
            grants = frozenset(g.available)
            batch = context.get("batch")
            if batch and any(row[1] == "Web archive" for row in batch.rows):
                context["archive_history_url"] = osint_review_url("jobs", manager, grants)
            if "module" in context:
                context["collection_methods"] = tuple(
                    (osint_review_url(key, manager, grants), name) for key, name in _METHODS.items())
            elif (batch and context["spec"].key == "capture_detail"
                  and batch.columns == _DETAIL_HEADERS and len(batch.rows) == 1):
                record = dict(zip(batch.columns, batch.rows[0], strict=True))
                for key, name in _METHODS.items():
                    if record["Capture method"] == name:
                        context["method_link"] = osint_review_url(key, manager, grants), name
                        context["recorded_hash"] = record["Recorded SHA-256"]
                        break
            if "module" in context or "method_link" in context:
                context["collection_links"] = {key: osint_review_url(key, manager, grants)
                                               for key in ("jobs", "resources", "social_media_archive")}
        if (report_pilot and section == "cfor" and section in g.available
                and g.available[section].module == CFOR_REPORTS and g.scopes[section][0] != "public"):
            spec = context.get("spec")
            if spec is None or spec.key in REVIEW_TOOLS:
                keys = ("investigations", "saved_findings") + ((spec.key,) if spec else ())
                context["review_links"] = {key: campaign_review_url(key, manager, frozenset(g.available))
                                           for key in keys}
                if campaign_desk is True:
                    context["desk_url"] = context["review_links"]["investigations"].rsplit("/", 1)[0] + "/console-review"
                batch = context.get("batch")
                if spec and batch:
                    deadline = monotonic() + 300
                    context["lead_tickets"] = tuple(
                        forms.issue("inspect_lead", _Lead(i, batch.columns, row, deadline))
                        for i, row in enumerate(batch.rows, 1))
        return render_template("modules/host.html", ui=g.ui, section=section, title=title,
                               ticket=context.pop("ticket", forms.issue), **context)

    @app.get("/")
    def home():
        return page("dashboard", "Dashboard")

    @app.get("/tools")
    def tools():
        return page("tools", "All tools")

    @app.get("/guide")
    def guide():
        return page("guide", "Research guide")

    @app.get("/account")
    def account():
        if g.profile is None:
            raise LookupError()
        roles = {key: g.grants[a.module.grant][1] for key, a in g.available.items()}
        return page("account", "My account", console_role=g.grants[APP_ID][1], source_roles=roles)

    @app.get("/administration")
    def administration():
        if g.profile is None:
            raise LookupError()
        require(g.profile.manager)
        g.inventory = registry.status()
        inventory = []
        for status in g.inventory:
            adapter = catalog.get(status.module.module_id)
            count = len(_card(adapter).tools) if adapter and adapter.module == status.module else 0
            inventory.append((status, count))
        return page("admin", "Administration", inventory=inventory)

    @app.get("/static/<asset>")
    def asset(asset):
        if asset not in {"workspace.css", "workspace.js", "modules.css"}:
            raise LookupError()
        with app.open_resource("static/" + asset) as handle:
            return Response(handle.read(), mimetype="text/css" if asset.endswith(".css") else "text/javascript")

    @app.get("/static/osint-review.js")
    @app.get("/static/edscanner-review.js")
    @app.get("/static/legiview-review.js")
    @app.get("/static/cfor-review.js")
    @app.get("/static/irs-review.js")
    def irs_review():
        # The case page permits same-origin scripts and forms only. No search,
        # case data or destination is supplied in this request. As with the
        # blank report forms, the receipts confer no access to the source.
        require(report_pilot and report_keys and g.ui.can_search and request.method == "GET")
        source, module, tools = "irs990", IRS_REPORTS, SPECIALISTS["irs990"]
        if request.path == "/static/cfor-review.js":
            from .module_cfor import REVIEW_FIELDS
            source, module, tools = "cfor", CFOR_REPORTS, REVIEW_FIELDS
        elif request.path == "/static/legiview-review.js":
            from .module_legiview import REVIEW_FIELDS
            source, module, tools = "legiview", LEGIVIEW, REVIEW_FIELDS
        elif request.path == "/static/edscanner-review.js":
            from .education_review import REVIEW_FIELDS
            source, module, tools = "edscanner", EDSCANNER, REVIEW_FIELDS
        elif request.path == "/static/osint-review.js":
            from .capture_review import REVIEW_FIELDS
            source, module, tools = "osint", OSINT, REVIEW_FIELDS
        require(source in g.available and g.available[source].module == module)
        tickets = {}
        for tool in tools:
            pin(source, tool)
            binding = _stamp((g.access, g.pins[source, tool][1]))
            tickets[tool] = forms.issue("revisit_filters", _Revisit("", b"", monotonic() + 300),
                                        path="/module/" + source + "/" + tool, binding=binding)
        return Response("document.currentScript.dataset.forms='" + json.dumps(tickets) + "';",
                        mimetype="text/javascript", headers={"Cross-Origin-Resource-Policy": "same-origin"})

    def case_page(case_id):
        case = g.vault.get(case_id)
        version = case_id, _stamp(case)
        explorer = Explorer(case) if case.get("references") else None
        clues = [(explorer.items[a], explorer.items[b], edge)
                 for (a, b), edges in explorer.edges.items() for edge in edges
                 if edge.basis in ("locator", "digest")] if explorer else []
        return page("module_cases", "Private case", case=case, explorer=explorer,
                    clues=clues,
                    kinds=KINDS, decisions=DECISIONS, compare=forms.issue("compare", version),
                    printable=forms.issue("print", version))

    @app.route("/cases", methods=("GET", "POST"))
    def cases():
        if request.method == "POST":
            action, value = forms.consume()
            if action == "create":
                return case_page(g.vault.create(_fields("title")["title"]))
            if action == "open":
                _fields()
                return case_page(value)
            require(action in ("print", "compare", "assess"))
            case = g.vault.get(value[0])
            require(_stamp(case) == value[1])
            if action == "compare":
                pair = _fields("first", "second")
                first, second, previous = Explorer(case).pair(pair["first"], pair["second"])
                review = (*value, first.ref, second.ref, previous["version"] if previous else 0)
                return page("module_cases", "Compare evidence", case=case, previous=previous,
                            pair=(first, second), kinds=KINDS, decisions=DECISIONS,
                            assessment=forms.issue("assess", review))
            if action == "assess":
                values = _fields("kind", "decision", "note")
                g.vault.relate(case["id"], value[2], value[3], version=value[4],
                               expected_case=case, **values)
                return case_page(case["id"])
            _fields()
            return Response(render_report(case, include_notes=False), mimetype="text/html",
                            headers={"Content-Disposition": 'attachment; filename="private-case.html"'})
        return page("module_cases", "My cases", cases=g.vault.list_cases(include_activity=True))

    def operation(module_id):
        """One read-only check per overview. The same gate controls the report POST."""
        if not report_pilot:
            return None
        # Admission already verified this owner's nonpublic workspace. Do not
        # bind the reader or call jobs() just to show the shortcut.
        if module_id == "osint" and owner_jobs:
            return "captures", "owner_jobs", "My archive history"
        if g.grants[module_id][1] != "Admin":
            return None
        module = g.available[module_id].module
        if module == LEGIVIEW and legislative_status is not None:
            return "sessions", "legislative_status", "Collection status"
        if module == EDSCANNER and education_status is not None:
            return "districts", "education_status", "Publication status"
        if module == IRS_REPORTS and filing_status is not None and all(
                key in getattr(g.available[module_id], "configured", ())
                for key in ("filings_by_eins", "olms_import_audit")):
            return "filings_by_eins", "filing_status", "Filing data status"
        if module == CFOR_REPORTS and campaign_status is not None:
            return "transactions_search", "campaign_status", "Campaign data status"
        return None

    status_readers = {"irs990": filing_status, "cfor": campaign_status,
                      "legiview": legislative_status, "edscanner": education_status}

    def publication_choices():
        """Use the same per-module checks as the single-source buttons, never personal activity."""
        choices = []
        for source in status_readers:
            if source not in g.available or not (check := operation(source)):
                continue
            key, _, _ = check
            adapter = g.available[source]
            tools = (key, "olms_import_audit") if source == "irs990" else (key,)
            if not all(t in getattr(adapter, "configured", ()) for t in tools):
                continue
            # Describe the publications without opening another reader on the originating GET.
            labels = tuple(getattr(adapter, "labels", {}).get(t) for t in tools)
            if all(type(label) is str and 0 < len(label) <= 256 for label in labels):
                choices.append((source, tools, labels))
        return tuple(choices)

    def check_publications(module_id, data):
        _fields()
        choices = publication_choices()
        require(isinstance(data, _Specialist) and data.deadline > monotonic()
                and len(choices) >= 2 and data.value == choices
                and any(source == module_id for source, _, _ in choices))
        verify()
        for source, keys, _ in choices:
            if source != module_id and hasattr(g.available[source], "admit"):
                require(g.available[source].admit(g.grants[source], False))
            for key in keys:
                pin(source, key)
        verify()
        cards = {}
        for source, _, _ in choices:
            require(monotonic() < data.deadline)
            try:
                cards[source] = status_readers[source]()
            except RuntimeError:
                cards[source] = None  # Unavailable is independent of an empty source.
            verify()
        require(monotonic() < data.deadline and choices == publication_choices())
        return cards

    @app.get("/module/<module_id>")
    def overview(module_id):
        module = next((m for m in g.ui.modules if m.app_id == module_id), None)
        if not module:
            raise LookupError()
        check = operation(module_id)
        link = None
        if check:
            key, _, label = check
            link = next(((g.ui.tool(module, t) + "#data-check", label)
                         for t in module.tools if t.key == key), None)
        return page(module_id, module.title, module=module, operation_link=link,
                    irs_help=module_id == "irs990" and g.available[module_id].module == IRS_REPORTS
                    and "ask_database" in getattr(g.available[module_id], "configured", ()),
                    irs_connected=irs_services is not None)

    def pin(module_id, tool):
        adapter = g.available[module_id]
        spec = next((t for t in adapter.reports if t.key == tool), None)
        if spec is None or tool not in getattr(adapter, "configured", adapter.module.tools):
            raise LookupError()
        if hasattr(adapter, "bind"):
            bound = adapter.bind(g.grants[module_id], g.scopes[module_id])
            validate(bound)
            require(bound.module == adapter.module and bound.reports == adapter.reports
                    and not hasattr(bound, "bind"))
            g.available[module_id] = adapter = bound
        if (module_id, tool) not in g.pins:
            release = (lambda: adapter.release_for(tool)) if hasattr(adapter, "release_for") else adapter.release
            marker = release()
            require(type(marker) is str and 0 < len(marker) <= 256)
            g.pins[module_id, tool] = release, marker
        return spec

    def query(module_id, tool, values):
        verify()
        adapter = g.available[module_id]
        if tool == "ask_database":
            require(adapter.module in (IRS_REPORTS, CFOR_REPORTS))
            if not sql_slot.acquire(blocking=False):
                raise TooManyRequests()
            try:
                batch = checked_batch(adapter.ask(values, verify), adapter.module, tool)
                require(not batch.partial and not any(batch.evidence) and len(batch.rows) <= 25)
                verify()
                return batch
            finally:
                sql_slot.release()
        batch = checked_batch(adapter.run(tool, values), adapter.module, tool)
        scope = g.scopes[module_id][0]
        if module_id == "osint":
            require(scope != "public" and all(i is None or i.scope == scope for i in batch.evidence))
        elif scope != "public":
            batch = replace(batch, evidence=tuple(replace(i, scope=scope) if i else None
                                                   for i in batch.evidence))
        return batch

    def testimony_publications():
        # An independent legislative grant still opens the testimony report.
        # A pivot to either financial report also needs both financial grants
        # and the original campaign reader's current actor binding and epoch.
        if (not all(m.module_id in g.available and g.available[m.module_id].module == m
                    for m in (LEGIVIEW, IRS_REPORTS, CFOR_REPORTS))
                or g.scopes["cfor"][0] == "public"):
            return None
        markers = []
        for pair in (_TESTIMONY, *_DESTINATIONS):
            pin(*pair)
            markers.append(g.pins[pair][1])
        return tuple(markers)

    def combined_page(name=None, lead=None):
        if not g.ui.combined:
            raise LookupError()
        specs = [pin(*pair) for pair in _NAMES]
        g.binding = _stamp((g.access, tuple(g.pins[pair][1] for pair in _NAMES)))
        path = "/combined"
        if request.method == "POST" and lead is None:
            require(forms.consume() == ("search", None))
            name = _fields("name")["name"].strip()
        search = forms.issue("search", path=path)

        def show(**context):
            return page("combined", "Search across sources", name=name or "", lead=lead, search=search, **context)

        if name is None:
            return show()
        if not 2 <= len(name) <= 120 or not name.isprintable() or name.replace("-", "").isdigit():
            return show(invalid=True)
        groups = []
        for (source, key), spec in zip(_NAMES, specs):
            values = {f.name: name if f.name == "name" else "" for f in spec.fields}
            try:
                batch = query(source, key, values)
            except ValueError:
                return show(invalid=True)
            # Each selection is a single-source observation. Use the same review
            # and CSV routes as a direct report, bound to its exact snapshot.
            target = "/module/" + source + "/" + key
            binding = _stamp((g.access, g.pins[source, key][1]))
            def issue(action, data, path=target, stamp=binding):
                return forms.issue(action, data, path=path, binding=stamp)
            label = getattr(g.available[source], "labels", {}).get(key)
            groups.append((source, spec, label, batch, issue, MOUNT + target))
        return show(groups=groups)

    @app.route("/combined", methods=("GET", "POST"))
    def combined():
        return combined_page()

    @app.route("/module/<module_id>/<tool>", methods=("GET", "POST"))
    def report(module_id, tool):
        adapter = g.available[module_id]
        exporting = request.method == "POST" and request.form.get("action") in (
            "download", "complete", "legacy_csv", "vendor_csv", "filing_zip", "lda_csv", "education_file", "pac_csv")
        if hasattr(adapter, "admit") and not adapter.admit(g.grants[module_id], exporting):
            return Response("Report limit reached. Wait a minute, then reopen the report.",
                            429, headers={"Retry-After": "60"})
        spec = pin(module_id, tool)
        compatible = (adapter.module == IRS_REPORTS and tool in (
                      "filings_by_eins", "ngo_related_orgs_sched_r", "ngo_contractors_out", "olms_vendors_paid")
                      and hasattr(adapter, "complete") and hasattr(adapter, "_reader"))
        if compatible:
            from .module_irs_compat import legacy_export, parse_bookmark, supported
        manual = tool == "ask_database"
        assisted = manual and adapter.module == IRS_REPORTS
        discovery_rules = ()
        if adapter.module == IRS_REPORTS and tool == "investigative_discovery":
            from .query_screening import discovery_choices, discovery_defaults
            discovery_rules = discovery_choices()
        schema = None
        if manual:
            from .advanced_query import guide
            schema = guide(module_id)
        personal = report_pilot and module_id == "osint"
        law_admin = (report_pilot and adapter.module == LEGIVIEW and module_id == "legiview"
                     and g.grants[module_id][1] == "Admin")
        check = operation(module_id)
        check_action = check[1] if check and check[0] == tool else None
        school_admin = (report_pilot and adapter.module == EDSCANNER and module_id == "edscanner"
                        and g.grants[module_id][1] == "Admin")
        if personal:
            adapter = g.available[module_id]
        g.binding = _stamp((g.access, g.pins[module_id, tool][1]))
        follow = g.ui.combined and (module_id, tool) in _FOLLOW
        returnable = g.ui.module_cases and (module_id, tool) in _RETURNABLE
        history = (module_id, tool) == ("cfor", "amended_transaction_chains")
        back_search = resumed = None

        def issue_report(action, payload=None):
            # Share one opaque return ticket per result page. The criteria live
            # only in its expiring record, never in the review or saved case.
            if back_search and (action in ("review", "save") or (history and action == "run" and payload is None)):
                payload = _WithReturn(payload, back_search)
            return forms.issue(action, payload)

        directory_field = None
        if (adapter.module == CFOR_REPORTS and callable(getattr(adapter, "outside_snapshot", None))
                and "outside_money" in adapter.configured):
            directory_field = next((f.name for f in spec.fields if f.name in
                                    ("committee_id", "filer_id", "filer_ids")), None)

        def finder_ticket(action, arg=None):
            return forms.issue(action, _Specialist((directory_field, arg), monotonic() + 300))

        def new_ranking(action, arg=None):
            require(action == "pac_run" and arg is None)
            return forms.issue(action, _Specialist((), monotonic() + 300))

        unavailable = set()
        deadline = None

        def testimony_shortcuts(columns, row):
            nonlocal deadline
            if _TESTIMONY in unavailable:
                return
            choices = tuple(testimony_names(columns, row))
            if not choices:
                return
            try:
                publications = testimony_publications()
            except (LookupError, RuntimeError):
                publications = None
            if not publications:
                unavailable.add(_TESTIMONY)
                return
            if deadline is None:
                deadline = monotonic() + 60
            from .finance_irs import valid_filed_name
            for field, name, source in choices:
                payload = _Testimony(field, name, source, publications, deadline)
                for destination, key in _DESTINATIONS:
                    if destination == "irs990" and not valid_filed_name(name):
                        continue
                    path = "/module/" + destination + "/" + key
                    binding = _stamp((g.access, g.pins[destination, key][1]))
                    label = field + (" · Form 990" if destination == "irs990" else " · Oregon")
                    yield g.ui.mount + path, label, forms.issue("prepare", payload, path=path, binding=binding)

        def financial_shortcuts(names):
            nonlocal deadline
            if _TESTIMONY in unavailable or "legiview" not in g.available:
                return
            choices = tuple(names)
            if not choices:
                return
            try:
                publications = testimony_publications()
            except (LookupError, RuntimeError):
                publications = None
            if not publications:
                unavailable.add(_TESTIMONY)
                return
            if deadline is None:
                deadline = monotonic() + 60
            path = "/module/legiview/documents"
            binding = _stamp((g.access, g.pins[_TESTIMONY][1]))
            start = (module_id, tool, g.pins[module_id, tool][1])
            for field, name in choices:
                receipt = _Testimony(field, name, spec.title, publications, deadline, start)
                yield g.ui.mount + path, field + " · Testimony", forms.issue(
                    "prepare", receipt, path=path, binding=binding)

        def financial_target(source, key):
            # No destination search. Check the grant, workspace, installed
            # report and snapshot first. An offline reader offers no link.
            other = g.available.get(source)
            if (not other or other.module not in (IRS_REPORTS, CFOR_REPORTS)
                    or (source, key) in unavailable):
                return None
            try:
                return pin(source, key)
            except (LookupError, RuntimeError):
                unavailable.add((source, key))
                return None

        def filing_shortcuts(tx, until):
            nonlocal deadline
            deadline = min(until, monotonic() + 60)
            for source, key, label, values in outside_links(tx):
                if (source, key) == _TESTIMONY:
                    yield from financial_shortcuts(((label, values["name"]),))
                    continue
                if not financial_target(source, key):
                    continue
                path = "/module/" + source + "/" + key
                binding = _stamp((g.access, g.pins[source, key][1]))
                payload = _Specialist((module_id, tool, g.pins[module_id, tool][1], values), deadline)
                yield g.ui.mount + path, label, forms.issue("prepare", payload, path=path, binding=binding)

        def shortcuts(columns, row):
            if manual:
                return
            # Original shortcuts remain within one module and snapshot.
            for key, values in related(module_id, tool, columns, row):
                target = next((t for t in adapter.reports if t.key == key), None)
                if target is None or key not in getattr(adapter, "configured", adapter.module.tools):
                    continue
                path = "/module/" + module_id + "/" + key
                payload = _CaptureLink(adapter.version, values["item_id"], monotonic() + 60) if personal else values
                if back_search and key == "amended_transaction_chains":
                    payload = _WithReturn(payload, back_search)
                yield g.ui.mount + path, target.title, forms.issue("prepare", payload, path=path)
            if (module_id, tool) == _TESTIMONY:
                yield from testimony_shortcuts(columns, row)
            if adapter.module not in (IRS_REPORTS, CFOR_REPORTS):
                return
            yield from financial_shortcuts(financial_names(module_id, tool, columns, row))
            for source, key, values in leads(module_id, tool, columns, row):
                target = financial_target(source, key)
                if not target:
                    continue
                path = "/module/" + source + "/" + key
                binding = _stamp((g.access, g.pins[source, key][1]))
                payload = (module_id, tool, g.pins[module_id, tool][1], values)
                label = target.title
                if source != module_id:
                    label = ("Form 990 · " if source == "irs990" else "Oregon · ") + label
                yield g.ui.mount + path, label, forms.issue("prepare", payload, path=path, binding=binding)

        def show(**context):
            if (returnable or history) and "batch" in context:
                # On narrow displays, identify the record beside the actions
                # using the same visible columns even when saving is unavailable.
                batch = context["batch"]
                context["action_rows"] = [dict(zip(batch.columns, row, strict=True)) for row in batch.rows]
            if directory_field and "values" in context:
                if "finder" not in context:
                    context["finder"] = outside_host.lookup(None, finder_ticket)
                if tool == "outside_money" and "outside" not in context:
                    context["outside"] = outside_host.defaults(
                        adapter.outside_snapshot(), adapter.labels[tool], new_ranking, request.method == "POST")
            if "values" in context and "batch" not in context:
                directory = getattr(adapter, "labels", {}).get("districts", "")
                if adapter.module != EDSCANNER or not directory.endswith("-districts-only"):
                    context["prerequisites"] = prerequisites(
                        g.ui, module_id, spec, context["values"], context.get("invalid_fields", ()))
            if compatible:
                context["filter_controls"] = forms.filter_controls(context["values"] if context.get("legacy") else None)
            context["check_action"] = check_action
            if context.get("batch") and not context["batch"].rows and not manual and module_id != "osint":
                directory = getattr(adapter, "labels", {}).get("districts", "")
                context["empty_result"] = empty_result(
                    g.ui, module_id, spec, context["values"], directory_only=directory.endswith("-districts-only"),
                    coverage=report_pilot and callable(getattr(adapter, "coverage", None)))
            if check_action == "filing_status":
                # A separate marker keeps the ordinary nonprofit form independent
                # of the union reader. Only the combined check needs both releases.
                try:
                    marker = adapter.release_for("olms_import_audit")
                    if type(marker) is not str or not 0 < len(marker) <= 256:
                        raise ValueError("Missing union marker")
                except (LookupError, OSError, RuntimeError, ValueError):
                    context["check_action"] = None
                else:
                    context["filing_ticket"] = forms.issue(check_action, marker)
            if context["check_action"] and module_id in status_readers and not context.get("batch"):
                choices = publication_choices()
                if len(choices) >= 2 and any(source == module_id for source, _, _ in choices):
                    context["publication_choices"] = tuple(source for source, _, _ in choices)
                    context["publication_ticket"] = forms.issue(
                        "check_publications", _Specialist(choices, monotonic() + 120))
            if adapter.module == LEGIVIEW and tool in ("sessions", "bills") and context.get("batch"):
                batch = context["batch"]
                if (tool == "sessions" and len(batch.rows) == 1 and context["values"].get("session")
                        and callable(getattr(adapter, "coverage", None))):
                    verify()
                    try:
                        context["legislative_coverage"] = adapter.coverage(batch.rows[0][0])
                    except (ValueError, RuntimeError):
                        context["legislative_coverage"] = None
                    verify()
                # A one-row listing is not an exact measure request. Never fan
                # out to document queries for the rows in a session listing.
                if (tool == "bills" and len(batch.rows) == 1 and context["values"].get("measure", "").strip()
                        and callable(getattr(adapter, "measure_coverage", None))):
                    verify()
                    try:
                        context["legislative_measure_coverage"] = adapter.measure_coverage(*batch.rows[0][:2])
                    except (ValueError, RuntimeError):
                        context["legislative_measure_coverage"] = None
                    verify()
            if context.get("batch") and ((law_admin and tool in ("sessions", "bills"))
                                         or (school_admin and tool in ("districts", "board_sources"))):
                batch = context["batch"]
                if school_admin:
                    from .education_collection import prepare
                else:
                    from .legislative_collection import prepare
                action = "education_collection" if school_admin else "legislative_collection"
                receipts = {}
                deadline = monotonic() + 120
                for i, row in enumerate(batch.rows):
                    item = prepare(tool, batch.columns, row)
                    if item is not None:
                        receipts[i] = forms.issue(action, _Specialist((item,), deadline))
                context["collection_tickets"] = receipts
            if (report_pilot and legislative_files is not None and adapter.module == LEGIVIEW
                    and tool == "document_versions" and context.get("batch")):
                batch = context["batch"]
                downloads = {}
                for i, row in enumerate(batch.rows):
                    item = _legislative_request(batch.columns, row)
                    if item:
                        receipt = _Specialist(tuple(item.items()), monotonic() + 120)
                        downloads[i] = forms.issue("legislative_file", receipt), bool(item["digest"])
                context["legislative_downloads"] = downloads
            if (adapter.module == EDSCANNER and tool in ("meeting_versions", "document_versions")
                    and context.get("batch")):
                batch = context["batch"]
                context["education_versions"] = tuple(dict(zip(batch.columns, row, strict=True))
                                                      for row in batch.rows)
            if report_pilot and adapter.module == EDSCANNER and context.get("batch"):
                batch = context["batch"]
                if tool == "districts" and batch.rows:
                    try:
                        context["education_coverage"] = adapter.coverage(batch)
                    except RuntimeError:
                        verify()
                        context["education_coverage"] = ()
                if tool == "document_versions" and education_files is not None:
                    from .education_files import version_request
                    agenda = context.get("agenda")
                    match = agenda.locate(context["education_versions"]) if agenda else None
                    catalog = hasattr(education_files, "supports")
                    downloads = {}
                    for i, row in enumerate(batch.rows):
                        item = version_request(batch.columns, row)
                        approved = item and catalog and education_files.supports(item)
                        if item and (not catalog or approved):
                            receipt = _Specialist(tuple(item.items()), monotonic() + 120)
                            downloads[i] = forms.issue("education_file", receipt)
                            # Only the reviewed PDF catalog also pins size and digest.
                            if approved is True and match == i + 1:
                                context["agenda_row"] = match
                    context["education_downloads"] = downloads
            if irs_services is not None and module_id == "irs990" and tool == "nonprofit_deep_dive":
                context["original_profile"] = tool_url("irs990", tool, manager)
            if discovery_rules:
                context["values"] = discovery_defaults(context["values"])
                context["discovery_rules"] = discovery_rules
            return page(module_id, spec.title, spec=spec, follow=follow, shortcuts=shortcuts, personal=personal,
                        ticket=issue_report, focus_results=returnable or (history and g.ui.module_cases),
                        back_search=back_search if history or "reference" in context else None,
                        manual=manual, schema=schema, compatible=compatible, assisted=assisted,
                        irs_connected=irs_services is not None,
                        release=getattr(g.available[module_id], "labels", {}).get(tool), **context)

        if request.method != "POST":
            return show(values={})
        action, data = forms.consume()
        if isinstance(data, _WithReturn):
            if monotonic() < data.origin.deadline:
                back_search = data.origin
            data = data.payload
        if action == "return_results":
            _fields()
            require(returnable and isinstance(data, _Search))
            resumed = dict(data.pairs)
            action, data = "run", None
        if action in outside_host.ACTIONS:
            require(directory_field and isinstance(data, _Specialist) and monotonic() < data.deadline)
            verify()
            snapshot = adapter.outside_snapshot()
            if action in ("committee_lookup", "committee_select"):
                field, selected = data.value
                require(field == directory_field)
                if action == "committee_lookup":
                    term = _fields("term")["term"].strip()
                    if not 1 <= len(term) <= 80 or not term.isprintable():
                        raise ValueError("Check committee name")
                    finder = outside_host.lookup(snapshot, finder_ticket, term=term)
                    values = {}
                else:
                    _fields()
                    require(re.fullmatch(r"[0-9]{1,32}", selected))
                    finder = outside_host.lookup(None, finder_ticket, selected=selected)
                    values = {field: selected}
                verify()
                return show(values=values, finder=finder)
            require(tool == "outside_money")
            choices = ()
            if action == "pac_run":
                require(data.value == ())
                values = _fields(*outside_host.DEFAULTS)
                state = outside_host.Page(tuple(values.items()))
                arg, until = None, monotonic() + 300
            else:
                if action == "trail_choose":
                    choices = outside_trail.choice_fields(request.form)
                else:
                    _fields()
                state, arg = data.value
                require(type(state) is outside_host.Page)
                until = data.deadline

            def issue(name, payload=None):
                if name == "pac_run":
                    return new_ranking(name)
                require(name in outside_host.ACTIONS and name.startswith(("pac_", "trail_")))
                return forms.issue(name, _Specialist((outside["state"], payload), until))

            outside = outside_host.defaults(snapshot, adapter.labels[tool], issue)

            def tickets(tx, label, record, number):
                controls = {}
                if action == "pac_filing" and record:
                    # Only the explicitly opened filing may prepare searches.
                    controls["paths"] = tuple(filing_shortcuts(tx, until))
                if (record and report_pilot and g.scopes[module_id][0] != "public"
                        and all(len(v) <= 4096 and "\0" not in v for v in record)):
                    controls["review_ticket"] = forms.issue(
                        "inspect_lead", _Lead(number, outside_review.FILING, record, until))
                controls.update(authorize(outside_review.citation(tx, label, outside["release"], outside["values"])))
                return controls

            def authorize(entry):
                controls = {}
                if entry and g.ui.module_cases and g.scopes[module_id][0] == "public":
                    controls["save_ticket"] = forms.issue("review", entry)
                elif entry and report_pilot and report_keys and g.ui.can_search and g.scopes[module_id][0] != "public":
                    fields = {k: getattr(entry, k) for k in ("title", "locator", "version", "detail")}
                    controls["signed"] = issue_result(module_id, fields, g.grants[module_id], report_keys[module_id])
                return controls

            try:
                if action in outside_trail.ACTIONS:
                    require((g.ui.module_cases and g.scopes[module_id][0] == "public")
                            or (report_pilot and report_keys and g.ui.can_search and g.scopes[module_id][0] != "public"))
                state, export = outside_host.navigate(
                    pac_index, snapshot, g.binding, outside, state, action, arg, tickets,
                    choices=choices, authorize=authorize)
            except (ValueError, RuntimeError) as exc:
                verify()
                message = "No complete ranking available. Check release coverage or narrow the dates."
                if isinstance(exc, outside_host.Unavailable):
                    message = str(exc)
                elif isinstance(exc, ValueError) and outside["last"]:
                    try:
                        outside_host.Criteria.parse(outside["values"], outside["first"], outside["last"])
                    except ValueError as problem:
                        message = str(problem)
                if action == "pac_csv":
                    return Response(message, 422, mimetype="text/plain")
                outside.update(error=message, results=None, trail=None, manual=False)
                return show(values={}, outside=outside)
            verify()
            require(monotonic() < until)
            if export is not None:
                return _csv(export, "outside_money", entire=True)
            if "trail_review" in outside:
                return show(trail_review=outside["trail_review"])
            return show(values={}, outside=outside)
        if action == "check_publications":
            require(check_action and module_id in status_readers)
            return show(values={}, publication_cards=check_publications(module_id, data))
        if action == "owner_jobs":
            require(check_action == action and data is None)
            _fields()
            verify()
            history = adapter.jobs()
            verify()
            return show(values={}, archive_jobs=history)
        if action == "filing_status":
            require(check_action == action and type(data) is str)
            _fields()
            pin(module_id, "olms_import_audit")
            require(data == g.pins[module_id, "olms_import_audit"][1])
            verify()
            try:
                coverage = filing_status()
            except RuntimeError:
                coverage = None
            verify()
            return show(values={}, filing_health=coverage)
        if action == "campaign_status":
            require(check_action == action and data is None)
            _fields()
            verify()
            try:
                coverage = campaign_status()
            except RuntimeError:
                coverage = None
            verify()
            return show(values={}, campaign_health=coverage)
        if action == "education_status":
            require(check_action == action and data is None)
            _fields()
            verify()
            try:
                status = education_status()
            except RuntimeError:
                status = None
            verify()
            return show(values={}, publication_status=status)
        if action == "legislative_status":
            require(check_action == action and data is None)
            _fields()
            verify()
            try:
                status = legislative_status()
            except RuntimeError:
                status = None
            verify()
            return show(values={}, collection_status=status)
        if action in ("legislative_collection", "education_collection"):
            require(isinstance(data, _Specialist) and monotonic() < data.deadline)
            _fields()
            if action == "education_collection":
                require(school_admin and tool in ("districts", "board_sources"))
                from .education_collection import links
                heading = "Review board source" if tool == "districts" else "Review schedule"
            else:
                require(law_admin and tool in ("sessions", "bills"))
                from .legislative_collection import links
                heading = "Review collection"
            verify()
            item, = data.value
            require(item.tool == tool)
            destinations = links(item, manager, frozenset(g.available), g.grants[module_id][1])
            verify()
            return page(module_id, heading, spec=spec,
                        release=getattr(adapter, "labels", {}).get(tool),
                        collection_selection=item, collection_links=destinations)
        if action == "board_search":
            from .education_files import _IDS
            require(report_pilot and board_text is not None and adapter.module == EDSCANNER
                    and tool == "board_documents" and data is None
                    and not adapter.labels.get("districts", "").endswith("-districts-only"))
            term = _fields("query")["query"]
            pin(module_id, "document_versions")
            verify()
            try:
                hits = board_text.search(adapter, term)
            except ValueError:
                verify()
                return show(values={}, board_text_invalid=True)
            except RuntimeError:
                verify()
                return show(values={}, board_text_error=True)
            verify()
            path = "/module/edscanner/document_versions"
            binding = _stamp((g.access, g.pins[module_id, "document_versions"][1]))
            rows = []
            for hit in hits:
                agenda = _Agenda(**{k: hit[k] for k in _IDS}, deadline=monotonic() + 300)
                code = forms.issue("prepare", agenda, path=path, binding=binding)
                rows.append((hit, g.ui.mount + path, code))
            return show(values={}, board_hits=rows)
        if action == "revisit_filters":
            require(report_pilot and report_keys and g.ui.can_search and isinstance(data, _Revisit)
                    and not data.record and adapter.module in (IRS_REPORTS, CFOR_REPORTS, LEGIVIEW, EDSCANNER, OSINT))
            if adapter.module == OSINT:
                from .capture_review import REVIEW_FIELDS, prepare
                require(personal and tool == "captures")
                target = _fields(*REVIEW_FIELDS[tool])
                platform, keys = prepare(target)
                values = dict(platform=platform, account="")
                return show(values=values, capture_target=target,
                            revisit=_Revisit(platform, _stamp(sorted(values.items())), monotonic() + 60, keys))
            if adapter.module in (CFOR_REPORTS, LEGIVIEW, EDSCANNER):
                if adapter.module == EDSCANNER:
                    from .education_review import REVIEW_FIELDS, revisit
                elif adapter.module == LEGIVIEW:
                    from .module_legiview import REVIEW_FIELDS, revisit
                else:
                    from .module_cfor import REVIEW_FIELDS, revisit
                require(tool in REVIEW_FIELDS)
                proposed, record, keys = revisit(tool, _fields(*REVIEW_FIELDS[tool]))
                values = dict.fromkeys((f.name for f in spec.fields), "") | proposed
            else:
                from .module_irs_compat import revisit
                require(tool in SPECIALISTS["irs990"])
                fields = _fields("identifier", "year", "record", "category")
                values = revisit(tool, fields)
                record, keys = fields["record"], ()
            require(values.keys() == {f.name for f in spec.fields})
            return show(values=values, revisit=_Revisit(record, _stamp(sorted(values.items())),
                                                       monotonic() + 300, keys))
        if action == "question":
            require(assisted and data is None)
            from .irs_specialists import parse_question
            try:
                target, values = parse_question(_fields("question")["question"])
            except ValueError:
                return show(values={}, help_error="Use a supported report topic, an EIN and optional tax years.")
            destination = pin(module_id, target)
            require(target != tool and values.keys() == {f.name for f in destination.fields})
            path = "/module/irs990/" + target
            binding = _stamp((g.access, g.pins[module_id, target][1]))
            payload = (module_id, tool, g.pins[module_id, tool][1], values)
            receipt = forms.issue("prepare", payload, path=path, binding=binding)
            return show(values={}, suggestion=(g.ui.mount + path, destination.title, receipt))
        if action in ("legislative_file", "education_file"):
            school = action == "education_file"
            delivery = education_files if school else legislative_files
            require(report_pilot and delivery is not None and adapter.module == (EDSCANNER if school else LEGIVIEW)
                    and tool == "document_versions" and isinstance(data, _Specialist))
            _fields()
            if not specialist_slot.acquire(blocking=False):
                raise TooManyRequests()
            try:
                verify()
                item = dict(data.value)
                try:
                    blob = delivery(item.copy())
                except (OSError, RuntimeError, ValueError):
                    blob = None
                verify()
                require(monotonic() < data.deadline)
                if (type(blob) is not bytes or len(blob) != int(item["size"])
                        or school and (not item["digest"] or not blob.startswith(b"%PDF-"))
                        or item["digest"] and sha256(blob).hexdigest() != item["digest"]):
                    source = "EdScanner" if school else "LegiView"
                    return Response(f"That archive version is unavailable. Reopen the report or check {source}.", 422)
            finally:
                specialist_slot.release()
            name = module_id + "-{document_id}-v{version_number}-{version_id}".format(**item)
            name += ".pdf" if blob.startswith(b"%PDF-") else ".bin"

            @stream_with_context
            def document_bytes():
                for start in range(0, len(blob), 1024**2):
                    verify()
                    yield blob[start:start + 1024**2]
            return Response(document_bytes(), mimetype="application/octet-stream", headers={
                "Content-Disposition": 'attachment; filename="' + name + '"',
                "Content-Length": str(len(blob))})
        if action == "filing_zip":
            require(irs_services is not None and adapter.module == IRS_REPORTS
                    and tool == "nonprofit_deep_dive" and isinstance(data, _Specialist))
            _fields()
            if not specialist_slot.acquire(blocking=False):
                raise TooManyRequests()
            try:
                verify()
                try:
                    blob = irs_services.archive(*data.value)
                except (ValueError, RuntimeError):
                    return Response("Complete XML archive unavailable. Use the original annual profile.", 422)
                verify()
                require(monotonic() < data.deadline)
            finally:
                specialist_slot.release()

            @stream_with_context
            def chunks():
                for start in range(0, len(blob), 1024**2):
                    verify()
                    yield blob[start:start + 1024**2]
            return Response(chunks(), mimetype="application/zip", headers={
                "Content-Disposition": 'attachment; filename="public-filings.zip"',
                "Content-Length": str(len(blob))})
        if action in ("lda_prepare", "lda_lookup", "lda_select", "lda_csv"):
            require(assisted and irs_services is not None)
            from .irs_specialists import HEADERS, names as filed_names
            if action == "lda_prepare":
                value = _fields("organization")["organization"].strip()
                require(data is None and 2 <= len(value) <= 200 and value.isprintable())
                if re.fullmatch(r"[0-9-]+", value):
                    pin(module_id, "filings_by_eins")
                    verify()
                    try:
                        choices = filed_names(adapter, value)
                    except ValueError:
                        choices = ()
                else:
                    choices = (value,)
                if not choices:
                    return show(values={}, help_error="No filed name available. Check the EIN or enter a name.")
                return show(values={}, lda_names=choices, lda_ticket=forms.issue(
                    "lda_lookup", _Specialist(choices, monotonic() + 120)))
            require(isinstance(data, _Specialist))
            if action == "lda_csv":
                _fields()
                from .module_api import Batch
                return _csv(Batch(HEADERS, data.value, (None,) * len(data.value)), "lobbying")
            choice = _fields("choice")["choice"]
            require(re.fullmatch("[0-9]{1,3}", choice) and int(choice) < len(data.value))
            if not specialist_slot.acquire(blocking=False):
                raise TooManyRequests()
            try:
                verify()
                selected = data.value[int(choice)]
                try:
                    items = (irs_services.matches if action == "lda_lookup" else irs_services.filings)(selected)
                except (RuntimeError, ValueError, TypeError):
                    return show(values={}, help_error="LDA.gov lookup unavailable or too large. No partial results shown.")
                verify()
                require(monotonic() < data.deadline)
            finally:
                specialist_slot.release()
            if action == "lda_lookup":
                return show(values={}, lda_matches=items, lda_label=selected, lda_ticket=forms.issue(
                    "lda_select", _Specialist(items, monotonic() + 120)) if items else None)
            return show(values={}, lda_filings=items, lda_party=selected, lda_headers=HEADERS,
                        lda_ticket=forms.issue("lda_csv", _Specialist(items, monotonic() + 120)) if items else None)
        if action in ("keep_filters", "review_filters", "forget_filters"):
            require(compatible and isinstance(data, _Filters))
            _fields()
            if action == "keep_filters":
                require(supported(tool, dict(data.pairs)))
            verify()
            values = forms.filters(action, data)
            return show(values=values, filter_action=action)
        if action == "bookmark":
            require(compatible and data is None)
            target = _fields("bookmark")["bookmark"]
            if target.startswith(manager + ":8446/"):
                target = target[len(manager + ":8446"):]
            elif site_443() and target.startswith(manager + "/irs990/"):
                target = target[len(manager):]
            try:
                key, values = parse_bookmark(target)
                if key != tool or values.keys() != {f.name for f in spec.fields}:
                    raise ValueError()
            except ValueError:
                return Response("Unsupported bookmark. Reopen this report or use the original IRS page.", 400)
            # Prepare editable fields only. Running needs a fresh, independent receipt.
            return show(values=values, prepared=True, imported=True)
        if action in ("vendor_items", "vendor_csv"):
            require(compatible and tool == "olms_vendors_paid" and isinstance(data, _VendorRow)
                    and (data.detail is not None) == (action == "vendor_csv"))
            _fields()
            from . import vendor_items
            if not archive_export_slot.acquire(blocking=False):
                raise TooManyRequests()
            try:
                verify()
                filters = dict(data.filters)
                args = adapter, filters, data.parent, data.position
                try:
                    if action == "vendor_csv":
                        content = vendor_items.export(*args, data.detail)
                    else:
                        detail = checked_batch(vendor_items.preview(*args), adapter.module, tool)
                except ValueError:
                    verify()
                    return Response("Payments unavailable for this selection or export. Review the filing.", 400)
                except RuntimeError:
                    verify()
                    return Response("Could not verify a single payee and filing. Reopen the vendor report.", 409)
                verify()
                require(data.deadline > monotonic())
                if action == "vendor_csv":
                    return Response(content, mimetype="text/csv",
                                    headers={"Content-Disposition": 'attachment; filename="olms_vendor_payments.csv"'})
                ticket = None
                if detail.rows:
                    export = replace(data, detail=_stamp((detail.columns, detail.rows)), deadline=monotonic() + 120)
                    ticket = forms.issue("vendor_csv", export)
                return show(values=filters, vendor_detail=detail, vendor_export=ticket)
            finally:
                archive_export_slot.release()
        if action == "legacy_csv":
            require(compatible)
            _fields()
            values, prefix = data
            if not archive_export_slot.acquire(blocking=False):
                raise TooManyRequests()
            try:
                verify()
                try:
                    content = legacy_export(adapter, tool, values, prefix=prefix)
                except ValueError:
                    return Response("Original CSV unavailable. Narrow the filters or use the Console CSV.", 422)
                verify()
                return Response(content, mimetype="text/csv",
                                headers={"Content-Disposition": f'attachment; filename="{tool}-v1.csv"'})
            finally:
                archive_export_slot.release()
        if action in ("inspect_lead", "compare_ids"):
            # Only public report rows can issue these receipts. The native
            # selected workspace, edits and CSRF remain entirely with CFOR.
            require(report_pilot and adapter.module == CFOR_REPORTS and tool in REVIEW_TOOLS
                    and g.scopes[module_id][0] != "public" and isinstance(data, _Lead))
            verify()
            sheet = worksheet(tool, data.columns, data.row)
            kind, result = None, None
            if action == "compare_ids":
                fields = _fields("kind", "entered")
                kind = fields["kind"]
                try:
                    result = compare_ids(sheet, kind, fields["entered"])
                except ValueError:
                    return Response("Check the numeric IDs and reopen the result.", 400)
            else:
                _fields()
            require(monotonic() < data.deadline)
            return show(lead=sheet, number=data.number, lead_columns=data.columns, lead_row=data.row,
                        cells=tuple(zip(data.columns, data.row, strict=True)),
                        comparison=result, kind=kind, compare_ticket=forms.issue("compare_ids", data))
        capture = data if isinstance(data, _CaptureLink) else None
        if capture:
            require(personal and tool == "capture_detail" and action in ("prepare", "run"))
        agenda = data if isinstance(data, _Agenda) else None
        if agenda:
            require(report_pilot and board_text is not None and adapter.module == EDSCANNER
                    and tool == "document_versions" and action in ("prepare", "run"))
        linked = data if isinstance(data, _LinkedExport) else None
        if linked:
            require(action in ("download", "complete"))
            data = linked.payload
        handoff = linked.receipt if linked else data if isinstance(data, _Testimony) else None
        if handoff:
            require((linked or action in ("prepare", "run")) and testimony_publications() == handoff.publications)
            if handoff.origin:
                require((module_id, tool) == _TESTIMONY)
                source, key, marker = handoff.origin
                pin(source, key)
                require(g.pins[source, key][1] == marker)
            else:
                require((module_id, tool) in _DESTINATIONS)
            g.handoff_deadline = handoff.deadline
            verify()
        if irs_pilot or report_pilot:
            require(action in ("run", "prepare", "download", "complete"))
        archive_export = adapter.module == LEGIVIEW or (adapter.module == EDSCANNER and tool == "districts")
        can_export = (archive_export or module_id == "irs990" or adapter.module == CFOR_REPORTS and
                      (tool not in CFOR.tools or hasattr(adapter, "can_complete") and adapter.can_complete(tool)))
        can_export = can_export and not manual and hasattr(adapter, "complete")
        if manual:
            require(action in ("run", "download"))
        if action == "prepare":
            _fields()
            if capture:
                return show(values={"item_id": capture.item}, prepared=True, capture=capture)
            if agenda:
                return show(values={"document_id": agenda.document_id}, prepared=True, agenda=agenda)
            if handoff:
                if handoff.origin:
                    return show(values={"name": handoff.name}, handoff=handoff)
                return show(values={"name": handoff.name, "match": "exact"}, handoff=handoff)
            if isinstance(data, _Specialist):
                require(data.value[:2] == ("cfor", "outside_money"))
                g.handoff_deadline = data.deadline
                data = data.value
            if isinstance(data, tuple):
                source, key, marker, data = data
                pin(source, key)
                require(g.pins[source, key][1] == marker)
            require(data.keys() <= {f.name for f in spec.fields})
            return show(values=data, prepared=True)
        if action == "follow":
            _fields()
            require(follow)
            return combined_page(data.title, data)
        if action == "run":
            names = {f.name for f in spec.fields}
            if resumed is not None:
                require(resumed.keys() == names)
                values = resumed
            elif discovery_rules:
                if "criterion" in request.form:
                    # A prior single-choice form cannot mix in checkboxes.
                    values = discovery_defaults(_fields(*(names - {"rule_match"})))
                else:
                    chosen = [key for key, _ in discovery_rules if "rule_" + key in request.form]
                    values = _fields(*(names - {"criterion"}), *("rule_" + key for key in chosen))
                    require(all(values.pop("rule_" + key) == "1" for key in chosen))
                    values["criterion"] = ",".join(chosen)
            elif (module_id, tool) == _TESTIMONY and "name" not in request.form and not handoff:
                values = dict(_fields(*(names - {"name"})), name="")
            elif adapter.module == OSINT and tool == "captures" and "page" not in request.form:
                values = dict(_fields(*(names - {"page"})), page="")
            elif adapter.module == EDSCANNER and tool == "districts":
                optional = {"agency_id_nces", "agency_type", "website", "min_enrollment", "max_enrollment"}
                missing = (names & optional) - set(request.form)
                values = {**dict.fromkeys(missing, ""), **_fields(*(names - missing))}
            elif module_id == "irs990":
                # Accept bookmarked forms rendered before the added optional filters.
                missing = (names & _EXTRA_IRS_FIELDS) - set(request.form)
                values = {**dict.fromkeys(missing, ""), **_fields(*(names - missing))}
            elif adapter.module == CFOR_REPORTS and tool in CFOR.tools and can_export:
                missing = (names - {"name", "role", "title", "year", "match"}) - set(request.form)
                values = {**dict.fromkeys(missing, ""), **_fields(*(names - missing))}
            else:
                values = _fields(*names)
            if handoff:
                require(values["name"] == handoff.name)
                if handoff.origin:
                    require(not values["submitter"] and not values["organization"])
                else:
                    require(values["match"] == "exact")
            if manual:
                values = _statement(values)
            def rejected():
                problem = (), ""
                if adapter.module == LEGIVIEW and (module_id, tool) == _TESTIMONY:
                    from .module_legiview import testimony_problem
                    problem = testimony_problem(values)
                return show(values=values, invalid=True, handoff=handoff,
                            invalid_fields=problem[0], correction=problem[1])

            if any((f.required and not values[f.name].strip()) or len(values[f.name]) > f.maximum
                   or (f.choices and values[f.name] not in dict(f.choices))
                   or not (values[f.name].replace("\n", " ").replace("\t", " ")
                           if manual and f.name == "sql" else values[f.name]).isprintable() for f in spec.fields):
                return rejected()
            try:
                if adapter.module == OSINT and tool == "captures" and not values["page"]:
                    # Keep pre-pagination forms and personal preview receipts compatible.
                    del values["page"]
                if capture:
                    require(values == {"item_id": capture.item})
                    adapter.check(capture.version)
                batch = query(module_id, tool, values)
                if capture:
                    require(adapter.version == capture.version and monotonic() < capture.deadline)
                if agenda:
                    require(monotonic() < agenda.deadline)
            except ValueError:
                return rejected()
            if returnable and data is None and batch.rows:
                search = _Search(tuple(values.items()), monotonic() + 300)
                back_search = _Return(request.path, spec.title, forms.issue("return_results", search), search.deadline)
            complete = None
            if can_export and batch.partial:
                payload = (values, _stamp((batch.columns, batch.rows)))
                complete = forms.issue("complete", _LinkedExport(handoff, payload) if handoff else payload)
            # Only these closed projections are understood by the existing
            # case service. It authorizes each review and confirmation itself.
            selections = {}
            offers_reviews = g.ui.can_search and report_keys and tool in SPECIALISTS.get(module_id, ())
            if offers_reviews:
                for index, item in enumerate(batch.evidence[:12]):
                    if item is None:
                        continue
                    fields = {k: getattr(item, k) for k in ("title", "locator", "version", "detail")}
                    try:
                        selections[index] = issue_result(module_id, fields, g.grants[module_id],
                                                         report_keys[module_id])
                    except ValueError:
                        continue  # No partial or truncated evidence.
            receipt = None
            if manual and values["mode"] == "validate":
                return show(values=values, validated=True)
            if (personal or manual) and batch.rows:
                version = adapter.version if personal else g.pins[module_id, tool][1]
                receipt = _PreviewReceipt(version, _stamp(sorted(values.items())),
                                          _stamp((batch.columns, batch.rows, batch.partial)), monotonic() + 60)
            payments = {}
            if compatible and tool == "olms_vendors_paid" and batch.rows and not handoff:
                prefix = _stamp((batch.columns, batch.rows))
                filters = tuple(values.items())
                deadline = monotonic() + 120
                for index in range(len(batch.rows)):
                    row = _VendorRow(filters, prefix, index + 1, deadline)
                    payments[index] = forms.issue("vendor_items", row)
            legacy = None
            if compatible and batch.rows and not handoff and supported(tool, values):
                legacy = forms.issue("legacy_csv", (values, _stamp((batch.columns, batch.rows))))
            archive = None
            if (irs_services is not None and adapter.module == IRS_REPORTS and tool == "nonprofit_deep_dive"
                    and batch.rows and not batch.partial and not any(values[k] for k in ("min_year", "max_year", "view"))):
                ein = values["ein"].replace("-", "")
                ids = tuple(row[batch.columns.index("filing_id")] for row in batch.rows)
                if (all(row[batch.columns.index("ein")] == ein for row in batch.rows)
                        and all(re.fullmatch("[0-9]{18}_public", fid) for fid in ids)):
                    archive = forms.issue("filing_zip", _Specialist((ein, ids), monotonic() + 120))
            comparison = None
            capture_comparison = None
            if isinstance(data, _Revisit) and data.record:
                require(monotonic() < data.deadline)
                # The statement form requires the investigator to supply a name.
                checked = dict(values, name="") if tool == "committee_statement_history" else values
                if personal:
                    from .capture_review import compare
                    require(tool == "captures" and g.ui.can_search)
                    if data.criteria == _stamp(sorted(dict(values, account="").items())):
                        capture_comparison = compare(data.keys, batch)
                elif data.criteria == _stamp(sorted(checked.items())):
                    if data.keys:
                        if adapter.module == EDSCANNER:
                            from .education_review import review_rows
                        elif adapter.module == LEGIVIEW:
                            from .module_legiview import review_rows
                        else:
                            from .module_cfor import review_rows
                        comparison = (data.record, review_rows(data.keys, batch))
                    else:
                        from .module_irs_compat import parent_rows
                        comparison = (data.record, parent_rows(tool, data.record, batch))
            return show(values=values, batch=batch, complete=complete, selections=selections, legacy=legacy,
                        offers_reviews=bool(offers_reviews),
                        parent_check=comparison, capture_comparison=capture_comparison,
                        agenda=agenda if agenda and values["document_id"] == agenda.document_id else None,
                        filing_zip=archive, vendor_tickets=payments,
                        linked_download=_LinkedExport(handoff, batch) if handoff else None,
                        private_download=receipt)
        if action == "complete":
            _fields()
            require(can_export)
            verify()
            values, prefix = data
            # Buffer a single archive export at a time. Release the slot on
            # error and recheck access before delivering any CSV bytes.
            if archive_export and not archive_export_slot.acquire(blocking=False):
                raise TooManyRequests()
            try:
                export = adapter.complete(tool, values)
                verify()
                response = _complete_export(export, tool, prefix)
                if archive_export and (response.content_length or 0) > 16 * 1024**2:
                    response.close()
                    return Response("CSV exceeds 16 MiB. Narrow the filters and try again.", 422)
                return response
            finally:
                if archive_export:
                    archive_export_slot.release()
        if action == "download":
            if personal or manual:
                require(isinstance(data, _PreviewReceipt))
                names = {f.name for f in spec.fields}
                if personal and tool == "captures" and "page" not in request.form:
                    names.discard("page")
                values = _fields(*names)
                if manual:
                    require(values["mode"] == "preview" and data.version == g.pins[module_id, tool][1])
                    values = _statement(values)
                require(_stamp(sorted(values.items())) == data.criteria)
                if personal:
                    adapter.check(data.version)
                batch = query(module_id, tool, values)
                require((not personal or adapter.version == data.version)
                        and _stamp((batch.columns, batch.rows, batch.partial)) == data.result
                        and monotonic() < data.deadline)
                return _csv(batch, tool)
            _fields()
            return _csv(data, tool)
        if action == "review":
            _fields()
            choices = g.vault.list_cases(include_activity=True)
            return show(reference=data, cases=choices,
                        save=issue_report("save", (data, _stamp(choices))))
        require(action == "save")
        if "title" in request.form:
            case_id = g.vault.create_with_reference(_fields("title")["title"], data[0])
        else:
            case_id = _fields("case_id")["case_id"]
            choices = g.vault.list_cases(include_activity=True)
            require(_stamp(choices) == data[1] and any(c["id"] == case_id for c in choices))
            g.vault.add_reference(case_id, data[0], expected_case=g.vault.get(case_id))
        return page(module_id, "Evidence saved", saved=g.vault.get(case_id), back_search=back_search)

    return app
