"""Opt-in document search. Serve behind module_ingress.protected, never on a raw port."""
import base64
from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import re
import secrets
from threading import Lock, Timer
from time import monotonic
from urllib.parse import urlsplit

from flask import Flask, Response, g, render_template, request, send_from_directory

from .access import valid_origin
from .case_reference import DOCUMENTS, LABELS, PANELS, TOKEN
from .document_reference import _TARGETS
from .document_search import Index, Query, extract
from .finance_wire import require
from .module_catalog import tool_url
from .module_ingress import ADMISSION, MOUNT, checked_grants, protected


_ASSETS = ("document_search.css", "document_search.js")
_ENTRY = {"/pilot/module/" + k + "/search": k for k in DOCUMENTS}
_FIELDS = {
    "switch": (), "transfer": ("q",), "search": ("q", "year"), "preview": ("handle", "page"),
    "download": ("handle",), "review": ("handle", "case"), "confirm": ("handle",), "cancel": ("handle",),
}


@dataclass(frozen=True, repr=False)
class _View:
    query: Query
    page: object
    hit: object
    digest: str = ""
    number: int = 1


class _Handles:
    """Bounded per-session and global retention. No file bytes, passwords or browser tokens."""

    def __init__(self, clock):
        self.now = clock
        self.items = {}
        self.lock = Lock()
        self.timer = None

    def _expire(self):
        for key, record in list(self.items.items()):
            if record[0] <= self.now():
                self.items.pop(key)

    def _schedule(self):
        if self.timer is None and self.items:
            self.timer = Timer(10, self._sweep)
            self.timer.daemon = True
            self.timer.start()

    def _sweep(self):
        with self.lock:
            self.timer = None
            self._expire()
            self._schedule()

    def add(self, binding, source, kind, value, deadline):
        with self.lock:
            self._expire()
            require(deadline > self.now())
            mine = [k for k, record in self.items.items() if record[1] == binding]
            if len(mine) >= 80:
                del self.items[mine[0]]
            if len(self.items) >= 1024:
                del self.items[next(iter(self.items))]
            code = secrets.token_urlsafe(32)
            self.items[code] = (deadline, binding, source, kind, value)
            self._schedule()
            return code

    def get(self, code, binding, source, kinds, *, consume=False):
        with self.lock:
            self._expire()
            require(TOKEN.fullmatch(code))
            entry = self.items.get(code)
            require(entry is not None and entry[1:3] == (binding, source) and entry[3] in kinds)
            if consume:
                del self.items[code]
            return entry[0], entry[4]


def _fields():
    values = request.form
    require(all(len(values.getlist(name)) == 1 for name in values))
    action = values.get("action")
    require(action in _FIELDS)
    keys = {"csrf", "action", "source", *_FIELDS[action]}
    if action == "search":
        keys |= {"offset", "exact"} & set(values)
        require(values.get("exact", "1") == "1" and re.fullmatch(r"0|[1-9][0-9]{0,2}", values.get("offset", "0")))
    require(set(values) == keys and TOKEN.fullmatch(values["csrf"])
            and hmac.compare_digest(g.csrf, values["csrf"]))
    return action, values


def _matching_page(data, query, hit):
    if hit.mime != "text/plain" or b"\f" not in data:
        return 1
    # A file-level hit may span pages. Only choose a page with a real text match.
    words = query.words.casefold().split()
    text = data.decode("utf-8-sig")
    start = 0
    for number in range(1, 501):
        end = text.find("\f", start)
        page = " ".join(text[start:None if end < 0 else end].casefold().split())
        if (" ".join(words) in page if query.exact else all(word in page for word in words)):
            return number
        if end < 0:
            break
        start = end + 1
    return 1


def create_document_app(*, origin, manager, indexes, case_factory=None, handoffs=None, clock=monotonic):
    """No default indexes. Only the installed, independently verified registrations are eligible."""
    require(valid_origin(origin) and valid_origin(manager) and urlsplit(manager).port is None
            and urlsplit(manager).hostname == urlsplit(origin).hostname and 0 < len(indexes) <= 2
            and all(k in DOCUMENTS and isinstance(v, Index) and v.source == k for k, v in indexes.items())
            and (case_factory is None or callable(case_factory)))
    app = Flask(__name__, static_folder=None)
    app.config.update(MAX_CONTENT_LENGTH=4096, MAX_FORM_MEMORY_SIZE=4096)
    indexes = dict(indexes)
    if handoffs is not None:
        from .document_handoff import Tickets
        require(type(handoffs) is dict and handoffs.keys() == indexes.keys())
        if not all(type(t) is Tickets for t in handoffs.values()):
            from deploy.document_readers.runtime import RemoteIssuer
            require(all(type(t) is RemoteIssuer for t in handoffs.values()))
        require(all(t.source == k for k, t in handoffs.items()))
        handoffs = dict(handoffs)
    else:
        # The direct, in-process download is only for the M299 fixture.
        require(all(type(v) is Index for v in indexes.values()))
    sources = tuple(k for k in DOCUMENTS if k in indexes)
    checks = sources + (("irs990", "cfor", *PANELS) if case_factory else ())
    secret = secrets.token_bytes(32)
    handles = _Handles(clock)

    def authorize():
        require(checked_grants(g.check, checks) == g.actors)
        if "stamp" in g:
            g.index.check(g.actor, g.stamp)
        if "deadline" in g:
            require(g.deadline > clock())

    @app.before_request
    def admission():
        require(request.script_root == MOUNT and request.is_secure and not request.query_string
                and request.host == urlsplit(origin).netloc and request.method in ("GET", "POST")
                and not request.headers.get("Transfer-Encoding"))
        if request.method == "POST":
            require(request.path == "/documents" and request.headers.get("Origin") == origin
                    and request.mimetype == "application/x-www-form-urlencoded"
                    and 0 < (request.content_length or 0) <= 4096)
        else:
            require(not request.content_length)
        g.check = request.environ.get(ADMISSION)
        g.actors = checked_grants(g.check, checks)
        g.labels = {k: LABELS[k] for k in sources if k in g.actors}
        require(g.labels)
        g.binding = hmac.digest(secret, json.dumps(g.actors, sort_keys=True).encode(), "sha256")
        g.csrf = base64.urlsafe_b64encode(hmac.digest(secret, b"form:" + g.binding, "sha256")).decode()[:-1]

    def refused(status):
        # Even a mid-request withdrawal must leave no source, case, query or file on screen.
        return Response(render_template("document_unavailable.html", mount=MOUNT,
                                        unavailable=status == 503), status, mimetype="text/html")

    @app.errorhandler(Exception)
    def error(exc):
        return refused(403 if isinstance(exc, (PermissionError, LookupError, ValueError)) else 503)

    @app.after_request
    def finish(reply):
        if reply.status_code == 200:
            try:
                authorize()
            except Exception:
                reply.close()
                reply = refused(403)
        reply.headers.update({
            "Cache-Control": "private, no-store", "Referrer-Policy": "same-origin",
            "X-Content-Type-Options": "nosniff", "Cross-Origin-Resource-Policy": "same-origin",
            "X-Frame-Options": "DENY", "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Content-Security-Policy": ("default-src 'none'; sandbox" if "Content-Disposition" in reply.headers else
                "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")})
        if reply.status_code == 200 and "destination" in g:
            reply.headers["Referrer-Policy"] = "strict-origin"
            reply.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
                "form-action " + g.destination + " " + origin + MOUNT + "/documents")
        return reply

    @app.get("/static/<asset>")
    def resource(asset):
        require(asset in _ASSETS)
        return send_from_directory("static", asset, conditional=False, etag=False)

    def show(*, query=None, **context):
        values = dict(mount=MOUNT, collections=g.labels, selected=g.source, csrf=g.csrf,
                      viewer_url=tool_url(g.source, "search", manager),
                      q=query.words if query else "", year=query.year if query else "",
                      exact=query.exact if query else False, offset=query.offset if query else 0,
                      more=False, results=None, preview=None, cases=None, review=None, saved=False, message="")
        return render_template("document_search.html", **(values | context))

    def keep(kind, value):
        return handles.add(g.binding, g.source, kind, value, g.deadline)

    def rows(query, page, selected=None):
        result = []
        for hit in page.hits:
            handle = keep("result", _View(query, page, hit)) if hit.available else ""
            result.append(dict(handle=handle, title=hit.title, snippet=hit.snippet, year=hit.year,
                               available=hit.available, page=None))
            if hit == selected:
                g.current = handle
        return result

    def cases():
        return case_factory(g.actors, g.binding) if case_factory else None

    def offered(handle, row):
        return hmac.digest(g.binding, (handle + row["id"] + row["revision"]).encode(), "sha256").hex()

    def preview(view, number):
        hit = view.hit
        data = g.index.original(g.actor, hit, view.digest or None)
        if not view.digest:
            require(number == 1)
            number = _matching_page(data, view.query, hit)
        digest = sha256(data).hexdigest()
        detail = extract(hit, data, number)
        del data
        results = rows(view.query, view.page, hit)
        verified = _View(view.query, view.page, hit, digest, number)
        token = keep("preview", verified)
        vault = cases()
        choices, message = None, ""
        if vault:
            try:
                available = vault.choices()
            except RuntimeError:
                # A case-service outage need not prevent a separately authorized
                # preview. Leave denials and all writes on the strict error path.
                message = "Private cases are temporarily unavailable. You can still read and download this document."
            else:
                choices = [dict(handle=offered(token, r), title=r["title"]) for r in available]
        return show(query=view.query, results=results, more=view.page.more, cases=choices, message=message,
                    preview=dict(detail, handle=token, title=hit.title, year=hit.year, result_handle=g.current))

    @app.route("/documents", methods=["GET", "POST"])
    @app.get("/pilot/module/filestore/search")
    @app.get("/pilot/module/legiview-search/search")
    def documents():
        if request.method == "GET":
            g.source = _ENTRY.get(request.path, next(iter(g.labels)))
            require(g.source in g.labels)
            return show()
        action, values = _fields()
        g.source = values["source"]
        require(g.source in g.labels)
        g.index, g.actor = indexes[g.source], g.actors[g.source]
        if action == "switch":
            return show()
        if action == "transfer":
            require(len(g.labels) == 2)
            return show(query=Query(values["q"]))
        if action == "search":
            try:
                query = Query(values["q"].strip(), values["year"], "exact" in values, int(values.get("offset", 0)))
            except PermissionError:
                return show(message="Enter words to search and use a year from 1970 to 2100, or leave the year blank.")
            page = g.index.search(g.actor, query)
            g.stamp, g.deadline = page.stamp, clock() + 180
            return show(query=query, results=rows(query, page), more=page.more)
        handle = values["handle"]
        if action in ("confirm", "cancel"):
            g.deadline, data = handles.get(handle, g.binding, g.source, ("review",), consume=True)
            receipt, case, revision, g.stamp, digest = data
            vault = cases()
            require(vault is not None)
            if action == "cancel":
                vault.cancel(case, revision, receipt)
                return show(message="Review cancelled.")
            authorize()
            vault.confirm(case, revision, receipt, g.source, digest)
            return show(saved=True)
        kinds = ("result", "preview") if action == "preview" else ("preview",)
        g.deadline, view = handles.get(handle, g.binding, g.source, kinds)
        g.stamp = view.hit.stamp
        if action == "preview":
            require(re.fullmatch("[1-9][0-9]{0,2}", values["page"]))
            return preview(view, int(values["page"]))
        if action == "download":
            if handoffs is not None:
                authorize()
                prefix, port = _TARGETS[g.source][:2]
                g.destination = f"{manager}:{port}{prefix}/documents/download"
                ticket = handoffs[g.source].issue(g.actors, view.hit, view.digest)
                return render_template("document_download.html", mount=MOUNT, destination=g.destination,
                                       ticket=ticket, label=g.labels[g.source], page=view.number,
                                       handle=handle, source=g.source, csrf=g.csrf,
                                       viewer_url=tool_url(g.source, "search", manager))
            raw = g.index.original(g.actor, view.hit, view.digest)
            suffix = "txt" if view.hit.mime == "text/plain" else "pdf"
            return Response(raw, mimetype="application/octet-stream",
                            headers={"Content-Disposition": f'attachment; filename="document.{suffix}"'})
        require(action == "review")
        authorize()
        vault = cases()
        require(vault is not None and re.fullmatch("[a-f0-9]{64}", values["case"]))
        row, = [r for r in vault.choices() if hmac.compare_digest(offered(handle, r), values["case"])]
        receipt, item = vault.review(row["id"], row["revision"], g.source, view.hit.identifier, view.digest)
        g.deadline = min(clock() + 60, g.deadline)
        token = keep("review", (receipt, row["id"], row["revision"], g.stamp, view.digest))
        return show(review=dict(handle=token, title=view.hit.title, case_title=row["title"],
                                document=view.hit.identifier, digest=item.digest, source=item.source,
                                observed=item.observed, locator=item.locator))

    return app


def protected_documents(*, origin, manager, proxy_key, indexes, case_factory=None, handoffs=None):
    app = create_document_app(origin=origin, manager=manager, indexes=indexes, case_factory=case_factory,
                              handoffs=handoffs)
    return protected(app, origin=origin, manager=manager, proxy_key=proxy_key)
