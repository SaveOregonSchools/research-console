"""Protected, stateless start page. Report links never grant source access."""

from urllib.parse import urlsplit

from flask import Flask, abort, g, render_template, request
from werkzeug.exceptions import Forbidden, ServiceUnavailable

from .access import APP_ID, Protection, admit, revalidate, valid_origin


def create_live_app(*, protection: Protection, manager_origin: str, finance_enabled=False,
                    directory=None, labor=False, integrated_reports=False, document_search=()) -> Flask:
    if (type(protection) is not Protection or not protection.valid(stateless=True)
            or protection.mount != f"/{APP_ID}/" or not valid_origin(manager_origin)):
        raise ValueError("Invalid Console configuration")
    manager, console = urlsplit(manager_origin), urlsplit(protection.origin)
    if manager.hostname != console.hostname or (manager.port or 443) == (console.port or 443):
        raise ValueError("Invalid User Manager origin")

    app = Flask(__name__, static_folder=None)
    app.config.update(APPLICATION_ROOT=protection.mount, MAX_CONTENT_LENGTH=0, DEBUG=False)
    app.extensions["protection"] = protection
    reports = {}
    if integrated_reports is True:
        from .module_bundles import EXPANDED
        from .module_catalog import specialist_url
        reports = {m.module_id: m.tools for m in EXPANDED}
        app.jinja_env.globals["specialist_url"] = lambda source, key: specialist_url(
            source, key, manager_origin, g.listing.modules)
    # Opt in only to installed routes. Directory grants still determine the
    # visible links and the original, separately protected viewer stays available.
    if (type(document_search) is not tuple or any(k not in ("filestore", "legiview-search")
            for k in document_search) or len(document_search) != len(set(document_search))
            or document_search and directory is None):
        raise ValueError("Invalid document search selection")
    reports.update({source: ("search",) for source in document_search})
    if directory is not None:
        if not callable(directory) or manager.port is not None:
            raise ValueError("Invalid directory settings")
        # Isolated finance readers import the package without the UI bundle.
        from .recovery import Recovery
        from .workspace import WorkspaceUI
        from .module_access import ModuleAccess
        from .module_catalog import BY_ID

        def failure(exc):
            if "document" in g:
                return Recovery(exc.code)
            return exc.get_response()

        for code in (403, 404, 503):
            app.register_error_handler(code, failure)

    def verified():
        try:
            listing = directory(protection.installation, g.actor)
        except Exception:
            abort(503)
        if listing is None:
            abort(403)
        if type(listing) is not ModuleAccess:
            abort(503)
        try:
            WorkspaceUI(listing, manager_origin, finance_enabled is True, labor=labor)
        except ValueError:
            abort(503)
        return listing

    def page(section, title=None):
        if request.method == "GET":
            g.document = True
        g.listing = verified()
        ui = WorkspaceUI(g.listing, manager_origin, finance_enabled is True, labor=labor)
        module = None
        if title is None:
            module = BY_ID.get(section)
            if module not in ui.modules:
                abort(404)
            title = module.title
        elif section == "admin" and not ui.access.manager:
            abort(403)
        return render_template("unified/workspace.html", ui=ui, section=section, title=title,
                               module=module, reports={k: v for k, v in reports.items()
                                                       if k in g.listing.modules})

    @app.before_request
    def require_account():
        admit(protection, stateless=True)
        if (request.method not in {"GET", "HEAD"} or request.query_string
                or request.content_length or request.headers.get("Transfer-Encoding")):
            abort(403)

    @app.after_request
    def private_response(response):
        if "actor" in g:
            try:
                revalidate(stateless=True)
                if response.status_code < 400 and "listing" in g and verified() != g.listing:
                    abort(403)
            except (Forbidden, ServiceUnavailable) as denial:
                response.close()
                response = app.response_class("Access unavailable.", status=denial.code)
        if directory is not None and isinstance(response, Recovery):
            return response
        response.headers.update({
            "Cache-Control": "private, no-store",
            "Referrer-Policy": "same-origin" if directory is not None else "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; "
                "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
            ) if directory is not None else (
                "default-src 'none'; style-src 'self'; form-action 'none'; "
                "frame-ancestors 'none'; base-uri 'none'"
            ),
        })
        return response

    @app.get("/apps")
    @app.get("/")
    def home():
        if directory is not None:
            return page("dashboard", "Dashboard")
        return render_template("live.html", manager=manager_origin + "/usermgr/",
                               finance_enabled=finance_enabled is True)

    @app.get("/static/live.css")
    def stylesheet():
        with app.open_resource("static/live.css") as css:
            return app.response_class(css.read(), mimetype="text/css")

    if directory is not None:
        @app.get("/module/<module_id>")
        def module(module_id):
            return page(module_id)

        @app.get("/tools")
        def tools():
            return page("tools", "All tools")

        @app.get("/guide")
        def guide():
            return page("guide", "Research guide")

        @app.get("/administration")
        def admin():
            return page("admin", "Administration")

        @app.get("/static/workspace.css")
        def workspace_css():
            with app.open_resource("static/workspace.css") as css:
                return app.response_class(css.read(), mimetype="text/css")

        @app.get("/static/workspace.js")
        def workspace_js():
            with app.open_resource("static/workspace.js") as script:
                return app.response_class(script.read(), mimetype="text/javascript")

    return app
