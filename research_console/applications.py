"""Permission-aware L1 navigation. No target clients, background discovery or grant cache."""

import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from flask import abort, g, redirect, render_template, request

from .access import APP_ID, Login, proof, valid_origin, verify_proof


_ID = re.compile(r"[a-z][a-z0-9-]{0,63}")
_ADMIN_LABELS = {"users": "Users", "registry": "App registry", "audit": "Activity history"}
ADMIN_PATHS = (("users", "users"), ("registry", "apps"), ("audit", "audit"))


@dataclass(frozen=True)
class Application:
    """Locally reviewed presentation and supported launch interface, never authority."""

    app_id: str
    name: str
    description: str
    group: str
    version: int = 1


@dataclass(frozen=True)
class Assignment:
    """One active, configured and explicitly assigned app from the trusted service."""

    app_id: str
    role: str
    version: int
    generation: int  # Must change on reactivation, remapping, role change or regrant.


@dataclass(frozen=True)
class Listing:
    installation: str
    login: Login
    assignments: tuple[Assignment, ...]
    new_tabs: bool = False
    manager_generation: int | None = None  # Separate verified manager privilege.


@dataclass(frozen=True)
class Directory:
    """Server-only settings. The optional lookup is for this exact login only."""

    origin: str
    catalog: tuple[Application, ...] = ()
    lookup: Callable[[str, Login], Listing | None] | None = None
    # Only reviewed management routes, relative to /usermgr/.
    admin_paths: tuple[tuple[str, str], ...] = ()


def _positive(number):
    return type(number) is int and number > 0


def _valid_entries(entries, kind):
    if type(entries) is not tuple:
        return False
    seen = set()
    for item in entries:
        if (type(item) is not kind or type(item.app_id) is not str or not _ID.fullmatch(item.app_id)
                or item.app_id in seen or not _positive(item.version)):
            return False
        seen.add(item.app_id)
        if kind is Assignment:
            if item.role not in ("User", "Admin") or not _positive(item.generation):
                return False
        elif not all(type(s) is str and s.strip() for s in (item.name, item.description, item.group)):
            return False
    return True


def _admin_routes(paths):
    routes = {}
    if type(paths) is not tuple:
        return routes
    for pair in paths:
        if type(pair) is not tuple or len(pair) != 2:
            return {}
        key, path = pair
        if (type(key) is not str or type(path) is not str or key in routes
                or (key, path) not in ADMIN_PATHS):
            return {}
        routes[key] = path
    return routes


def register_directory(app, directory):
    protection = app.extensions["protection"]
    trusted = (type(directory) is Directory and valid_origin(directory.origin)
               and urlsplit(directory.origin).hostname == urlsplit(protection.origin).hostname)
    base = directory.origin + "/usermgr/" if trusted else None
    links = {"home": base, "account": base + "account", "signout": base + "signout"} if base else {}
    admin = _admin_routes(directory.admin_paths) if trusted else {}
    enabled = trusted and callable(directory.lookup) and _valid_entries(directory.catalog, Application)
    catalog = ({item.app_id: item for item in directory.catalog if item.app_id != APP_ID}
               if enabled else {})

    def current():
        if not enabled:
            return None
        try:
            view = directory.lookup(protection.installation, g.actor)
        except Exception:
            # An independent directory outage can leave My apps usable.
            return None
        if (type(view) is not Listing or view.login != g.actor
                or view.installation != protection.installation or type(view.new_tabs) is not bool
                or (view.manager_generation is not None and not _positive(view.manager_generation))
                or not _valid_entries(view.assignments, Assignment)):
            return None
        # Compare only approved destinations, in catalog order. The provider
        # need not preserve row order between authorization checks.
        assigned = {item.app_id: item for item in view.assignments}
        eligible = tuple(assigned[key] for key, entry in catalog.items()
                         if key in assigned and assigned[key].version == entry.version)
        return replace(view, assignments=eligible)

    def launch_action(view, grant):
        return ("launch", base, grant, view.new_tabs)

    def admin_action(view, section):
        return ("manage", base, section, admin[section], view.manager_generation)

    def page(view):
        groups = {}
        controls = []
        if view is not None:
            for grant in view.assignments:
                entry = catalog[grant.app_id]
                groups.setdefault(entry.group, []).append(dict(
                    app_id=entry.app_id, name=entry.name, description=entry.description,
                    role=grant.role, proof=proof(launch_action(view, grant))))
            if view.manager_generation is not None:
                controls = [dict(key=key, label=_ADMIN_LABELS[key], proof=proof(admin_action(view, key)))
                            for key in admin]
            if groups or controls:
                g.manager_origin = directory.origin
        return render_template("apps.html", manager_links=links, available=view is not None,
                               manager_only=trusted and directory.lookup is None,
                               groups=groups, new_tabs=view and view.new_tabs, admin_actions=controls)

    @app.get("/apps")
    def apps():
        if request.args:
            abort(400)
        g.app_listing = current()
        return page(g.app_listing)

    def require_listing():
        if set(request.form) != {"csrf", "proof"}:
            abort(403)
        g.app_listing = current()
        if g.app_listing is None:
            abort(403)
        return g.app_listing

    @app.post("/apps/open/<app_id>")
    def open_app(app_id):
        view = require_listing()
        for grant in view.assignments:
            if grant.app_id == app_id:
                verify_proof(launch_action(view, grant))
                # End the POST here. Chromium applies form-action through a
                # redirect chain, including the manager's hop to the app port.
                # The manager independently authorizes the new GET.
                return render_template("launch.html", destination=base + "launch/" + grant.app_id)
        abort(403)

    @app.post("/apps/manage/<section>")
    def manage(section):
        view = require_listing()
        if view.manager_generation is None or section not in admin:
            abort(403)
        verify_proof(admin_action(view, section))
        return redirect(base + admin[section], 303)

    @app.after_request
    def verify_directory(response):
        # Flask runs this before the final RC-16 identity and workspace check.
        # Withhold a response built with an obsolete role, grant or preference.
        prior = g.get("app_listing")
        if prior is not None and response.status_code < 400 and current() != prior:
            response.close()
            if request.endpoint == "apps":
                g.pop("manager_origin", None)
                return app.make_response(page(None))
            return app.response_class("Access unavailable.", status=403)
        return response
