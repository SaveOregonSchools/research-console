"""RC-19B entry point. Serve only over the private, authenticated proxy socket."""

import json
import os
import re
import secrets
import ssl
import stat
from http.client import HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit

from werkzeug.wrappers import Response

from .access import APP_ID, LOGIN_KEY, Login, Protection, Scope, valid_origin
from .live_shell import create_live_app


MOUNT = f"/{APP_ID}/"
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
_FIELDS = ("HTTP_X_USERMGR_ID", "HTTP_X_USERMGR_APP", "HTTP_X_USERMGR_ROLE", "HTTP_X_USERMGR_SESSION")
_ALLOWED = {*_FIELDS, "HTTP_HOST", "HTTP_X_RC_PROXY", "HTTP_CONNECTION"}


def _token(value):
    return type(value) is str and _TOKEN.fullmatch(value) is not None


def _credential(name):
    # systemd may supply root-owned ACL credentials. Stage service-only copies
    # in its private runtime directory instead of relaxing the mode checks.
    path = Path(os.environ["RUNTIME_DIRECTORY"]) / name
    parent = path.parent.lstat()
    info = path.lstat()
    if (not path.is_absolute() or not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700
            or not stat.S_ISREG(info.st_mode) or info.st_size != 43
            or stat.S_IMODE(info.st_mode) != 0o400 or info.st_uid != os.geteuid()):
        raise ValueError("Unsafe service credential")
    value = path.read_text(encoding="ascii")
    if not _token(value):
        raise ValueError("Invalid service credential")
    return value


def wrap(app, *, origin, proxy_key):
    """Only the fixed nginx location can assert the four manager response fields.

    The gateway strips the mount exactly once. Neither client headers nor cookies
    should ever make it onto this socket. A per-installation edge key is separate
    from the server-to-server recheck key and is never sent to User Manager.
    """
    if not valid_origin(origin) or not _token(proxy_key):
        raise ValueError("Invalid gateway settings")
    authority = urlsplit(origin).netloc

    def serve(environ, start_response):
        def deny():
            return Response("Access unavailable.", status=403, headers={
                "Cache-Control": "private, no-store", "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
            })(environ, start_response)

        key = environ.get("HTTP_X_RC_PROXY")
        if (not _token(key) or not secrets.compare_digest(key, proxy_key)
                or LOGIN_KEY in environ or environ.get("SCRIPT_NAME")
                or environ.get("HTTP_HOST") != authority
                or any(k.startswith("HTTP_") and k not in _ALLOWED for k in environ)):
            return deny()
        actor = Login(*(environ.get(k) for k in _FIELDS))
        if not actor.valid() or not _token(actor.session_id):
            return deny()
        request = {k: v for k, v in environ.items() if not k.startswith("HTTP_") or k == "HTTP_HOST"}
        request[LOGIN_KEY] = actor
        request["SCRIPT_NAME"] = MOUNT.rstrip("/")
        request["wsgi.url_scheme"] = "https"
        return app(request, start_response)

    return serve


def revalidator(manager_origin, installation, key):
    """Recheck this login over verified HTTPS, without redirects, cookies or retries."""
    if not valid_origin(manager_origin) or not _token(key):
        raise ValueError("Invalid recheck settings")
    manager = urlsplit(manager_origin)
    context = ssl.create_default_context()

    def check(site, actor):
        if (site != installation or type(actor) is not Login or not actor.valid()
                or not _token(actor.session_id)):
            return None
        body = json.dumps(dict(user_id=actor.user_id, app_id=APP_ID, role=actor.role,
                               session_id=actor.session_id)).encode("ascii")
        connection = HTTPSConnection(manager.hostname, manager.port or 443, timeout=3, context=context)
        try:
            connection.request("POST", "/usermgr/api/revalidate", body, {
                "Content-Type": "application/json", "Authorization": "Bearer " + key,
            })
            response = connection.getresponse()
            if response.status in (401, 403):
                return None
            if response.status != 204 or response.getheader("X-UserMgr-Result") != "active":
                raise RuntimeError("Recheck unavailable")
            # No authority for datasets, case workspaces or manager operations.
            return Scope(frozenset(), 1)
        finally:
            connection.close()

    return check


def application():
    """Gunicorn factory. No development server or alternate authentication mode."""
    origin = os.environ["RC_ORIGIN"]
    manager = os.environ["RC_MANAGER_ORIGIN"]
    installation = os.environ["RC_INSTALLATION"]
    proxy = _credential("proxy.key")
    key = _credential("recheck.key")
    if secrets.compare_digest(proxy, key):
        raise ValueError("Distinct credentials required")
    protection = Protection(installation, origin, MOUNT, b"", revalidator(manager, installation, key))
    settings = {}
    if os.environ.get("RC_WORKSPACE_ENABLED") == "1":
        from .module_access import directory_client
        settings["directory"] = directory_client(manager, installation, key)
        settings["labor"] = os.environ.get("RC_LABOR_ENABLED") == "1"
        settings["integrated_reports"] = os.environ.get("RC_INTEGRATED_REPORTS") == "1"
        if sources := os.environ.get("RC_DOCUMENT_SOURCES"):
            settings["document_search"] = tuple(sources.split())
    app = create_live_app(protection=protection, manager_origin=manager,
                          finance_enabled=os.environ.get("RC_FINANCE_ENABLED") == "1", **settings)
    return wrap(app, origin=origin, proxy_key=proxy)
