"""Private nginx auth subrequest for one Console-scoped User Manager login.

Only this socket sees the browser cookie. The report app receives three
required handles and, when enabled, available source-specific handles.
"""

import base64
from contextlib import closing
from http import HTTPStatus
from http.client import HTTPConnection, HTTPException
import json
import os
import re

from .access import APP_ID, LOGIN_KEY, canonical_id, valid_origin


_APPS = (APP_ID, "irs990", "cfor")
_EXTRA = ("legiview", "edscanner", "osint", "filestore", "legiview-search")
_COOKIE = "__Secure-usermgr"
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
_NAME = re.compile(r"[!#$%&'*+.^_`|~a-zA-Z0-9-]+")
_ALLOWED = {"HTTP_COOKIE", "HTTP_CONNECTION", "HTTP_HOST"}
_FIELDS = {"x-usermgr-id", "x-usermgr-app", "x-usermgr-role", "x-usermgr-session"}


def _manager_host(origin):
    if not valid_origin(origin):
        raise ValueError("Invalid User Manager origin")
    host = origin.removeprefix("https://")
    if len(host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")):
        raise ValueError("Expected canonical HTTPS origin with no port")
    return host


def _cookie(raw):
    """Reject duplicates instead of allowing a dictionary parser to choose."""
    if not raw:
        return None
    if (type(raw) is not str or len(raw) > 8192 or not raw.isascii()
            or not raw.isprintable() or "," in raw):
        raise ValueError("Malformed cookie")
    token = None
    for pair in raw.split(";"):
        key, sep, value = pair.lstrip(" ").partition("=")
        if not sep or not _NAME.fullmatch(key) or key == "__Host-usermgr":
            raise ValueError("Ambiguous cookie")
        if key == _COOKIE:
            if token is not None or not _TOKEN.fullmatch(value):
                raise ValueError("Ambiguous cookie")
            token = value
    return token


def _fields(response):
    fields = {}
    for raw_name, value in response.getheaders():
        name = raw_name.lower()
        if name.startswith(("x-usermgr-", "x-rc-")):
            if name not in _FIELDS or name in fields or type(value) is not str:
                raise ValueError("Ambiguous manager headers")
            fields[name] = value
        elif name == "content-length":
            if value != "0" or name in fields:
                raise ValueError("Unexpected manager response length")
            fields[name] = value
        elif name in {"set-cookie", "location", "transfer-encoding", "upgrade"}:
            raise ValueError("Unexpected manager response")
    if not _FIELDS.issubset(fields) or response.read(1) != b"":
        raise ValueError("Invalid manager response")
    return fields


def _authorize(host, token, *, references=False):
    # The existing financial workspace always requires both financial grants.
    return _collect(host, token, _APPS, _EXTRA if references else ())


def _collect(host, token, required, optional, *, landing=False):
    """Server-selected registrations only. The caller fixes the access policy."""
    grants = {}
    sessions = {token}
    owner = None
    for app in required + optional:
        mount = "sist2-api" if app == "filestore" else app
        # Only an actual Console landing can acknowledge its own launch.
        # Checking a source grant never confirms a separate native launch.
        headers = {
            "Host": host,
            "X-Forwarded-Proto": "https",
            "X-Original-URI": f"/{mount}/" if landing and app == APP_ID else f"/{mount}/finance",
            "Cookie": f"{_COOKIE}={token}",
            "Connection": "close",
        }
        with closing(HTTPConnection("127.0.0.1", 5190, timeout=2)) as conn:
            conn.request("GET", f"/internal/check/{app}", headers=headers)
            with closing(conn.getresponse()) as response:
                if response.status == 401 and app == APP_ID:
                    return 401, None
                if response.status == 403 and app in optional:
                    continue
                if response.status in (401, 403):
                    return 403, None
                if response.status != 204:
                    return 503, None
                fields = _fields(response)
        user_id = fields["x-usermgr-id"]
        role = fields["x-usermgr-role"]
        session = fields["x-usermgr-session"]
        if (not canonical_id(user_id) or fields["x-usermgr-app"] != app
                or role not in ("User", "Admin") or not _TOKEN.fullmatch(session)):
            return 503, None
        if (owner is not None and user_id != owner) or session in sessions:
            return 403, None
        owner = user_id
        sessions.add(session)
        grants[app] = [user_id, role, session]
    payload = json.dumps(grants, separators=(",", ":")).encode("ascii")
    return 204, base64.urlsafe_b64encode(payload).decode("ascii")


def application():
    """Gunicorn factory. Mount only at the internal proxy's private socket."""
    host = _manager_host(os.environ["RC_MANAGER_ORIGIN"])
    references = os.environ.get("RC_CASE_REFERENCES") == "1"

    def serve(environ, start_response):
        def finish(status, bundle=None):
            headers = [("Cache-Control", "private, no-store")]
            if bundle is not None:
                headers.append(("X-RC-Grants", bundle))
            start_response(f"{status} {HTTPStatus(status).phrase}", headers)
            return [b""]

        if (environ.get("REQUEST_METHOD") != "GET" or environ.get("PATH_INFO") != "/check"
                or environ.get("QUERY_STRING") or environ.get("SCRIPT_NAME")
                or environ.get("RAW_URI", "/check") != "/check"
                or environ.get("CONTENT_LENGTH") not in (None, "", "0")
                or environ.get("CONTENT_TYPE") or environ.get("HTTP_HOST") != host
                or LOGIN_KEY in environ
                or any(k.startswith("HTTP_") and k not in _ALLOWED for k in environ)):
            return finish(403)
        try:
            token = _cookie(environ.get("HTTP_COOKIE", ""))
        except ValueError:
            return finish(403)
        if token is None:
            return finish(401)
        try:
            status, bundle = _authorize(host, token, references=True) if references else _authorize(host, token)
        except (HTTPException, OSError, ValueError):
            # Never disclose cookies, grant fragments or manager diagnostics.
            return finish(503)
        return finish(status, bundle)

    return serve
