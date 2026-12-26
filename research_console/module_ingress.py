"""Private edge for the opt-in module host. Never accept grant lists from a client."""

import base64
import json
import secrets
from urllib.parse import urlsplit

from werkzeug.wrappers import Response

from .access import APP_ID, LOGIN_KEY, valid_origin
from .finance_edge import _collect, _cookie, _manager_host
from .finance_wire import TOKEN, actor_ok, require

ADMISSION = "research_console.module_admission"
MOUNT = "/research-console"
_ALLOWED = {"HTTP_CONNECTION", "HTTP_HOST", "HTTP_COOKIE", "HTTP_ORIGIN", "HTTP_X_RC_PROXY"}


def current_grants(host, token, sources, *, landing=False):
    """Use the existing loopback User Manager check for this exact login.

    Only the Console grant is mandatory at ingress. Every individual operation
    still requires its own source. The existing finance edge is unchanged.
    """
    status, encoded = _collect(host, token, (APP_ID,), sources, landing=landing)
    if status in (401, 403):
        raise PermissionError()
    if status != 204:
        raise RuntimeError("Access service unavailable")
    return json.loads(base64.urlsafe_b64decode(encoded))


def checked_grants(check, sources):
    require(callable(check))
    try:
        result = check(sources)
    except PermissionError:
        raise
    except Exception:
        raise RuntimeError("Access service unavailable") from None
    require(type(result) is dict and APP_ID in result and result.keys() <= {APP_ID, *sources}
            and all(actor_ok(v) for v in result.values())
            and len({v[0] for v in result.values()}) == 1
            and len({v[2] for v in result.values()}) == len(result))
    return {k: tuple(v) for k, v in result.items()}


def protected(app, *, origin, manager, proxy_key):
    """The private socket receives only fixed headers from the trusted TLS proxy."""
    if (not valid_origin(origin) or _manager_host(manager) != urlsplit(origin).hostname
            or type(proxy_key) is not str or not TOKEN.fullmatch(proxy_key)):
        raise ValueError("Invalid module ingress")
    authority = urlsplit(origin).netloc
    host = urlsplit(manager).hostname

    def serve(env, start_response):
        key = env.get("HTTP_X_RC_PROXY", "")
        try:
            require(env.get("HTTP_HOST") == authority and not env.get("SCRIPT_NAME")
                    and ADMISSION not in env and LOGIN_KEY not in env and not env.get("QUERY_STRING")
                    and not any(k.startswith("HTTP_") and k not in _ALLOWED for k in env)
                    and type(key) is str and TOKEN.fullmatch(key) and secrets.compare_digest(proxy_key, key))
            token = _cookie(env.get("HTTP_COOKIE", ""))
            require(token is not None and not secrets.compare_digest(token, key))
        except (PermissionError, ValueError):
            return Response("Access unavailable.", status=403, headers={
                "Cache-Control": "private, no-store", "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
            })(env, start_response)
        clean = {k: v for k, v in env.items() if not k.startswith("HTTP_") or k in ("HTTP_HOST", "HTTP_ORIGIN")}
        clean.update(SCRIPT_NAME=MOUNT, **{"wsgi.url_scheme": "https"})
        landing = env.get("REQUEST_METHOD") == "GET" and env.get("PATH_INFO") == "/"
        clean[ADMISSION] = lambda sources: current_grants(host, token, sources, landing=landing)
        return app(clean, start_response)

    return serve
