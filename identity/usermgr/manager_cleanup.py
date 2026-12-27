"""Opt-in expiry of five known native UI cookies on account transitions.

Install only on a reviewed same-host installation with the five scoped
registrations. User Manager owns the login and its cookies. No cookie contents
are read and no other origin, browser, session or storage is touched.
"""

from flask import g, request


_NAMES = ("irs990", "cfor", "legiview", "edscanner", "osint")
COOKIES = tuple((name + "_session", "/" + name + "/") for name in _NAMES)
_LOGIN = {"auth.login": "/usermgr/login", "auth.login_code": "/usermgr/login/code",
          "auth.setup": "/usermgr/setup"}


def install(app, *, enabled=False):
    if enabled is False:
        return app
    ports = app.config.get("APP_PORTS")
    if (enabled is not True or "rc_cookie_cleanup" in app.extensions
            or not isinstance(ports, dict) or "/research-console/" not in ports
            or any(path not in ports for name, path in COOKIES)):
        raise ValueError("Expected reviewed account and module scopes")

    @app.after_request
    def forget_native_cookies(response):
        if request.method != "POST" or response.status_code != 303 or request.script_root:
            return response
        logout = (request.endpoint == "auth.logout" and request.path == "/usermgr/logout"
                  and g.get("new_cookie") == "")
        login = (_LOGIN.get(request.endpoint) == request.path and g.get("signed_in_uid")
                 and g.get("new_cookie"))
        if logout or login:
            for name, path in COOKIES:
                response.delete_cookie(name, path=path, secure=True, httponly=True, samesite="Lax")
        return response

    app.extensions["rc_cookie_cleanup"] = True
    return app
