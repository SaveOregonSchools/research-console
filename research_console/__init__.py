"""Research Console. No discovery, external service or storage at import time."""

from __future__ import annotations

import secrets
from typing import TYPE_CHECKING

from flask import Flask, abort, g, request, session
from werkzeug.exceptions import Forbidden, ServiceUnavailable

from .access import Protection, admit, revalidate
from .live_shell import create_live_app

if TYPE_CHECKING:
    from .applications import Directory
    from .reader import Reader


def create_app(*, protection: Protection | None = None, directory: Directory | None = None,
               reader: Reader | None = None) -> Flask:
    app = Flask(__name__)
    configured = type(protection) is Protection and protection.valid()
    app.config.update(
        SECRET_KEY=protection.signing_key if configured else None,
        APPLICATION_ROOT=protection.mount if configured else "/",
        SESSION_COOKIE_NAME="__Secure-rc_ui",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        MAX_CONTENT_LENGTH=16_384,
    )

    @app.before_request
    def require_account():
        if not configured:
            abort(503)
        try:
            admit(protection)
        except (Forbidden, ServiceUnavailable):
            if session:
                session.clear()
            raise
        g.started_with = app.extensions["pilot"].binding()
        if request.method == "POST":
            if (request.headers.get("Origin") != protection.origin
                    or request.mimetype != "application/x-www-form-urlencoded"
                    or request.args
                    or not secrets.compare_digest(session["csrf"].encode(),
                                                  request.form.get("csrf", "").encode())
                    or any(len(request.form.getlist(k)) > 1 for k in request.form if k != "source")):
                abort(403)

    @app.after_request
    def private_response(response):
        if "started_with" in g:
            # Include errors, redirects, static assets and fully buffered downloads.
            try:
                revalidate()
            except (Forbidden, ServiceUnavailable) as denial:
                response.close()
                session.clear()
                response = app.response_class("Access unavailable.", status=denial.code)
        # Only the directory can include the trusted manager in form-action.
        # Neither launch navigation nor an admin redirect may send a referrer.
        form_action = "'self'"
        if request.endpoint == "apps" and response.status_code == 200 and "manager_origin" in g:
            form_action += " " + g.manager_origin
        leaving = ((request.endpoint == "open_app" and response.status_code == 200)
                   or (request.endpoint == "manage" and response.status_code == 303))
        response.headers.update({
            "Cache-Control": "private, no-store",
            # Chromium sends Origin: null for form POSTs with no-referrer.
            "Referrer-Policy": "no-referrer" if leaving else "same-origin",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'self'; script-src 'self'; "
                f"img-src 'self'; form-action {form_action}; frame-ancestors 'none'; base-uri 'none'"
            ),
        })
        return response

    if configured:
        from . import sources
        from .applications import register_directory
        from .web import register

        app.extensions["protection"] = protection
        # This factory serves the isolated pilot only. Select one reader at
        # construction. A failed request must never retry on another reader.
        app.extensions["source_reader"] = sources if reader is None else reader
        register(app)
        register_directory(app, directory)

    return app
