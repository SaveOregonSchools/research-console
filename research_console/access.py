"""Restricted ingress contract. No header, cookie or local profile authenticates a request."""

import hashlib
import hmac
import os
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from stat import FILE_ATTRIBUTE_REPARSE_POINT
from uuid import UUID

from flask import abort, current_app, g, request, session


APP_ID = "research-console"
# Only trusted server middleware may populate this non-HTTP WSGI key.
LOGIN_KEY = "research_console.login"
LOCAL_ROOT = Path(__file__).resolve().parent.parent / ".local" / "accounts"
_ORIGIN = re.compile(r"https://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::([1-9][0-9]{0,4}))?")
_MOUNT = re.compile(r"/(?:[a-z][a-z0-9-]*/)?")
_HANDLE = re.compile(r"[A-Za-z0-9_-]{32,128}")


def canonical_id(value):
    if type(value) is not str:
        return False
    try:
        parsed = UUID(value)
    except ValueError:
        return False
    return str(parsed) == value and parsed.int != 0


def valid_origin(value):
    match = type(value) is str and _ORIGIN.fullmatch(value)
    return bool(match and (not match[1] or int(match[1]) <= 65535))


@dataclass(frozen=True)
class Login:
    user_id: str
    app_id: str
    role: str
    session_id: str = field(repr=False)

    def valid(self):
        return (canonical_id(self.user_id) and self.app_id == APP_ID
                and self.role in ("User", "Admin") and type(self.session_id) is str
                and _HANDLE.fullmatch(self.session_id) is not None)


@dataclass(frozen=True)
class Scope:
    """Explicit fixture permissions. A Console grant alone conveys no source grants."""

    sources: frozenset[str]
    generation: int

    def valid(self):
        return (type(self.sources) is frozenset and self.sources <= {"irs", "cfor"}
                and type(self.generation) is int and self.generation > 0)


@dataclass(frozen=True)
class Protection:
    """Operator-supplied settings and exact-login recheck. No built-in authority."""

    installation: str
    origin: str
    mount: str
    signing_key: bytes = field(repr=False)
    recheck: Callable[[str, Login], Scope | None] = field(repr=False)

    def valid(self, *, stateless=False):
        return bool(valid_origin(self.origin)
                    and type(self.mount) is str and _MOUNT.fullmatch(self.mount)
                    and canonical_id(self.installation) and callable(self.recheck)
                    and type(self.signing_key) is bytes
                    and (not self.signing_key if stateless else len(self.signing_key) >= 32))


@dataclass(frozen=True)
class Workspace:
    installation: str
    owner: str
    directory: Path

    def safe(self) -> bool:
        # Missing directories are normal until the first explicit save.
        try:
            for path in (self.directory.parent.parent, self.directory.parent, self.directory):
                if os.path.lexists(path):
                    attrs = getattr(path.lstat(), "st_file_attributes", 0)
                    if path.is_symlink() or attrs & FILE_ATTRIBUTE_REPARSE_POINT or not path.is_dir():
                        return False
            return self.directory.resolve() == self.directory
        except (OSError, RuntimeError):
            return False


def workspace_for(installation, user_id):
    if not canonical_id(installation) or not canonical_id(user_id):
        return None
    return Workspace(installation, user_id, LOCAL_ROOT / f"{installation}_{user_id}")


def _scope(protection, actor):
    try:
        result = protection.recheck(protection.installation, actor)
    except Exception:
        # No cached fallback or upstream diagnostics in the response.
        abort(503)
    if result is None:
        abort(403)
    if type(result) is not Scope or not result.valid():
        abort(503)
    return result


def admit(protection, *, stateless=False):
    if (request.scheme != "https" or "https://" + request.environ.get("HTTP_HOST", "") != protection.origin
            or request.script_root != protection.mount.rstrip("/")):
        abort(403)
    for name in request.headers.keys():
        key = name.lower()
        if (key.startswith(("x-usermgr-", "x-forwarded-"))
                or key in {"authorization", "proxy-authorization", "forwarded", "x-real-ip"}):
            abort(403)
    # The stateless gateway strips every cookie, including Console's own.
    if stateless:
        if request.headers.get("Cookie"):
            abort(403)
    else:
        cookie = current_app.config["SESSION_COOKIE_NAME"]
        if set(request.cookies) - {cookie} or len(request.cookies.getlist(cookie)) > 1:
            abort(403)

    actor = request.environ.get(LOGIN_KEY)
    if type(actor) is not Login or not actor.valid():
        abort(403)
    scope = _scope(protection, actor)
    if stateless:
        if scope.sources:
            abort(403)
        g.actor, g.scope = actor, scope
        return
    workspace = workspace_for(protection.installation, actor.user_id)
    if not workspace or not workspace.safe():
        abort(403)
    g.actor, g.scope, g.workspace = actor, scope, workspace

    # A signed UI cookie holds only an opaque binding and random form/browser
    # tokens. Never use this cookie to establish the login or restore a grant.
    fields = (protection.installation, protection.origin, protection.mount, actor.user_id,
              actor.app_id, actor.role, actor.session_id, str(workspace.directory),
              scope.generation, sorted(scope.sources))
    binding = hmac.digest(protection.signing_key, repr(fields).encode(), hashlib.sha256).hex()
    if session.get("binding") != binding or not session.get("nonce") or not session.get("csrf"):
        session.clear()
        if request.method == "POST":
            abort(403)
        session.update(binding=binding, nonce=secrets.token_urlsafe(), csrf=secrets.token_urlsafe())


def revalidate(*, stateless=False):
    """Require the same account, login, permissions, workspace and release as at entry."""
    protection = current_app.extensions["protection"]
    if request.environ.get(LOGIN_KEY) != g.actor or _scope(protection, g.actor) != g.scope:
        abort(403)
    if stateless:
        return
    if (workspace_for(protection.installation, g.actor.user_id) != g.workspace
            or not g.workspace.safe()
            or current_app.extensions["pilot"].binding() != g.started_with):
        abort(403)


def proof(action):
    """Bind the reviewed action to the browser, login and permission generation."""
    payload = repr((action, current_app.extensions["pilot"].binding())).encode()
    return hmac.digest(current_app.secret_key, payload, hashlib.sha256).hex()


def verify_proof(action):
    if not hmac.compare_digest(proof(action).encode(), request.form.get("proof", "").encode()):
        abort(403)
