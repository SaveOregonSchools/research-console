"""Offline one-use name review. Only the two fictional documents below exist.

Trusted callbacks simulate the current same-login grants and two independently
changing source revisions. There is no form endpoint, reader, search or case.
"""

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from hashlib import sha256
from math import isfinite
from secrets import token_urlsafe
from threading import Lock
from time import monotonic

from . import mixed_rehearsal as mixed


APPS = ("research-console", "legiview", "irs990", "cfor")
DESTINATIONS = ("irs", "cfor")
FIELDS = ("submitter", "on_behalf_of")
LIFETIME = 60
MAX_PENDING = 6
PER_OWNER = 4
Unavailable = mixed.Unavailable
_WORKSPACES = {owner: "fictional-campaign-" + owner for owner in mixed._OWNERS.values()}


def _require(ok):
    if not ok:
        raise Unavailable()


def fixture_access(account="owner", *, apps=APPS, login=1, generation=1, role="User"):
    """The fictional manager changes login on sign-in and binding on regrant."""
    access = mixed.fixture_access(account, apps=apps, login=login, generation=generation, role=role,
                                  provider=False)
    return replace(access, workspace=_WORKSPACES[access.owner])


@dataclass(frozen=True, slots=True)
class Observation:
    document_id: int
    metadata_revision: int = 1
    artifact_revision: int = 1


def _record(document_id, observation):
    # The callbacks choose revisions, never supply names, files or free text.
    _require(type(observation) is Observation and type(observation.document_id) is int
             and observation.document_id == document_id
             and all(type(n) is int and n in (1, 2)
                     for n in (observation.metadata_revision, observation.artifact_revision)))
    metadata = mixed._testimony(observation.metadata_revision)
    version = mixed._testimony(observation.artifact_revision).version
    if document_id == 12:
        # Same spelling, different record. Never fill a missing representation
        # field from a label which could refer to a city instead of a group.
        metadata = replace(metadata, id=12, source_id="302", on_behalf_of=None,
                           city_organization="Fictional City")
        version = replace(version, id=version.id + 10, document_id=12)
    return replace(metadata, version=version)


@dataclass(frozen=True, slots=True)
class Display:
    document_id: int
    choices: tuple[tuple[str, str], ...] = field(repr=False)
    form: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class Review:
    destination: str
    selected_field: str
    name: str = field(repr=False)
    caution: str = "Review this reported name. It does not establish identity. No search has run."


@dataclass(frozen=True, slots=True)
class _Pending:
    issued: float
    access: mixed.Access = field(repr=False)
    document_id: int
    stamp: bytes = field(repr=False)
    selected_field: str = ""
    destination: str = ""


class Rehearsal:
    """One process, one lock, bounded memory. A new instance has no old handles."""

    def __init__(self, recheck: Callable[[], mixed.Access | None],
                 observe: Callable[[int], Observation | None], *, clock=monotonic):
        self._recheck = recheck
        self._observe = observe
        self._clock = clock
        self._pending = {}
        self._lock = Lock()

    def _now(self):
        try:
            now = self._clock()
            _require(type(now) in (int, float) and isfinite(now) and now >= 0)
            return now
        except Exception:
            raise Unavailable() from None

    def _access(self):
        try:
            a = self._recheck()
            _require(type(a) is mixed.Access and a.installation == "example-installation"
                     and type(a.owner) is str and a.workspace_owner == a.owner
                     and a.owner in _WORKSPACES and a.workspace == _WORKSPACES[a.owner]
                     and type(a.login) is int and a.login > 0
                     and type(a.grants) is tuple and len(a.grants) == len(APPS)
                     and all(type(g) is mixed.Grant and type(g.login) is int for g in a.grants)
                     and all(mixed._allowed(a, app) for app in APPS))
            return a
        except Exception:
            raise Unavailable() from None

    def _inspect(self, document_id, pending=None):
        now = self._now()
        a = self._access()
        if pending:
            _require(a == pending.access and 0 <= now - pending.issued < LIFETIME)
        try:
            row = _record(document_id, self._observe(document_id))
        except Exception:
            raise Unavailable() from None
        # The complete fixed projection includes current metadata independently
        # of the version ID, archive observation and stored file hash.
        stamp = sha256(repr(row).encode()).digest()
        pending = pending or _Pending(now, a, document_id, stamp)
        _require(stamp == pending.stamp and self._access() == a
                 and 0 <= self._now() - pending.issued < LIFETIME)
        return pending, {key: getattr(row, key) for key in FIELDS if getattr(row, key)}

    def _issue(self, pending, previous=None):
        now = self._now()
        self._pending = {key: p for key, p in self._pending.items() if 0 <= now - p.issued < LIFETIME}
        _require(0 <= now - pending.issued < LIFETIME and len(self._pending) < MAX_PENDING
                 and sum(p.access.owner == pending.access.owner for p in self._pending.values()) < PER_OWNER)
        key = token_urlsafe(24)
        _require(key != previous and key not in self._pending)
        self._pending[key] = pending
        return key

    def _take(self, key):
        _require(type(key) is str and len(key) == 32)
        # Burn before any field, destination, session, source or expiry check.
        pending = self._pending.pop(key, None)
        _require(pending is not None)
        return pending

    def show(self, document_id: int) -> Display:
        with self._lock:
            _require(type(document_id) is int and document_id in (11, 12))
            pending, choices = self._inspect(document_id)
            return Display(document_id, tuple(choices.items()), self._issue(pending))

    def select(self, form: str, selected_field: str, destination: str) -> str:
        with self._lock:
            pending = self._take(form)
            _require(not pending.destination and type(destination) is str and destination in DESTINATIONS
                     and type(selected_field) is str and selected_field in FIELDS)
            _, choices = self._inspect(pending.document_id, pending)
            _require(selected_field in choices)
            return self._issue(replace(pending, selected_field=selected_field, destination=destination), form)

    def consume(self, receipt: str, destination: str) -> Review:
        with self._lock:
            pending = self._take(receipt)
            _require(type(destination) is str and destination in DESTINATIONS
                     and pending.destination == destination)
            _, choices = self._inspect(pending.document_id, pending)
            _require(pending.selected_field in choices)
            return Review(destination, pending.selected_field, choices[pending.selected_field])
