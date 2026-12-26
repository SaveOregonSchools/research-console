"""RC-33 rehearsal with fictional declarations only. No live reader, routes or jobs.

The caller simulates an authenticated, same-login grant check and a complete
source refresh for selected original transactions. No ordinary search result
can attest to either condition. A revision path describes explicit predecessor
links in source order, never import IDs, rank, timestamps or perceived identity.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from hashlib import sha256
import json
import re
from threading import Lock
from uuid import UUID


MAX_TARGETS = 25
MAX_VERSIONS = 25
MAX_RELEASES = 64
_APPS = ("research-console", "irs990", "cfor")
_FLAGS = ("Amount uncertain", "Date corrected", "Date uncertain", "Party ambiguous")


class Unverified(ValueError):
    """No progress. A new verified snapshot or a missing predecessor is needed."""


@dataclass(frozen=True, slots=True)
class Grant:
    app: str
    owner: str
    role: str
    login: str = field(repr=False)  # simulated trusted same-login proof
    handle: str = field(repr=False)  # distinct app-scoped grant binding


@dataclass(frozen=True, slots=True)
class Workspace:
    installation: str
    owner: str
    binding: str
    generation: int
    personal: bool


@dataclass(frozen=True, slots=True)
class Access:
    """Result of the fixture's fresh access check, never browser assertions."""

    workspace: Workspace
    grants: tuple[Grant, ...] = field(repr=False)
    active_release: str


@dataclass(frozen=True, slots=True)
class Event:
    installation: str
    filer_id: str
    original_id: str


@dataclass(frozen=True, slots=True)
class Facts:
    party: str = field(repr=False)
    role: str
    amount_cents: int | None
    transaction_date: str | None
    flags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Revision:
    event: Event
    lineage: tuple[str, ...]  # Original through this effective version or explicit withdrawal.
    assertion: str  # original, correction, withdrawal
    disclosable: bool
    effective: bool  # Source affirms a complete, visible current row. False only for a confirmed withdrawal.
    facts: Facts | None = field(repr=False)


@dataclass(frozen=True, slots=True)
class Refresh:
    installation: str
    source: str
    release: str
    previous: str | None
    validated: bool
    complete: bool
    revisions: tuple[Revision, ...] = field(repr=False)


@dataclass(frozen=True, slots=True)
class Notice:
    """Review cue only. No URL, party name, amount, case update or match decision."""

    event_id: str
    notice_id: str
    release: str
    kind: str
    changed_fields: tuple[str, ...]
    cautions: tuple[str, ...]


def _require(ok):
    if not ok:
        raise Unverified("A verified campaign refresh is required.")


def _uuid(value):
    if type(value) is not str or len(value) != 36:
        return False
    try:
        parsed = UUID(value)
    except ValueError:
        return False
    return bool(parsed.int) and str(parsed) == value


def _id(value):
    return bool(type(value) is str and re.fullmatch("[0-9]{1,32}", value) and value.strip("0"))


def _valid_access(access, installation, owner):
    if type(access) is not Access or not _uuid(access.active_release):
        return False
    ws, grants = access.workspace, access.grants
    if (type(ws) is not Workspace or ws.personal is not True or not _uuid(ws.binding)
            or type(ws.generation) is not int or not 0 < ws.generation < 2**63
            or not _uuid(ws.owner) or ws.owner != owner
            or not _uuid(ws.installation) or ws.installation != installation
            or type(grants) is not tuple or len(grants) != len(_APPS)):
        return False
    for app, grant in zip(_APPS, grants):
        if (type(grant) is not Grant or type(grant.app) is not str or grant.app != app
                or not _uuid(grant.owner) or grant.owner != owner
                or type(grant.role) is not str or grant.role not in ("User", "Admin")
                or not _uuid(grant.login) or not _uuid(grant.handle)):
            return False
    return (len({g.login for g in grants}) == 1
            and len({g.handle for g in grants} | {grants[0].login}) == len(grants) + 1)


def _event(event, installation):
    _require(type(event) is Event and _uuid(event.installation) and event.installation == installation
             and _id(event.filer_id) and _id(event.original_id))


def _revision(row, installation):
    _require(type(row) is Revision and row.disclosable is True)
    _event(row.event, installation)
    ids = row.lineage
    _require(type(ids) is tuple and 1 <= len(ids) <= MAX_VERSIONS and all(map(_id, ids))
             and ids[0] == row.event.original_id and len(set(ids)) == len(ids))
    _require(type(row.assertion) is str and row.assertion in ("original", "correction", "withdrawal")
             and (row.assertion == "original") == (len(ids) == 1)
             and row.effective is (row.assertion != "withdrawal"))
    facts = row.facts
    if row.assertion == "withdrawal":
        _require(facts is None)
        return
    _require(type(facts) is Facts and type(facts.party) is str and 0 < len(facts.party) <= 160
             and facts.party.isprintable() and facts.party.strip()
             and type(facts.role) is str and facts.role in ("payee", "contributor")
             and type(facts.flags) is tuple and len(facts.flags) <= len(_FLAGS)
             and all(type(x) is str and x in _FLAGS for x in facts.flags)
             and len(facts.flags) == len(set(facts.flags)))
    amount = facts.amount_cents
    _require(amount is None or type(amount) is int and 0 <= amount < 2**63)
    day = facts.transaction_date
    if day is not None:
        _require(type(day) is str and re.fullmatch("[0-9]{4}-[0-9]{2}-[0-9]{2}", day))
        try:
            date.fromisoformat(day)
        except ValueError:
            raise Unverified("A verified campaign refresh is required.") from None


def _digest(*parts):
    return sha256(json.dumps(parts, separators=(",", ":")).encode("ascii")).hexdigest()


def _notice(watch_id, workspace, release, row, prior):
    event = row.event
    event_id = _digest("cfor", event.installation, event.filer_id, event.original_id)
    notice_id = _digest("watch-v1", workspace.owner, workspace.binding, watch_id, event_id, row.lineage[-1])
    kind = {"original": "new", "correction": "corrected", "withdrawal": "withdrawn"}[row.assertion]
    changed = ()
    flags = ["Identity unverified", "Review required before attribution"]
    if row.facts:
        flags.extend(row.facts.flags)
        if row.facts.amount_cents is None:
            flags.append("Amount unavailable")
        if row.facts.transaction_date is None:
            flags.append("Date unavailable")
        if prior:
            fields = (("party", "Reported party"), ("role", "Role"), ("amount_cents", "Amount"),
                      ("transaction_date", "Transaction date"), ("flags", "Source flags"))
            changed = tuple(label for key, label in fields
                            if getattr(prior.facts, key) != getattr(row.facts, key))
    return Notice(event_id, notice_id, release, kind, changed, tuple(flags))


class Watch:
    """Single-process fixture. Recreate after access loss. No notification transport."""

    def __init__(self, watch_id: str, owner: str, targets: tuple[Event, ...], baseline: Refresh,
                 *, recheck: Callable[[], Access | None]):
        _require(_uuid(watch_id) and _uuid(owner) and callable(recheck) and type(baseline) is Refresh
                 and _uuid(baseline.installation) and type(targets) is tuple and 0 < len(targets) <= MAX_TARGETS)
        self._watch, self._owner, self._installation = watch_id, owner, baseline.installation
        self._recheck = recheck
        self._closed = False
        self._binding = None
        self._lock = Lock()
        self._tips = {}
        self._notices = ()
        self._releases = set()
        self._last = None
        for target in targets:
            _event(target, self._installation)
        self._targets = frozenset(targets)
        _require(len(self._targets) == len(targets))
        self.advance(baseline)  # A verified starting point is always silent.

    def _check(self):
        if not self._closed:
            try:
                access = self._recheck()
                if _valid_access(access, self._installation, self._owner):
                    binding = (access.workspace, access.grants)
                    if self._binding is None or self._binding == binding:
                        self._binding = binding
                        return access.active_release
            except Exception:
                pass  # No authority diagnostics or stale queue on failure.
        self._closed = True
        self._binding = self._last = None
        self._notices = ()
        self._tips.clear()
        raise PermissionError("Watch unavailable.")

    def advance(self, batch: Refresh) -> tuple[Notice, ...]:
        """Return only newly observed changes, staging all rows before publishing."""
        with self._lock:
            current = self._check()
            _require(type(batch) is Refresh and batch.validated is True and batch.complete is True
                     and type(batch.source) is str and batch.source == "cfor"
                     and _uuid(batch.installation) and batch.installation == self._installation
                     and _uuid(batch.release) and current == batch.release
                     and (batch.previous is None or _uuid(batch.previous))
                     and type(batch.revisions) is tuple and len(batch.revisions) <= len(self._targets))
            rows = {}
            for row in batch.revisions:
                _revision(row, self._installation)
                _require(row.event in self._targets and row.event not in rows)
                rows[row.event] = row
            if (self._last and self._last.release == current and self._last.previous == batch.previous
                    and {r.event: r for r in self._last.revisions} == rows):
                _require(self._check() == current)
                return ()
            _require(len(self._releases) < MAX_RELEASES and current not in self._releases
                     and batch.previous == (self._last.release if self._last else None))
            tips, delta = self._tips.copy(), []
            for event, row in rows.items():
                prior = tips.get(event)
                if prior == row:
                    continue
                if prior is not None:
                    _require(prior.assertion != "withdrawal" and row.lineage[:-1] == prior.lineage)
                elif self._last:
                    _require(row.assertion == "original")
                if self._last:
                    delta.append(_notice(self._watch, self._binding[0], current, row, prior))
                tips[event] = row
            # Even a complete, empty release supplies no evidence of withdrawal.
            # Hold previous tips solely to check the next affirmative declaration.
            _require(self._check() == current)
            self._tips, self._last = tips, batch
            self._releases.add(current)
            self._notices += tuple(delta)
            return tuple(delta)

    def notices(self) -> tuple[Notice, ...]:
        """Past review cues only. None can be served from an outdated or lost scope."""
        with self._lock:
            _require(self._check() == self._last.release)
            visible = self._notices
            _require(self._check() == self._last.release)
            return visible
