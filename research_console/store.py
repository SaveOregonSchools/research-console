"""Private, append-only snapshots for one installation and account."""

import hashlib
import json
import os
import secrets
import sqlite3
import stat
from collections.abc import Callable
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from threading import Lock

from . import access
from .sources import Record


class StoreError(Exception):
    """Refuse unsafe storage, inaccessible objects or conflicting changes."""


@dataclass(frozen=True)
class Citation:
    record: Record
    note: str
    scope: str
    saved_at: str
    dependencies: tuple[str, ...] = ()
    provenance: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Decision:
    citation: int
    status: str
    reason: str
    evidence: str
    evidence_text: str
    actor: str
    decided_at: str
    supersedes: int | None


@dataclass(frozen=True)
class Case:
    case_id: str
    title: str
    revision: int
    citations: tuple[Citation, ...]
    created_at: str
    saved_at: str
    decisions: tuple[Decision, ...] = ()


_SCHEMA = {
    "identity": "CREATE TABLE identity (installation TEXT PRIMARY KEY, owner TEXT NOT NULL)",
    "snapshots": (
        "CREATE TABLE snapshots (case_id TEXT NOT NULL, revision INTEGER NOT NULL, "
        "body TEXT NOT NULL, checksum TEXT NOT NULL, PRIMARY KEY (case_id, revision))"
    ),
}
# Serialize first creation and path checks within the process. SQLite
# still coordinates competing writers and performs the actual atomic commit.
_LOCK = Lock()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _occurrence(record: Record) -> tuple:
    return record.source, record.release, record.key, record.role


def _allowed(case: Case, grants) -> bool:
    return all(c.record.source in grants and all(key in grants for key in c.dependencies)
               for c in case.citations)


def _validate(case: Case, owner: str):
    if not isinstance(case.title, str) or not case.title.strip() or len(case.title) > 120:
        raise StoreError("Enter a title of 1 to 120 characters.")
    if (not isinstance(case.citations, tuple) or not case.citations
            or type(case.revision) is not int or case.revision < 1):
        raise StoreError("Invalid case snapshot.")
    seen = set()
    for citation in case.citations:
        if (not isinstance(citation, Citation) or not isinstance(citation.record, Record)
                or not isinstance(citation.dependencies, tuple)
                or any(key not in ("irs", "cfor") for key in citation.dependencies)):
            raise StoreError("Invalid citation or source dependency.")
        if (not isinstance(citation.provenance, tuple)
                or any(not isinstance(pair, tuple) or len(pair) != 2
                       or not isinstance(pair[0], str) or not pair[0].strip()
                       or not isinstance(pair[1], str) for pair in citation.provenance)):
            raise StoreError("Invalid citation provenance.")
        record = citation.record
        if (not isinstance(citation.note, str) or len(citation.note) > 4000
                or not isinstance(citation.scope, str) or len(citation.scope) > 2000):
            raise StoreError("Check the length of the note and search description.")
        key = _occurrence(record)
        if (record.source not in ("irs", "cfor") or record.release not in ("A", "B")
                or not record.key or not record.role or key in seen
                or (record.amount_cents is not None and type(record.amount_cents) is not int)):
            raise StoreError("Invalid or duplicate citation.")
        seen.add(key)
    if not isinstance(case.decisions, tuple):
        raise StoreError("Invalid decision history.")
    latest = {}
    for number, item in enumerate(case.decisions, 1):
        if (not isinstance(item, Decision) or type(item.citation) is not int
                or not 2 <= item.citation <= len(case.citations) or item.actor != owner
                or (item.supersedes is not None and type(item.supersedes) is not int)
                or item.supersedes != latest.get(item.citation)):
            raise StoreError("Invalid decision history.")
        latest[item.citation] = number


def _checksum(workspace, body):
    # Detect damaged or misplaced rows. Filesystem access remains privileged.
    payload = (workspace.installation, workspace.owner, body)
    return hashlib.sha256(json.dumps(payload).encode()).hexdigest()


def _decode(row, workspace) -> Case:
    case_id, revision, body, checksum = row
    if checksum != _checksum(workspace, body):
        raise StoreError("The case snapshot could not be verified.")
    payload = json.loads(body)
    citations = []
    for data in payload["citations"]:
        record = data["record"]
        record["details"] = tuple(tuple(pair) for pair in record["details"])
        if not isinstance(data["dependencies"], list):
            raise StoreError("Invalid source dependencies.")
        data["dependencies"] = tuple(data["dependencies"])
        # Earlier snapshots have no saved provenance. Never fill it from a later release.
        fields = data.get("provenance", [])
        if not isinstance(fields, list) or any(not isinstance(pair, list) for pair in fields):
            raise StoreError("Invalid citation provenance.")
        data["provenance"] = tuple(tuple(pair) for pair in fields)
        citations.append(Citation(**{**data, "record": Record(**record)}))
    payload["citations"] = tuple(citations)
    # Previous RC-03 snapshots contain citations only. Leave those rows unchanged.
    decisions = payload.get("decisions", [])
    if not isinstance(decisions, list):
        raise StoreError("Invalid decision history.")
    payload["decisions"] = tuple(Decision(**item) for item in decisions)
    case = Case(**payload)
    if (case.case_id, case.revision) != (case_id, revision):
        raise StoreError("The case revision could not be verified.")
    _validate(case, workspace.owner)
    return case


@dataclass(frozen=True)
class Store:
    workspace: access.Workspace
    check_access: Callable[[], None] | None = field(default=None, kw_only=True)

    @property
    def path(self):
        return self.workspace.directory / "cases.sqlite3"

    def _verify_workspace(self):
        current = access.workspace_for(self.workspace.installation, self.workspace.owner)
        if current != self.workspace or not self.workspace.safe():
            raise StoreError("The local workspace could not be verified.")

    def _verify_file(self):
        info = self.path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise StoreError("The case file must be a private regular file.")
        # This pilot uses SQLite's default delete journal. An abandoned or linked
        # sidecar needs separate inspection before opening anything for writing.
        for suffix in ("-wal", "-shm", "-journal"):
            if os.path.lexists(str(self.path) + suffix):
                raise StoreError("Check the case database and its journal before continuing.")

    @contextmanager
    def _database(self, *, write=False, create=False):
        with _LOCK:
            try:
                self._verify_workspace()
                if self.check_access is not None:
                    self.check_access()
                first = not os.path.lexists(self.workspace.directory)
                if first:
                    if not create:
                        yield None
                        return
                    self.workspace.directory.mkdir(mode=0o700, parents=True)
                    self._verify_workspace()
                    # Only an explicit first save may initialize a new store.
                    with self.path.open("xb"):
                        pass
                self._verify_file()
                uri = self.path.as_uri() + ("?mode=rw" if write else "?mode=ro")
                with closing(sqlite3.connect(uri, uri=True, timeout=2, isolation_level=None)) as db:
                    db.execute("PRAGMA trusted_schema=OFF")
                    db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                    identity = self.workspace.installation, self.workspace.owner
                    if first:
                        for statement in _SCHEMA.values():
                            db.execute(statement)
                        db.execute("PRAGMA user_version=2")
                        db.execute("INSERT INTO identity VALUES (?, ?)", identity)
                        # A revoked first write must leave a usable, verified empty
                        # store. Never initialize a pre-existing or legacy file.
                        db.commit()
                        db.execute("BEGIN IMMEDIATE")
                    schema = dict(db.execute("SELECT name, sql FROM sqlite_schema WHERE sql IS NOT NULL"))
                    if (schema != _SCHEMA or db.execute("PRAGMA user_version").fetchone() != (2,)
                            or db.execute("SELECT installation, owner FROM identity").fetchall() != [identity]
                            or db.execute("PRAGMA quick_check").fetchall() != [("ok",)]):
                        raise StoreError("The local case store could not be verified.")
                    yield db
                    self._verify_workspace()
                    if self.check_access is not None:
                        self.check_access()
                    db.commit()
            except (OSError, sqlite3.Error, TypeError, ValueError, KeyError, OverflowError) as exc:
                raise StoreError("Cannot safely read or save cases in this workspace.") from exc

    def _latest(self, db, case_id, grants) -> Case | None:
        if db is None:
            return None
        row = db.execute(
            "SELECT * FROM snapshots WHERE case_id=? ORDER BY revision DESC LIMIT 1",
            (case_id,),
        ).fetchone()
        if row is None:
            return None
        case = _decode(row, self.workspace)
        return case if _allowed(case, grants) else None

    def list_cases(self, grants) -> tuple[Case, ...]:
        with self._database() as db:
            if db is None:
                return ()
            rows = db.execute(
                "SELECT s.* FROM snapshots AS s JOIN "
                "(SELECT case_id, MAX(revision) AS revision FROM snapshots GROUP BY case_id) "
                "USING (case_id, revision)"
            )
            cases = (_decode(row, self.workspace) for row in rows)
            visible = (case for case in cases if _allowed(case, grants))
            return tuple(sorted(visible, key=lambda c: (c.saved_at, c.case_id), reverse=True))

    def get(self, case_id, grants, revision=None) -> Case | None:
        with self._database() as db:
            # A later mixed-source save also protects the title and every older revision.
            latest = self._latest(db, case_id, grants)
            if latest is None or revision is None:
                return latest
            if type(revision) is not int or not 1 <= revision <= latest.revision:
                return None
            row = db.execute(
                "SELECT * FROM snapshots WHERE case_id=? AND revision=?", (case_id, revision)
            ).fetchone()
            if row is None:
                raise StoreError("The requested case revision is missing.")
            case = _decode(row, self.workspace)
            return case if _allowed(case, grants) else None

    def _insert(self, db, case, grants) -> Case:
        _validate(case, self.workspace.owner)
        if not _allowed(case, grants):
            raise StoreError("Case unavailable.")
        body = json.dumps(asdict(case), sort_keys=True, separators=(",", ":"))
        db.execute("INSERT INTO snapshots VALUES (?, ?, ?, ?)",
                   (case.case_id, case.revision, body, _checksum(self.workspace, body)))
        return case

    def create(self, title, record, note, grants, scope="", dependencies: tuple[str, ...] = (),
               provenance: tuple[tuple[str, str], ...] = ()) -> Case:
        now = _now()
        item = Citation(record, note, scope, now, dependencies, provenance)
        case = Case(secrets.token_hex(16), title, 1, (item,), now, now)
        _validate(case, self.workspace.owner)
        if not _allowed(case, grants):
            raise StoreError("Case unavailable.")
        with self._database(write=True, create=True) as db:
            return self._insert(db, case, grants)

    def _current(self, db, case_id, expected_revision, grants) -> Case:
        latest = self._latest(db, case_id, grants)
        if latest is None:
            raise StoreError("Case unavailable.")
        if type(expected_revision) is not int or expected_revision != latest.revision:
            raise StoreError("This case has changed. Reopen it before saving.")
        return latest

    def add(self, case_id, expected_revision, record, note, grants, scope="",
            dependencies: tuple[str, ...] = (), provenance: tuple[tuple[str, str], ...] = ()) -> Case:
        with self._database(write=True) as db:
            current = self._current(db, case_id, expected_revision, grants)
            for citation in current.citations:
                if _occurrence(citation.record) == _occurrence(record):
                    if record != citation.record:
                        raise StoreError("A different record already uses this citation locator.")
                    return current
            now = _now()
            item = Citation(record, note, scope, now, dependencies, provenance)
            updated = replace(current, revision=current.revision + 1, saved_at=now,
                              citations=current.citations + (item,))
            return self._insert(db, updated, grants)

    def save(self, updated_case: Case, grants) -> Case:
        """Append a revision based on the caller's observed version without rewriting evidence."""
        with self._database(write=True) as db:
            current = self._current(db, updated_case.case_id, updated_case.revision, grants)
            if (updated_case.created_at != current.created_at
                    or updated_case.citations[:len(current.citations)] != current.citations):
                raise StoreError("Saved citations and creation time must be preserved.")
            count = len(current.decisions)
            if updated_case.decisions[:count] != current.decisions:
                raise StoreError("Earlier decisions must be preserved.")
            if len(updated_case.decisions) > count:
                # Apply today's evidence rules only to new decisions. A historical
                # snapshot must remain readable without consulting a newer source.
                from .review import validate_decision
                for item in updated_case.decisions[count:]:
                    validate_decision(updated_case, item)
            updated = replace(updated_case, revision=current.revision + 1, saved_at=_now())
            return self._insert(db, updated, grants)
