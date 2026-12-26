"""Private cases and opt-in saved searches. The caller checks live finance grants.

Each installation, owner and CFOR workspace has a separate database. Both
the file name and an internal binding must match before existing data can
be used. Searches have their own store. The first nonfinancial reference
and first relationship each upgrade just that owner's case schema, so an
older application cannot accidentally ignore dependencies or decisions.
Never open source datasets or accept path fragments.
"""

from contextlib import closing, contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from threading import Lock
from typing import NamedTuple
from uuid import UUID

from . import cfor_matching
from .finance_wire import APPS, ROLES
from .records import Record


MAX_CASES = 100
MAX_ITEMS = 40
MAX_REFERENCES = 40
MAX_REVIEWS = 40
MAX_SEARCHES = 50
MAX_LINKS = 80
MAX_LINK_VERSIONS = 20
MAX_LINK_NOTE = 600
LINK_KINDS = ("corroborates", "contradicts", "context", "possible_match")
_MAX_DB = 128 * 1024 * 1024
_DECISIONS = ("unresolved", "supported", "excluded")
_LOCK = Lock()
_SCHEMA = (
    "CREATE TABLE binding (installation TEXT, owner TEXT, workspace TEXT)",
    "CREATE TABLE cases (id TEXT PRIMARY KEY, title TEXT NOT NULL)",
    """CREATE TABLE citations (
        ref TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
        fingerprint TEXT NOT NULL, snapshot TEXT NOT NULL, saved_at TEXT NOT NULL,
        UNIQUE(case_id, fingerprint))""",
    """CREATE TABLE reviews (
        ref TEXT NOT NULL REFERENCES citations(ref), version INTEGER NOT NULL,
        decision TEXT NOT NULL, note TEXT NOT NULL, reviewed_at TEXT NOT NULL,
        PRIMARY KEY(ref, version))""",
)
_SEARCH_SCHEMA = (
    _SCHEMA[0],
    """CREATE TABLE searches (
        id TEXT PRIMARY KEY, label TEXT NOT NULL UNIQUE, term TEXT NOT NULL,
        source TEXT NOT NULL, role TEXT NOT NULL, saved_at TEXT NOT NULL)""",
)
_REFERENCE_TABLE = """CREATE TABLE case_references (
    ref TEXT NOT NULL PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
    source TEXT NOT NULL, scope TEXT NOT NULL, fingerprint TEXT NOT NULL,
    saved_at TEXT NOT NULL, snapshot TEXT NOT NULL, UNIQUE(case_id, fingerprint))"""
_MIXED_SCHEMA = {
    _SCHEMA[0], "CREATE TABLE cases (id TEXT PRIMARY KEY, title TEXT NOT NULL, reference_guard TEXT)",
    *_SCHEMA[2:], _REFERENCE_TABLE,
}
_LINK_TABLE = """CREATE TABLE case_links (
    case_id TEXT NOT NULL REFERENCES cases(id),
    left_ref TEXT NOT NULL, right_ref TEXT NOT NULL, version INTEGER NOT NULL,
    kind TEXT NOT NULL, decision TEXT NOT NULL, note TEXT NOT NULL,
    reviewed_at TEXT NOT NULL, fingerprint TEXT NOT NULL, successor TEXT,
    CHECK(left_ref < right_ref), PRIMARY KEY(case_id, left_ref, right_ref, version))"""
_LINK_FIELDS = ("kind", "decision", "note", "version", "reviewed_at")


class _Dependency(NamedTuple):
    ref: str
    source: str
    scope: str
    fingerprint: str
    saved_at: str


def _mixed(db):
    return db.execute("SELECT 1 FROM sqlite_schema WHERE name='case_references'").fetchone() is not None


def _linked(db):
    return db.execute("SELECT 1 FROM sqlite_schema WHERE name='case_links'").fetchone() is not None


def _guard(binding, case_id, entries):
    """Detect missing, moved and changed dependencies without opening a protected snapshot."""
    if not entries:
        return None
    data = json.dumps([binding, case_id, entries], separators=(",", ":"))
    return sha256(data.encode("ascii")).hexdigest()


def _read_reference(entry, snapshot):
    from .case_reference import decode
    try:
        if type(snapshot) is not str or sha256(snapshot.encode()).hexdigest() != entry.fingerprint:
            raise ValueError()
        reference = decode(snapshot)
        if (entry.source != reference.source or entry.scope != reference.scope
                or datetime.fromisoformat(entry.saved_at).tzinfo != timezone.utc):
            raise ValueError()
        return dict(asdict(reference), ref=_id(entry.ref), saved_at=entry.saved_at)
    except (ValueError, TypeError, LookupError, RecursionError):
        raise RuntimeError("Invalid saved reference") from None


def _now():
    return datetime.now(timezone.utc).isoformat()


def _uuid(value):
    if type(value) is not str or value == str(UUID(int=0)) or str(UUID(value)) != value:
        raise ValueError("Expected a canonical UUID")
    return value


def _id(value):
    if type(value) is not str or not re.fullmatch("[0-9a-f]{32}", value):
        raise LookupError("Not found")
    return value


def _text(value, limit):
    if type(value) is not str or not value.strip() or len(value) > limit or "\0" in value:
        raise ValueError("Invalid case text")
    return value.strip()


def _link_note(kind, decision, note):
    if (type(kind) is not str or kind not in LINK_KINDS
            or type(decision) is not str or decision not in _DECISIONS):
        raise ValueError("Invalid relationship")
    note = _text(note, MAX_LINK_NOTE)
    note.encode("utf-8")
    return note


def _endpoints(case):
    # Citations and references occupy separate tables. A collision must
    # never silently redirect a relationship to a different record.
    values = [_id(row["ref"]) for row in (*case["items"], *case.get("references", ()))]
    if len(set(values)) != len(values):
        raise ValueError("Ambiguous evidence identifier")
    return set(values)


def _link_digest(binding, case_id, left, right, review):
    data = json.dumps([binding, case_id, left, right, review], sort_keys=True,
                      ensure_ascii=False, separators=(",", ":"))
    return sha256(data.encode("utf-8")).hexdigest()


def validate_links(case):
    """Validate a complete, already authorized case before any projection."""
    if type(case) is not dict:
        raise ValueError("Invalid case")
    if "links" not in case:
        return []
    links = case["links"]
    if type(links) is not list or not 1 <= len(links) <= MAX_LINKS:
        raise ValueError("Invalid relationship count")
    pairs = set()
    try:
        refs = _endpoints(case)
        for link in links:
            if type(link) is not dict or set(link) != {"left", "right", "history", *_LINK_FIELDS}:
                raise ValueError()
            left, right, history = link["left"], link["right"], link["history"]
            if (_id(left) >= _id(right) or left not in refs or right not in refs
                    or (left, right) in pairs or type(history) is not list
                    or len(history) >= MAX_LINK_VERSIONS):
                raise ValueError()
            pairs.add((left, right))
            current = {key: link[key] for key in _LINK_FIELDS}
            for version, row in enumerate((*history, current), 1):
                if (type(row) is not dict or set(row) != set(_LINK_FIELDS)
                        or type(row["version"]) is not int or row["version"] != version
                        or row["note"] != _link_note(row["kind"], row["decision"], row["note"])
                        or type(row["reviewed_at"]) is not str
                        or datetime.fromisoformat(row["reviewed_at"]).tzinfo != timezone.utc):
                    raise ValueError()
    except (LookupError, TypeError, ValueError):
        raise ValueError("Invalid saved relationship") from None
    return links


def validate_search(term, source, role):
    """Only persist and re-run canonical search criteria, never page or login state."""
    if source in ("union", "payee") and role == "":
        from .finance_olms import validate
        validate(term, source)
        return
    if (type(term) is not str or not 2 <= len(term) <= 120 or not term.isprintable()
            or term != " ".join(term.split()) or not any(c.isalnum() for c in term)
            or source not in ("both", *APPS) or role not in ROLES
            or (source == "irs" and role) or (source != "irs" and not cfor_matching.text(term))):
        raise ValueError("Invalid search")


def _label(value):
    label = _text(value, 80)
    if not label.isprintable():
        raise ValueError("Invalid search label")
    return label


def _read_search(row):
    try:
        _id(row["id"])
        validate_search(row["term"], row["source"], row["role"])
        if (_label(row["label"]) != row["label"]
                or datetime.fromisoformat(row["saved_at"]).tzinfo != timezone.utc):
            raise ValueError()
        return dict(row)
    except (ValueError, TypeError, LookupError):
        raise RuntimeError("Invalid saved search") from None


def _snapshot(record):
    if (type(record) is not Record or record.source not in ("irs", "cfor", "olms")
            or record.source == "olms" and (not record.active
               or record.role not in ("union payee", "union report")
               or record.date_kind != "Reporting period end")
            or type(record.active) is not bool
            or record.amount_cents is not None and type(record.amount_cents) is not int
            or any(type(v) is not str or not v.strip() for v in (
                record.release, record.key, record.role, record.name, record.event, record.locator))
            or any(type(v) is not str for v in (
                record.kind, record.location, record.counterparty, record.date, record.date_kind))
            or type(record.details) is not tuple
            or any(type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not str
                   or not pair[0].strip() or type(pair[1]) is not str for pair in record.details)):
        raise ValueError("Invalid finance citation")
    body = json.dumps(asdict(record), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    raw = body.encode()
    if len(raw) > 32768:
        raise ValueError("Citation too large")
    # Unlike Record.digest this covers release and active status as well.
    return sha256(raw).hexdigest(), body


def _read_record(row):
    try:
        fields = json.loads(row["snapshot"])
        fields["details"] = tuple(tuple(pair) for pair in fields["details"])
        record = Record(**fields)
        if _snapshot(record) != (row["fingerprint"], row["snapshot"]):
            raise ValueError()
        return record
    except (ValueError, TypeError, KeyError, RecursionError):
        raise RuntimeError("Invalid saved citation") from None


def _same_snapshot(saved, expected):
    """Compare the exact get() shape. Ordinary equality equates True and 1."""
    if type(saved) is not type(expected):
        return False
    if type(saved) is dict:
        return len(saved) == len(expected) and all(
            type(key) is str and key in saved and _same_snapshot(saved[key], value)
            for key, value in expected.items())
    if type(saved) in (list, tuple):
        return len(saved) == len(expected) and all(
            _same_snapshot(a, b) for a, b in zip(saved, expected))
    return saved == expected


def _private(path, directory=False):
    info = path.lstat()
    if (path.resolve(strict=True) != path or
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT or
            (directory and not stat.S_ISDIR(info.st_mode)) or
            (not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                                or info.st_size > _MAX_DB)) or
            (os.name == "posix" and (info.st_uid != os.geteuid()
                                     or stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600)))):
        raise RuntimeError("Unsafe case storage")
    return info


class Cases:
    def __init__(self, root: Path, installation: str, owner: str, workspace: str, *, permits=None, recheck=None):
        if (not isinstance(root, Path) or not root.is_absolute() or type(workspace) is not str
                or not re.fullmatch("[0-9a-f]{64}", workspace)):
            raise ValueError("Invalid case workspace")
        self._binding = (_uuid(installation), _uuid(owner), workspace)
        self._permits = permits
        self._recheck = recheck
        name = sha256("\0".join(self._binding).encode("ascii")).hexdigest()
        self._path = root / f"{name}.sqlite3"
        self._search_path = root / f"{name}.searches.sqlite3"

    @contextmanager
    def _open(self, *, write=False, create=False, searches=False):
        """Serialize file checks in-process and use SQLite transactions across processes."""
        path, expected = (self._search_path, _SEARCH_SCHEMA) if searches else (self._path, _SCHEMA)
        with _LOCK:
            try:
                _private(path.parent, directory=True)
                if any(os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")):
                    raise RuntimeError("Case store needs recovery")
                fresh = not os.path.lexists(path)
                if fresh:
                    if not create:
                        yield None
                        return
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    os.close(fd)
                prior = _private(path)
                uri = path.as_uri() + ("?mode=rw" if write else "?mode=ro") + "&cache=private"
                with closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=3)) as db, db:
                    db.row_factory = sqlite3.Row
                    db.execute("PRAGMA trusted_schema=OFF")
                    db.execute("PRAGMA temp_store=MEMORY")
                    db.execute("PRAGMA foreign_keys=ON")
                    if not write:
                        db.execute("PRAGMA query_only=ON")
                    db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                    if not os.path.samestat(prior, _private(path)):
                        raise RuntimeError("Case store changed")
                    if fresh:
                        for sql in expected:
                            db.execute(sql)
                        db.execute("INSERT INTO binding VALUES(?,?,?)", self._binding)
                        # Keep the owner binding even if the first user operation fails.
                        db.commit()
                        db.execute("BEGIN IMMEDIATE")
                    schema = {r[0] for r in db.execute("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL")}
                    if not searches:
                        # This exact optional table is compatible with either case
                        # schema. All other additions must still fail closed.
                        schema.discard(_LINK_TABLE)
                    if schema != set(expected) and (searches or schema != _MIXED_SCHEMA):
                        raise RuntimeError("Unknown case schema")
                    if [tuple(r) for r in db.execute("SELECT * FROM binding LIMIT 2")] != [self._binding]:
                        raise LookupError("Not found")
                    if write:
                        pages = _MAX_DB // db.execute("PRAGMA page_size").fetchone()[0]
                        db.execute(f"PRAGMA max_page_count={pages}")
                    yield db
                    if not os.path.samestat(prior, _private(path)):
                        raise RuntimeError("Case store changed")
                    if write and self._recheck is not None:
                        self._recheck()
            except (sqlite3.Error, OSError) as exc:
                if isinstance(exc, PermissionError) and exc.filename is None:
                    raise  # Authorization was withdrawn. Never expose a filesystem error.
                raise RuntimeError("Case store unavailable") from None

    def _permitted(self, source, scope):
        return self._permits is not None and self._permits(source, scope) is True

    def _visible(self, db, case_id=None):
        """Read only dependency headers before consulting titles, financial records or notes."""
        if not _mixed(db):
            return None
        groups, guards = {}, {}
        for row in db.execute("""
            SELECT c.id, c.reference_guard, a.ref, a.source, a.scope, a.fingerprint, a.saved_at
            FROM cases c LEFT JOIN case_references a ON a.case_id=c.id
            WHERE ? IS NULL OR c.id=? ORDER BY c.rowid, a.rowid
        """, (case_id, case_id)):
            key = row["id"]
            entries = groups.setdefault(key, [])
            guards[key] = row["reference_guard"]
            if row["ref"] is not None:
                entries.append(_Dependency(*row[2:]))
            if len(groups) > MAX_CASES or len(entries) > MAX_REFERENCES:
                raise RuntimeError("Invalid reference count")
        for key, entries in groups.items():
            if guards[key] != _guard(self._binding, key, entries):
                raise RuntimeError("Invalid reference dependencies")
        # This cache exists only for this operation and one verified owner.
        scopes = {(entry.source, entry.scope) for entries in groups.values() for entry in entries}
        allowed = {pair for pair in scopes if self._permitted(*pair)}
        return {key: entries for key, entries in groups.items()
                if all((entry.source, entry.scope) in allowed for entry in entries)}

    def _authorized(self, db, case_id):
        if db is None:
            raise LookupError("Not found")
        visible = self._visible(db, case_id)
        if visible is not None and case_id not in visible:
            raise LookupError("Not found")
        references = []
        if visible and visible[case_id]:
            bodies = db.execute("SELECT snapshot FROM case_references WHERE case_id=? ORDER BY rowid",
                                (case_id,))
            references = [_read_reference(entry, row[0])
                          for entry, row in zip(visible[case_id], bodies, strict=True)]
        row = db.execute("SELECT title FROM cases WHERE id=?", (case_id,)).fetchone()
        if not row:
            raise LookupError("Not found")
        return row[0], references

    def _library(self, db, sql):
        visible = self._visible(db)
        if visible == {}:
            return []
        # Only the number of placeholders varies. IDs always use bound parameters.
        allowed = "1" if visible is None else "c.id IN (" + ",".join("?" for _ in visible) + ")"
        params = (*(visible or ()), MAX_CASES)
        items = [dict(row) for row in db.execute(sql.format(allowed=allowed), params)]
        if visible:
            for item in items:
                entries = visible[item["id"]]
                if entries:
                    item["reference_count"] = len(entries)
                    if "updated_at" in item:
                        item["updated_at"] = max(item["updated_at"] or "", max(r.saved_at for r in entries))
        if items and "updated_at" in items[0]:
            if _linked(db):
                # Only authorized IDs. Never select explanations in a listing.
                by_id = {item["id"]: item for item in items}
                slots = ",".join("?" for _ in by_id)
                for key, latest in db.execute(
                        f"SELECT case_id,max(reviewed_at) FROM case_links WHERE case_id IN ({slots}) GROUP BY case_id",
                        tuple(by_id)):
                    try:
                        if datetime.fromisoformat(latest).tzinfo != timezone.utc:
                            raise ValueError()
                    except (TypeError, ValueError):
                        raise RuntimeError("Invalid relationship activity") from None
                    item = by_id[key]
                    item["updated_at"] = max(item["updated_at"] or "", latest)
            items.sort(key=lambda item: item["updated_at"] or "", reverse=True)
        return items

    def list_cases(self, *, include_activity=False):
        with self._open() as db:
            if not db:
                return []
            if include_activity:
                return self._activity(db)
            return self._library(db, """
                SELECT id,title,(SELECT count(*) FROM citations WHERE case_id=c.id) AS count
                FROM cases c WHERE {allowed} ORDER BY c.rowid DESC LIMIT ?
            """)

    def _activity(self, db):
        # Empty cases have no dated event. Keep creation order among
        # those, without guessing dates from filesystem metadata.
        return self._library(db, """
            SELECT c.id, c.title, count(i.ref) AS count,
                   max(max(i.saved_at, coalesce((
                       SELECT max(r.reviewed_at) FROM reviews r WHERE r.ref=i.ref
                   ), i.saved_at))) AS updated_at
            FROM cases c LEFT JOIN citations i ON i.case_id=c.id
            WHERE {allowed}
            GROUP BY c.rowid
            ORDER BY updated_at DESC, c.rowid DESC LIMIT ?
        """)

    def list_searches(self):
        with self._open(searches=True) as db:
            if not db:
                return []
            return [_read_search(row) for row in db.execute(
                "SELECT * FROM searches ORDER BY rowid DESC LIMIT ?", (MAX_SEARCHES,))]

    def review_queue(self):
        """Owner's case library only. Do not include decisions on the dashboard.

        Treat an untouched citation as unresolved and count each exactly once,
        even if its earlier reviews had other conclusions. Read no snapshots,
        reviewer notes, search criteria or other workspaces.
        """
        with self._open() as db:
            if not db:
                return []
            items = self._library(db, """
                SELECT c.id, c.title, count(i.ref) AS count,
                    count(i.ref) FILTER (WHERE coalesce(r.decision,'unresolved')='unresolved') AS unresolved,
                    count(i.ref) FILTER (WHERE r.decision='supported') AS supported,
                    count(i.ref) FILTER (WHERE r.decision='excluded') AS excluded,
                    max(max(i.saved_at, coalesce(r.reviewed_at,i.saved_at))) AS updated_at
                FROM cases c
                LEFT JOIN citations i ON i.case_id=c.id
                LEFT JOIN reviews r ON r.ref=i.ref AND r.version=(
                    SELECT max(last.version) FROM reviews last WHERE last.ref=i.ref
                )
                WHERE {allowed}
                GROUP BY c.rowid ORDER BY updated_at DESC, c.rowid DESC LIMIT ?
            """)
            for item in items:
                total = sum(item[key] for key in _DECISIONS)
                if total != item["count"] or total > MAX_ITEMS:
                    raise RuntimeError("Invalid citation count")
            return items

    def get_search(self, search_id):
        _id(search_id)
        with self._open(searches=True) as db:
            row = db.execute("SELECT * FROM searches WHERE id=?", (search_id,)).fetchone() if db else None
            if not row:
                raise LookupError("Not found")
            return _read_search(row)

    def save_search(self, label, term, source, role):
        label = _label(label)
        validate_search(term, source, role)
        with self._open(write=True, create=True, searches=True) as db:
            same = db.execute("SELECT * FROM searches WHERE label=?", (label,)).fetchone()
            if same:
                # Retries of a successful POST must not create duplicates,
                # and reusing the name must never replace a different search.
                row = _read_search(same)
                if (row["term"], row["source"], row["role"]) == (term, source, role):
                    return row["id"]
                raise ValueError("Saved search name in use")
            if db.execute("SELECT count(*) FROM searches").fetchone()[0] >= MAX_SEARCHES:
                raise ValueError("Saved search limit reached")
            search_id = secrets.token_hex(16)
            db.execute("INSERT INTO searches VALUES(?,?,?,?,?,?)",
                       (search_id, label, term, source, role, _now()))
        return search_id

    def remove_search(self, search_id):
        _id(search_id)
        with self._open(write=True, searches=True) as db:
            if not db:
                raise LookupError("Not found")
            # Clear removed criteria from SQLite's ordinary free space.
            # This does not erase prior backups or a user's browser history.
            db.execute("PRAGMA secure_delete=ON")
            if db.execute("DELETE FROM searches WHERE id=?", (search_id,)).rowcount != 1:
                raise LookupError("Not found")

    def _read_case(self, db, case_id, title, references):
        items = []
        for row in db.execute("SELECT * FROM citations WHERE case_id=? ORDER BY rowid LIMIT ?",
                              (case_id, MAX_ITEMS)):
            record = _read_record(row)
            history = [dict(r) for r in db.execute("""
                SELECT version,decision,note,reviewed_at FROM reviews WHERE ref=? ORDER BY version LIMIT ?
            """, (row["ref"], MAX_REVIEWS))]
            current = history.pop() if history else dict(version=1, decision="unresolved",
                                                          note="", reviewed_at=None)
            items.append(dict(asdict(record), digest=record.digest, ref=row["ref"],
                              saved_at=row["saved_at"], review_history=history, **current))
        case = dict(id=case_id, title=title, count=len(items), items=items)
        if references:
            case.update(references=references, reference_count=len(references))
        if _linked(db):
            self._read_links(db, case)
        return case

    def _read_links(self, db, case):
        # Append-only revision order also preserves first-seen pair order.
        # A missing final exclusion must never resurrect its predecessor.
        groups, successors = {}, {}
        for row in db.execute("SELECT * FROM case_links WHERE case_id=? ORDER BY rowid LIMIT ?",
                              (case["id"], MAX_LINKS * MAX_LINK_VERSIONS + 1)):
            left, right = row["left_ref"], row["right_ref"]
            revision = {key: row[key] for key in _LINK_FIELDS}
            try:
                digest = _link_digest(self._binding, case["id"], left, right, revision)
            except (TypeError, ValueError):
                raise RuntimeError("Invalid saved relationship") from None
            pair = left, right
            if digest != row["fingerprint"] or (pair in successors and successors[pair] != digest):
                raise RuntimeError("Invalid saved relationship")
            successors[pair] = row["successor"]
            groups.setdefault(pair, []).append(revision)
        if any(nxt is not None for nxt in successors.values()):
            raise RuntimeError("Incomplete relationship history")
        if groups:
            case["links"] = []
            for (left, right), revisions in groups.items():
                current = revisions.pop()
                case["links"].append(dict(left=left, right=right, history=revisions, **current))
            try:
                validate_links(case)
            except ValueError:
                raise RuntimeError("Invalid saved relationship") from None

    def get(self, case_id: str):
        _id(case_id)
        with self._open() as db:
            return self._read_case(db, case_id, *self._authorized(db, case_id))

    @staticmethod
    def _new_case(db, title):
        if db.execute("SELECT count(*) FROM cases").fetchone()[0] >= MAX_CASES:
            raise ValueError("Case limit reached")
        case_id = secrets.token_hex(16)
        db.execute("INSERT INTO cases(id,title) VALUES(?,?)", (case_id, title))
        return case_id

    def create(self, title: str, record: Record | None = None) -> str:
        title = _text(title, 100)
        snapshot = None if record is None else _snapshot(record)
        with self._open(write=True, create=True) as db:
            case_id = self._new_case(db, title)
            if snapshot:
                self._save(db, case_id, snapshot)
        return case_id

    def _reference(self, reference):
        from .case_reference import Reference, encode
        if type(reference) is not Reference:
            raise ValueError("Invalid case reference")
        snapshot = encode(reference)
        if not self._permitted(reference.source, reference.scope):
            raise LookupError("Not found")
        return snapshot

    def _append_reference(self, db, case_id, reference, snapshot):
        # The first attachment, guard and schema change all commit or roll back together.
        if not _mixed(db):
            db.execute("ALTER TABLE cases ADD COLUMN reference_guard TEXT")
            db.execute(_REFERENCE_TABLE)
        fingerprint = sha256(snapshot.encode()).hexdigest()
        present = db.execute("SELECT snapshot FROM case_references WHERE case_id=? AND fingerprint=?",
                             (case_id, fingerprint)).fetchone()
        if present:
            if present[0] != snapshot:
                raise RuntimeError("Invalid saved reference")
            return
        entries = [_Dependency(*row) for row in db.execute("""
            SELECT ref, source, scope, fingerprint, saved_at FROM case_references
            WHERE case_id=? ORDER BY rowid
        """, (case_id,))]
        if len(entries) >= MAX_REFERENCES:
            raise ValueError("Reference limit reached")
        entry = _Dependency(secrets.token_hex(16), reference.source, reference.scope, fingerprint, _now())
        db.execute("INSERT INTO case_references VALUES(?,?,?,?,?,?,?)",
                   (entry.ref, case_id, entry.source, entry.scope, fingerprint, entry.saved_at, snapshot))
        db.execute("UPDATE cases SET reference_guard=? WHERE id=?",
                   (_guard(self._binding, case_id, [*entries, entry]), case_id))

    def create_with_reference(self, title, reference):
        title = _text(title, 100)
        snapshot = self._reference(reference)
        with self._open(write=True, create=True) as db:
            case_id = self._new_case(db, title)
            self._append_reference(db, case_id, reference, snapshot)
        return case_id

    def attach(self, case_id, reference, *, expected_case):
        _id(case_id)
        snapshot = self._reference(reference)
        with self._open(write=True) as db:
            current = self._read_case(db, case_id, *self._authorized(db, case_id))
            if not _same_snapshot(current, expected_case):
                raise RuntimeError("Case changed. Reopen the case.")
            self._append_reference(db, case_id, reference, snapshot)
        return case_id

    @staticmethod
    def _save(db, case_id, snapshot):
        fingerprint, body = snapshot
        saved = db.execute("SELECT snapshot FROM citations WHERE case_id=? AND fingerprint=?",
                           (case_id, fingerprint)).fetchone()
        if saved:
            if saved[0] != body:
                raise RuntimeError("Invalid saved citation")
            return False
        if db.execute("SELECT count(*) FROM citations WHERE case_id=?", (case_id,)).fetchone()[0] >= MAX_ITEMS:
            raise ValueError("Citation limit reached")
        db.execute("INSERT INTO citations VALUES(?,?,?,?,?)",
                   (secrets.token_hex(16), case_id, fingerprint, body, _now()))
        return True

    def save(self, case_id, record: Record):
        _id(case_id)
        with self._open(write=True) as db:
            self._authorized(db, case_id)
            return self._save(db, case_id, _snapshot(record))

    def save_selection(self, record: Record, *, case_id=None, title=None,
                       expected_case=None, expected_choices=None):
        """Recheck the authorized destination inside the citation transaction."""
        if ((case_id is None) == (title is None)
                or (expected_case is None) == (expected_choices is None)
                or (case_id is None and expected_case is not None)):
            raise ValueError("Choose one citation destination")
        if case_id is not None:
            _id(case_id)
        else:
            title = _text(title, 100)
        snapshot = _snapshot(record)
        with self._open(write=True, create=title is not None) as db:
            if db is None:
                raise LookupError("Not found")
            if expected_choices is not None:
                available = self._activity(db)
                if not _same_snapshot(available, expected_choices):
                    raise RuntimeError("Case list changed. Compare again.")
                if case_id is not None and not any(row["id"] == case_id for row in available):
                    raise LookupError("Not found")
            if case_id is None:
                case_id = self._new_case(db, title)
            else:
                header = self._authorized(db, case_id)
                if expected_case is not None:
                    current = self._read_case(db, case_id, *header)
                    if not _same_snapshot(current, expected_case):
                        raise RuntimeError("Case changed. Compare again.")
            added = self._save(db, case_id, snapshot)
        return case_id, added

    def relate(self, case_id, left, right, kind, decision, note, version, *, expected_case):
        """Append a private assessment of one unordered pair. Version zero starts it."""
        _id(case_id)
        left, right = sorted((_id(left), _id(right)))
        if left == right or type(version) is not int or version < 0:
            raise ValueError("Invalid relationship")
        note = _link_note(kind, decision, note)
        with self._open(write=True) as db:
            case = self._read_case(db, case_id, *self._authorized(db, case_id))
            if not {left, right} <= _endpoints(case):
                raise LookupError("Not found")
            links = case.get("links", ())
            prior = next((r["version"] for r in links if r["left"] == left and r["right"] == right), 0)
            if version != prior or not _same_snapshot(case, expected_case):
                raise RuntimeError("Relationship or case changed. Reopen the case.")
            if (prior == 0 and len(links) >= MAX_LINKS) or prior >= MAX_LINK_VERSIONS:
                raise ValueError("Relationship limit reached")
            if not _linked(db):
                db.execute(_LINK_TABLE)
            revision = dict(kind=kind, decision=decision, note=note, version=prior + 1, reviewed_at=_now())
            digest = _link_digest(self._binding, case_id, left, right, revision)
            # Only the forward pointer changes, never an earlier decision or explanation.
            if prior and db.execute("""
                    UPDATE case_links SET successor=? WHERE case_id=? AND left_ref=? AND right_ref=?
                    AND version=? AND successor IS NULL""", (digest, case_id, left, right, prior)).rowcount != 1:
                raise RuntimeError("Relationship changed. Reopen the case.")
            db.execute("INSERT INTO case_links VALUES(?,?,?,?,?,?,?,?,?,NULL)",
                       (case_id, left, right, prior + 1, kind, decision, note, revision["reviewed_at"], digest))
        return prior + 1

    def review(self, case_id, ref, decision, note, version: int, *, expected_case=None):
        """Optionally require that all evidence and reviews still match the caller's snapshot."""
        _id(case_id)
        _id(ref)
        note = _text(note, 1000)
        if decision not in _DECISIONS or type(version) is not int or version < 1:
            raise ValueError("Invalid review")
        with self._open(write=True) as db:
            title, references = self._authorized(db, case_id)
            if not db.execute("SELECT 1 FROM citations WHERE case_id=? AND ref=?",
                              (case_id, ref)).fetchone():
                raise LookupError("Not found")
            current = db.execute("SELECT max(version) FROM reviews WHERE ref=?", (ref,)).fetchone()[0] or 1
            # BEGIN IMMEDIATE covers the fresh read and insert. Resolve every
            # identifier against the bound store, never against expected_case.
            if version != current or (expected_case is not None and not _same_snapshot(
                    self._read_case(db, case_id, title, references), expected_case)):
                raise RuntimeError("Review changed. Reopen the case.")
            if current > MAX_REVIEWS:
                raise ValueError("Review limit reached")
            db.execute("INSERT INTO reviews VALUES(?,?,?,?,?)", (ref, current + 1, decision, note, _now()))
