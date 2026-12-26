"""Build a new private metadata release from a closed, operator-verified offline copy.

This checkout utility is separate from the web package. It has no native
workspace provisioning, live database discovery or provider dependencies.
"""

import argparse
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import re
import sqlite3
import sys
from uuid import UUID

if __name__ == "__main__":
    if not sys.flags.isolated or not sys.flags.dont_write_bytecode:
        raise SystemExit("Use the Research Console environment with -I -B")
    sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))

from research_console import module_osint as reports, module_osint_store as store
from research_console.module_snapshot import Snapshot


_SCHEMA = """
CREATE TABLE item_matches (id INTEGER PRIMARY KEY, item_id INTEGER UNIQUE, query_run_id INTEGER);
CREATE TABLE query_runs (id INTEGER PRIMARY KEY, provider TEXT, plugin_key TEXT, status TEXT);
CREATE TABLE osint_items (
    id INTEGER PRIMARY KEY, platform TEXT, source_api TEXT, platform_item_id TEXT,
    author_id TEXT, author_handle TEXT, author_display_name TEXT, created_at TEXT,
    captured_at_utc TEXT, content_hash TEXT
);
"""


def _write(path, data):
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(data)


def _roster(source, release):
    # Explicit owner selection and a trusted source digest per owner.
    file = source / ".osint-offline"
    size = file.lstat().st_size
    store._require(0 < size <= 1024 * 1024)
    _, data = store._small(file, size)
    heading, *entries = data.decode("ascii").splitlines()
    store._require(heading == "rc-osint-offline-v1:" + release and entries)
    owners = {}
    for line in entries:
        owner, digest = line.split(" ")
        store._require(str(UUID(owner)) == owner and UUID(owner).int and owner not in owners
                       and re.fullmatch("[a-f0-9]{64}", digest))
        owners[owner] = digest.encode("ascii")
    return owners


def _verified(source, owner, release, expected):
    path = source / "users" / owner
    for folder in (source, source / "users", path):
        store._signature(folder.lstat(), directory=True)
        store._require(folder.resolve(strict=True) == folder)
    registry, entry = store._mapping(source / "owners.sqlite", owner, release)
    marker_id, marker = store._small(path / ".owner", 101)
    store._require(marker == entry)
    cache = path / "osint_cache.db"
    identity = store._database(cache)
    store._require(store._checksum(cache, identity) == expected)
    return registry.release(), marker_id, marker, identity


def _project(snapshot, target):
    """Retain eligible identifiers, safe labels and timestamps only.

    The local match order survives. No original run IDs, query arguments,
    hidden provider names, post bodies or raw payloads enter the release.
    """
    target.touch(mode=0o600, exist_ok=False)
    with snapshot.open(set(reports._COLUMNS), columns=reports._COLUMNS) as source:
        selected = list(reports._read(source, None, "", ""))
    with closing(sqlite3.connect(target)) as db, db:
        db.executescript(_SCHEMA)
        for seq, (key, row, plugin, handle, name) in enumerate(reversed(selected), 1):
            db.execute("INSERT INTO item_matches VALUES (?,?,?)", (seq, key, seq))
            db.execute("INSERT INTO query_runs VALUES (?,?,?,'ok')", (seq, row.provider, plugin))
            db.execute("INSERT INTO osint_items VALUES (?,?,?,?,?,?,?,?,?,?)", (
                key, row.platform, row.source_api, row.platform_item_id, row.author_id, handle, name,
                row.created_at, row.captured_at_utc, row.content_hash))
    return store._checksum(target, store._database(target))


def prepare(source: Path, destination: Path, release: str):
    """Never edit input, replace output or authorize a user by name."""
    store.Store(source, release)
    result = store.Store(destination, release)
    if (destination.is_relative_to(source) or source.is_relative_to(destination)
            or destination.parent.resolve(strict=True) != destination.parent
            or source.resolve(strict=True) != source):
        raise ValueError("Choose separate private local paths")
    store._signature(source.lstat(), directory=True)
    store._signature(destination.parent.lstat(), directory=True)
    store._absent(destination)
    store._absent(source / ".osint-release")
    owners = _roster(source, release)
    destination.mkdir(mode=0o700)
    users = destination / "users"
    users.mkdir(mode=0o700)
    index = destination / "owners.sqlite"
    index.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(index)) as db, db:
        db.executescript("""
            CREATE TABLE owners(user_id TEXT PRIMARY KEY NOT NULL, stamp TEXT UNIQUE NOT NULL);
            CREATE TABLE enrollments(user_id TEXT PRIMARY KEY NOT NULL, stamp TEXT UNIQUE NOT NULL);
        """)
        for owner, expected in owners.items():
            before = _verified(source, owner, release, expected)
            folder = users / owner
            folder.mkdir(mode=0o700)
            snapshot = Snapshot(source / "users" / owner / "osint_cache.db", release)
            digest = _project(snapshot, folder / "observations.sqlite")
            store._require(_verified(source, owner, release, expected) == before)
            marker = before[2]
            _write(folder / ".owner", marker)
            scope = sha256(b"rc-private-osint-v1\0" + marker).hexdigest()
            prefix = f"rc-osint-v1:{owner}:{scope}:{release}:".encode("ascii")
            _write(folder / ".receipt", prefix + digest + b"\n")
            for table in ("owners", "enrollments"):
                db.execute(f"INSERT INTO {table} VALUES (?,?)", (owner, marker[37:].decode("ascii")))
    store._require(_roster(source, release) == owners)
    # Publish only after every requested owner has passed the input checks.
    _write(destination / ".osint-release", f"rc-osint-v1:{release}\n".encode("ascii"))
    for owner in owners:
        binding = result.resolve(owner, verify_file=True)
        reports.CaptureReports(binding.database, release, binding.scope).run("captures", {})
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--release", required=True)
    args = parser.parse_args(argv)
    try:
        prepare(args.source, args.destination, args.release)
    except (ValueError, RuntimeError, OSError, sqlite3.Error):
        print("Private release verification failed. Keep the previous release and use a new destination.",
              file=sys.stderr)
        return 1
    print("Private capture metadata prepared and checked. No module or account settings changed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
