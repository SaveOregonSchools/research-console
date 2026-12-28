"""Create a disposable published release from closed, fictional test databases."""

from contextlib import closing
from hashlib import sha256
from pathlib import Path
import re
from secrets import token_hex
import sqlite3
from uuid import UUID


def _write(path, data):
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(data)


def build(root: Path, owners: dict[str, Path], release_id: str) -> Path:
    if (not re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,47}", release_id)
            or any(str(UUID(owner)) != owner or not UUID(owner).int for owner in owners)):
        raise ValueError("Invalid fixture selection")
    root.mkdir(mode=0o700)
    users = root / "users"
    users.mkdir(mode=0o700)
    index = root / "owners.sqlite"
    index.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(index)) as db, db:
        db.executescript("""
            CREATE TABLE owners (user_id TEXT PRIMARY KEY NOT NULL, stamp TEXT UNIQUE NOT NULL);
            CREATE TABLE enrollments (user_id TEXT PRIMARY KEY NOT NULL, stamp TEXT UNIQUE NOT NULL);
            CREATE TRIGGER enrolled AFTER INSERT ON owners BEGIN
              INSERT INTO enrollments VALUES (new.user_id, new.stamp);
            END;
            CREATE TRIGGER permanent BEFORE DELETE ON enrollments BEGIN
              SELECT RAISE(ABORT, 'Permanent workspace history');
            END;
            CREATE TRIGGER immutable BEFORE UPDATE ON enrollments BEGIN
              SELECT RAISE(ABORT, 'Permanent workspace history');
            END;
        """)
        for owner, path in owners.items():
            stamp = token_hex(32)
            account = users / owner
            account.mkdir(mode=0o700)
            marker = f"{owner}:{stamp}".encode("ascii")
            _write(account / ".owner", marker)
            scope = sha256(b"rc-private-osint-v1\0" + marker).hexdigest()
            content = path.read_bytes()
            _write(account / "observations.sqlite", content)
            receipt = f"rc-osint-v1:{owner}:{scope}:{release_id}:{sha256(content).hexdigest()}\n"
            _write(account / ".receipt", receipt.encode("ascii"))
            db.execute("INSERT INTO owners VALUES (?,?)", (owner, stamp))
    _write(root / ".osint-release", f"rc-osint-v1:{release_id}\n".encode("ascii"))
    return root
