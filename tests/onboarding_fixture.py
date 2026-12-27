"""Empty, metadata-only publications for portable installer tests."""
from contextlib import closing
import sqlite3

from deploy.console_install import onboarding


def build(key, path, label="demo"):
    if key == "osint":
        path.mkdir(mode=0o700)
        (path / "users").mkdir(mode=0o700)
        marker = path / ".osint-release"
        marker.touch(mode=0o600, exist_ok=False)
        marker.write_bytes(f"rc-osint-v1:{label}\n".encode("ascii"))
        dbfile = path / "owners.sqlite"
    else:
        dbfile = path
    dbfile.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(dbfile)) as db, db:
        for name, cols in onboarding.COLUMNS[key].items():
            db.execute(f"CREATE TABLE {name} ({', '.join(cols.split())})")
        for name, (table, keys) in onboarding.INDEXES.get(key, {}).items():
            unique = "UNIQUE " if name.startswith("uq_") else ""
            db.execute(f"CREATE {unique}INDEX {name} ON {table} ({', '.join(keys.split())})")
    return path
