"""Read-only, purpose-limited reporting services. No arbitrary SQL."""
from contextlib import closing
from dataclasses import asdict
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import time

from .finance_wire import (APPS, check_claim, check_search_results, credential, manager_check, receive,
                           require, send, validate, validate_history, validate_labor, validate_revisit)

TABLES = {
    "irs": {"returns", "canonical_by_ein_year", "irs990_contractor_compensation_grp", "officers"},
    "cfor": {"transactions_all", "committee_statement_people", "committee_statements"},
}


def digest(values):
    return hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()


def identity(path, *, closed=True):
    st = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISREG(st.st_mode)
            and st.st_nlink == 1 and not st.st_mode & 0o022)
    if closed:
        require(not any(os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")))
    return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def authorizer(source):
    allowed = TABLES[source]

    def permit(code, table, column, database, origin):
        if not origin and (
                code == sqlite3.SQLITE_SELECT
                or (code == sqlite3.SQLITE_READ and database == "main" and table in allowed)
                or (code == sqlite3.SQLITE_FUNCTION and source == "irs" and column in ("trim", "upper"))):
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    return permit


def report(source, database, release, query, *, action="search"):
    if action == "labor":
        validate_labor(query, source)
        from .finance_olms import search
    elif action == "history":
        validate_history(query, source)
        from .finance_history import history, valid_chain
    elif action == "revisit":
        validate_revisit(query, source)
        from .finance_history import revisit, valid_revisit
    else:
        require(action == "search" and query is not None)
        validate(query, source)
        if source == "irs":
            from .finance_irs import search
        else:
            from .finance_cfor import search
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro&immutable=1",
                                 uri=True, timeout=0.3)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA temp_store=MEMORY")
        db.execute("PRAGMA cache_size=-8192")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2_000_000)
        if action == "labor":
            # This adapter installs its own table/function allowlist and timeout.
            return search(db, query["term"], release, mode=query["mode"], limit=26, offset=query["offset"])
        db.set_authorizer(authorizer(source))
        deadline = time.monotonic() + 2.5
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 4000)
        if action == "revisit":
            rows = revisit(db, release=release, **query)
            require(not rows or valid_revisit(**query, records=rows))
            if time.monotonic() >= deadline:
                raise TimeoutError("Source unavailable")
            return rows
        if action == "history":
            rows = history(db, query["transaction_id"], query["original_id"], release,
                           filer_id=query["filer_id"])
            # A sequence of short indexed statements can run without a
            # progress callback. Keep the same total deadline for the chain.
            if time.monotonic() >= deadline:
                raise TimeoutError("Source unavailable")
            require(not rows or (rows[0].digest == query["digest"] and valid_chain(rows[0], rows)))
            return rows
        options = {"role": query["role"]} if source == "cfor" else {}
        for key in ("year", "exact", "filed_name", "statement_title"):
            if key in query:
                options[key] = query[key]
        rows = search(db, query["term"], release, limit=26, offset=query["offset"], **options)
        check_search_results(query, rows)
        # A search with many short name probes can finish without triggering
        # the progress callback on its last statement.
        if time.monotonic() >= deadline:
            raise TimeoutError("Source unavailable")
        return rows


def workspace_policy(config):
    # Use the deployed application's reviewed schema and binding checks. Only
    # a unique, unsealed personal workspace qualifies. Never enroll on a read.
    module = Path(config["module"])
    code = module.read_bytes()
    require(hashlib.sha256(code).hexdigest() == config["module_digest"])
    spec = importlib.util.spec_from_file_location("cfor_workspace", module)
    workspace = importlib.util.module_from_spec(spec)
    exec(compile(code, str(module), "exec"), workspace.__dict__)
    base = Path(config["review_base"])

    def check(owner):
        try:
            path = workspace.personal_path(base, owner)
            require(path.parent == workspace.users_dir(base) and path.stat().st_uid == os.getuid())
            personal = identity(path, closed=False)
            mapping = identity(workspace.map_path(base), closed=False)
            # The workspace key, unlike the database inode, survives a restore.
            return digest([owner, path.stem]), digest([mapping, personal[:2]])
        except (workspace.WorkspaceError, OSError, sqlite3.Error):
            raise PermissionError("Workspace unavailable") from None
    return check


class Worker:
    def __init__(self, source, config, authorize, workspace, *, recheck=False):
        require(type(recheck) is bool and (not recheck or source == "cfor"))
        self.recheck = recheck
        self.source, self.config, self.authorize = source, config, authorize
        self.database = Path(config["database"])
        self.workspace = workspace
        # Even a rollback to the same file must not revive outstanding forms.
        self.activation = secrets.token_hex(16)

    def scope(self, actor):
        for file, stamp in self.config["pins"].items():
            if identity(Path(file), closed=file == str(self.database)) != stamp:
                raise OSError("Source changed")
        require(str(self.database) in self.config["pins"])
        binding, epoch = self.workspace(actor[0])
        # Keep the durable workspace and citation keys independent of this
        # transient proof of the reader, database and current workspace.
        version = digest(["source-v2", self.source, self.activation, epoch,
                          self.config["pins"][str(self.database)]])
        return [self.config["release"], binding, version]

    def _target(self, actor, action):
        if action not in ("labor_check", "labor"):
            return self.database, self.scope(actor)
        require(self.source == "irs")
        # The secondary pin must never become a prerequisite for a Form 990
        # read. Validate only the separately configured, immutable OLMS file.
        labor = self.config.get("labor")
        if (type(labor) is not dict or set(labor) != {"database", "pin", "release"}
                or type(labor["database"]) is not str or type(labor["pin"]) is not list
                or len(labor["pin"]) != 5 or any(type(v) is not int for v in labor["pin"])
                or type(labor["release"]) is not str or not labor["release"].strip()
                or len(labor["release"]) > 160 or not labor["release"].isprintable()
                or labor["release"] == self.config["release"]):
            raise OSError("Union reporting unavailable")
        database = Path(labor["database"])
        if not database.is_absolute() or database == self.database or str(database) in self.config["pins"]:
            raise OSError("Union reporting unavailable")
        try:
            stamp = identity(database)
        except (OSError, ValueError):
            raise OSError("Union reporting unavailable") from None
        if stamp != labor["pin"]:
            raise OSError("Union source changed")
        binding, _ = self.workspace(actor[0])
        return database, [labor["release"], binding, digest(["olms", stamp])]

    def handle(self, claim):
        check_claim(claim, self.source)
        require(claim["action"] != "revisit" or self.recheck)
        actor = claim["actor"]
        self.authorize(actor)
        database, scope = self._target(actor, claim["action"])
        require(claim["scope"] is None or claim["scope"] == scope)
        rows = []
        if claim["search"] is not None:
            rows = [asdict(r) for r in report(self.source, database, scope[0], claim["search"],
                                              action=claim["action"])]
            self.authorize(actor)
            require((database, scope) == self._target(actor, claim["action"]))
        check_claim(claim, self.source)
        return {"status": 200, "scope": scope, "records": rows}


def serve(source):
    import socket
    import struct
    from concurrent.futures import ThreadPoolExecutor
    from threading import BoundedSemaphore

    require(os.environ.get("LISTEN_PID") == str(os.getpid()) and os.environ.get("LISTEN_FDS") == "1")
    listener = socket.socket(fileno=3)
    require(listener.family == socket.AF_UNIX and listener.getsockname() == "/run/rc-finance-" + source + ".sock"
            and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
    config = json.loads(Path(os.environ["RC_READER_CONFIG"]).read_bytes())
    require(config["source"] == source and config["uid"] == os.getuid() != 0)
    check = manager_check(config["manager"], APPS[source], credential("recheck"))
    key = credential("wire").encode()
    require(key != credential("recheck").encode())
    workspace = (workspace_policy(config) if source == "cfor" else
                 lambda owner: (digest([owner, "irs"]), config["release"]))
    worker = Worker(source, config, check, workspace, recheck=os.environ.get("RC_CAMPAIGN_RECHECK") == "1")
    slots = BoundedSemaphore(4)

    def request(sock):
        try:
            with sock:
                sock.settimeout(6)
                peer = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                require(struct.unpack("3i", peer)[1] == config["client_uid"])
                challenge = secrets.token_bytes(32)
                sock.sendall(challenge)
                claim = receive(sock, key, b"query" + challenge, 4096)
                try:
                    response = worker.handle(claim)
                except PermissionError:
                    response = {"status": 403}
                except Exception:
                    response = {"status": 503}
                send(sock, key, b"reply" + challenge, response)
        finally:
            slots.release()

    with ThreadPoolExecutor(max_workers=4) as pool:
        while True:
            slots.acquire()
            client, _ = listener.accept()
            pool.submit(request, client)


if __name__ == "__main__":
    import sys
    serve(sys.argv[1])
