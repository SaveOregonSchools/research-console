"""Opt-in offline rehearsal of a compatible combined installation upgrade.

Use CPython 3.14 -IBS and both verified wheel sets. All accounts, releases,
cases, settings and keys are created under a new temporary directory. The
Flask test client uses WSGI directly. No listeners or network are required.
"""
import argparse
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
from secrets import token_hex, token_urlsafe
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch
from uuid import UUID, uuid4
from zipfile import BadZipFile, ZipFile


SCRIPT = Path(__file__).resolve(strict=True)
CAPTURE_RELEASE = "fictional-upgrade"


def offline(event, args):
    if event in ("socket.connect", "socket.bind", "socket.getaddrinfo", "socket.gethostbyname"):
        raise PermissionError("No network in the offline upgrade rehearsal")


def member(home, action):
    """Use the installed account service. Only a private pipe carries the session."""
    import identity_signin_lab as lab
    import setup_console
    tmp = Path.cwd()
    roots = tmp / "state", tmp / "keys"
    if action == "activate":
        code = setup_console.init(*roots, lab.NAME, lab.MANAGER, sample=True)
    store, origin = setup_console.load(*roots)
    assert origin == lab.ACCOUNT and setup_console.ROOT == home
    client = setup_console.application(store, origin=origin).test_client()

    class Forms:
        def request(self, path, data=None, *, status=200, redirect=None):
            method = "GET" if data is None else "POST"
            reply = client.open(path, base_url=origin, method=method, data=data,
                                headers={"Origin": origin} if data else {})
            assert reply.status_code == status, (method, path, reply.status_code)
            if redirect:
                assert reply.location == redirect
            return reply.text

    forms = Forms()
    cookie = "__Secure-usermgr"
    scope = dict(domain=lab.NAME, path="/usermgr/")
    if action == "activate":
        activate, setup = "/usermgr/activate", "/usermgr/setup"
        password = token_urlsafe(36)
        forms.request(activate, dict(csrf=lab.field(forms.request(activate), "csrf"), username=lab.MANAGER, code=code),
                      status=303, redirect=setup)
        forms.request(setup, dict(csrf=lab.field(forms.request(setup), "csrf"), password=password, repeat=password),
                      status=303, redirect=lab.LAUNCH + "?handoff=1")
        lab.Browser.grant(forms, "irs990", "cfor")
        forms.request("/usermgr/launch/cfor", status=303, redirect=origin + lab.MOUNT + "/module/cfor")
        sys.stdout.write(client.get_cookie(cookie, **scope).value)
    else:
        client.set_cookie(cookie, sys.stdin.read(), **scope)
        forms.request("/usermgr/administration")
        if action == "withdraw":
            lab.Browser.grant(forms, "irs990")
        forms.request("/usermgr/launch/cfor", status=403)
        forms.request("/usermgr/launch/irs990", status=303, redirect=origin + lab.MOUNT + "/module/irs990")


def publish_capture(owner):
    """Give the synthetic account a detached data publication, without an OSINT grant."""
    import runpy
    assert str(UUID(owner)) == owner
    publisher = runpy.run_path(str(SCRIPT.parents[1] / "prepare_osint.py"))
    tmp = Path.cwd()
    with TemporaryDirectory(dir=tmp) as scratch:
        source = Path(scratch)
        stamp = token_hex(32)
        index = source / "owners.sqlite"
        index.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(index)) as db, db:
            for table in ("owners", "enrollments"):
                db.execute(f"CREATE TABLE {table}(user_id TEXT PRIMARY KEY NOT NULL, stamp TEXT UNIQUE NOT NULL)")
                db.execute(f"INSERT INTO {table} VALUES (?,?)", (owner, stamp))
        (source / "users").mkdir(mode=0o700)
        folder = source / "users" / owner
        folder.mkdir(mode=0o700)
        publisher["_write"](folder / ".owner", f"{owner}:{stamp}".encode("ascii"))
        cache = folder / "osint_cache.db"
        cache.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(cache)) as db, db:
            db.executescript(publisher["_SCHEMA"])
            db.execute("INSERT INTO item_matches VALUES (1,71,1)")
            db.execute("INSERT INTO query_runs VALUES (1,'X API','x_recent_search','ok')")
            db.execute("INSERT INTO osint_items VALUES (71,'X','GET /2/tweets/search/recent','901001','801001',"
                       "'MapleDesk','Maple & Ridge','2025-02-12T09:30:00Z','2025-03-01T13:12:04.321+00:00',?)",
                       (sha256(b"fictional capture").hexdigest(),))
        roster = f"rc-osint-offline-v1:{CAPTURE_RELEASE}\n{owner} {sha256(cache.read_bytes()).hexdigest()}\n"
        publisher["_write"](source / ".osint-offline", roster.encode("ascii"))
        publisher["prepare"](source, tmp / "captures", CAPTURE_RELEASE)


def check_capture(owner):
    from research_console import module_osint, module_osint_store
    store = module_osint_store.Store(Path.cwd() / "captures", CAPTURE_RELEASE)
    binding = store.resolve(owner, verify_file=True)
    reports = module_osint.CaptureReports(binding.database, CAPTURE_RELEASE, binding.scope)
    row, = reports.run("captures", {}).rows
    assert row[0] == "71" and row[3:5] == ("901001", "MapleDesk")
    try:
        store.resolve(str(uuid4()), verify_file=True)
    except RuntimeError as exc:
        assert str(exc) == "Source unavailable"
    else:
        raise AssertionError("Unrelated owner received a private publication")


def incompatible_cases(source, reader, visible):
    """Challenge the rollback reader with an unknown schema on a disposable copy only."""
    assert source == Path.cwd() / "state/cases" and source.resolve(strict=True) == source
    original = snapshot(source)
    with TemporaryDirectory(dir=Path.cwd()) as scratch:
        clone = shutil.copytree(source, Path(scratch) / "cases")
        item, = (clone / "module-cases-v1").glob("*.sqlite3")
        prior = source / item.relative_to(clone)
        assert item in snapshot(clone) and prior in original and not item.samefile(prior)
        vault = reader(clone)
        assert vault.list_cases() == visible
        with closing(sqlite3.connect(item.as_uri() + "?mode=rw", uri=True)) as db, db:
            db.execute("CREATE TABLE unsupported_case_format (id INTEGER PRIMARY KEY)")
        altered = snapshot(clone)
        assert altered[item] != original[prior]
        for operation in (vault.list_cases, lambda: vault.create("Must be refused")):
            try:
                operation()
            except RuntimeError as exc:
                assert str(exc) == "Unknown case schema"
            else:
                raise AssertionError("Rollback reader accepted an incompatible case schema")
            assert snapshot(clone) == altered
    assert snapshot(source) == original


def cases(candidate, action):
    """Exercise the installed case format with synthetic report observations."""
    from usermgr.store import Store, digest, now
    from research_console import case_reference, module_vault
    assert Path(module_vault.__file__).is_relative_to(candidate / "release/runtime")
    settings = json.loads((candidate / "profile.json").read_bytes())
    tmp = Path.cwd()
    store = Store(tmp / "state/accounts/users.db", tmp / "keys/usermgr.key")
    session = digest(sys.stdin.read())
    with closing(store.open()) as db:
        db.execute("PRAGMA query_only=ON")
        owner = db.execute("SELECT user_id FROM sessions WHERE digest=? AND expires>?", (session, now())).fetchone()[0]
        grants = dict(db.execute("SELECT app_id,role FROM grants WHERE user_id=?", (owner,)))
    expected = {"research-console", "irs990"} | ({"cfor"} if action == "first" else set())
    assert grants == dict.fromkeys(expected, "User")
    if action == "first":
        publish_capture(owner)
    check_capture(owner)
    case_root = Path(settings["cases"])

    def library(uid, root=case_root):
        return module_vault.ModuleVault(root, settings["installation"], uid,
                                       permits=lambda source, scope: source in grants and scope == "public",
                                       recheck=lambda: "research-console" in grants)

    vault = library(owner)
    titles = ("First inquiry", "Later inquiry")
    if action in ("first", "later"):
        index = 0 if action == "first" else 1
        assert len(vault.list_cases()) == index
        actor = [owner, grants["irs990"], token_urlsafe(32)]
        key = token_urlsafe(32)
        fields = dict(title="Fictional contractor", locator="ngo_contractors_out · Filer EIN 000000001 · Filing ID F1",
                      version="Report observation · Tax year 2024", detail="Reported compensation · $125,000.00")
        ticket = case_reference.issue_result("irs990", fields, actor, key)
        reference = case_reference.redeem_result(ticket, "irs990", actor, key, time.time())[0]
        vault.create_with_reference(titles[index], reference)
    visible = vault.list_cases()
    assert {item["title"] for item in visible} == set(titles[:1] if action == "first" else titles)
    for item in visible:
        reference, = vault.get(item["id"])["references"]
        assert "Filing ID F1" in reference["locator"] and "$125,000.00" in reference["detail"]
    assert library(str(uuid4())).list_cases() == []
    if action == "refuse":
        incompatible_cases(case_root, lambda root: library(owner, root), visible)


def fixture():
    sys.addaudithook(offline)
    home, candidate = map(Path, sys.argv[2:4])
    action = sys.argv[4]
    sys.path[:0] = [str(home / "identity"), str(home), str(SCRIPT.parent)]
    if action in ("activate", "withdraw", "resume"):
        member(home, action)
    else:
        sys.path.insert(0, str(candidate / "release/runtime"))
        cases(candidate, action)


def snapshot(*roots):
    """Compare every regular file, including settings, secrets and the closed encrypted store."""
    result = {}
    for root in roots:
        for item in (root,) if root.is_file() else root.rglob("*"):
            assert item.resolve(strict=True) == item and not item.is_symlink()
            if item.is_file():
                assert item.stat().st_nlink == 1
                result[item] = sha256(item.read_bytes()).digest()
    return result


def previous(options, output):
    """Authenticate the complete archive and the unique inner kit before any invocation."""
    from deploy.console_install import bootstrap, bundle, prepare as op
    limit = bootstrap.limit(bundle.IDENTITY)
    try:
        raw = op.read(options.previous_bundle, limit)
        op.require(op.digest(raw) == op.pin(options.previous_pin), "Previous installer digest mismatch.")
        with ZipFile(BytesIO(raw)) as archive:
            names = archive.namelist()
            bootstrap.validate_members(names)
            op.require({bootstrap.ACCOUNTS, "__main__.py", bootstrap.KIT} <= set(names),
                       "Expected a combined installer.")
            kit = archive.getinfo(bootstrap.KIT)
            op.require(0 < kit.file_size <= 8 * 1024**2
                       and op.digest(archive.read(kit)) == op.pin(options.previous_kit_pin),
                       "Previous kit digest mismatch.")
        with output.open("xb") as saved:
            saved.write(raw)
        op.require(op.digest(op.read(output, limit)) == options.previous_pin, "Installer copy changed.")
    except (OSError, ValueError, RuntimeError, op.Refused, BadZipFile):
        raise SystemExit("HOLD Verify the original combined installer, private paths and both digests.") from None
    return options.previous_pin, options.previous_kit_pin


def exercise(tmp, options):
    from deploy.console_install import bootstrap, bundle, prepare as op
    state, keys = tmp / "state", tmp / "keys"
    environment = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR",
                                              "PROCESSOR_ARCHITECTURE") if k in os.environ}
    environment["PIP_CONFIG_FILE"] = os.devnull

    def run(*args, secret=b"", refused=None):
        child = subprocess.run(args, input=secret, cwd=tmp, env=environment, timeout=420,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE if refused else None)
        if refused:
            assert child.returncode == 1 and refused in child.stderr
        else:
            child.check_returncode()
        return child.stdout

    def install(name, *, prior=False):
        installer, home = tmp / (name + ".pyz"), tmp / name
        if prior:
            pin, kit = previous(options, installer)
            print("PASS previous installer and embedded kit checked before execution", flush=True)
        else:
            pin, kit = bundle.build(options.wheels, installer, identity_wheels=options.identity_wheels)
        assert op.digest(op.read(installer, bootstrap.limit(bundle.IDENTITY))) == pin
        assert kit.encode() in run(sys.executable, "-IBS", installer, "--inspect")
        run(sys.executable, "-IBS", installer, "--home", home)
        assert op.digest(op.read(home / bootstrap.KIT, 8 * 1024**2)) == kit
        return home, kit

    original = bundle.builder.host._read

    def changed(root, name):
        content = original(root, name)
        return content + b"\n/* upgrade rehearsal */\n" if name.endswith("static/modules.css") else content

    first, a = install("first", prior=options.previous_bundle is not None)
    if options.previous_bundle is not None:
        second, b = install("second")
    else:
        with patch.object(bundle.builder.host, "_read", side_effect=changed):
            second, b = install("second")
    if a == b:
        raise SystemExit("HOLD Supply a previous version with a distinct compatible report kit.")
    print("PASS two distinct offline bundles and clean service environments", flush=True)
    roots = ("--state", state, "--keys", keys)
    initial, updated, rollback = first / "candidate", second / "candidate", tmp / "rollback"

    def python(home):
        return home / ("service/Scripts/python.exe" if os.name == "nt" else "service/bin/python")

    def visit(home, candidate, action, session=b""):
        return run(python(home), "-IB", "-c", "import runpy,sys; runpy.run_path(sys.argv[1])['fixture']()",
                   SCRIPT, home, candidate, action, secret=session)

    def phase(home, pin, action, *args, refused=None):
        return run(python(home), "-IB", home / "deploy/console_install/prepare.py", action,
                   "--kit", home / bootstrap.KIT, "--sha256", pin, *args, refused=refused)

    def stage(home, pin, action, candidate, *baseline):
        run(python(home), "-IB", home / bootstrap.ACCOUNTS, "verify", *roots)
        sources = ("--config", state / "host.json", "--modules", "irs990", "cfor") if action == "install" else ()
        text = phase(home, pin, action, "--output", candidate, *baseline, *sources)
        receipt = op.digest(op.read(candidate / op.RECEIPT))
        assert receipt.encode() in text
        target = ("--target", candidate, "--pin", receipt)
        phase(home, pin, "verify", *target)
        phase(home, pin, "check", *target, *baseline)
        for step in ("render", "stage-key"):
            run(python(home), "-IBS", home / "deploy/single_host/profile.py", step, candidate / "profile.json",
                candidate.parent / (candidate.name + "-proxy"))
        return "--current", candidate, "--current-pin", receipt

    session = visit(first, initial, "activate")
    assert re.fullmatch(rb"[a-zA-Z0-9_-]{43}", session)
    current = stage(first, a, "install", initial)
    visit(first, initial, "first", session)
    captures = tmp / "captures"
    fixed = [state / "host.json", state / "identity.json", state / "client", state / "rc-fictional",
             captures, keys, initial]
    retained = snapshot(*fixed)
    before = snapshot(state, keys, initial)
    phase(second, b, "upgrade", "--output", updated, *current[:-1], "0" * 64, refused=b"receipt mismatch")
    assert not updated.exists()
    next_site = stage(second, b, "upgrade", updated, *current)
    assert snapshot(state, keys, initial) == before
    visit(second, updated, "withdraw", session)
    visit(second, updated, "later", session)
    print("PASS account activation, original session, compatible upgrade, grant withdrawal and later citation", flush=True)

    phase(second, b, "rollback", "--output", rollback, *next_site, refused=b"immediately preceding")
    assert not rollback.exists()
    stale = tmp / "stale"
    old = stage(first, a, "rollback", stale, *next_site)
    run(python(second), "-IBS", second / bootstrap.KIT, "disable", "--root", updated / "release", "cfor")
    phase(first, a, "check", "--target", stale, "--pin", old[-1], *next_site, refused=b"Current selections changed")
    print("PASS wrong receipt, wrong rollback kit and stale selection refused", flush=True)
    before = snapshot(state, keys, updated)
    restored = stage(first, a, "rollback", rollback, *next_site)
    assert snapshot(state, keys, updated) == before and snapshot(*fixed) == retained
    assert op.selections(rollback / "release/registry")["cfor"]["state"] == "disabled"
    allowed = op.read(tmp / "rollback-proxy/nginx.conf").split(b"set $rc_single_action")[1]
    assert b"module/irs990/" in allowed and b"module/cfor/" not in allowed
    visit(first, rollback, "resume", session)
    visit(first, rollback, "refuse", session)
    print("PASS rollback kept newer evidence, current grants, disabled module and original settings", flush=True)
    print("PASS incompatible case reads and edits refused on a detached copy, originals unchanged", flush=True)

    # Restore detached copies only at the disposable paths bound into the profiles.
    recovered = (state, keys, rollback, captures)
    before = snapshot(*recovered)
    for root in recovered:
        saved = tmp / ("closed-" + root.name)
        assert root.resolve(strict=True) == root and root.parent == tmp and not os.path.lexists(saved)
        root.rename(saved)
        shutil.copytree(saved, root)
        assert all(not item.samefile(root / item.relative_to(saved)) for item in saved.rglob("*") if item.is_file())
    assert snapshot(*recovered) == before
    run(python(first), "-IB", first / bootstrap.ACCOUNTS, "verify", *roots)
    phase(first, a, "check", "--target", rollback, "--pin", restored[-1], *next_site)
    visit(first, rollback, "resume", session)
    visit(first, rollback, "read", session)
    assert snapshot(*fixed) == retained
    print("PASS recovered private publication, verified receipt, owner mapping and unrelated owner denial")
    print("PASS detached cold copy, encrypted account verification, session, case isolation and both citations")


if __name__ == "__main__":
    if not (__debug__ and sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.no_site
            and sys.version_info[:2] == (3, 14) and (os.name != "posix" or os.geteuid() != 0)):
        raise SystemExit("Use an unprivileged account with CPython 3.14 -IBS.")
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("wheels", "identity-wheels", "parent"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--previous-bundle", type=Path, help="trusted earlier combined installer to run offline")
    parser.add_argument("--previous-pin", help="independent SHA-256 of the earlier installer")
    parser.add_argument("--previous-kit-pin", help="independent SHA-256 of its embedded report kit")
    options = parser.parse_args()
    supplied = (options.previous_bundle, options.previous_pin, options.previous_kit_pin)
    if any(value is not None for value in supplied) and not (
            options.previous_bundle and options.previous_bundle.suffix == ".pyz"
            and options.previous_bundle.is_absolute()
            and all(re.fullmatch("[0-9a-f]{64}", value or "") for value in supplied[1:])):
        parser.error("Supply a trusted absolute .pyz path and both lowercase SHA-256 values together.")
    sys.path.insert(0, str(SCRIPT.parents[1]))
    from deploy.console_install import prepare
    prepare.plain(options.parent, directory=True)
    os.umask(0o077)
    sys.addaudithook(offline)
    with TemporaryDirectory(prefix="rc-upgrade-", dir=options.parent) as tmp:
        exercise(Path(tmp).resolve(strict=True), options)
