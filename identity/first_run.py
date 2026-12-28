"""Complete one confirmed fresh setup inside the installed service environment.

The combined installer passes only the reviewed settings through a pipe.
The invitation stays in memory until all offline checks succeed.
"""
from contextlib import closing
import os
from pathlib import Path
import stat
import sys


HERE = Path(__file__).resolve(strict=True).parent
ROOT = HERE.parent
if __name__ == "__main__":
    if not (__debug__ and sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.no_site
            and sys.prefix != sys.base_prefix and sys.version_info[:2] == (3, 14)
            and Path(sys.prefix).resolve() == ROOT / "service"):
        raise SystemExit("Run guided setup from the combined installer.")
    sys.path[:0] = [str(HERE), str(ROOT)]

from deploy.console_install import prepare as op, wizard


def _review_account(setup, state, keys, plan, code):
    """Check the pending administrator and exact grants in the just-created store."""
    from usermgr.store import digest

    store, origin = setup.load(state, keys, verify=True)
    op.require(origin == "https://" + plan["host"], "Account origin changed.")
    installed = {setup.CONSOLE, *plan["modules"], *plan.get("documents", ())}
    allowed = installed if plan["sample_grants"] else {setup.CONSOLE}
    with closing(store.open()) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        users = db.execute("SELECT id FROM users WHERE username=? AND manager=1 AND enabled=1 "
                           "AND password IS NULL AND invitation=? AND expires>?",
                           (setup.username(plan["admin"]), digest(code), setup.now())).fetchall()
        op.require(len(users) == 1 and db.execute("SELECT count(*) FROM users").fetchone()[0] == 1
                   and not db.execute("SELECT 1 FROM sessions").fetchone(), "Unexpected first account.")
        apps = set(map(tuple, db.execute("SELECT id, path, status FROM apps")))
        grants = set(map(tuple, db.execute("SELECT user_id, app_id, role FROM grants")))
        op.require(apps == {(key, setup.ROUTES[key], "active") for key in installed}
                   and grants == {(users[0][0], key, "User") for key in allowed}, "Unexpected initial access.")


def install(plan, kit_pin):
    """Build a new site once. Never enter an upgrade or recovery path here."""
    wizard.validate(plan, installed=True)
    op.require(Path(plan["home"]) == ROOT, "Wrong software home.")
    state, keys, proxy = (Path(plan[k]) for k in ("state", "keys", "proxy"))
    target = ROOT / "candidate"
    kit = ROOT / "ResearchConsole.pyz"
    op.require(op.pin(kit_pin) == op.digest(op.read(kit, 8 * 1024**2)), "Different release kit.")
    op.destination(target)
    import setup_console as setup
    op.require(setup.ROOT == ROOT and setup.HERE == HERE, "Wrong account setup.")
    modules = plan["modules"]
    if plan["sample"]:
        options = dict(sample=True, sample_grants=plan["sample_grants"])
    else:
        options = dict(modules=modules, sources=plan["sources"])
    if "documents" in plan:
        options["connections"] = plan["documents"]
    code = setup.init(state, keys, plan["host"], plan["admin"], **options)
    op.invoke(["-IB", HERE / "setup_console.py", "verify", "--state", state, "--keys", keys],
              "Check the new account store and private folders.")
    settings = state / "host.json"
    approved = op.parse(op.read(settings))
    sample = op.parse(op.read(state / "identity.json"))["sample"]
    op.require((plan["sample"] and op.pin(sample)) or
               (not plan["sample"] and sample is None and approved["sources"] == plan["sources"]),
               "Unexpected data selection.")
    common = ["-IB", ROOT / "deploy/console_install/prepare.py"]
    release = ["--kit", kit, "--sha256", kit_pin]
    op.invoke([*common, "install", *release, "--output", target, "--config", settings, "--modules", *modules],
              "Check publication paths, labels and selected modules.")
    receipt = op.digest(op.read(target / op.RECEIPT))
    for step in ("verify", "check"):
        op.invoke([*common, step, *release, "--target", target, "--pin", receipt],
                  "Check the prepared host and its offline dependencies.")
    # Leave the proxy credential for the operator's separate stage-key step.
    op.invoke(["-IBS", ROOT / "deploy/single_host/profile.py", "render", target / op.PROFILE, proxy],
              "Check the new private proxy destination.")
    record, config, selected = op.current(target, receipt, active=False)
    op.require(record["kit"] == kit_pin and record["previous"] is None and record["action"] == "install"
               and config == approved == op.parse(op.read(settings))
               and selected.keys() == set(modules) and all(v["state"] == "enabled" for v in selected.values()),
               "The selected host changed during setup.")
    _review_account(setup, state, keys, plan, code)
    return dict(receipt=receipt, code=code, sample=sample)


def terminal():
    return (not sys.stdin.isatty() and stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode)
            and sys.stdout.isatty() and sys.stderr.isatty())


def main():
    try:
        op.require(len(sys.argv) == 2 and terminal() and (os.name != "posix" or os.geteuid() != 0),
                   "Use the installer in a private terminal with an unprivileged account.")
        os.umask(0o077)
        raw = sys.stdin.buffer.read(16385)
        op.require(len(raw) <= 16384, "The installation plan is too large.")
        plan = op.parse(raw)
        op.require(raw == op.canonical(plan), "Unexpected installation plan.")
        result = install(plan, sys.argv[1])
        op.require(terminal(), "Use a private terminal.")
        print("Site prepared offline. No services started.")
        print("Retain these checksums independently.")
        print("Host receipt SHA-256", result["receipt"])
        if result["sample"]:
            print("Fictional data SHA-256", result["sample"])
        print("Follow docs/First-install.md under Connect the site to stage the proxy key and connect HTTPS on port 443.")
        if plan.get("documents"):
            print("Follow docs/Document-install.md to configure each protected viewer and the document client. "
                  "No document grants were added.")
        print("First administrator", plan["admin"].lower())
        if plan["sample_grants"]:
            print("User access includes Research Console, Nonprofits and unions, and Oregon campaign finance.")
        else:
            print("Only Research Console User access was granted. Assign module access in Administration.")
        if result["sample"]:
            print("For the fictional exercise, open Contractors and officers with EIN 000000001 and year 2024.")
        print(f"After connecting HTTPS, activate at https://{plan['host']}/usermgr/activate within 24 hours.")
        print("Keep this one-use activation code private. Enter it on that page to set your own passphrase.")
        print(result["code"], flush=True)
        return 0
    except op.Refused as error:
        print("HOLD", error, file=sys.stderr)
    except (KeyboardInterrupt, Exception):
        print("HOLD Check the new paths, account and offline dependencies.", file=sys.stderr)
    print("Keep incomplete files private and offline. Review docs/First-install.md before retrying.",
          file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
