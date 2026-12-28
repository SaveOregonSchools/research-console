"""First installation and local recovery for Research Console. No shared password."""
import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import sys
from uuid import UUID, uuid4

HERE = Path(__file__).resolve(strict=True).parent
ROOT = HERE.parent
if __name__ == "__main__":
    if not (__debug__ and sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.no_site
            and sys.prefix != sys.base_prefix and sys.version_info[:2] == (3, 14)):
        raise SystemExit("Use the installed CPython 3.14 environment with -IB.")
    sys.path[:0] = [str(HERE), str(ROOT)]

from deploy.console_install import documents, prepare
from deploy.single_host import profile
from usermgr import _app_ports, libraries
from usermgr.__main__ import change, check
from usermgr.apps import CONSOLE, ROUTES, check_pair, console_assigned, grant, reserve
from usermgr.console import application as account_service
from usermgr.store import Store, audit, keygen, new_file, now, username

NAMES = {"irs990": "Nonprofits and unions", "cfor": "Oregon campaign finance",
         "legiview": "Legislature", "edscanner": "Education", "osint": "Open source intelligence"}
PORTS = {"irs990": 8446, "cfor": 8447, "legiview": 8451, "edscanner": 8450, "osint": 8452,
         CONSOLE: 8453}
require = profile.require


def roots(state, keys, *, fresh=False):
    for directory in (state, keys):
        prepare.local(directory)
    profile.separate([ROOT, state, keys])
    for directory in (state, keys):
        profile.plain(directory.parent, folder=True, private=True)
        if fresh:
            require(not os.path.lexists(directory), "use new private locations")
        else:
            profile.plain(directory, folder=True, private=True)
    profile.private_acl([d.parent if fresh else d for d in (state, keys)])


def init(state, keys, host, admin, *, modules=(), sample=False, port=15250,
         sources=None, sample_grants=False, connections=None):
    """Only new roots. Never infer an installation from environment variables."""
    name = username(admin)
    roots(state, keys, fresh=True)
    manager = "https://" + host
    config = dict(manager=manager, origin=manager, port=port, installation=str(uuid4()),
                  cases=str(state / "cases"), proxy_file=str(state / "client" / "proxy.key"),
                  directory_file=str(state / "client" / "directory.key"), sources={})
    profile.addresses(config)
    require(type(sample) is bool and (not sample or (not modules and sources is None)),
            "sample requires a dedicated installation")
    require(type(sample_grants) is bool and (not sample_grants or sample is True),
            "training access requires the dedicated sample")
    modules = ("irs990", "cfor") if sample else tuple(modules)
    require(modules and set(modules) <= NAMES.keys() and len(modules) == len(set(modules)),
            "choose distinct modules")
    if sources is not None:
        config["sources"] = sources
        prepare.inputs(config, modules, ROOT)
        profile.separate([ROOT, state, keys, *(Path(item["path"]) for item in sources.values())])
    searches = () if connections is None else documents.selection(connections)
    require(not searches or not sample and sources is not None, "only new sites with published data")
    ports = {ROUTES[m]: PORTS[m] for m in (CONSOLE, *modules)}
    ports.update({ROUTES[k]: documents.PORTS[k] for k in searches})
    # Keep the distinct registration numbers for the directory and grant
    # checks. They are not public listeners for integrated modules.
    policy = dict(origin=manager, ports=ports, sample=None, site_443=True)
    for d in (state, keys, state / "accounts", state / "cases", state / "client"):
        d.mkdir(mode=0o700)
        profile.plain(d, folder=True, private=True)
    profile.private_acl([state, keys, state / "accounts", state / "cases", state / "client"])
    if sample:
        from research_console import sample_investigation
        folder = state / "rc-fictional"
        policy["sample"] = sample_investigation.create(folder)
        config.update(sample_investigation.verify(folder, policy["sample"]))
    for field in ("proxy_file", "directory_file"):
        new_file(Path(config[field]), secrets.token_urlsafe(32).encode("ascii"))
    policy["directory"] = sha256(profile.read(Path(config["directory_file"]), 43, private=True)).hexdigest()
    if searches:
        policy["documents"] = documents.initialize(keys, searches)
    key = keys / "usermgr.key"
    keygen(key)
    store = Store(state / "accounts/users.db", key)
    uid, code = store.initialize(name)
    with store.transaction() as db:
        labels = NAMES | documents.NAMES | {CONSOLE: "Research Console"}
        for m in (CONSOLE, *modules, *searches):
            reserve(db, m, ROUTES[m], labels[m])
            db.execute("UPDATE apps SET status='active' WHERE id=? AND status='pending'", (m,))
            audit(db, "console", "Installed module", m)
        # Only an explicit opt-in on a new fictional site can seed source
        # access. Each grant is individually audited and revocable.
        for app_id in ((CONSOLE, *modules) if sample_grants else (CONSOLE,)):
            db.execute("INSERT INTO grants VALUES(?,?,'User')", (uid, app_id))
            audit(db, "console", "Granted User", f"{name} / {app_id}")
    profile.write_new(state / "host.json", profile.encode(config))
    profile.write_new(state / "identity.json", profile.encode(policy))
    return code


def verify_client(state, policy, sample):
    """Check this installation's own client settings, without opening report data."""
    folders = [state / "cases", state / "client"]
    proxy, directory = (state / "client" / name for name in ("proxy.key", "directory.key"))
    host = state / "host.json"
    for folder in folders:
        profile.plain(folder, folder=True, private=True)
    for path in (host, proxy, directory):
        profile.plain(path, private=True)
    profile.private_acl([*folders, host, proxy, directory])
    cfg = prepare.parse(profile.read(host, private=True))
    expected = policy["origin"] if policy.get("site_443") else policy["origin"] + ":8453"
    require(cfg.keys() == prepare.CONFIG and type(cfg["sources"]) is dict
            and cfg["manager"] == policy["origin"] and cfg["origin"] == expected
            and cfg["proxy_file"] == str(proxy) and cfg["directory_file"] == str(directory)
            and cfg["cases"] == str(state / "cases"), "different account and reporting settings")
    profile.addresses(cfg)
    ident = UUID(cfg["installation"])
    require(ident.int and str(ident) == cfg["installation"], "installation ID")
    if sample is not None:
        require(sample == {k: cfg[k] for k in ("installation", "sources")}, "unexpected training data")
    # A fresh real installation can be verified before publications are attached.
    if cfg["sources"]:
        modules = {profile.SOURCES[k] for k in cfg["sources"]}
        require(all(ROUTES[m] in policy["ports"] for m in modules), "unregistered source")
        prepare.inputs(cfg, modules, ROOT)
    first, second = (profile.read(path, 43, private=True) for path in (proxy, directory))
    require(all(re.fullmatch(rb"[A-Za-z0-9_-]{43}", key) for key in (first, second))
            and not secrets.compare_digest(first, second)
            and secrets.compare_digest(sha256(second).hexdigest(), policy["directory"]),
            "review client credentials")


def load(state, keys, *, verify=False):
    roots(state, keys)
    files = [state / "identity.json", state / "accounts/users.db", keys / "usermgr.key"]
    profile.plain(state / "accounts", folder=True, private=True)
    for file in files:
        profile.plain(file, private=True)
    profile.private_acl([state / "accounts", *files])
    policy = prepare.parse(profile.read(files[0], private=True))
    fields = {"origin", "ports", "directory", "sample"}
    require(set(policy) == fields or
            (set(policy) in (fields | {"site_443"}, fields | {"site_443", "documents"})
             and policy["site_443"] is True), "unexpected policy")
    prepare.pin(policy["directory"])
    origin = policy["origin"]
    profile.addresses(dict(manager=origin, origin=origin + ":8453", port=15250))
    ports = _app_ports(json.dumps(policy["ports"]), 443)
    require(ports and ports.get(ROUTES[CONSOLE]) == 8453
            and all(ports.get(ROUTES[m], p) == p for m, p in PORTS.items())
            and all(port >= 1024 and port != 5190 for port in ports.values()), "review origins")
    sample = None
    if policy["sample"] is not None:
        from research_console import sample_investigation
        sample = sample_investigation.verify(state / "rc-fictional", policy["sample"])
    if verify:
        profile.source_offer(ROOT)
        verify_client(state, policy, sample)
    store = Store(files[1], files[2])
    hashes = documents.rechecks(policy) if "documents" in policy else {}
    bindings = libraries.configured(store, policy)
    for key, binding in bindings.items():
        if not binding["retired"]:
            ports["/" + key + "/"] = binding["port"]
            hashes[key] = binding["recheck_sha256"]
    os.environ["USERMGR_APP_PORTS"] = json.dumps(ports)
    os.environ["USERMGR_RECHECK_HASHES"] = json.dumps({CONSOLE: policy["directory"], **hashes})
    os.environ["RC_SITE_443"] = "1" if policy.get("site_443") else "0"
    os.environ.pop("RC_CLEAR_NATIVE_COOKIES", None)
    return store, origin


def application(store, *, origin):
    """Launch built-in reports on the Console host in a new installation."""
    from flask import abort, g, redirect, render_template_string, request

    offer = profile.source_offer(ROOT)
    app = account_service(store, origin=origin)
    if app.config["RC_SITE_443"]:
        libraries.install(app, store)
    app.jinja_env.globals["software_source"] = offer
    suffix = "" if app.config["RC_SITE_443"] else ":" + str(app.config["APP_PORTS"][ROUTES[CONSOLE]])
    console = origin + suffix + ROUTES[CONSOLE]

    @app.before_request
    def native_launch():
        # The account service has authenticated the request and opened its
        # transaction. Leave connected services and signed-out flows alone.
        if request.endpoint != "apps.launch" or not g.get("user"):
            return
        module = request.view_args["app_id"]
        if module not in NAMES:
            return
        role = grant(module)
        if not role or role["path"] != ROUTES[module] or not console_assigned():
            abort(403)
        if request.method == "HEAD":
            return "", 204
        # The report host checks both grants again. No legacy port is open,
        # and a module deep link never auto-redirects back to sign-in.
        g.launch_path = ROUTES[CONSOLE]
        target = console + "module/" + module
        if request.args.get("handoff") == "1":
            return render_template_string(
                '<!doctype html><html lang="en"><head><meta charset="utf-8">'
                '<meta http-equiv="refresh" content="0;url={{ target }}">'
                '<title>Opening Research Console</title></head>'
                '<body><a href="{{ target }}">Continue</a></body></html>', target=target)
        return redirect(target, 303)

    return app


def serve(app):
    """Only the trusted proxy and grant collector may reach this loopback service."""
    from waitress import serve as run
    # Do not trust forwarded client addresses. The private HTTPS proxy always
    # overwrites the protocol and sets Host to the exact configured origin.
    run(app, host="127.0.0.1", port=5190, threads=4, max_request_body_size=16384,
        max_request_header_size=16384, url_scheme="https", clear_untrusted_proxy_headers=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("init", "verify", "serve", "recover", "promote", "demote", "add-viewer"))
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--keys", required=True, type=Path)
    parser.add_argument("--host")
    parser.add_argument("--username")
    parser.add_argument("--sample", action="store_true")
    parser.add_argument("--modules", nargs="+", choices=tuple(NAMES))
    parser.add_argument("--viewer", type=Path, help="Private approval file for a protected document viewer.")
    args = parser.parse_args()
    os.umask(0o077)
    require(os.name != "posix" or os.geteuid() != 0, "use the protected service identity")
    require((args.action == "add-viewer") == (args.viewer is not None), "provide one viewer approval")
    if args.action in ("init", "recover"):
        require(sys.stdout.isatty() and sys.stdin.isatty(), "private interactive terminal required")
    if args.action == "init":
        require(args.host and args.username, "provide the final HTTPS hostname and first manager name")
        code = init(args.state, args.keys, args.host, args.username,
                    modules=args.modules or (), sample=args.sample)
        origin = "https://" + args.host
    else:
        require(not args.host and not args.modules and not args.sample, "initial setup options only")
        store, origin = load(args.state, args.keys, verify=args.action in ("verify", "add-viewer"))
        if args.action == "add-viewer":
            require(not args.username, "unexpected user")
            libraries.prepare(store, args.viewer)
            print("Viewer prepared. Restart the account service, then review Document collections. No access granted.")
            return
        if args.action in ("verify", "serve"):
            require(not args.username, "unexpected user")
            if args.action == "serve":
                return serve(application(store, origin=origin))
            # Application startup can install additive schema extensions.
            # Checking a recovered store must not silently upgrade that copy.
            check(store)
            with closing(store.open()) as db:
                db.execute("PRAGMA query_only=ON")
                for row in db.execute("SELECT id,path FROM apps"):
                    check_pair(row["id"], row["path"])
                require(db.execute("SELECT 1 FROM apps WHERE id=? AND path=? AND status='active'",
                                   (CONSOLE, ROUTES[CONSOLE])).fetchone(), "missing Console registration")
                require(db.execute("""SELECT 1 FROM users WHERE manager AND enabled AND
                                      (password IS NOT NULL OR (invitation IS NOT NULL AND expires>?))""",
                                   (now(),)).fetchone(), "manager enrollment or recovery required")
            print("Console accounts and directory ready. Verify HTTPS, grants and revocation separately.")
            return
        require(args.username, "specify one account")
        code = change(store, args.action, args.username)
    if code:
        print(f"Activate {username(args.username)} at {origin}/usermgr/activate within 24 hours.")
        print(code)
    else:
        print("Account updated. This user must sign in again.")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Setup refused. Check the command, unused private roots, account and store. "
                         "Check for expired activation codes. Keep any incomplete installation offline. "
                         "See docs/Console-accounts.md.") from None
