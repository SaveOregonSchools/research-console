"""Check a guided installation or supervise its isolated fictional training site.

Run with the installed service Python -IB. Supply the independently retained
embedded kit and host receipt digests. No system service or network settings change.
"""
import argparse
from contextlib import closing
from http.client import HTTPConnection, HTTPException
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import time


ROOT = Path(__file__).resolve(strict=True).parents[2]
if __name__ == "__main__":
    if not (__debug__ and sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.no_site):
        raise SystemExit("Use the installed service Python with -IB.")
    sys.path.insert(0, str(ROOT))

from deploy.console_install import prepare as op
from deploy.single_host import profile


LOOPBACK = "127.0.0.1"
ACCOUNT, REPORTS = 5190, 15250
READY = "READY Research Console workers"
RETRIES = 2


def _layout(keys):
    parent = ROOT.parent
    return parent / "site", Path(keys) if keys is not None else parent / "keys", parent / "proxy"


def _installed():
    op.require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.no_site
               and sys.prefix != sys.base_prefix and sys.version_info[:2] == (3, 14)
               and Path(sys.prefix) == ROOT / "service" and ROOT.name == "console"
               and (os.name != "posix" or os.geteuid() != 0),
               "Use the guided installation's service Python with -IB as the unprivileged owner.")


def _proxy(cfg, proxy):
    preview, key = proxy / "nginx.conf", proxy / "nginx-key.conf"
    op.require(set(proxy.iterdir()) == {preview, key},
               "Review the proxy directory and stage the proxy key before continuing.")
    profile.private_acl([preview, key])
    token = profile.read(Path(cfg["proxy_file"]), 43, private=True)
    op.require(profile.read(preview, private=True) == profile.nginx(cfg, key)
               and secrets.compare_digest(profile.read(key, 128, private=True),
                                          b"proxy_set_header X-RC-Proxy " + token + b";\n"),
               "Proxy files do not match the selected host. Keep the site offline.")


def preflight(sha256, pin, keys=None):
    """Validate the private guided site, returning a pinned profile without credentials."""
    try:
        _installed()
        state, keys, proxy = _layout(keys)
        candidate = ROOT / "candidate"
        dirs = {ROOT.parent, ROOT, candidate, state, keys.parent, keys, proxy}
        profile.separate([ROOT, state, keys, proxy])
        for folder in dirs:
            op.local(folder)
            profile.plain(folder, folder=True, private=True)
        profile.private_acl(dirs)
        kit = ROOT / "ResearchConsole.pyz"
        op.require(op.digest(op.read(kit, 8 * 1024**2)) == op.pin(sha256), "Embedded kit mismatch.")
        record, host, _ = op.current(candidate, pin, active=False)
        op.require(record["action"] == "install" and record["previous"] is None and record["kit"] == sha256
                   and host["origin"] == host["manager"] and host["port"] == REPORTS
                   and host == op.parse(profile.read(state / "host.json", private=True)),
                   "Expected a fresh, matching guided installation on the shared HTTPS site.")
        cfg = profile.load(candidate / op.PROFILE)
        op.require({k: cfg[k] for k in op.CONFIG} == host, "Host profile changed during verification.")
        profile.separate([keys, proxy, *profile.paths(cfg)])
        _proxy(cfg, proxy)
        op.invoke(["-IB", ROOT / "identity/setup_console.py", "verify", "--state", state, "--keys", keys],
                  "Account verification failed. Check the key location and private site configuration.")
        op.invoke(["-IB", ROOT / "deploy/console_install/prepare.py", "check", "--kit", kit, "--sha256", sha256,
                   "--target", candidate, "--pin", pin], "Host verification failed. Check the installation and data.")
        op.current(candidate, pin, active=False)
        return cfg
    except (KeyError, ValueError, TypeError, OSError, RuntimeError, subprocess.SubprocessError):
        raise op.Refused("Check private folders, staged proxy files and guided site settings.") from None


def _training(cfg, state):
    # Both workers run as this user. This convenience is only for a disposable
    # training installation. Real sites require independent OS restrictions.
    sample = op.parse(profile.read(state / "identity.json", private=True))["sample"]
    op.require(sample is not None and cfg["sources"].keys() == {"irs", "union", "cfor"}
               and op.pin(sample) == op.digest(profile.read(state / "rc-fictional/fictional.json", 16384, private=True)),
               "Use a dedicated fictional training site for foreground startup.")


def _environment(reports):
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR") if k in os.environ}
    # Optional private CA for an isolated HTTPS rehearsal. Do not inherit an
    # arbitrary CA directory, proxies, Python settings, RC_* or USERMGR_*.
    if reports and sys.platform == "linux" and "SSL_CERT_FILE" in os.environ:
        ca = Path(os.environ["SSL_CERT_FILE"])
        op.require(ca.suffix in (".crt", ".pem") and re.fullmatch(
            rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*",
            op.read(ca)), "Supply one trusted local training certificate.")
        env["SSL_CERT_FILE"] = str(ca)
    return env


# The writing end of each anonymous pipe belongs only to the supervisor.
# EOF also arrives after an unexpected parent exit. Ask Waitress to drain,
# then stop even if startup or a request is stuck. Never read user input.
_WATCHED = """
import _thread,os,runpy,signal,sys,threading,time
def watch():
    try:
        os.read(0,1)
    finally:
        _thread.interrupt_main()
        time.sleep(12)
        os._exit(1)
signal.signal(signal.SIGINT,signal.default_int_handler)
threading.Thread(target=watch,daemon=True).start()
sys.argv=sys.argv[1:]
runpy.run_path(sys.argv[0],run_name="__main__")
"""


def _start(command, env):
    return subprocess.Popen([sys.executable, "-IB", "-c", _WATCHED, *command],
                            cwd=ROOT, env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=os.name == "posix",
                            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0)


def _stop(children):
    for child in children:
        child.stdin.close()
    end = time.monotonic() + 15
    for child in children:
        try:
            child.wait(timeout=max(0, end - time.monotonic()))
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)


def _available():
    # Refuse an occupied port. Never attach to or terminate another instance.
    for port in (ACCOUNT, REPORTS):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
            if os.name == "nt":
                stream.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                stream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                stream.bind((LOOPBACK, port))
                stream.listen(1)
            except OSError:
                raise op.Refused(f"Loopback port {port} is unavailable. Check for existing services.") from None


def _ready(cfg):
    # Fixed probes, no credentials, no redirects, no proxy or external DNS.
    for port, origin, path in ((ACCOUNT, cfg["origin"], "/usermgr/health"),
                               (REPORTS, profile.report_origin(cfg), "/")):
        with closing(HTTPConnection(LOOPBACK, port, timeout=2)) as conn:
            try:
                conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
                conn.putheader("Host", origin.removeprefix("https://"))
                conn.putheader("Connection", "close")
                conn.endheaders()
                with conn.getresponse() as response:
                    if response.getheader("Set-Cookie"):
                        return False
                    if port == REPORTS:
                        return response.status == 403 and "no-store" in response.getheader("Cache-Control", "")
                    if response.status != 200 or op.parse(response.read(513)) != {"service": "usermgr", "status": "up"}:
                        return False
            except (OSError, ValueError, HTTPException, op.Refused):
                return False


def _pair(cfg, keys, stopped):
    state, keys, _ = _layout(keys)
    _training(cfg, state)
    commands = [([ROOT / "identity/setup_console.py", "serve", "--state", state, "--keys", keys], _environment(False)),
                ([ROOT / "deploy/single_host/serve.py", ROOT / "candidate" / op.PROFILE], _environment(True))]
    _available()
    children = []
    try:
        for command, env in commands:
            if stopped():
                return
            children.append(_start(command, env))
        deadline = time.monotonic() + 60
        ready = False
        while not stopped() and all(p.poll() is None for p in children):
            if not ready:
                if time.monotonic() >= deadline:
                    return
                if _ready(cfg) and not stopped() and all(p.poll() is None for p in children):
                    ready = True
                    print(READY, flush=True)
            time.sleep(0.25)
    finally:
        _stop(children)


def supervise(sha256, pin, keys, stopped):
    for attempt in range(RETRIES + 1):
        if stopped():
            break
        cfg = preflight(sha256, pin, keys)
        if not stopped():
            _pair(cfg, keys, stopped)
        if stopped():
            break
        op.require(attempt < RETRIES, "Training workers unavailable. Restart limit reached.")
        print("Worker stopped. Rechecking the site before restarting both workers.", flush=True)
        time.sleep(1 + attempt)
    print("Stopped Research Console workers.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("check", "run"))
    parser.add_argument("--sha256", required=True, help="trusted embedded kit SHA-256")
    parser.add_argument("--pin", required=True, help="trusted host receipt SHA-256")
    parser.add_argument("--keys", type=Path, help="absolute key directory if stored separately")
    args = parser.parse_args()
    os.umask(0o077)
    stop = False

    def interrupt(*_):
        nonlocal stop
        stop = True

    try:
        if args.action == "check":
            preflight(args.sha256, args.pin, args.keys)
            print("Verified guided site, accounts, report host and proxy files. No services started.")
        else:
            for sig in (signal.SIGINT, signal.SIGTERM, *([signal.SIGBREAK] if os.name == "nt" else [])):
                signal.signal(sig, interrupt)
            supervise(args.sha256, args.pin, args.keys, lambda: stop)
        return 0
    except op.Refused as error:
        print("HOLD", error, file=sys.stderr)
    except (KeyboardInterrupt, ValueError, KeyError, OSError, TypeError, RuntimeError, subprocess.SubprocessError):
        print("HOLD Review private files, service dependencies and training settings.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
