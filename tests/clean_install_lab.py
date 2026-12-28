"""Black-box Linux acceptance check. Requires only this script, a trusted combined
installer and the prerequisites in Clean-install-lab.md. No checkout imports.
"""
import argparse
from contextlib import closing, contextmanager
import errno
from hashlib import sha256
from http.client import HTTPConnection, HTTPSConnection
from http.cookiejar import CookieJar
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import ssl
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.parse import urlencode
from urllib.request import Request


IP = "127.0.0.1"
HOST = "console.invalid"
SITE = "https://" + HOST
HOME = "/research-console/"
CASES = HOME + "cases"
REPORT = HOME + "module/irs990/people_lookup_v2"
PARTIES = HOME + "module/cfor/contributor_payee_search"
ACCOUNT = "lab-manager"
TITLE = "Training contractor review"
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PIP_CONFIG_FILE": os.devnull}


def unused(ports):
    for port in ports:
        with socket.socket() as stream:
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            stream.bind((IP, port))
            stream.listen(1)


def setup(root, installer):
    """Approve a training installation only after checking the actual review screen."""
    master, slave = os.openpty()
    transcript = bytearray()
    confirmed = False
    with os.fdopen(master, "r+b", buffering=0) as terminal, os.fdopen(slave, "r+b", buffering=0) as tty, \
            subprocess.Popen([sys.executable, "-IBS", installer, "--setup"], stdin=tty, stdout=tty, stderr=tty,
                             cwd=root, env=ENV, start_new_session=True) as process:
        tty.close()
        try:
            # Inputs contain only fictional, public settings. Never echo the terminal after approval.
            answers = f"1\n{root}\n\n{HOST}\n{ACCOUNT}\nyes\n".encode("ascii")
            assert terminal.write(answers) == len(answers)
            deadline = monotonic() + 45
            while True:
                if not select.select([terminal], [], [], max(0, deadline - monotonic()))[0]:
                    raise TimeoutError("Timed out during guided setup")
                try:
                    block = terminal.read(4096)
                except OSError as exc:
                    if exc.errno == errno.EIO:  # Linux signals the closed slave this way.
                        break
                    raise
                if not block:
                    break
                transcript.extend(block)
                assert len(transcript) < 65536
                if not confirmed and b"Type INSTALL to create the site" in transcript:
                    assert b"Fictional training records" in transcript
                    assert b"Research Console, Nonprofits and unions, Oregon campaign finance" in transcript
                    assert not any((root / name).exists() for name in ("site", "keys", "proxy", "console"))
                    assert terminal.write(b"INSTALL\n") == 8
                    confirmed = True
                    deadline = monotonic() + 600
            assert process.wait(timeout=10) == 0 and confirmed, "Guided setup failed"
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
    # Validate independent copies of the receipt pins without importing installed code.
    lines = transcript.decode("utf-8").splitlines()
    pins = []
    for caption, filename in (("Embedded kit", "console/ResearchConsole.pyz"),
                              ("Host receipt", "console/candidate/prepared.json"),
                              ("Fictional data", "site/rc-fictional/fictional.json")):
        digest = sha256((root / filename).read_bytes()).hexdigest()
        assert sum(line.endswith(f"{caption} SHA-256 {digest}") for line in lines) == 1
        pins.append(digest)
    code = lines[-1]
    assert re.fullmatch("[A-Za-z0-9_-]{43}", code) and transcript.count(code.encode()) == 1
    assert list((root / "proxy").iterdir()) == [root / "proxy/nginx.conf"]
    unused((443, 5190, 15250))
    print("PASS training site, explicit grants, no listener, receipt and sample verification", flush=True)
    return code, ("--sha256", pins[0], "--pin", pins[1])


def certificate(root, openssl, run):
    """One short-lived test issuer. No changes to the system trust store."""
    (root / "req.cnf").write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Training\n", encoding="ascii")
    request = (openssl, "req", "-newkey", "rsa:2048", "-nodes", "-batch", "-config", "req.cnf")
    run(*request, "-subj", "/CN=Training CA", "-x509", "-days", "1", "-keyout", "ca.key", "-out", "ca.crt",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash")
    run(*request, "-subj", "/CN=" + HOST, "-keyout", "tls.key", "-out", "tls.csr")
    (root / "leaf.cnf").write_text(f"subjectAltName=DNS:{HOST}\nbasicConstraints=critical,CA:FALSE\n"
                                   "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
                                   "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n", encoding="ascii")
    run(openssl, "x509", "-req", "-in", "tls.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
        "-extfile", "leaf.cnf", "-days", "1", "-set_serial", "2", "-out", "tls.crt")


def edge(root, nginx):
    # Keep the global nginx prefix private. The actual server blocks come from the installer.
    temporary = "".join(f"    {key}_temp_path {root}/tmp-{key};\n"
                        for key in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    (root / "lab.conf").write_text(f"daemon off;\nmaster_process off;\npid {root}/nginx.pid;\n"
                                   "error_log stderr crit;\nevents {}\nhttp {\n    access_log off;\n"
                                   + temporary + f"    include {root}/plan/https.conf;\n}}\n", encoding="ascii")
    return (nginx, "-p", str(root) + "/", "-e", "stderr", "-c", root / "lab.conf")


def ready(child):
    deadline = monotonic() + 150
    while select.select([child.stdout], [], [], max(0, deadline - monotonic()))[0]:
        line = child.stdout.readline()
        if not line:
            raise RuntimeError("Worker startup failed")
        if line.startswith(b"READY Research Console workers"):
            return
    raise TimeoutError("Worker readiness timeout")


def interrupt_report(root, supervisor):
    """Stop only the installed report process created by this invocation."""
    children = Path(f"/proc/{supervisor.pid}/task/{supervisor.pid}/children")
    report = bytes(root / "console/deploy/single_host/serve.py")
    original = set(map(int, children.read_bytes().split()))
    assert len(original) == 2
    for pid in original:
        fd = os.pidfd_open(pid)
        try:
            # A held pidfd never points to a replacement after PID reuse.
            if report not in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0"):
                continue
            assert supervisor.poll() is None and pid in map(int, children.read_bytes().split())
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            break
        finally:
            os.close(fd)
    else:
        raise AssertionError("Missing lab report worker")
    ready(supervisor)
    replacement = set(map(int, children.read_bytes().split()))
    assert len(replacement) == 2 and replacement.isdisjoint(original)


@contextmanager
def running(root, command, ports, *, workers=False):
    env = ENV | ({"SSL_CERT_FILE": str(root / "ca.crt")} if workers else {})
    with subprocess.Popen(command, cwd=root / "console" if workers else root, env=env,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          start_new_session=True, bufsize=0) as child:
        try:
            if workers:
                ready(child)
            for port in ports:
                deadline = monotonic() + 15
                while True:
                    assert child.poll() is None, "Service stopped during startup"
                    try:
                        with socket.create_connection((IP, port), timeout=1):
                            break
                    except OSError:
                        if monotonic() >= deadline:
                            raise
                        sleep(0.1)
            yield child
            assert child.poll() is None
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    raise
        assert child.returncode == 0
        unused(ports)


def browser(root):
    """Interact only through the public UI. Never follow an arbitrary redirect."""
    cookies = CookieJar()
    tls = ssl.create_default_context(cafile=root / "ca.crt")

    def visit(path, data=None, *, status=200, location=None, menu=False):
        body = None if data is None else urlencode(data).encode("ascii")
        request = Request(SITE + path, data=body, headers={"Accept": "text/html"})
        if menu:
            assert path == "/usermgr/signout" and body is None
            for key, value in (("Site", "same-origin"), ("User", "?1"), ("Mode", "navigate"), ("Dest", "document")):
                request.add_header("Sec-Fetch-" + key, value)
        if body is not None:
            request.add_header("Origin", SITE)
            request.add_header("Content-Type", "application/x-www-form-urlencoded")
        cookies.add_cookie_header(request)
        with closing(HTTPSConnection(HOST, context=tls, timeout=30)) as client:
            client.request(request.get_method(), path, body, dict(request.header_items()))
            with client.getresponse() as response:
                assert response.status == status, f"Expected {status} for {path}, got {response.status}"
                if location:
                    assert response.getheader("Location") == location
                cookies.extract_cookies(response, request)
                assert all(c.secure and c.has_nonstandard_attr("HttpOnly") and c.path != "/" for c in cookies)
                if path.startswith(HOME) and status == 200:
                    assert "no-store" in response.getheader("Cache-Control", "")
                page = response.read().decode("utf-8")
                if menu:
                    nonce, = re.findall(r'<script nonce="([A-Za-z0-9_-]{32})">', page)
                    assert f"script-src 'nonce-{nonce}'" in response.getheader("Content-Security-Policy", "")
                    assert "document.getElementById('end-session').submit()" in page
                    assert 'id="end-session"' in page and "Sign out of Research Console?" not in page
                return page

    return visit


def submit(visit, path, page, action, **values):
    relevant = page.split(f'name="action" value="{action}"', 1)[1]
    ticket = re.search(r'name="ticket" value="([^"]+)"', relevant)[1]
    return visit(path, dict(values, ticket=ticket, action=action))


def logout(visit):
    # An ordinary GET must never end a session. Reproduce the menu's
    # navigation metadata, then issue the protected POST its nonce script sends.
    assert 'id="end-session"' not in visit("/usermgr/signout")
    menu = visit("/usermgr/signout", menu=True)
    form = menu.split('id="end-session"', 1)[1].split("</form>", 1)[0]
    assert 'action="/usermgr/logout"' in form
    csrf = re.search(r'name="csrf" value="([^"]+)"', form)[1]
    visit("/usermgr/logout", {"csrf": csrf}, status=303, location="/usermgr/login")
    visit(CASES, status=401)
    print("PASS ordinary GET preserved login, menu nonce, protected sign-out POST and session denial", flush=True)


def sign_in(visit, code):
    visit("/", status=302, location="/usermgr/")
    visit(CASES, status=401)
    visit("/internal/check/research-console", status=404)
    with closing(HTTPConnection(IP, 15250, timeout=5)) as worker:
        worker.request("GET", "/", headers={"Host": HOST + ":8453"})
        with worker.getresponse() as response:
            assert response.status == 403
    password = secrets.token_urlsafe(36)
    launch = "/usermgr/launch/research-console?handoff=1"
    for path, fields, expected in (
            ("activate", dict(username=ACCOUNT, code=code), "/usermgr/setup"),
            ("setup", dict(password=password, repeat=password), launch),
            ("login", dict(username=ACCOUNT, password=password, app=""), launch)):
        endpoint = "/usermgr/" + path
        csrf = re.search(r'name="csrf" value="([^"]+)"', visit(endpoint))[1]
        visit(endpoint, fields | {"csrf": csrf}, status=303, location=expected)
        if expected == launch:
            assert SITE + HOME in visit(launch)
            if path == "setup":
                logout(visit)
    dashboard = visit(HOME)
    assert all(t in dashboard for t in ("Fictional training data", "Try a first investigation", REPORT, PARTIES))
    print("PASS HTTPS 443, anonymous and unsigned denial, activation, login and both training reports", flush=True)


def exercise(root, args):
    def run(*command):
        subprocess.run(command, cwd=root, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=180)

    installer = root / "site.pyz"
    installer.write_bytes(args.bundle.read_bytes())
    if sha256(installer.read_bytes()).hexdigest() != args.pin:
        raise SystemExit("Use the independently confirmed installer digest.")
    code, pins = setup(root, installer)
    home = root / "console"
    python = home / "service/bin/python"
    commands = home / "deploy/console_install"
    verify = (python, "-IB", home / "identity/setup_console.py", "verify",
              "--state", root / "site", "--keys", root / "keys")
    run(*verify)
    run(python, "-IBS", home / "deploy/single_host/profile.py", "stage-key",
        home / "candidate/profile.json", root / "proxy")
    certificate(root, args.openssl, run)
    run(python, "-IB", commands / "services.py", *pins, "--listen", IP, "--allow", IP + "/32",
        "--certificate", root / "tls.crt", "--private-key", root / "tls.key", "--output", root / "plan")
    nginx = edge(root, args.nginx)
    run(*nginx, "-t", "-q")
    print("PASS service configuration and nginx syntax check", flush=True)
    workers = (python, "-IB", commands / "workers.py", "run", *pins)
    visit = browser(root)
    with running(root, workers, (5190, 15250), workers=True) as supervisor, running(root, nginx, (443,)):
        # The site admits only the requested client, even for the bare redirect.
        tls = ssl.create_default_context(cafile=root / "ca.crt")
        with closing(HTTPSConnection(HOST, context=tls, source_address=("127.0.0.2", 0), timeout=5)) as denied:
            denied.request("GET", "/")
            with denied.getresponse() as response:
                assert response.status == 403 and response.getheader("Set-Cookie") is None
        print("PASS HTTPS network restriction for a second loopback client", flush=True)
        sign_in(visit, code)
        filing = submit(visit, REPORT, visit(REPORT), "run", name="000000001", year="2024", match="",
                        part_role="contractor")
        assert "Casey R Vale Jr" in filing and "$125,000.00" in filing
        review = submit(visit, REPORT, filing, "review")
        assert "Filing ID F1" in review
        submit(visit, REPORT, review, "save", title=TITLE)
        transactions = submit(visit, PARTIES, visit(PARTIES), "run", name="Casey R Vale Jr", year="2024",
                              match="exact", role="", state="", start_date="", end_date="", min_amount="",
                              max_amount="", subtype="", filer_id="")
        assert "Casey T Vale Sr" in transactions
        review = submit(visit, PARTIES, transactions, "review")
        assert "Transaction ID 102" in review and "Original ID 101" in review
        case_id = re.search(r'option value="([0-9a-f]{32})">' + TITLE, review)[1]
        submit(visit, PARTIES, review, "save", case_id=case_id)
        assert TITLE in visit(CASES)
        print("PASS contractor and amended contribution saved in one private case", flush=True)
        interrupt_report(root, supervisor)
        assert TITLE in visit(CASES)
        print("PASS automatic paired restart and existing case access", flush=True)
    with running(root, workers, (5190, 15250), workers=True), running(root, nginx, (443,)):
        reopened = submit(visit, CASES, visit(CASES), "open")
        assert all(text in reopened for text in (TITLE, "Filing ID F1", "Transaction ID 102", "Original ID 101"))
        logout(visit)
        print("PASS full service restart, browser session and saved citation, logout and access denial", flush=True)
    run(*verify)
    print("PASS services stopped, account store and sample verified", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("bundle", "nginx", "openssl", "parent"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--pin", required=True, help="trusted lowercase installer SHA-256")
    args = parser.parse_args()
    if not (__debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and sys.platform == "linux" and os.geteuid() != 0 and sys.version_info[:2] == (3, 14)
            and {name for _, name in socket.if_nameindex()} == {"lo"}
            and {a[-1][0] for a in socket.getaddrinfo(HOST, 443)} == {IP}):
        raise SystemExit("Use unprivileged Linux CPython 3.14 -IBS inside an isolated loopback-only test network.")
    for path in (args.bundle, args.nginx, args.openssl, args.parent):
        assert path.resolve(strict=True) == path
    assert args.bundle.is_file() and args.bundle.suffix == ".pyz" and 0 < args.bundle.stat().st_size < 32 * 1024**2
    assert args.nginx.is_file() and args.openssl.is_file()
    assert args.parent.is_dir() and re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(args.parent))
    assert args.parent.stat().st_uid == os.geteuid() and stat.S_IMODE(args.parent.stat().st_mode) == 0o700
    os.umask(0o077)
    unused((443, 5190, 15250))
    with TemporaryDirectory(prefix="rc-install-", dir=args.parent) as folder:
        exercise(Path(folder), args)


if __name__ == "__main__":
    main()
