"""Optional disposable HTTPS rehearsal, from the trusted combined installer source.

Each invocation builds a new installer and service environment. Uses OpenSSL
only to create a temporary certificate. The test proxy is not a deployment
template. All listeners and all connections stay on ephemeral IPv4 loopback.
On Linux, --guided exercises the interactive first installation in a private
pseudo-terminal. Never log that transcript or the one-time activation code.
"""

import argparse
from contextlib import closing, contextmanager
from http.client import HTTPConnection, HTTPSConnection
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler
from io import BytesIO
import os
from pathlib import Path
import re
from secrets import token_urlsafe
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlencode
from urllib.request import Request


SCRIPT = Path(__file__).resolve(strict=True)
LOOPBACK = "127.0.0.1"
NAME = "console.invalid"
ACCOUNT = "https://" + NAME
WORKER = NAME + ":8453"
MOUNT = "/research-console"
NAME_REPORT = MOUNT + "/module/irs990/people_lookup_v2"
PARTIES = MOUNT + "/module/cfor/contributor_payee_search"
CASES = MOUNT + "/cases"
CASE = "Fictional summer review"
MANAGER = "training-manager"
LOGIN = "/usermgr/login"
OFFER = "https://releases.example.invalid/research/fictional-source.zip"
LAUNCH = "/usermgr/launch/research-console"
CERT = "training-root.crt"


def loopback_only(event, args):
    if event in ("socket.connect", "socket.bind") and args[1][0] != LOOPBACK:
        raise PermissionError("Training sockets are private to this machine")
    if event == "socket.getaddrinfo" and args[0] not in (LOOPBACK, None):
        raise PermissionError("No remote host lookups in this rehearsal")


class WireRequest:
    """Supply an HTTP request to the handler and capture its response bytes."""

    def __init__(self, request):
        self.raw = request
        self.output = BytesIO()

    def makefile(self, mode, *_):
        assert mode == "rb"
        return BytesIO(self.raw)

    def sendall(self, data):
        self.output.write(data)


class Wire:
    """Exchange verified TLS records in memory, avoiding machine trust changes."""

    def __init__(self, host, context, proxy):
        self.proxy = proxy
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.client = context.wrap_bio(incoming, outgoing, server_hostname=host)
        self.server = proxy.context.wrap_bio(outgoing, incoming, server_side=True)
        self.request = BytesIO()
        remaining = [self.client, self.server]
        for _ in range(10):
            for endpoint in remaining.copy():
                try:
                    endpoint.do_handshake()
                    remaining.remove(endpoint)
                except ssl.SSLWantReadError:
                    pass
            if not remaining:
                break
        assert not remaining and self.client.getpeercert() and self.client.version() == self.server.version()

    @staticmethod
    def exchange(source, target, payload):
        output = BytesIO()
        for start in range(0, len(payload), 8192):
            part = payload[start:start + 8192]
            count = source.write(part)
            assert count == len(part)
            output.write(target.read(count))
        assert output.getvalue() == payload
        return output.getvalue()

    def sendall(self, data):
        self.request.write(self.exchange(self.client, self.server, data))

    def makefile(self, mode, *_):
        assert mode == "rb"
        wire = WireRequest(self.request.getvalue())
        Forward(wire, (LOOPBACK, 0), self.proxy)
        return BytesIO(self.exchange(self.server, self.client, wire.output.getvalue()))

    def close(self):
        self.request.close()


class LocalTLS(HTTPSConnection):
    """Use HTTPConnection's normal serializer and parser across the memory TLS channel."""

    def __init__(self, host, port, *, gateway, timeout, context):
        assert host == NAME and port == 443
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
        super().__init__(host, port, timeout=timeout, context=context)
        self.gateway = gateway

    def connect(self):
        self.sock = Wire(self.host, self._context, self.gateway)


def initialize():
    """Inside the new venv. Return the temporary activation only on a private pipe."""
    root = Path.cwd()
    home = root / "software"
    sys.path[:0] = [str(home / "identity"), str(home)]
    from setup_console import init
    print(init(root / "state", root / "keys", NAME, MANAGER, sample=True))


def folders(tmp, guided):
    return (tmp / "console", tmp / "site") if guided else (tmp / "software", tmp / "state")


def service(kind, auth_port, guided=False):
    """One new process per service. Never import an application from the checkout."""
    sys.addaudithook(loopback_only)
    import waitress
    root = Path.cwd()
    home, state = folders(root, guided)
    if kind == "account":
        sys.path[:0] = [str(home / "identity"), str(home)]
        from setup_console import application, load
        store, origin = load(state, root / "keys")
        app = application(store, origin=origin)
        options = dict(url_scheme="https", clear_untrusted_proxy_headers=True)
    else:
        assert kind == "reports" and auth_port > 1024
        sys.path.insert(0, str(home))
        from deploy.single_host import serve
        config = serve.profile.load(home / "candidate" / "profile.json")
        app = serve.application(config)
        from research_console import finance_edge, module_access
        proxy = Gateway(root, auth_port)

        def internal(host, port, *, timeout):
            assert (host, port) == (LOOPBACK, 5190)
            return HTTPConnection(host, auth_port, timeout=timeout)

        def directory(host, port, *, context, timeout):
            assert (host, port) == (NAME, 443)
            context.load_verify_locations(cafile=CERT)
            return LocalTLS(host, port, gateway=proxy, timeout=timeout, context=context)

        # Keep _collect(), current_grants(), directory_client() and every
        # registration, password, CSRF, session and grant check intact.
        finance_edge.HTTPConnection = internal
        module_access.HTTPSConnection = directory
        options = dict(clear_untrusted_proxy_headers=False, max_request_body_size=8193)
    server = waitress.create_server(app, host=LOOPBACK, port=0, threads=4, expose_tracebacks=False, **options)
    assert server.effective_host == LOOPBACK
    print(server.effective_port, flush=True)
    Thread(target=server.run, daemon=True).start()
    sys.stdin.buffer.read(1)
    server.task_dispatcher.shutdown()
    server.close()
    if kind == "reports":
        print(proxy.directory_checks, flush=True)


def private_http(port, method, path, headers, body=None):
    with closing(HTTPConnection(LOOPBACK, port, timeout=30)) as conn:
        # The private listener intentionally rejects extra proxy headers,
        # including the default Accept-Encoding added by HTTPConnection.
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for key, value in headers.items():
            conn.putheader(key, value)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        with conn.getresponse() as response:
            return response.status, response.getheaders(), response.read()


class Gateway:
    def __init__(self, tmp, accounts, reports=None, *, guided=False):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(tmp / "training.crt", tmp / "training.key")
        self.accounts = accounts
        self.reports = reports
        self.directory_checks = 0
        if reports is not None:
            _, state = folders(tmp, guided)
            self.proxy_key = (state / "client/proxy.key").read_text(encoding="ascii")


class Forward(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def exchange(self):
        method, path, host = self.command, self.path, self.headers["Host"]
        if (self.client_address[0] != LOOPBACK or "Transfer-Encoding" in self.headers
                or any(name.startswith(("x-usermgr-", "x-rc-proxy", "x-rc-grants"))
                       for name in map(str.lower, self.headers))):
            return 403, [], b""
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 16384:
            return 413, [], b""
        body = self.rfile.read(length) if method == "POST" else None
        headers = {key: self.headers[key] for key in ("Cookie", "Content-Type", "Origin") if key in self.headers}
        headers.update(Host=host, Connection="close")
        if host == NAME and path == "/" and method == "GET":
            return 302, [("Location", "/usermgr/")], b""
        if host == NAME and path.startswith("/usermgr/"):
            for key in ("Authorization", "X-RC-Directory-Nonce"):
                if key in self.headers:
                    headers[key] = self.headers[key]
            response = private_http(self.server.accounts, method, path, headers, body)
            if path == "/usermgr/api/console-directory" and response[0] == 200:
                self.server.directory_checks += 1
            return response
        if host != NAME or not path.startswith(MOUNT + "/") or not self.server.reports:
            return 404, [], b""
        if ("?" in path or "Authorization" in self.headers or "X-RC-Directory-Nonce" in self.headers
                or method == "POST" and headers.get("Origin") != ACCOUNT
                or headers.get("Origin") not in (ACCOUNT, None)):
            return 403, [], b""
        status, _, _ = private_http(self.server.accounts, "GET", "/internal/check/research-console",
                                    {"Host": NAME, "X-Original-URI": path, "X-Forwarded-Proto": "https",
                                     "Cookie": headers.get("Cookie", ""), "Connection": "close"})
        if status != 204:
            if status == 401 and method == "GET" and path == MOUNT + "/" and self.headers["Accept"] == "text/html":
                return 302, [("Location", ACCOUNT + LAUNCH)], b""
            return status if status in (401, 403) else 503, [], b""
        headers.update(Host=WORKER)
        if "Origin" in headers:
            headers["Origin"] = "https://" + WORKER
        headers["X-RC-Proxy"] = self.server.proxy_key
        return private_http(self.server.reports, method, path[len(MOUNT):], headers, body)

    def do_GET(self):
        status, headers, data = self.exchange()
        self.send_response_only(status)
        for key, value in headers:
            if key.lower() in ("content-type", "location", "set-cookie", "cache-control",
                               "content-security-policy", "referrer-policy"):
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


def field(page, name):
    match = re.search(fr'name="{name}" value="([^"]+)"', page)
    if not match:
        raise AssertionError(f"Missing form field {name}")
    return match[1]


def form(page, action, **values):
    start = page.find(f'name="action" value="{action}"')
    if start < 0:
        raise AssertionError(f"Missing action {action}")
    return dict(action=action, ticket=field(page[start:], "ticket"), **values)


class Browser:
    """An HTTP cookie jar and explicit form submissions. No automatic redirects."""

    def __init__(self, tmp, *, guided=False):
        self.guided = guided
        self.cookies = CookieJar()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.load_verify_locations(cafile=tmp / CERT)
        self.password = token_urlsafe(36)
        self.gateway = None

    def connect(self, port):
        return LocalTLS(NAME, port, gateway=self.gateway, timeout=60, context=self.context)

    def request(self, path, data=None, *, status=200, redirect=None):
        manager = not path.startswith(MOUNT + "/")
        url = ACCOUNT + path
        body = None if data is None else urlencode(data, doseq=True).encode("ascii")
        request = Request(url, data=body)
        request.add_header("Accept", "text/html")
        if body is not None:
            request.add_header("Content-Type", "application/x-www-form-urlencoded")
            request.add_header("Origin", ACCOUNT)
        self.cookies.add_cookie_header(request)
        with closing(self.connect(443)) as conn:
            conn.request(request.get_method(), path, body, dict(request.header_items()))
            with conn.getresponse() as response:
                if response.status != status:
                    raise AssertionError(f"{request.get_method()} {path.split('?')[0]} "
                                         f"returned {response.status}, expected {status}")
                if redirect:
                    assert response.getheader("Location") == redirect
                assert WORKER not in response.getheader("Location", "")
                self.cookies.extract_cookies(response, request)
                for cookie in self.cookies:
                    assert cookie.secure and cookie.has_nonstandard_attr("HttpOnly")
                    assert cookie.name == "__Secure-usermgr" and cookie.path != "/"
                if not manager and status == 200:
                    assert "no-store" in response.getheader("Cache-Control", "")
                    assert not response.getheader("Set-Cookie")
                page = response.read().decode("utf-8")
                assert "https://" + WORKER not in page
                return page

    def sign_in(self, code, *, offer=False):
        root = MOUNT + "/"
        self.request("/", status=302, redirect="/usermgr/")
        self.request("/usermgr/", status=303, redirect=LOGIN)
        self.request(root, status=302, redirect=ACCOUNT + LAUNCH)
        self.request("/internal/check/research-console", status=404)
        self.request("/usermgr/api/console-directory", status=403)
        activation, setup = "/usermgr/activate", "/usermgr/setup"
        csrf = field(self.request(activation), "csrf")
        self.request(activation, dict(csrf=csrf, username=MANAGER, code=code), status=303, redirect=setup)
        csrf = field(self.request(setup), "csrf")
        self.request(setup, dict(csrf=csrf, password=self.password, repeat=self.password),
                     status=303, redirect=LAUNCH + "?handoff=1")
        self.launch()
        self.logout()
        login = self.request(LOGIN)
        csrf = field(login, "csrf")
        self.request(LOGIN, dict(csrf=csrf, username=MANAGER, password=self.password, app=""),
                     status=303, redirect=LAUNCH + "?handoff=1")
        page = self.launch()
        self.request("/usermgr/", status=303, redirect=LAUNCH)
        self.request(LAUNCH, status=303, redirect=ACCOUNT + root)
        self.request(root)
        assert "/combined" not in page and MOUNT + "/administration" in page
        for html in (login, page):
            assert (f'href="{OFFER}" rel="noreferrer" title="SHA-256 {"a" * 64}"' in html) == offer
            assert ("Research Console source code (ZIP)" in html) == offer
        if self.guided:
            assert "Fictional training data" in page and "Try a first investigation" not in page
            assert NAME_REPORT not in page and PARTIES not in page
        assert ACCOUNT + "/usermgr/users" in self.request(MOUNT + "/administration")
        self.request(NAME_REPORT, status=404)
        self.request(PARTIES, status=404)
        self.request("/usermgr/launch/cfor", status=403)
        print("PASS port 443 home, activation, sign-out, password sign-in, scoped cookies and explicit grants",
              flush=True)

    def launch(self):
        target = ACCOUNT + MOUNT + "/"
        page = self.request(LAUNCH + "?handoff=1")
        assert target in page and "Continue" in page
        return self.request(MOUNT + "/")

    def logout(self):
        csrf = field(self.request("/usermgr/signout"), "csrf")
        self.request("/usermgr/logout", dict(csrf=csrf), status=303, redirect=LOGIN)
        assert not list(self.cookies)
        self.request(CASES, status=401)

    def grant(self, *sources):
        users = "/usermgr/users"
        assert users in self.request("/usermgr/administration")
        edit = re.search(r'href="(/usermgr/users/[0-9a-f-]{36})"><bdi>training-manager</bdi>', self.request(users))[1]
        page = self.request(edit)
        targets = ["research-console", *sources]
        assert all(f'name="grant" value="{key}"' in page for key in targets)
        values = dict(action="save", csrf=field(page, "csrf"), version=field(page, "version"), grant=targets)
        values.update({"role_" + key: "User" for key in targets})
        self.request(edit, values, status=303, redirect=users)
        after = self.request(edit)
        assert set(re.findall(r'name="grant" value="([\w-]+)" checked', after)) == set(targets)

    def save(self):
        self.grant("irs990", "cfor")
        page = self.request(MOUNT + "/")
        assert MOUNT + "/combined" in page
        if self.guided:
            guide = page.split('<details class="mh-training">', 1)[1].split("</details>", 1)[0]
            assert re.findall('href="([^"]+)"', guide) == [NAME_REPORT, PARTIES]
            assert all(value in guide for value in ("000000001", "2024", "Casey R Vale Jr", "102"))
            print("PASS training guide appears with both granted reports", flush=True)
        tiles = self.request("/usermgr/connections")
        for name in ("irs990", "cfor"):
            link = "/usermgr/launch/" + name
            root = MOUNT + "/module/" + name
            assert link in tiles
            self.request(link, status=303, redirect=ACCOUNT + root)
            assert ACCOUNT + root in self.request(link + "?handoff=1")
            self.request(root)
        query = form(self.request(NAME_REPORT), "run", name="000000001", year="2024", match="",
                     part_role="contractor")
        filing = self.request(NAME_REPORT, query)
        assert "Casey R Vale Jr" in filing and "$125,000.00" in filing
        review = self.request(NAME_REPORT, form(filing, "review"))
        assert "Filing ID F1" in review
        self.request(NAME_REPORT, form(review, "save", title=CASE))
        query = form(self.request(PARTIES), "run", name="Casey R Vale Jr", year="2024", match="exact",
                     role="", state="", start_date="", end_date="", min_amount="", max_amount="",
                     subtype="", filer_id="")
        result = self.request(PARTIES, query)
        assert "Casey T Vale Sr" in result
        review = self.request(PARTIES, form(result, "review"))
        assert "Transaction ID 102" in review and "Original ID 101" in review
        case_id = re.search(r'option value="([0-9a-f]{32})">' + CASE, review)[1]
        self.request(PARTIES, form(review, "save", case_id=case_id))
        self.case()
        print("PASS built-in administration, native finance reports and mixed private case", flush=True)

    def case(self):
        listing = self.request(CASES)
        assert CASE in listing
        case = self.request(CASES, form(listing, "open"))
        assert CASE in case and "Filing ID F1" in case and "Transaction ID 102" in case
        assert case.count("Summary SHA-256") == 2 and "Casey T Vale Sr" not in case
        return case

    def revoke(self):
        current = self.case()
        self.grant("irs990")
        if self.guided:
            page = self.request(MOUNT + "/")
            assert "Try a first investigation" in page and NAME_REPORT in page and PARTIES not in page
            assert "Exact normalized name" not in page
        self.request("/usermgr/launch/cfor", status=403)
        self.request("/usermgr/launch/irs990", status=303, redirect=ACCOUNT + MOUNT + "/module/irs990")
        self.request(PARTIES, status=404)
        self.request(MOUNT + "/combined", status=404)
        self.request(NAME_REPORT)
        assert CASE not in self.request(CASES)
        self.request(CASES, form(current, "print"), status=403)
        self.grant("irs990", "cfor")
        self.case()
        self.logout()
        print("PASS existing session after restart, grant withdrawal, stale print denial, restoration and logout",
              flush=True)


def environment():
    names = ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "PROCESSOR_ARCHITECTURE")
    return {k: os.environ[k] for k in names if k in os.environ} | {"PIP_CONFIG_FILE": os.devnull}


def command(python, function, *args):
    script = ("import sys,runpy; module=runpy.run_path(sys.argv[1]); "
              "module['initialize']() if sys.argv[2]=='initialize' else "
              "module['service'](sys.argv[3],int(sys.argv[4]),sys.argv[5:]==['guided'])")
    return [python, "-IB", "-c", script, SCRIPT, function, *map(str, args)]


@contextmanager
def process(tmp, python, name, accounts=0, *, guided=False):
    from queue import Empty, Queue
    args = command(python, "service", name, accounts, "guided" if guided else "manual")
    with subprocess.Popen(args, cwd=tmp, env=environment(),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        channel = Queue()
        Thread(target=lambda: channel.put(child.stdout.readline()), daemon=True).start()
        try:
            try:
                port = int(channel.get(timeout=60))
            except (ValueError, Empty):
                raise AssertionError(name + " service failed startup") from None
            assert 1024 < port < 65536
            yield port
        finally:
            try:
                output, _ = child.communicate(input=b"x", timeout=20)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate()
                raise
            assert child.returncode == 0
        if name == "reports":
            assert int(output) > 0
            print("Verified HTTPS account directory responses", int(output), flush=True)


def certificate(tmp, options, run):
    # The external utility is selected explicitly, never installed or fetched.
    # Only this temporary client and directory reader trust the short-lived cert.
    header = "[req]\ndistinguished_name=dn\nprompt=no\n"
    (tmp / "root.cnf").write_text(header + "x509_extensions=root\n[dn]\nCN=Training root\n[root]\n"
                                  "basicConstraints=critical,CA:TRUE,pathlen:0\n"
                                  "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
                                  encoding="ascii")
    (tmp / "local.cnf").write_text(header + f"[dn]\nCN={NAME}\n[server]\nsubjectAltName=DNS:{NAME}\n"
                                   "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
                                   "keyUsage=critical,digitalSignature,keyEncipherment\n"
                                   "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n",
                                   encoding="ascii")
    new = (options.openssl, "req", "-newkey", "rsa:2048", "-nodes", "-batch")
    run(*new, "-config", "root.cnf", "-x509", "-days", "1", "-keyout", "root.key", "-out", CERT)
    run(*new, "-config", "local.cnf", "-keyout", "training.key", "-out", "training.csr")
    run(options.openssl, "x509", "-req", "-in", "training.csr", "-CA", CERT, "-CAkey", "root.key",
        "-set_serial", "2", "-extfile", "local.cnf", "-extensions", "server", "-days", "1",
        "-out", "training.crt")


def guided_setup(tmp, installer):
    """Drive a real combined installer. Never send the transcript to a log or a failure message."""
    import errno
    import select
    import signal
    from time import monotonic
    from deploy.console_install import prepare as op

    assert sys.platform == "linux"
    home, state = folders(tmp, True)
    proxy = tmp / "proxy"
    answers = ((b"Choose [1]", ""), (b"Absolute path to the private folder", str(tmp)),
               (b"Parent folder for keys", ""), (b"HTTPS site name", NAME),
               (b"Administrator username", MANAGER), (b"both fictional modules", ""),
               (b"Type INSTALL to create the site", "INSTALL"))
    raw = bytearray()
    step = 0
    master, slave = os.openpty()
    with os.fdopen(master, "r+b", buffering=0) as terminal, os.fdopen(slave, "r+b", buffering=0) as tty, \
            subprocess.Popen([sys.executable, "-IBS", installer, "--setup"], cwd=tmp, env=environment(),
                             stdin=tty, stdout=tty, stderr=tty, start_new_session=True) as child:
        tty.close()
        deadline = monotonic() + 30
        try:
            while True:
                if not select.select([terminal], [], [], max(0, deadline - monotonic()))[0]:
                    raise TimeoutError(f"Guided installation stalled after {step} responses")
                try:
                    chunk = terminal.read(4096)
                except OSError as error:
                    if error.errno != errno.EIO:  # Linux returns EIO when the slave closes.
                        raise
                    break
                if not chunk:
                    break
                raw.extend(chunk)
                assert len(raw) < 65536, "Excessive terminal output"
                if step < len(answers) and answers[step][0].lower() in raw.lower():
                    answer = answers[step][1]
                    if answer == "INSTALL":
                        assert b"Research Console only" in raw and b"Fictional training records" in raw
                        assert not any(path.exists() for path in (home, state, proxy, tmp / "keys"))
                        deadline = monotonic() + 600
                    line = (answer + "\n").encode("utf-8")
                    assert terminal.write(line) == len(line)
                    step += 1
            assert child.wait(timeout=10) == 0 and step == len(answers), f"Guided setup failed after {step} responses"
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
    lines = raw.decode("utf-8").splitlines()
    assert "Site prepared offline. No services started." in lines
    assert "Host receipt SHA-256 " + op.digest(op.read(home / "candidate" / op.RECEIPT)) in lines
    assert "Fictional data SHA-256 " + op.digest(op.read(state / "rc-fictional/fictional.json")) in lines
    assert "First administrator " + MANAGER in lines
    assert any(ACCOUNT + "/usermgr/activate" in line and "within 24 hours" in line for line in lines)
    assert list(proxy.iterdir()) == [proxy / "nginx.conf"] and op.read(proxy / "nginx.conf")
    code = lines[-1]
    assert re.fullmatch("[A-Za-z0-9_-]{43}", code) and raw.count(code.encode("ascii")) == 1
    print("PASS private interactive setup, default training and Console-only access, both receipts and proxy", flush=True)
    return code


def exercise(tmp, options):
    sys.path.insert(0, str(SCRIPT.parents[1]))
    from deploy.console_install import bootstrap, bundle, prepare as op

    def run(*args):
        return subprocess.run(args, cwd=tmp, env=environment(), check=True, timeout=420,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL if args[0] == options.openssl else None).stdout

    guided = options.guided
    if guided:
        tmp = tmp / "first-run"
        tmp.mkdir(mode=0o700)
    certificate(tmp, options, run)
    installer = tmp / "site.pyz"
    home, state = folders(tmp, guided)
    pin, kit = bundle.build(options.wheels, installer, identity_wheels=options.identity_wheels)
    assert op.digest(op.read(installer, bootstrap.limit(bundle.IDENTITY))) == pin
    python = home / ("service/Scripts/python.exe" if os.name == "nt" else "service/bin/python")
    if guided:
        code = guided_setup(tmp, installer)
        (home / "source-offer.json").write_bytes(op.canonical(dict(url=OFFER, kit_sha256=kit, sha256="a" * 64)))
    else:
        run(sys.executable, "-IBS", installer, "--home", home)
        code = run(*command(python, "initialize")).decode("ascii").strip()
    assert code and len(code) <= 60
    run(python, "-IB", home / bootstrap.ACCOUNTS, "verify", "--state", state, "--keys", tmp / "keys")
    operator = (python, "-IB", home / "deploy/console_install/prepare.py")
    args = ("--kit", home / bootstrap.KIT, "--sha256", kit)
    candidate = home / "candidate"
    if not guided:
        run(*operator, "install", *args, "--config", state / "host.json", "--output", candidate,
            "--modules", "irs990", "cfor")
    receipt = op.digest(op.read(candidate / op.RECEIPT))
    run(*operator, "check", *args, "--target", candidate, "--pin", receipt)
    print("PASS fresh verified account and two-module host installation", flush=True)

    browser = Browser(tmp, guided=guided)
    for restart in (False, True):
        with process(tmp, python, "account", guided=guided) as accounts:
            with process(tmp, python, "reports", accounts, guided=guided) as port:
                browser.gateway = Gateway(tmp, accounts, port, guided=guided)
                if restart:
                    browser.revoke()
                else:
                    browser.sign_in(code, offer=guided)
                    browser.save()
                browser.gateway = None
    run(python, "-IB", home / bootstrap.ACCOUNTS, "verify", "--state", state, "--keys", tmp / "keys")
    print("PASS both services stopped and fictional publications verified")


if __name__ == "__main__":
    if not (__debug__ and sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.no_site
            and sys.version_info[:2] == (3, 14) and (os.name != "posix" or os.geteuid() != 0)):
        raise SystemExit("Use an unprivileged account and Python 3.14 -IBS")
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--guided", action="store_true", help="exercise interactive setup in a Linux pseudo-terminal")
    for key in ("wheels", "identity-wheels", "openssl", "parent"):
        parser.add_argument("--" + key, type=Path, required=True)
    options = parser.parse_args()
    if options.guided and sys.platform != "linux":
        parser.error("--guided requires Linux")
    sys.path.insert(0, str(SCRIPT.parents[1]))
    from deploy.console_install import prepare
    prepare.plain(options.parent, directory=True)
    prepare.plain(options.openssl)
    os.umask(0o077)
    sys.addaudithook(loopback_only)
    with TemporaryDirectory(prefix="rc-login-", dir=options.parent) as folder:
        exercise(Path(folder).resolve(strict=True), options)
