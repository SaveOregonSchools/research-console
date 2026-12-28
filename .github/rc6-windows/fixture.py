"""Disposable synthetic data and a single-purpose HTTPS loopback check for CI."""
import ctypes
from hashlib import sha256
from http.client import HTTPResponse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
from time import monotonic


ROOT = Path(__file__).resolve(strict=True).parent
HOME = ROOT / "console"
PYTHON = HOME / "service/Scripts/python.exe"
STATE = ROOT / "Accounts/site"
KEYS = ROOT / "Accounts/keys"
REPORTS = ROOT / "Reports"
SECRET = ROOT / "private"
HOST = "console.invalid"
IP = "127.0.0.1"
INSTALLER = "935d1aa4daef205a75be35b0eb42120c15bb575b2e35a90844ea12f6a284fe3e"
KIT = "98b9e51e5721ed4fdf81424b0b79784f7df4d2da944347bfd19b0d825fdf4000"


def private_run(*args):
    # Never echo generated passwords, setup output, service data or paths.
    subprocess.run(args, cwd=SECRET, stdin=subprocess.DEVNULL, capture_output=True,
                   check=True, timeout=240)


def initialize():
    sys.path[:0] = [str(HOME / "identity"), str(HOME)]
    from setup_console import init
    from research_console import sample_investigation

    # Use the external-publication interface with only the release's fictional rows.
    # The accounts worker has no reason to open publications or cases at runtime.
    data = REPORTS / "rc-fictional"
    sources = sample_investigation.verify(data, sample_investigation.create(data))["sources"]
    init(STATE, KEYS, HOST, "training-manager", modules=("irs990", "cfor"), sources=sources)
    config = json.loads((STATE / "host.json").read_bytes())
    # Give the report worker a separate, protected deployment of its own inputs.
    # Only the installer operator can access the originals after setup.
    (REPORTS / "cases").mkdir()
    config["cases"] = str(REPORTS / "cases")
    for key in ("directory_file", "proxy_file"):
        source = Path(config[key])
        assert source.parent == STATE / "client"
        target = REPORTS / source.name
        shutil.copyfile(source, target)
        config[key] = str(target)
    with (REPORTS / "host.json").open("x", encoding="ascii") as out:
        json.dump(config, out)


def prepare():
    installer = SECRET / "release.pyz"
    assert sha256(installer.read_bytes()).hexdigest() == INSTALLER
    private_run(sys.executable, "-IBS", installer, "--home", HOME)
    kit = HOME / "ResearchConsole.pyz"
    assert sha256(kit.read_bytes()).hexdigest() == KIT
    print("PASS published RC6 installer and embedded kit pins", flush=True)
    private_run(PYTHON, "-IB", __file__, "initialize")
    print("PASS new account state and synthetic data", flush=True)
    private_run(PYTHON, "-IB", HOME / "identity/setup_console.py", "verify",
                "--state", STATE, "--keys", KEYS)
    print("PASS account store verification", flush=True)
    private_run(PYTHON, "-IB", HOME / "deploy/console_install/prepare.py", "install",
                "--kit", kit, "--sha256", KIT, "--output", REPORTS / "candidate",
                "--config", REPORTS / "host.json", "--modules", "irs990", "cfor")
    print("PASS isolated account setup and fictional publications", flush=True)

    openssl = Path("C:/Program Files/Git/mingw64/bin/openssl.exe")
    assert openssl.is_file() and openssl.resolve(strict=True) == openssl
    (SECRET / "req.cnf").write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Test\n", encoding="ascii")
    (SECRET / "leaf.cnf").write_text(
        "[server]\nsubjectAltName=DNS:console.invalid\nbasicConstraints=critical,CA:FALSE\n"
        "extendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n", encoding="ascii")
    new = (openssl, "req", "-newkey", "rsa:2048", "-nodes", "-batch", "-config", "req.cnf")
    private_run(*new, "-x509", "-subj", "/CN=Ephemeral CI issuer", "-days", "1", "-out", ROOT / "ca.crt",
                "-keyout", "ca.key", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
    private_run(*new, "-subj", "/CN=" + HOST, "-keyout", "tls.key", "-out", "tls.csr")
    private_run(openssl, "x509", "-req", "-in", "tls.csr", "-CA", ROOT / "ca.crt", "-CAkey", "ca.key",
                "-extfile", "leaf.cnf", "-extensions", "server", "-days", "1", "-set_serial", "2",
                "-out", ROOT / "tls.crt")


REQUEST = b"GET /check HTTP/1.1\r\nHost: console.invalid\r\nConnection: close\r\n\r\n"


def edge():
    # No proxying, application credentials, state or data are available via this endpoint.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(ROOT / "tls.crt", SECRET / "tls.key")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        server.bind((IP, 0))
        server.settimeout(0.5)
        server.listen(2)
        (ROOT / "port.tmp").write_text(str(server.getsockname()[1]), encoding="ascii")
        (ROOT / "port.tmp").rename(ROOT / "port")
        end = monotonic() + 600
        while monotonic() < end and not (ROOT / "finished").exists():
            try:
                conn, peer = server.accept()
            except TimeoutError:
                continue
            with conn:
                conn.settimeout(5)
                assert peer[0] == IP
                with context.wrap_socket(conn, server_side=True) as tls:
                    with tls.makefile("rb") as stream:
                        assert stream.read(len(REQUEST)) == REQUEST
                    tls.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")


def probe(role):
    # Executed by the service host immediately before starting its actual worker.
    session = ctypes.c_ulong()
    assert ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session))
    assert session.value == 0 and not ctypes.windll.shell32.IsUserAnAdmin()
    mark = ROOT / role / "temp/phase"
    mark.write_text("file-allow", encoding="ascii")
    account = [STATE / "accounts/users.db", KEYS / "usermgr.key"]
    report = [REPORTS / "proxy.key", REPORTS / "directory.key", REPORTS / "rc-fictional/irs.db",
              REPORTS / "cases/fixture"]
    allowed, denied = (account, report) if role == "Accounts" else (report, account)
    for path in allowed:
        path.open("rb").close()
    mark.write_text("file-deny", encoding="ascii")
    for path in denied + [SECRET / "tls.key", SECRET / "ca.key", STATE / "client/proxy.key"]:
        try:
            path.open("rb").close()
        except PermissionError:
            continue
        raise AssertionError("cross-role access")
    if role == "Reports":
        with (REPORTS / "cases/fixture").open("ab") as note:
            note.write(b"test\n")
    mark.write_text("installed-acl", encoding="ascii")
    sys.path.insert(0, str(HOME))
    from deploy.single_host import profile
    if role == "Accounts":
        profile.private_acl([STATE, KEYS, STATE / "accounts", STATE / "identity.json", *account])
    else:
        profile.private_acl([REPORTS / "candidate/profile.json", REPORTS / "cases", *report[:2]])
    mark.write_text("tls-context", encoding="ascii")
    context = ssl.create_default_context(cafile=ROOT / "ca.crt")
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    port = int((ROOT / "port").read_text(encoding="ascii"))
    assert 1024 < port <= 65535
    mark.write_text("tls-connect", encoding="ascii")
    with socket.create_connection((IP, port), timeout=6) as client:
        mark.write_text("tls-handshake", encoding="ascii")
        with context.wrap_socket(client, server_hostname=HOST) as tls:
            leaf = ssl.PEM_cert_to_DER_cert((ROOT / "tls.crt").read_text(encoding="ascii"))
            assert tls.getpeercert(binary_form=True) == leaf
            mark.write_text("tls-http", encoding="ascii")
            tls.sendall(REQUEST)
            with HTTPResponse(tls) as response:
                response.begin()
                assert response.status == 204


def main():
    if not (__debug__ and sys.flags.isolated and sys.dont_write_bytecode and sys.platform == "win32"
            and sys.version_info[:2] == (3, 14) and re.fullmatch(r"[CD]:\\a\\_temp\\rc6ci-[0-9a-f]{12}", str(ROOT), re.I)
            and ctypes.sizeof(ctypes.c_void_p) == 8 and sys.getwindowsversion().product_type == 3):
        raise SystemExit("Only available inside the Windows Server 2025 CI job")
    action, = sys.argv[1:]
    if action in ("Accounts", "Reports"):
        assert Path(sys.prefix) == HOME / "service"
        probe(action)
    else:
        assert os.environ.get("HOSTED_RUNNER") == "github-hosted" and os.environ.get("GITHUB_ACTIONS") == "true"
        if action == "initialize":
            assert Path(sys.prefix) == HOME / "service"
            initialize()
        else:
            assert sys.flags.no_site
            {"prepare": prepare, "edge": edge}[action]()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        import traceback
        frames = ",".join(f"{f.name}:{f.lineno}" for f in traceback.extract_tb(exc.__traceback__))
        raise SystemExit("CI fixture failed " + type(exc).__name__ + " " + frames) from None
