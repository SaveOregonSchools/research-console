"""Opt-in clean offline installer rehearsal. Run using trusted source and Python 3.14 -IBS.

Supply --wheels and --identity-wheels as absolute operator-controlled directories.
Build everything from scratch in a temporary private directory. No existing
installer, sign-in service, network client, system listener or database is used.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile


ROOT = Path(__file__).resolve(strict=True).parents[1]
sys.path.insert(0, str(ROOT))
from deploy.console_install import bundle, bootstrap, prepare as op


def verify_qr(run, python, home):
    """Read the installed encoder's pixels independently, without an image library."""
    run(python, "-IB", "-c", r"""
import base64, importlib.util, struct, sys, zlib
sys.path.insert(0, sys.argv[1])
import qrcode, pyotp
from usermgr import auth
assert importlib.util.find_spec("PIL") is None
for name in ("sample", "fictional.user+alias@example.invalid", "practice-" + "q" * 48):
    secret = pyotp.random_base32()
    uri = pyotp.TOTP(secret).provisioning_uri(name, issuer_name="Research Console")
    qr = qrcode.QRCode()
    qr.add_data(uri)
    matrix = qr.get_matrix()
    side = len(matrix) * 5
    image = base64.b64decode(auth.enrollment_qr(name, secret), validate=True)
    assert image[:8] == b"\x89PNG\r\n\x1a\n"
    pos = 8
    for kind in (b"IHDR", b"IDAT", b"IEND"):
        size, label = struct.unpack_from(">I4s", image, pos)
        end = pos + size + 8
        assert kind == label and zlib.crc32(image[pos+4:end]) == struct.unpack_from(">I", image, end)[0]
        data = image[pos+8:end]
        if kind == b"IHDR":
            assert struct.unpack(">IIBBBBB", data) == (side, side, 8, 0, 0, 0, 0)
        elif kind == b"IDAT":
            raw = zlib.decompress(data)
            assert len(raw) == (side + 1) * side
            for y in range(side):
                offset = y * (side + 1)
                assert raw[offset] == 0
                assert all(raw[offset+x+1] == (0 if matrix[y//5][x//5] else 255) for x in range(side))
        else:
            assert not data
        pos = end + 4
    assert pos == len(image)
""", home / "identity")
    print("PASS three enrollment QR matrices, PNG framing and exact pixels without Pillow", flush=True)


def verify_accounts(run, python, home, state, keys):
    """Exercise the installed setup functions without receiving activation codes."""
    def operator(script, target=state, secret=keys):
        run(python, "-IB", "-c", """
import sys
from pathlib import Path
sys.path[:0] = [sys.argv[1] + '/identity', sys.argv[1]]
from setup_console import CONSOLE, change, init, load
from usermgr.store import digest, now
state, keys = map(Path, sys.argv[2:])
name = 'training-manager'
""" + script, home, target, secret)

    def verify(target=state, secret=keys, *, refused=False):
        database = target / "accounts/users.db"
        before = op.digest(op.read(database, 2 * 1024**2))
        run(python, "-IB", home / bootstrap.ACCOUNTS, "verify", "--state", target, "--keys", secret,
            refused=refused)
        assert op.digest(op.read(database, 2 * 1024**2)) == before

    operator("""
init(state, keys, 'console.invalid', name, sample=True)
try:
    init(state, keys, 'console.invalid', name, sample=True)
except ValueError:
    pass
else:
    raise AssertionError("Reinitialized an existing store")
""")
    verify()
    host = state / "host.json"
    identity = state / "identity.json"
    cfg = op.parse(op.read(host))
    policy = op.parse(op.read(identity))
    assert cfg["origin"] == cfg["manager"] == policy["origin"] == "https://console.invalid"
    assert policy["site_443"] is True and policy["ports"]["/research-console/"] == 8453
    legacy = dict(policy)
    legacy.pop("site_443")
    legacy_host = dict(cfg, origin=cfg["origin"] + ":8453")
    for path, altered in (
            (state / "client/directory.key", b"A" * 43),
            (state / "client/proxy.key", op.read(state / "client/directory.key")),
            (host, op.canonical(dict(cfg, installation="12345678-1234-1234-1234-123456789012"))),
            (host, op.canonical(dict(cfg, sources={}))),
            (host, op.canonical(legacy_host)),
            (identity, op.canonical(legacy)),
            (identity, op.canonical(dict(policy, site_443=1))),
            (identity, op.canonical(dict(policy, ports=policy["ports"] | {"/research-console/": 443}))),
            (identity, op.canonical(dict(policy, ports=policy["ports"] | {"/sist2-api/": 443}))),
    ):
        original = op.read(path)
        try:
            path.write_bytes(altered)
            verify(refused=True)
        finally:
            path.write_bytes(original)
    # An older site's explicit public port stays bound to its original
    # identity policy. Ambient flags cannot silently opt it into new routing.
    try:
        host.write_bytes(op.canonical(legacy_host))
        identity.write_bytes(op.canonical(legacy))
        verify()
        operator("""
import os
from setup_console import application
os.environ["RC_SITE_443"] = "1"
store, origin = load(state, keys)
assert not application(store, origin=origin).config["RC_SITE_443"]
""")
    finally:
        host.write_bytes(op.canonical(cfg))
        identity.write_bytes(op.canonical(policy))
    verify()
    print("PASS shared HTTPS settings, legacy account compatibility and independent connection limits", flush=True)
    print("PASS existing store, credential mismatch and training profile drift refusals", flush=True)

    operator("""
store, _ = load(state, keys)
with store.transaction() as db:
    db.execute("UPDATE users SET expires=0 WHERE username=?", (name,))
""")
    verify(refused=True)
    operator("""
store, _ = load(state, keys)
with store.transaction() as db:
    uid, old = db.execute("SELECT id, invitation FROM users WHERE username=?", (name,)).fetchone()
code = change(store, "recover", name)
with store.transaction() as db:
    row = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    assert row["manager"] and row["enabled"] and row["expires"] > now()
    assert row["invitation"] == digest(code) != old
    assert [tuple(g) for g in db.execute("SELECT * FROM grants")] == [(uid, CONSOLE, "User")]
""")
    verify()
    separate = state.parent / "unpublished", keys.parent / "unpublished-keys"
    operator("init(state, keys, 'new.invalid', name, modules=('cfor',))", *separate)
    verify(*separate)
    operator("""
store, _ = load(state, keys)
with store.transaction() as db:
    # Simulate a recovered v1 database before the additive policy extension.
    db.execute("DROP VIEW account_access")
""", *separate)
    verify(*separate)
    print("PASS expired invitation refusal, scoped recovery and unchanged recovered store before publication",
          flush=True)


def exercise(tmp, wheels, identity_wheels):
    base = tmp / "reports.pyz"
    _, original_kit = bundle.build(wheels, base)
    with ZipFile(base) as archive:
        assert len([n for n in archive.namelist() if n.endswith(".whl")]) == 10
        assert not set(archive.namelist()) & set(bundle.COMBINED)
    installer = tmp / "accounts.pyz"
    pin, kit = bundle.build(wheels, installer, identity_wheels=identity_wheels)
    assert kit == original_kit
    assert bundle.build(wheels, installer, verify=True, identity_wheels=identity_wheels) == (pin, kit)
    assert op.digest(op.read(installer, bootstrap.limit(bundle.IDENTITY))) == pin

    # Do not execute a tampered archive, even to check it. Use our trusted
    # bootstrap reader and the original manifest to reject a changed file.
    altered = tmp / "altered.pyz"
    with ZipFile(installer) as source, ZipFile(altered, "x") as target:
        entries = source.namelist()
        assert set(bundle.COMBINED) <= set(entries)
        assert len([n for n in entries if n.endswith(".whl")]) == 20
        assert len(source.read("requirements.lock").splitlines()) == 16
        assert not any("pillow" in n.lower() for n in entries)
        assert "identity/usermgr/templates/sample.html" not in entries
        for name in entries:
            if name.endswith(".md"):
                for ref in re.findall(r"\]\(([^)\n]+)\)", source.read(name).decode("utf-8")):
                    if not ref.startswith(("https://", "#")):
                        link = (tmp / name).parent / ref.partition("#")[0]
                        assert link.resolve().relative_to(tmp).as_posix() in entries, (name, ref)
        for name, checksum in bundle.identity_pins().items():
            notice, raw = bundle.identity_wheel(name, source.read("wheels/" + name), checksum)
            assert source.read(notice) == raw
        manifest = json.loads(re.search(rb"^PAYLOAD = (.+)$", source.read("__main__.py"), re.M)[1])
        for item in source.infolist():
            data = source.read(item)
            target.writestr(item, data + b"\n" if item.filename == bootstrap.ACCOUNTS else data)
    try:
        bootstrap.contents(altered, manifest)
    except op.Refused as error:
        assert "member changed" in str(error)
    else:
        raise AssertionError("Accepted changed account setup")
    print("PASS report-only and combined builds, unchanged inner kit, notices, rebuild and tamper refusal", flush=True)

    def run(*args, refused=False):
        clean = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR",
                                           "PROCESSOR_ARCHITECTURE") if k in os.environ}
        clean["PIP_CONFIG_FILE"] = os.devnull
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE if refused else None, cwd=tmp, env=clean, timeout=360)
        if refused:
            prefix = b"Setup refused." if refused is True else refused
            assert result.returncode == 1 and result.stderr.startswith(prefix)
        else:
            result.check_returncode()
        return result.stdout

    home = tmp / "private"
    assert kit.encode() in run(sys.executable, "-IBS", installer, "--inspect")
    if os.name == "nt":
        # --home alone never checks a folder from inside the compressed installer.
        run(sys.executable, "-IBS", "-c", """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from deploy.console_install import wizard
root = Path(sys.argv[2])
wizard.profile.private_acl([root])
try:
    wizard.profile.private_acl([root / 'absent'])
except ValueError:
    pass
else:
    raise AssertionError('Accepted an unreadable directory')
""", installer, tmp)
        print("PASS Windows wizard accepts a private folder and refuses a missing one inside the ZIP", flush=True)
    run(sys.executable, "-IBS", installer, "--home", home)
    for name, data in bundle.supplements().items():
        assert op.read(home / name, len(data)) == data
    python = home / ("service/Scripts/python.exe" if os.name == "nt" else "service/bin/python")
    run(python, "-IB", home / bootstrap.ACCOUNTS, "--help")
    verify_qr(run, python, home)
    print("PASS offline environment, native dependencies, account setup CLI without starting services", flush=True)

    state, keys = tmp / "state", tmp / "separate-keys"
    verify_accounts(run, python, home, state, keys)
    directory = state / "rc-fictional"
    sample = (python, "-IBS", home / "research_console/sample_investigation.py")
    digest = op.parse(op.read(state / "identity.json"))["sample"]
    result = run(*sample, "verify", directory, "--sha256", digest)
    settings = json.loads(result.partition(b"\n")[2])
    cases = state / "cases"
    config = op.parse(op.read(state / "host.json"))
    assert settings == {name: config[name] for name in ("installation", "sources")}
    candidate = home / "candidate"
    operator = (python, "-IB", home / "deploy/console_install/prepare.py")
    common = ("--kit", home / bootstrap.KIT, "--sha256", kit)
    run(*operator, "install", *common, "--config", state / "host.json", "--output", candidate,
        "--modules", "irs990", "cfor")
    receipt = op.digest(op.read(candidate / op.RECEIPT))
    offer = home / "source-offer.json"
    record = dict(url="https://example.invalid/releases/fictional-source.zip", sha256="b" * 64, kit_sha256=kit)
    offer.write_bytes(op.canonical(record | {"kit_sha256": "a" * 64}))
    account = (python, "-IB", home / bootstrap.ACCOUNTS, "verify", "--state", state, "--keys", keys)
    run(*account, refused=True)
    run(*operator, "verify", *common, "--target", candidate, "--pin", receipt, refused=b"HOLD Single-host profile")
    offer.write_bytes(op.canonical(record))
    run(*account)
    for action in ("verify", "check"):
        run(*operator, action, *common, "--target", candidate, "--pin", receipt)
    print("PASS account and report preflight reject stale offers and accept matching software", flush=True)
    site = tmp / "site"
    for action in ("render", "stage-key"):
        run(python, "-IBS", home / "deploy/single_host/profile.py", action, candidate / "profile.json", site)
    include = op.read(site / "nginx.conf")
    assert include.count(b"location ^~ /usermgr/ {") == include.count(b"location ^~ /research-console/ {") == 1
    assert b"if ($server_port != 443)" in include and b"return 302 /usermgr/;" in include
    assert op.read(state / "client/proxy.key") not in include
    assert op.read(state / "client/proxy.key") in op.read(site / "nginx-key.conf")
    print("PASS combined 443 site include and separate private proxy credential", flush=True)
    assert run(*sample, "verify", directory, "--sha256", digest) == result
    run(*sample, "remove", directory, "--sha256", digest, "--stopped")
    assert not directory.exists() and cases.is_dir() and not list(cases.iterdir())
    print("PASS installed contractor/union and campaign configuration, local readiness and sample cleanup")
    print("Installer SHA-256", pin)
    print("Embedded kit SHA-256", kit)


if __name__ == "__main__":
    if not (__debug__ and sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.no_site
            and sys.version_info[:2] == (3, 14)):
        raise SystemExit("Run with Python 3.14 -IBS")
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--wheels", type=Path, required=True)
    parser.add_argument("--identity-wheels", type=Path, required=True)
    parser.add_argument("--parent", type=Path, help="existing private parent for a fresh temporary directory")
    args = parser.parse_args()
    os.umask(0o077)
    if args.parent:
        op.plain(args.parent, directory=True)
    with TemporaryDirectory(prefix="rc-clean-", dir=args.parent) as directory:
        exercise(Path(directory).resolve(strict=True), args.wheels, args.identity_wheels)
