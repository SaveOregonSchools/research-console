"""Rehearse a fresh combined install from a trusted source export with CPython 3.14 -IBS.

Use --wheels and --identity-wheels with absolute private directories for an
offline run. Only --download permits fetching the pinned wheels from PyPI.
Run in a disposable source copy. No installer or account data is retained.
"""

import argparse
from contextlib import closing
from hashlib import blake2b
from http.client import HTTPSConnection
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve(strict=True).parents[1]
sys.path.insert(0, str(ROOT))
from deploy.console_install import bundle, prepare as op


# Fixed PyPI file paths from the reviewed wheel records. The BLAKE2b-256
# directory and the installer's independent SHA-256 must both match.
FOLDERS = {
    "argon2_cffi-25.1.0-py3-none-any.whl":
        "4f/d3/a8b22fa575b297cd6e3e3b0155c7e25db170edf1c74783d6a31a2490b8d9",
    "argon2_cffi_bindings-26.2.0-cp310-abi3-manylinux_2_26_x86_64.manylinux_2_28_x86_64.whl":
        "7a/82/a9226c27133c26c7892ebc7b174304f81774a78c5b1e97a96e3c15b2cba8",
    "argon2_cffi_bindings-26.2.0-cp310-abi3-win_amd64.whl":
        "d8/20/9c2ba6433cb58297b1bc8b14bfb5a703c8dccdee16c99c76ddfb66082aa4",
    "blinker-1.9.0-py3-none-any.whl":
        "10/cb/f2ad4230dc2eb1a74edf38f1a38b9b52277f75bef262d8908e60d957e13c",
    "cffi-2.1.1-cp314-cp314-manylinux2014_x86_64.manylinux_2_17_x86_64.whl":
        "e9/02/4e7d553a7ac4b4238b38b3c1b80d486e9d4436f8d2acbf87a0997fe3f402",
    "cffi-2.1.1-cp314-cp314-win_amd64.whl":
        "a7/06/1c3e01e3ba14c39f6d10bfbac52753b7e22259e38088e5cfe1d704918690",
    "click-8.5.1-py3-none-any.whl":
        "31/7d/164b7ffc8624fe9efb4221bf9af485d5c1e41b9ae118045d2b6dc5457d8b",
    "colorama-0.4.6-py2.py3-none-any.whl":
        "d1/d6/3965ed04c63042e047cb6a3e6ed1a63a35087b6a609aa3a15ed8ac56c221",
    "flask-3.1.3-py3-none-any.whl":
        "7f/9c/34f6962f9b9e9c71f6e5ed806e0d0ff03c9d1b0b2340088a0cf4bce09b18",
    "itsdangerous-2.2.0-py3-none-any.whl":
        "04/96/92447566d16df59b2a776c0fb82dbc4d9e07cd95062562af01e408583fc4",
    "jinja2-3.1.6-py3-none-any.whl":
        "62/a1/3d680cbfd5f4b8f15abc1d571870c5fc3e594bb582bc3b64ea099db13e56",
    "markupsafe-3.0.4-cp314-cp314-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl":
        "8f/db/d7282caf7ab03af44d5d6fdbaa019b35c7d7f1c90588b839c07cba640d6a",
    "markupsafe-3.0.4-cp314-cp314-win_amd64.whl":
        "80/f0/5792ff768a410f93ee3f84fc19345295ffc352d2c936b424cb37e514714c",
    "pycparser-3.12-py3-none-any.whl":
        "b6/ae/315bbeee126a769cbde43cf4908acb4b40408d8bf8bbf334dd7368d8dadf",
    "pyotp-2.12.5-py3-none-any.whl":
        "d6/02/28219a3744301406909d1ba1ef21368d320ff06225f83801a0e9e9d257a1",
    "qrcode-8.3.1-py3-none-any.whl":
        "cb/3b/1d8a6af6db744ba52478a23957c081691a16276bd81543abf99635b64ad1",
    "sqlcipher3-0.6.5-cp314-cp314-manylinux_2_28_x86_64.whl":
        "a7/72/c8ce61fa266d04214cb125a10b5138cd186a84d194442e96c63e03db7575",
    "sqlcipher3-0.6.5-cp314-cp314-win_amd64.whl":
        "94/5a/c0671928484bd390efe15da1552ad2c9656a6bda09221f0982b6d0a6917b",
    "waitress-3.0.2-py3-none-any.whl":
        "8d/57/a27182528c90ef38d82b636a11f606b0cbb0e17588ed205435f8affe3368",
    "werkzeug-3.1.9-py3-none-any.whl":
        "a1/38/df03f564f43cec2684823f3cccae1a652ee7face1cbaa76fb223096e64d7",
}


def fetch(path, limit):
    # No index lookup, redirects, cookies, credentials or configurable hosts.
    with closing(HTTPSConnection("files.pythonhosted.org", timeout=30)) as conn:
        conn.request("GET", path)
        with conn.getresponse() as response:
            op.require(response.status == 200, "Pinned wheel unavailable.")
            return response.read(limit + 1)


def stage(destination, pins, local, limit):
    destination.mkdir(mode=0o700)
    for name, pin in pins.items():
        folder = FOLDERS[name]
        op.require(re.fullmatch(r"[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{60}", folder),
                   "Invalid wheel path.")
        data = op.read(local / name, limit) if local else fetch(f"/packages/{folder}/{name}", limit)
        op.require(0 < len(data) <= limit and op.digest(data) == pin and
                   blake2b(data, digest_size=32).hexdigest() == folder.replace("/", ""),
                   "Wheel size, digest or path mismatch.")
        with (destination / name).open("xb") as output:
            output.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--wheels", type=Path)
    parser.add_argument("--identity-wheels", type=Path)
    parser.add_argument("--parent", type=Path, help="private parent for the temporary rehearsal")
    args = parser.parse_args()
    if args.download:
        if args.wheels or args.identity_wheels:
            parser.error("Use --download alone or supply both wheel directories.")
    elif not args.wheels or not args.identity_wheels:
        parser.error("Supply --wheels and --identity-wheels for offline use, or explicitly select --download.")
    reports = bundle.pins(bundle.source(bundle.OPERATOR[-1]))
    accounts = bundle.identity_pins()
    op.require(len(FOLDERS) == 20 and reports.keys() | accounts.keys() == FOLDERS.keys(),
               "Review the pinned wheel paths.")
    os.umask(0o077)
    if args.parent:
        op.plain(args.parent, directory=True)
    with TemporaryDirectory(prefix="rc-", dir=args.parent) as temp:
        home = Path(temp).resolve(strict=True)
        op.plain(home, directory=True)
        stage(home / "reports", reports, args.wheels, 2 * 1024**2)
        stage(home / "accounts", accounts, args.identity_wheels, 8 * 1024**2)
        print("PASS 20 pinned Windows and Linux wheels verified before offline installation", flush=True)
        subprocess.run([sys.executable, "-IBS", ROOT / "tests/identity_bundle_lab.py",
                        "--wheels", home / "reports", "--identity-wheels", home / "accounts",
                        "--parent", home], cwd=home, stdin=subprocess.DEVNULL, check=True)


if __name__ == "__main__":
    if not (__debug__ and sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.no_site
            and sys.version_info[:2] == (3, 14)):
        raise SystemExit("Run with Python 3.14 -IBS")
    main()
