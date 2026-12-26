"""Unpack an independently verified Research Console bundle into a new private home.

Use CPython 3.14 x64 with -IBS and the standard venv and ensurepip modules.
No downloads, listener, credential creation or changes to other installations.
"""
import argparse
from io import BytesIO
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import sysconfig
from zipfile import BadZipFile, ZipFile

from deploy.console_install import prepare as op


# The builder injects exact member names and digests from the reviewed release.
PAYLOAD = {}
KIT = "ResearchConsole.pyz"


def contents(bundle, pins):
    op.require(pins and bundle.suffix == ".pyz", "Use a built release bundle.")
    values = {}
    with ZipFile(BytesIO(op.read(bundle, 16 * 1024**2))) as archive:
        records = archive.infolist()
        op.require([r.filename for r in records] == sorted(["__main__.py", *pins])
                   and sum(r.file_size for r in records) < 16 * 1024**2, "Unexpected bundle members.")
        for item in records:
            name = item.filename
            op.require(name == item.orig_filename and stat.S_ISREG(item.external_attr >> 16)
                       and all(re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_.-]*", part)
                               and not part.endswith(".") for part in name.split("/")),
                       "Invalid bundle member.")
            if name != "__main__.py":
                data = archive.read(item)
                op.require(op.digest(data) == pins[name], "Bundle member changed.")
                values[name] = data
    return values


def unpack(home, values):
    home.mkdir(mode=0o700)
    op.plain(home, directory=True)
    for name, data in values.items():
        path = home / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        op.plain(path.parent, directory=True)
        with path.open("xb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        op.require(op.read(path, len(data)) == data, "Unpacked file changed.")
    op.sync(home)
    op.sync(home.parent)


def run(command, message):
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR") if k in os.environ}
    env["PIP_CONFIG_FILE"] = os.devnull
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=240, env=env)
    op.require(result.returncode == 0, message)


def environment(home):
    target = home / "service"
    op.require(not os.path.lexists(target), "Use a new environment.")
    run([sys.executable, "-IB", "-m", "venv", "--copies", target],
        "Could not create the service environment. Check venv and ensurepip.")
    python = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    op.plain(python)
    run([python, "-IB", "-m", "pip", "--isolated", "--disable-pip-version-check",
         "install", "--no-index", "--only-binary=:all:", "--no-deps", "--no-input",
         "--no-cache-dir", "--no-compile", "--require-hashes", "--find-links", home / "wheels",
         "-r", home / "requirements.lock"], "Offline installation of the pinned wheels failed.")
    run([python, "-IB", "-m", "pip", "--isolated", "--disable-pip-version-check", "check"],
        "The service environment has incompatible dependencies.")
    run([python, "-IB", "-c", "import flask, waitress, werkzeug; from importlib.metadata import version; "
         "assert version('waitress') == '3.0.2'"], "Service dependencies unavailable.")
    return python


def install(home, python, config, modules):
    tool = home / "deploy/console_install/prepare.py"
    host = home / "candidate"
    common = ["--kit", home / KIT, "--sha256", PAYLOAD[KIT]]
    run([python, "-IB", tool, "install", *common, "--output", host, "--config", config,
         "--modules", *modules], "Host preparation failed. Review the private settings and source declarations.")
    receipt = op.digest(op.read(host / op.RECEIPT))
    run([python, "-IB", tool, "check", *common, "--target", host, "--pin", receipt],
        "The prepared host failed local readiness.")
    print("Prepared offline candidate. Retain this host receipt SHA-256 independently:", receipt)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--inspect", action="store_true", help="verify bundle contents without writing")
    selection.add_argument("--home", type=Path, help="new absolute location for the operator and private venv")
    parser.add_argument("--config", type=Path, help="also prepare a fresh host from this external JSON file")
    parser.add_argument("--modules", nargs="+", choices=op.MODULES, help="defaults to all five with --config")
    args = parser.parse_args(argv)
    try:
        op.require(__debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
                   and sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14),
                   "Run the checked bundle with CPython 3.14 -IBS.")
        op.require(not (args.config and args.inspect) and (not args.modules or args.config),
                   "Use --config with --home. Module selection requires --config.")
        values = contents(Path(sys.argv[0]).absolute(), PAYLOAD)
        print("Verified the operator and kit. Embedded kit SHA-256", PAYLOAD[KIT], flush=True)
        if args.inspect:
            return 0
        op.require(sys.platform in ("linux", "win32") and sys.maxsize > 2**32
                   and platform.machine().lower() in ("x86_64", "amd64")
                   and not sysconfig.get_config_var("Py_GIL_DISABLED"), "Standard x64 CPython required.")
        op.require(os.name != "posix" or os.geteuid() != 0, "Use the unprivileged service account.")
        os.umask(0o077)
        home, modules = args.home, args.modules or op.MODULES
        op.destination(home)
        if args.config:
            config = op.read(args.config)
            op.inputs(op.parse(config), modules, home)
        unpack(home, values)
        python = environment(home)
        print("Offline virtual environment verified. No services started.", flush=True)
        if args.config:
            op.require(op.read(args.config) == config, "Settings changed during setup.")
            install(home, python, args.config, modules)
        print("Follow Console-installation.md for authentication, protected access and recovery checks.")
        return 0
    except op.Refused as exc:
        print("HOLD", exc, file=sys.stderr)
    except (ValueError, OSError, TypeError, KeyError, RuntimeError, RecursionError, subprocess.SubprocessError,
            BadZipFile):
        print("HOLD Check the bundle, paths and platform. Leave incomplete homes offline.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
