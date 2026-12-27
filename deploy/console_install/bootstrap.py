"""Unpack an independently verified Research Console bundle into a new private home.

Use CPython 3.14 x64 with -IBS and the standard venv and ensurepip modules.
No downloads or listeners. Only --setup creates a new account and private credentials.
"""
import argparse
from importlib.util import find_spec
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
ACCOUNTS = "identity/setup_console.py"


def limit(pins):
    """Only the optional package includes two sets of native account wheels."""
    return (32 if ACCOUNTS in pins else 16) * 1024**2


def validate_members(names):
    """Reject Windows device names and file or directory aliases on either platform."""
    paths = {}
    for name in names:
        parts = name.split("/")
        for index, part in enumerate(parts, 1):
            op.require(re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_.-]*", part) and not part.endswith(".")
                       and not re.fullmatch("con|prn|aux|nul|com[1-9]|lpt[1-9]",
                                            part.partition(".")[0], re.IGNORECASE),
                       "Invalid bundle member.")
            path = "/".join(parts[:index])
            previous = paths.get(path.lower())
            directory = index < len(parts)
            op.require(previous is None or directory and previous == (path, True),
                       "Conflicting bundle members.")
            paths[path.lower()] = (path, directory)


def contents(bundle, pins):
    op.require(pins and bundle.suffix == ".pyz", "Use a built release bundle.")
    values = {}
    with ZipFile(BytesIO(op.read(bundle, limit(pins)))) as archive:
        records = archive.infolist()
        op.require([r.filename for r in records] == sorted(["__main__.py", *pins])
                   and sum(r.file_size for r in records) < limit(pins), "Unexpected bundle members.")
        validate_members(r.filename for r in records)
        for item in records:
            name = item.filename
            op.require(name == item.orig_filename and stat.S_ISREG(item.external_attr >> 16),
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


def isolated_env():
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR") if k in os.environ}
    env["PIP_CONFIG_FILE"] = os.devnull
    return env


def run(command, message):
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=240, env=isolated_env())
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
    if ACCOUNTS in PAYLOAD:
        # No invocation of setup, user database or network listener. Verify
        # native libraries actually load in the newly built environment.
        run([python, "-IB", "-c",
             "import sys; sys.path.insert(0,sys.argv[1]); "
             "from usermgr import auth, console, manage; "
             "import argon2, pyotp, qrcode, sqlcipher3; "
             "assert auth.enrollment_qr('offline-check', pyotp.random_base32()).startswith('iVBORw0KGgo'); "
             "db=sqlcipher3.connect(':memory:'); version=db.execute('PRAGMA cipher_version').fetchone(); "
             "db.close(); assert version and version[0]", home / "identity"],
            "The account service could not load its native libraries. Check the platform and "
            "the runtime dependencies listed in docs/First-install.md.")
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


def private_terminal():
    op.require(all(stream and stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)),
               "Use a private interactive terminal for setup. Do not redirect input or output.")


def guided(values):
    op.require({ACCOUNTS, "identity/first_run.py", "deploy/console_install/wizard.py"} <= values.keys(),
               "Guided setup requires the combined installer with account support.")
    private_terminal()
    op.require(find_spec("venv") and find_spec("ensurepip"),
               "This Python installation needs both venv and ensurepip for offline setup.")
    if sys.platform == "linux":
        version = os.confstr("CS_GNU_LIBC_VERSION") or ""
        match = re.fullmatch(r"glibc ([0-9]+)\.([0-9]+)", version)
        op.require(match and tuple(map(int, match.groups())) >= (2, 28),
                   "The bundled account service requires glibc 2.28 or newer.")
    from deploy.console_install import wizard
    plan = wizard.collect()
    if plan is None:
        return 0
    if plan["sample"]:
        try:
            import sqlite3
            op.require(hasattr(sqlite3.Connection, "serialize"), "Training requires SQLite serialization support.")
        except ImportError:
            raise op.Refused("Training requires Python with SQLite support.") from None
    home = Path(plan["home"])
    private_terminal()
    print("Preparing the new software home and checking offline dependencies...", flush=True)
    unpack(home, values)
    python = environment(home)
    # Recheck the installed operator before it can create any private state.
    for name in values:
        op.require(op.digest(op.read(home / name, limit(PAYLOAD))) == PAYLOAD[name],
                   "Installed file changed. Leave the incomplete home offline.")
    wizard.validate(plan, installed=True)
    private_terminal()
    print("Creating the administrator and checking the selected modules...", flush=True)
    # Never put user settings on the command line or capture activation output.
    child = subprocess.run([python, "-IB", home / "identity/first_run.py", PAYLOAD[KIT]],
                           input=op.canonical(plan), env=isolated_env(), cwd=home, timeout=600)
    return int(child.returncode != 0)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--inspect", action="store_true", help="verify bundle contents without writing")
    selection.add_argument("--requirements", metavar="SOURCE",
                           help="show core table and index requirements" if ACCOUNTS in PAYLOAD else argparse.SUPPRESS)
    selection.add_argument("--check-data", nargs=3, metavar=("SOURCE", "PATH", "LABEL"),
                           help="check a publication before setup" if ACCOUNTS in PAYLOAD else argparse.SUPPRESS)
    selection.add_argument("--setup", action="store_true",
                           help="guide a new installation in a private terminal" if ACCOUNTS in PAYLOAD else argparse.SUPPRESS)
    selection.add_argument("--home", type=Path, help="new absolute location for the operator and private venv")
    parser.add_argument("--config", type=Path, help="also prepare a fresh host from this external JSON file")
    parser.add_argument("--modules", nargs="+", choices=op.MODULES, help="defaults to all five with --config")
    args = parser.parse_args(argv)
    try:
        op.require(__debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
                   and sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14),
                   "Run the checked bundle with CPython 3.14 -IBS.")
        op.require((not args.config or args.home) and (not args.modules or args.config),
                   "Use --config with --home. Module selection requires --config.")
        values = contents(Path(sys.argv[0]).absolute(), PAYLOAD)
        print("Verified the operator and kit. Embedded kit SHA-256", PAYLOAD[KIT], flush=True)
        if ACCOUNTS in PAYLOAD:
            print("Account service included. Use --setup for a new site. See docs/First-install.md.")
        if args.inspect:
            return 0
        op.require(sys.platform in ("linux", "win32") and sys.maxsize > 2**32
                   and platform.machine().lower() in ("x86_64", "amd64")
                   and not sysconfig.get_config_var("Py_GIL_DISABLED"), "Standard x64 CPython required.")
        op.require(os.name != "posix" or os.geteuid() != 0, "Use the unprivileged service account.")
        os.umask(0o077)
        if args.requirements is not None or args.check_data is not None:
            op.require("deploy/console_install/onboarding.py" in values, "Use the combined installer to check data.")
            from deploy.console_install import onboarding
            return onboarding.main(args.check_data or [args.requirements, "--requirements"])
        if args.setup:
            return guided(values)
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
    except ImportError:
        print("HOLD Check the complete Python 3.14 standard library, including SQLite and TLS.", file=sys.stderr)
    except KeyboardInterrupt:
        print("HOLD Setup interrupted. Leave incomplete files offline. Use fresh directories for a new site.",
              file=sys.stderr)
    except (ValueError, OSError, TypeError, KeyError, RuntimeError, RecursionError, subprocess.SubprocessError,
            BadZipFile):
        print("HOLD Check the bundle, paths and platform. Leave incomplete homes offline.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
