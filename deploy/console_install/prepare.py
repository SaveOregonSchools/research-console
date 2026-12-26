"""Stage a fresh authenticated Console host without switching any service.

Run this trusted operator with the service virtual environment's Python -IB.
Verify the supplied release kit against an independently retained SHA-256.
"""
import argparse
from hashlib import sha256
from importlib import metadata
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


MODULES = ("irs990", "cfor", "legiview", "edscanner", "osint")
CONFIG = {"origin", "manager", "installation", "port", "proxy_file", "directory_file", "cases", "sources"}
FORMAT = "rc-host-preparation-v1"
PROFILE = "profile.json"
RECEIPT = "prepared.json"


class Refused(Exception):
    """Only fixed, public diagnostics cross the operator boundary."""


def require(ok, message):
    if not ok:
        raise Refused(message)


def digest(raw):
    return sha256(raw).hexdigest()


def pin(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "Expected a lowercase SHA-256.")
    return value


def canonical(data):
    return (json.dumps(data, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")


def parse(raw):
    def unique(fields):
        result = dict(fields)
        require(len(result) == len(fields), "Duplicate JSON field.")
        return result
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(value) is dict, "Expected a JSON object.")
    return value


def local(path):
    require(path.is_absolute() and path.name and not path.anchor.startswith(("//", "\\\\"))
            and all(part != ".." and not part.endswith((".", " ")) and part.isprintable()
                    and ":" not in part and "\\" not in part for part in path.parts[1:]),
            "Use absolute local paths.")
    if os.name == "nt":
        import ctypes
        require(ctypes.windll.kernel32.GetDriveTypeW(path.anchor) in (2, 3, 6), "Use local drives.")


def plain(path, *, directory=False):
    local(path)
    for p in (*reversed(path.parents), path):
        s = p.lstat()
        folder = p != path or directory
        require(not getattr(s, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                and (stat.S_ISDIR(s.st_mode) if folder else stat.S_ISREG(s.st_mode) and s.st_nlink == 1),
                "Unexpected file type or redirected path.")
        if os.name == "posix":
            require(s.st_uid in (0, os.geteuid()) and
                    (not s.st_mode & 0o022 or p != path and s.st_uid == 0 and s.st_mode & stat.S_ISVTX),
                    "Use operator-controlled files and directories.")
    require(path.resolve(strict=True) == path, "Use physical paths.")
    return s


def read(path, limit=65536):
    info = plain(path)
    require(0 < info.st_size <= limit, "Unexpected file size.")
    with path.open("rb") as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())), "File changed.")
        data = stream.read(info.st_size + 1)
    after = plain(path)
    require(len(data) == info.st_size == after.st_size and os.path.samestat(info, after)
            and info.st_mtime_ns == after.st_mtime_ns and info.st_ctime_ns == after.st_ctime_ns,
            "File changed.")
    return data


def sync(folder):
    if os.name == "posix":
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def publish(path, data):
    plain(path.parent, directory=True)
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    require(read(path) == data, "Written metadata changed.")
    sync(path.parent)


def invoke(command, message):
    # Service environment variables, proxy headers and access keys must not
    # leak into a child process, a console message or a recovery receipt.
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR") if k in os.environ}
    result = subprocess.run([sys.executable, *command], env=env, check=False, timeout=120,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    require(result.returncode == 0, message)


def kit(args, operation, *options):
    def check():
        require(args.kit.suffix == ".pyz" and digest(read(args.kit, 8 * 1024**2)) == pin(args.sha256),
                "Release kit digest mismatch.")
    check()
    invoke(["-IB" if operation == "doctor" else "-IBS", args.kit, operation, *options],
           "Release kit refused " + operation + ". Check compatibility, paths and dependencies.")
    check()


def profile_check(path):
    checker = Path(__file__).resolve(strict=True).parents[1] / "single_host" / "profile.py"
    plain(checker)
    invoke(["-IBS", checker, "check", path],
           "Single-host profile failed. Check source paths, release labels and private file setup.")


def inputs(config, modules, output):
    require(set(config) == CONFIG and type(config["sources"]) is dict and type(config["port"]) is int
            and all(type(config[key]) is str for key in CONFIG - {"sources", "port"}),
            "Unexpected host settings.")
    require(modules and len(modules) == len(set(modules)) and set(modules) <= set(MODULES),
            "Choose distinct bundled modules.")
    sources = set(modules)
    if "irs990" in sources:
        sources.remove("irs990")
        sources.update(("irs", "union"))
    require(config["sources"].keys() == sources,
            "Provide each selected source exactly once, including both IRS and union for irs990.")
    paths = [config[k] for k in ("proxy_file", "directory_file", "cases")]
    for source in config["sources"].values():
        require(type(source) is dict and source.keys() == {"path", "label"}
                and type(source["path"]) is str and type(source["label"]) is str, "Invalid source declaration.")
        paths.append(source["path"])
    for value in paths:
        path = Path(value)
        local(path)
        require(not path.is_relative_to(output) and not output.is_relative_to(path),
                "Keep service settings, cases and datasets outside the installation.")


def selections(registry):
    plain(registry, directory=True)
    result = {}
    names = {f"rc-module-{name}.json": name for name in MODULES}
    for path in registry.iterdir():
        require(path.name in names, "Unexpected registry entry or selection change in progress.")
        entry = parse(read(path))
        name = names[path.name]
        state, revision = entry.pop("state"), entry.pop("revision")
        require(entry["module"] == entry["grant"] == name and state in ("enabled", "disabled")
                and re.fullmatch("[a-f0-9]{32}", revision), "Invalid registry descriptor.")
        result[name] = {"state": state, "revision": revision, "descriptor": digest(canonical(entry))}
    require(result, "Empty registry.")
    return result


def current(root, expected, *, active):
    """An active disable may narrow access since preparation. Do not undo it."""
    plain(root, directory=True)
    require({p.name for p in root.iterdir()} == {"release", PROFILE, RECEIPT}, "Incomplete installation.")
    raw = read(root / RECEIPT)
    require(digest(raw) == pin(expected), "Host receipt mismatch.")
    record = parse(raw)
    require(record["format"] == FORMAT and raw == canonical(record), "Unexpected host receipt.")
    profile = read(root / PROFILE)
    require(digest(profile) == record["profile"], "Host configuration changed.")
    config = parse(profile)
    require(Path(config.pop("release")) == root / "release" and
            config.pop("manifest") == digest(read(root / "release/runtime/SHA256SUMS", 131072)),
            "Release path or runtime identity changed.")
    installed = selections(root / "release/registry")
    sealed = record["selection"]
    require(installed.keys() == sealed.keys(), "Installed modules changed.")
    for key, item in installed.items():
        require(item == sealed[key] or active and item["state"] == "disabled"
                and item["descriptor"] == sealed[key]["descriptor"],
                "Unexpected registry drift. Recheck current permissions before switching.")
    inputs(config, installed, root)
    return record, config, installed


def baseline(args):
    record, config, selected = current(args.current, args.current_pin, active=True)
    stamp = {"receipt": args.current_pin, "kit": record["kit"], "selection": digest(canonical(selected))}
    return stamp, config, selected, record["previous"]


def destination(root):
    local(root)
    plain(root.parent, directory=True)
    require(not os.path.lexists(root), "Use a new destination path.")
    for parent in root.parents:
        require(not (os.path.lexists(parent / RECEIPT) or os.path.lexists(parent / "READY")
                     or os.path.lexists(parent / ".rc-module-write")
                     or any(os.path.lexists(parent / f"rc-module-{key}.json") for key in MODULES)),
                "Keep the new host outside existing releases and registries.")


def prepare(args):
    root = args.output
    destination(root)
    previous = None
    if args.command == "install":
        config = parse(read(args.config))
        modules = args.modules
        desired = {key: "enabled" for key in modules}
        options = ["--modules", *modules]
    else:
        require(not root.is_relative_to(args.current), "Keep releases separate.")
        previous, config, prior, older = baseline(args)
        if args.command == "rollback":
            require(older and args.sha256 == older["kit"], "Only the immediately preceding kit can roll back.")
        modules = tuple(prior)
        desired = {key: item["state"] for key, item in prior.items()}
        options = ["--registry", args.current / "release/registry"]
    inputs(config, modules, root)
    kit(args, "catalog")
    root.mkdir(mode=0o700)
    release = root / "release"
    # Even on rollback, re-stage current selections with the target kit.
    # Never restore an earlier registry, case directory or account list.
    kit(args, "upgrade" if previous else "install", "--root", release, *options)
    kit(args, "verify", "--root", release)
    selected = selections(release / "registry")
    require({name: item["state"] for name, item in selected.items()} == desired, "Selection drift.")
    if previous:
        kit(args, "compare", "--root", release, "--previous-registry", args.current / "release/registry")
        require({v["revision"] for v in prior.values()}.isdisjoint(v["revision"] for v in selected.values()),
                "Selection revisions were reused.")
    manifest = digest(read(release / "runtime/SHA256SUMS", 131072))
    profile = canonical(dict(config, release=str(release), manifest=manifest))
    publish(root / PROFILE, profile)
    profile_check(root / PROFILE)
    if previous:
        require(baseline(args)[0] == previous, "Active registry changed. Leave candidate offline.")
    require(read(root / PROFILE) == profile and selections(release / "registry") == selected,
            "Candidate changed. Leave it offline.")
    body = canonical(dict(format=FORMAT, action=args.command, kit=args.sha256, previous=previous,
                          profile=digest(profile), selection=selected))
    publish(root / RECEIPT, body)
    sync(root.parent)
    print("Prepared offline. Retain this host receipt SHA-256 independently:", digest(body))
    print("Run check in the service environment before any routing change.")


def verify(args):
    record, _, _ = current(args.target, args.pin, active=False)
    require(record["kit"] == args.sha256, "Kit does not match this installation.")
    root = args.target / "release"
    kit(args, "verify", "--root", root)
    profile_check(args.target / PROFILE)
    if args.command == "check":
        if record["previous"] is not None:
            require(args.current and args.current_pin, "Supply the current installation and receipt.")
            require(baseline(args)[0] == record["previous"], "Current selections changed. Stage again.")
        else:
            require(not args.current and not args.current_pin, "Fresh install has no upgrade baseline.")
        kit(args, "doctor", "--root", root)
        try:
            available = metadata.version("waitress")
        except metadata.PackageNotFoundError:
            available = None
        require(available == "3.0.2", "Install the pinned single-host Waitress dependency.")
        if args.current:
            require(baseline(args)[0] == record["previous"], "Current selections changed. Stage again.")
    current(args.target, args.pin, active=False)
    print("Verified release, profile and exact module selection.")
    if args.command == "check":
        print("Local dependencies and selection baseline passed. Verify authentication, source access, "
              "private cases and recovery before switching traffic.")


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for mode in ("install", "upgrade", "rollback", "verify", "check"):
        sub = commands.add_parser(mode, allow_abbrev=False)
        sub.add_argument("--kit", required=True, type=Path)
        sub.add_argument("--sha256", required=True)
        if mode in ("verify", "check"):
            sub.add_argument("--target", required=True, type=Path)
            sub.add_argument("--pin", required=True)
        else:
            sub.add_argument("--output", required=True, type=Path)
        if mode == "install":
            sub.add_argument("--config", required=True, type=Path)
            sub.add_argument("--modules", nargs="+", choices=MODULES, default=MODULES)
        if mode in ("upgrade", "rollback", "check"):
            sub.add_argument("--current", required=mode != "check", type=Path)
            sub.add_argument("--current-pin", required=mode != "check")
    return parser.parse_args(argv)


def main(argv=None):
    args = arguments(argv)
    try:
        require(__debug__ and sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.no_site
                and sys.prefix != sys.base_prefix and sys.version_info[:2] == (3, 14),
                "Use the trusted Python 3.14 virtual environment with -IB.")
        os.umask(0o077)
        if args.command in ("verify", "check"):
            verify(args)
        else:
            prepare(args)
        return 0
    except Refused as exc:
        print("HOLD", exc, file=sys.stderr)
    except (TypeError, ValueError, KeyError, OSError, RecursionError, subprocess.SubprocessError):
        print("HOLD Check local paths, permissions and input format. Leave any candidate offline.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
