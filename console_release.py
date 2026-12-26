"""Research Console operator. Run the independently verified .pyz using Python -IBS."""

import argparse
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import re
import stat
import sys
from types import ModuleType
from zipfile import BadZipFile, ZipFile


_LIMIT = 131072
_READY = "READY"
_MARK = "SHA256SUMS"


def require(ok, message="Release verification failed"):
    if not ok:
        raise ValueError(message)


def local(path):
    require(isinstance(path, Path) and path.is_absolute() and path.name and ".." not in path.parts
            and not path.anchor.startswith(("//", "\\\\")) and not any(
                ":" in part or "\\" in part or not part.isprintable() or part.endswith((" ", "."))
                for part in path.parts[1:]), "Use an absolute local path")
    if os.name == "nt":
        import ctypes
        require(ctypes.windll.kernel32.GetDriveTypeW(path.anchor) in (2, 3, 6), "Use a local drive")


def plain(path, *, directory=False):
    local(path)
    for parent in (*reversed(path.parents), path):
        info = parent.lstat()
        require(not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
        if parent == path and not directory:
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        else:
            require(stat.S_ISDIR(info.st_mode))
        if os.name == "posix":
            require(info.st_uid in (0, os.geteuid()) and
                    (not info.st_mode & 0o022 or parent != path and info.st_uid == 0 and info.st_mode & stat.S_ISVTX))
    require(path.resolve(strict=True) == path)
    return info


def read(path, maximum=_LIMIT):
    before = plain(path)
    require(0 < before.st_size <= maximum)
    with path.open("rb") as stream:
        require(os.path.samestat(before, os.fstat(stream.fileno())))
        data = stream.read(maximum + 1)
    after = plain(path)
    require(os.path.samestat(before, after) and before.st_size == len(data) == after.st_size and
            before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns)
    return data


def write(path, data, *, public=False):
    local(path)
    plain(path.parent, directory=True)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o644 if public else 0o600), "wb") as stream:
        stream.write(data)
        stream.flush()
        if os.name == "posix":
            os.fchmod(stream.fileno(), 0o644 if public else 0o600)
        os.fsync(stream.fileno())
    require(read(path, len(data)) == data)


def sha(data):
    return sha256(data).hexdigest()


def sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def package(data):
    """Read only regular, unique, portable members. Never extract using archive paths."""
    runtime, other, names = {}, {}, set()
    with ZipFile(BytesIO(data)) as archive:
        records = archive.infolist()
        require(2 < len(records) < 256 and sum(m.file_size for m in records) < 16_777_216)
        for item in records:
            name = item.filename
            require(name == item.orig_filename and name.casefold() not in names and
                    stat.S_ISREG(item.external_attr >> 16) and 0 < item.file_size <= 1_048_576)
            names.add(name.casefold())
            if name in ("__main__.py", "release_selections.py"):
                other[name] = archive.read(item)
                continue
            require(name.startswith("runtime/") and all(
                re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", part) and not part.endswith(".")
                and not re.fullmatch(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", part, re.I)
                for part in name.split("/")))
            runtime[name[8:]] = archive.read(item)
    require(len(other) == 2 and {"manage_modules.py", "requirements.txt", "research_console/module_registry.py",
                                "research_console/module_bundles.py", "research_console/module_server.py"} <= runtime.keys())
    expected = "".join(f"{sha(runtime[k])}  {k}\n" for k in sorted(runtime) if k != _MARK)
    require(runtime.get(_MARK) == expected.encode("ascii"))
    return runtime


def bootstrap(bundle):
    # Import the reviewed registry and descriptors from inside the trusted
    # archive only. Never import code from a prior installation, registry,
    # snapshot or candidate. The web application and Flask are not loaded.
    require(sys.flags.isolated and sys.flags.dont_write_bytecode and __debug__
            and "research_console" not in sys.modules and "release_selections" not in sys.modules)
    data = read(bundle, 8_388_608)
    contents = package(data)
    namespace = ModuleType("research_console")
    namespace.__path__ = [str(bundle / "runtime" / "research_console")]
    sys.modules[namespace.__name__] = namespace
    from research_console import module_registry, module_bundles
    import release_selections
    for module in (module_registry, module_bundles, release_selections):
        require(Path(module.__file__).is_relative_to(bundle))
    require(data == read(bundle, len(data)))
    return contents, module_registry.Registry, module_bundles.EXPANDED, release_selections


def verify_tree(root, files):
    # Never follow, import or open an unexpected member of an installation.
    directories = {p for name in files for p in Path(name).parents}
    for folder in sorted(directories, key=lambda p: len(p.parts)):
        base = root / folder
        plain(base, directory=True)
        expected = {d.name for d in directories if d != Path(".") and d.parent == folder}
        expected.update(Path(n).name for n in files if Path(n).parent == folder)
        require({p.name for p in base.iterdir()} == expected, "Unexpected or missing runtime entries")
    for name, data in files.items():
        require(read(root / name, len(data)) == data, "Runtime differs from this release")


def marker(files):
    return ("research-console/1 " + sha(files[_MARK]) + "\n").encode("ascii")


def separate(path):
    """Keep new releases and snapshots out of installed runtimes and registries."""
    local(path)
    plain(path.parent, directory=True)
    for parent in path.parents:
        require(not os.path.lexists(parent / _READY)
                and not (os.path.lexists(parent / _MARK) and os.path.lexists(parent / "manage_modules.py"))
                and not (parent.name == "registry" and os.path.lexists(parent.parent / "runtime")),
                "Choose a destination outside existing releases")


def verify(root, files, selections, versions):
    plain(root, directory=True)
    require({p.name for p in root.iterdir()} == {"runtime", "registry", _READY})
    require(read(root / _READY) == marker(files), "Incomplete or different release")
    verify_tree(root / "runtime", files)
    raw = selections.capture(root / "registry")
    selected = selections.decode(raw)
    require(all(versions.get(k) == ver for k, (ver, _) in selected.items()), "Incompatible registry")
    return selected


def create(root, files, selections, versions, selected, recheck, upgrade):
    separate(root)
    require(not os.path.lexists(root), "Choose an unused release directory")
    if not upgrade:
        require(all(versions.get(k) == v for k, (v, _) in selected.items()),
                "Restore with the matching package or use an explicit upgrade")
    recheck()
    root.mkdir(mode=0o700)
    plain(root, directory=True)
    target = root / "runtime"
    target.mkdir(mode=0o755)
    for name, data in files.items():
        folder = target
        for part in Path(name).parts[:-1]:
            folder = folder / part
            if not os.path.lexists(folder):
                folder.mkdir(mode=0o755)
            plain(folder, directory=True)
        write(target / name, data, public=True)
    selections.prepare(root / "registry", selected, upgrade=upgrade)
    verify_tree(target, files)
    result = selections.decode(selections.capture(root / "registry"))
    require(result == {k: (versions[k], state) for k, (_, state) in selected.items()})
    if os.name == "posix":
        directories = {p for name in files for p in (target / name).parents if p.is_relative_to(target)}
        for directory in sorted(directories, key=lambda d: -len(d.parts)):
            sync_directory(directory)
        sync_directory(root / "registry")
        sync_directory(root)
    recheck()
    # No service selector points here. The last file marks publication readiness.
    write(root / _READY, marker(files), public=True)
    if os.name == "posix":
        root.chmod(0o755)
        sync_directory(root)
        sync_directory(root.parent)
    require(verify(root, files, selections, versions) == result)


def args_for(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, description in (
        ("catalog", "show available versions and grants"),
        ("install", "prepare selected modules in a new directory"),
        ("verify", "check every runtime file and registered module"),
        ("doctor", "check the release, module choices and installed Python dependencies"),
        ("status", "verify and show enabled, disabled and available modules"),
        ("add", "select a previously uninstalled module"),
        ("enable", "restore a disabled module"),
        ("disable", "withhold a module without changing data or grants"),
        ("backup", "save a registry-only recovery snapshot"),
        ("restore", "stage this release with a verified registry snapshot"),
        ("upgrade", "stage a compatible upgrade alongside the original"),
        ("compare", "compare enabled and disabled states with a prior registry"),
    ):
        sub = commands.add_parser(name, help=description, allow_abbrev=False)
        if name not in ("catalog", "backup"):
            sub.add_argument("--root", required=True, type=Path)
        if name == "install":
            sub.add_argument("--modules", required=True, nargs="+")
        if name in ("add", "enable", "disable"):
            sub.add_argument("module")
        if name in ("backup", "upgrade"):
            sub.add_argument("--registry", required=True, type=Path)
        if name == "backup":
            sub.add_argument("--output", required=True, type=Path)
        if name == "restore":
            sub.add_argument("--snapshot", required=True, type=Path)
            sub.add_argument("--sha256", required=True)
        if name == "compare":
            sub.add_argument("--previous-registry", required=True, type=Path)
    return parser.parse_args(argv)


def show(catalog, selected):
    for module in catalog:
        state = selected.get(module.module_id, (None, "available"))[1]
        print(f"{module.module_id}  {module.version}  {state}  grant={module.grant}  tools={','.join(module.tools)}")


def dependencies(files):
    from importlib import metadata
    require(not sys.flags.no_site and sys.prefix != sys.base_prefix,
            "Run doctor with -IB in the web service virtual environment")
    issues = []
    for line in files["requirements.txt"].decode("ascii").splitlines():
        if not line.strip():
            continue
        pkg, condition, rule = line.partition(" ; ")
        if condition:
            require(rule == 'platform_system == "Windows"')
            if os.name != "nt":
                continue
        name, expected = pkg.split("==")
        try:
            found = metadata.version(name)
        except metadata.PackageNotFoundError:
            found = "missing"
        if found != expected:
            issues.append(f"{name} requires {expected} (found {found})")
    if issues:
        raise ValueError(", ".join(issues))
    print("Runtime dependency versions match. Authorization, WSGI server and datasets require separate checks.")


def operate(args, files, Registry, catalog, selections):
    versions = {m.module_id: m.version for m in catalog}
    command = args.command
    if command == "catalog":
        show(catalog, {})
        return
    if command == "backup":
        separate(args.output)
        require(not args.output.is_relative_to(args.registry), "Snapshot must be outside registry")
        data = selections.capture(args.registry)
        require(data == selections.capture(args.registry))
        write(args.output, data)
        sync_directory(args.output.parent)
        require(data == selections.capture(args.registry), "Registry changed. Discard snapshot.")
        print("Registry snapshot SHA-256", sha(data))
        return
    root = args.root
    local(root)
    if command in ("install", "upgrade", "restore"):
        if command == "upgrade":
            require(not root.is_relative_to(args.registry))
            capture = lambda: selections.capture(args.registry)
        elif command == "restore":
            require(re.fullmatch(r"[0-9a-f]{64}", args.sha256))
            capture = lambda: read(args.snapshot)
        else:
            require(len(set(args.modules)) == len(args.modules) and set(args.modules) <= versions.keys(),
                    "Use distinct bundled module IDs")
            capture = None
        if capture:
            data = capture()
            if command == "restore":
                require(sha(data) == args.sha256, "Snapshot hash mismatch")
            selected = selections.decode(data)
        else:
            selected = {k: (versions[k], "enabled") for k in args.modules}

        def recheck():
            if capture:
                require(capture() == data, "Source selection changed. Leave candidate offline.")

        create(root, files, selections, versions, selected, recheck, command == "upgrade")
        print("Staged only. Configure protected access and sources before activation.")
    selected = verify(root, files, selections, versions)
    if command == "doctor":
        dependencies(files)
    if command == "compare":
        before = selections.decode(selections.capture(args.previous_registry))
        states = lambda items: {k: state for k, (_, state) in items.items()}
        require(states(before) == states(selected), "Selection differs. Review before switching.")
        print("Module states match. Check data, credentials and case compatibility separately.")
    if command in ("add", "enable", "disable"):
        require(args.module in versions, "Unknown module")
        registry = Registry(root / "registry", catalog)
        if command == "add":
            registry.install(args.module, versions[args.module])
        else:
            getattr(registry, command)(args.module)
        expected = dict(selected)
        expected[args.module] = (versions[args.module], "disabled" if command == "disable" else "enabled")
        selected = verify(root, files, selections, versions)
        require(selected == expected, "Registry changed concurrently. Review status.")
    print("Verified runtime SHA-256", sha(files[_MARK]))
    show(catalog, selected)


def main():
    args = args_for(sys.argv[1:])
    try:
        require(sys.flags.isolated and sys.flags.dont_write_bytecode and __debug__,
                "Run the verified release with Python -IBS")
        os.umask(0o022)
        operate(args, *bootstrap(Path(sys.argv[0]).absolute()))
        return 0
    except (ValueError, RuntimeError, OSError, ImportError, BadZipFile, KeyError) as exc:
        print("Release operation refused.", str(exc) if type(exc) is ValueError else
              "Check package, selected versions, permissions and local paths.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
