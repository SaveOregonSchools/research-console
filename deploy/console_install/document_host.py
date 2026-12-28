"""Fresh Linux document installation operator. Run a trusted copy with python3.14 -IBS.

Uses only local, reviewed inputs. Never imports Python from the staged service
plan, starts services, edits nginx or changes firewall rules. No replace mode.
"""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


SOURCES = ("filestore", "legiview-search")
STAGE = Path("/root/rc-documents")
BASE = Path("/opt/research-console-documents")
DATA = Path("/srv/research-console-documents")
EDGE = Path("/etc/research-console")
UNITS = Path("/etc/systemd/system")
ES = "elasticsearch-8.19.17"
ARCHIVE = ES + "-linux-x86_64.tar.gz"
ARTIFACTS = {
    "sist2": ("sha256", "28c76880aaf9e792443d727d10e33413173f5cc0161212de2939aaae69cf3c73"),
    ARCHIVE: ("sha512", "b86b48797374efaef8221f0b01e4c846999abf590c04839582d78cd634ca484e"
              "784aac2c39d165d2ef05acab8d9c6142724859c41d01e8aa19a196fe34242d54"),
}


def require(ok):
    if not ok:
        raise ValueError("Review the fresh installation inputs.")


def selection(keys):
    require(keys and tuple(keys) == tuple(k for k in SOURCES if k in keys))
    return tuple(keys)


def users(keys):
    identities = ["rc-doc-web"]
    groups = []
    for source in selection(keys):
        stem = "rc-doc-" + source + "-"
        identities.extend(stem + role for role in ("reader", "delivery", "engine"))
        groups.extend(stem + role for role in ("read", "issue"))
    return identities, groups


def sysusers(keys):
    names, groups = users(keys)
    content = "".join(f"g {group} -\n" for group in groups)
    content += "".join(f"u {name} - - /nonexistent /usr/sbin/nologin\n" for name in names)
    return content.encode("ascii")


def fresh(keys):
    for source in selection(keys):
        for path in (Path("/var/lib") / ("rc-doc-" + source + "-engine"),
                     Path("/run") / ("rc-doc-" + source + "-tickets")):
            require(not os.path.lexists(path))
    for path in (BASE, DATA, EDGE / "document-keys", Path("/run/rc-documents.sock")):
        require(not os.path.lexists(path))
    for folder in (UNITS, Path("/run/systemd/system"), Path("/usr/lib/systemd/system")):
        require(not any(folder.glob("rc-doc-*")))
    require(not any(Path("/run").glob("rc-doc-*.sock")))
    for name in expected(keys):
        require(not os.path.lexists(EDGE / name))


def create_users(keys):
    import grp
    import pwd
    identities, groups = users(keys)
    require(not (set(identities) | set(groups)) &
            ({u.pw_name for u in pwd.getpwall()} | {g.gr_name for g in grp.getgrall()}))
    subprocess.run(["/usr/bin/systemd-sysusers", "-"], input=sysusers(keys), check=True, timeout=30)


def trusted(path, *, directory=False):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    for folder in path.parents:
        info = folder.lstat()
        require(info.st_uid == 0 and stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022)
    info = path.lstat()
    require(info.st_uid == 0 and not info.st_mode & 0o022)
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    return info


def read(path, limit, digest=None):
    info = trusted(path)
    require(0 <= info.st_size <= limit)
    data = path.read_bytes()
    require(len(data) == info.st_size and (digest is None or hashlib.sha256(data).hexdigest() == digest))
    return data


def manifest(raw):
    pins = {}
    for line in raw.decode("ascii").splitlines():
        digest, name = line.split("  ")
        p = PurePosixPath(name)
        require(re.fullmatch("[0-9a-f]{64}", digest) and re.fullmatch("[A-Za-z0-9_./-]+", name)
                and p.as_posix() == name and not p.is_absolute() and p.parts and ".." not in p.parts
                and name not in pins)
        pins[name] = digest
    require(0 < len(pins) <= 1024)
    return pins


def expected(keys):
    names = {"rc-doc-web.service", "rc-doc-web.socket", "documents.conf", "document-runtime.sha256"}
    for key in selection(keys):
        stem = "rc-doc-" + key + "-"
        names.update(stem + role + ".service" for role in ("reader", "delivery", "engine"))
        names.update(stem + role + ".socket" for role in ("read", "issue", "download", "engine"))
        names.update((key + "-download.conf", key + "-viewer.conf"))
    return names


def plan(keys, digest):
    folder = STAGE / "plan"
    pins = manifest(read(folder / "managed.sha256", 65536, digest))
    require(set(pins) == expected(keys))
    files = {name: read(folder / name, 131072, pin) for name, pin in pins.items()}
    selected = manifest(files.pop("document-runtime.sha256"))
    require({"document_engine.py", "document_backend.py", "document_client.py"} <= selected.keys())
    runtime = {name: read(folder / "document-runtime" / name, 8 * 1024**2, pin)
               for name, pin in selected.items()}
    return files, runtime


def credentials(keys):
    folder = STAGE / "keys"
    names = {"proxy", *(s + "-" + k for s in keys for k in ("issuer", "recheck", "proxy", "rpc"))}
    names |= {k + ".conf" for k in names if k.endswith("proxy")}
    require(not trusted(folder, directory=True).st_mode & 0o077 and {p.name for p in folder.iterdir()} == names)
    data = {name: read(folder / name, 128) for name in names}
    for name, value in data.items():
        require(not trusted(folder / name).st_mode & 0o077)
        if name.endswith(".conf"):
            require(value == b"proxy_set_header X-RC-Proxy " + data[name[:-5]] + b";\n")
        else:
            require(re.fullmatch(rb"[a-zA-Z0-9_-]{43}", value))
    require(len(set(data.values())) == len(data))
    return data


def artifacts():
    for name, (algorithm, expected_digest) in ARTIFACTS.items():
        file = STAGE / "tools" / name
        require(0 < trusted(file).st_size <= 1024**3)
        with file.open("rb") as stream:
            require(hashlib.file_digest(stream, algorithm).hexdigest() == expected_digest)


def inputs(key):
    root = STAGE / "inputs" / key
    device = trusted(root, directory=True).st_dev
    folders = [root]
    count = 0
    while folders:
        folder = folders.pop()
        for path in folder.iterdir():
            info = path.lstat()
            is_dir = stat.S_ISDIR(info.st_mode)
            require(info.st_dev == device and trusted(path, directory=is_dir).st_dev == device)
            if is_dir:
                folders.append(path)
            else:
                count += 1
                yield path, path.relative_to(root)
    require(count)


def place(path, payload, mode):
    with path.open("xb") as stream:
        stream.write(payload)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())


def install_tools(base):
    folder = base / "tools"
    folder.mkdir(mode=0o700)
    binary = folder / "sist2"
    place(binary, read(STAGE / "tools/sist2", 128 * 1024**2, ARTIFACTS["sist2"][1]), 0o555)
    # The archive must match the lab-tested distribution before extraction.
    with (STAGE / "tools" / ARCHIVE).open("rb") as stream:
        require(hashlib.file_digest(stream, "sha512").hexdigest() == ARTIFACTS[ARCHIVE][1])
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:gz") as tar:
            tar.extractall(folder, filter="data")
    require({p.name for p in folder.iterdir()} == {"sist2", ES})
    for path in (folder / ES).rglob("*"):
        if path.is_symlink():
            require(path.resolve(strict=True).is_relative_to(folder / ES))
        else:
            require(path.is_dir() or path.is_file())
            path.chmod(0o555 if path.is_dir() or path.stat().st_mode & 0o100 else 0o444)
    (folder / ES).chmod(0o555)
    folder.chmod(0o555)


def install(keys, files, runtime, credentials, groups):
    with tempfile.TemporaryDirectory(dir=BASE.parent, prefix=".rc-doc-stage-") as tmp:
        root = Path(tmp) / "new"
        root.mkdir()
        install_tools(root)
        for name, payload in runtime.items():
            path = root / "client" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            place(path, payload, 0o444)
        for folder in (root / "client").rglob("*"):
            if folder.is_dir():
                folder.chmod(0o555)
        (root / "client").chmod(0o555)
        root.chmod(0o755)
        with tempfile.TemporaryDirectory(dir=DATA.parent, prefix=".rc-doc-inputs-") as temp:
            data = Path(temp) / "new"
            data.mkdir()
            for source in keys:
                dest = data / source
                dest.mkdir()
                gid = groups[source]
                for path, name in inputs(source):
                    target = dest / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with path.open("rb") as src, target.open("xb") as output:
                        shutil.copyfileobj(src, output, length=1024**2)
                        output.flush()
                        os.fchown(output.fileno(), 0, gid)
                        os.fchmod(output.fileno(), 0o440)
                        os.fsync(output.fileno())
                    st = path.stat()
                    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
                for folder in (*dest.rglob("*"), dest):
                    if folder.is_dir():
                        os.chown(folder, 0, gid)
                        folder.chmod(0o750)
            data.chmod(0o711)
            fresh(keys)
            root.rename(BASE)
            data.rename(DATA)
    directory = EDGE / "document-keys"
    directory.mkdir(mode=0o700)
    for name, payload in credentials.items():
        place(directory / name, payload, 0o400)
    # Configuration last. All service selections still require explicit activation.
    for name, payload in files.items():
        config = name.endswith(".conf")
        place((EDGE if config else UNITS) / name, payload, 0o600 if config else 0o644)


def operator(args):
    import grp
    import pwd
    keys = selection(args.source)
    fresh(keys)
    if args.action == "users":
        require(not args.sha256)
        create_users(keys)
        print("Prepared new service identities. No services started.")
        return
    for folder in (BASE.parent, DATA.parent, UNITS, EDGE):
        trusted(folder, directory=True)
    require(not trusted(STAGE, directory=True).st_mode & 0o077)
    require(args.sha256 and re.fullmatch("[0-9a-f]{64}", args.sha256))
    identities, groups = users(keys)
    uids = {pwd.getpwnam(name).pw_uid for name in identities}
    gids = {grp.getgrnam(name).gr_gid for name in identities + groups}
    require(len(uids) == len(identities) and len(gids) == len(identities + groups)
            and min(gids | uids) > 0 and max(gids | uids) < 65534
            and not uids & {pwd.getpwnam("www-data").pw_uid})
    for name in identities:
        account = pwd.getpwnam(name)
        require(account.pw_gid == grp.getgrnam(name).gr_gid and account.pw_shell == "/usr/sbin/nologin"
                and set(os.getgrouplist(name, account.pw_gid)) == {account.pw_gid})
    for name in identities + groups:
        require(not grp.getgrnam(name).gr_mem)
    require(all(u.pw_name in identities or (u.pw_gid not in gids and u.pw_uid not in uids) for u in pwd.getpwall()))
    files, runtime = plan(keys, args.sha256)
    secrets = credentials(keys)
    artifacts()
    for source in keys:
        print("Checked", source, sum(1 for _ in inputs(source)), "regular input files.")
    if args.action == "install":
        install(keys, files, runtime, secrets, {s: grp.getgrnam("rc-doc-" + s + "-engine").gr_gid for s in keys})
        print("Fresh document release installed offline. Review service startup in Managed-documents.md.")
    else:
        print("Verified service plan, offline artifacts and source boundaries. No files installed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("users", "verify", "install"))
    parser.add_argument("source", nargs="+", choices=SOURCES)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    require(__debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and sys.platform == "linux" and os.getresuid() == (0, 0, 0)
            and sys.version_info[:2] == (3, 14) and os.uname().machine == "x86_64")
    os.umask(0o077)
    trusted(Path(__file__))
    operator(args)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("HOLD. Keep services offline. Review the fresh site, permissions and pinned inputs.") from None
