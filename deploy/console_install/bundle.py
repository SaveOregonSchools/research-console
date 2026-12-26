"""Build or byte-verify the offline Console installer using only a trusted checkout and pinned wheels."""
import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
import sys
from zipfile import BadZipFile, ZipFile, ZipInfo


ROOT = Path(__file__).resolve(strict=True).parents[2]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

import build_console_release as builder
import console_release
from deploy.console_install import bootstrap, prepare as op


HOST = ("deploy/single_host/profile.py", "deploy/single_host/serve.py", "deploy/single_host/requirements.txt")
OPERATOR = ("deploy/console_install/prepare.py", "deploy/console_install/wheels.sha256")


def source(name):
    return builder.host._read(ROOT, name)


def pins(raw):
    files = {}
    for line in raw.decode("ascii").splitlines():
        checksum, _, name = line.partition("  ")
        op.require(name not in files and re.fullmatch("[a-z0-9]+-[0-9.]+-[a-zA-Z0-9_.-]+[.]whl", name),
                   "Unexpected wheel name.")
        files[name] = op.pin(checksum)
    op.require(list(files) == sorted(files) and len(files) == 10, "Expected the complete pinned wheel set.")
    return files


def requirements():
    packages = {}
    for file in ("requirements.txt", HOST[-1]):
        for line in source(file).decode("ascii").splitlines():
            if not line or line.startswith("#"):
                continue
            spec, _, checksum = line.partition(" --hash=sha256:")
            fixed, _, marker = spec.partition(" ; ")
            name, version = fixed.lower().split("==")
            op.require(name not in packages and marker == ('platform_system == "Windows"' if name == "colorama"
                                                          else ""), "Review the dependency list.")
            packages[name] = version, marker, checksum
    return packages


def wheel_payload(directory):
    op.plain(directory, directory=True)
    selected = requirements()
    checksums = {p: [] for p in selected}
    notices, files = {}, {}
    for filename, expected in pins(source(OPERATOR[-1])).items():
        name, version, tags = filename.split("-", 2)
        payload = op.read(directory / filename, 2 * 1024**2)
        op.require(op.digest(payload) == expected and name in selected and selected[name][0] == version
                   and selected[name][2] in ("", expected), "Wheel pin or dependency mismatch.")
        op.require(tags in ("py3-none-any.whl", "py2.py3-none-any.whl") if name != "markupsafe" else
                   tags in ("cp314-cp314-win_amd64.whl",
                            "cp314-cp314-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl"),
                   "Unexpected wheel platform.")
        with ZipFile(BytesIO(payload)) as archive:
            entries = [n for n in archive.namelist() if ".dist-info/" in n and not n.endswith("/")
                       and any(label in n.lower() for label in ("license", "copyright", "notice"))]
            op.require(entries, "Missing wheel notice.")
            for key in entries:
                platform = ("win64/" if tags.endswith("win_amd64.whl") else
                            "linux64/" if tags.endswith("x86_64.whl") else "")
                target = f"notices/{name}-{version}/" + platform + key.split("/")[-1]
                raw = archive.read(key)
                op.require(raw and notices.setdefault(target, raw) == raw, "Reconcile platform notices.")
        checksums[name].append(expected)
        files["wheels/" + filename] = payload
    lines = []
    for name, (version, marker, _) in sorted(selected.items()):
        op.require(len(checksums[name]) == (2 if name == "markupsafe" else 1), "Missing wheel.")
        spec = f"{name}=={version}" + (" ; " + marker if marker else "")
        lines.append(spec + "".join(" --hash=sha256:" + pin for pin in sorted(checksums[name])))
    return {**files, **notices, "requirements.lock": ("\n".join(lines) + "\n").encode("ascii")}


def archive(directory):
    inner = builder._archive()
    op.require(console_release.package(inner) == builder._runtime(), "Runtime changed while building.")
    entries = {
        "LICENSE": source("LICENSE"),
        "Console-installation.md": source("docs/Console-installation.md"),
        "deploy/__init__.py": b"# Bundled deployment utilities.\n",
        "deploy/console_install/__init__.py": b"# Console installer.\n",
        **{name: source(name) for name in (*HOST, *OPERATOR)},
        **wheel_payload(directory),
        bootstrap.KIT: inner,
    }
    receipt = json.dumps({k: op.digest(v) for k, v in entries.items()}, sort_keys=True).encode("ascii")
    main = source("deploy/console_install/bootstrap.py")
    marker = b"PAYLOAD = {}"
    op.require(main.count(marker) == 1, "Bootstrap header changed.")
    entries["__main__.py"] = main.replace(marker, b"PAYLOAD = " + receipt)
    target = BytesIO()
    # Store the already compressed kit and wheels unchanged. No paths,
    # timestamps or user information from this workstation enter the ZIP.
    with ZipFile(target, "w", allowZip64=False) as output:
        for name in sorted(entries):
            member = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | 0o644) << 16
            output.writestr(member, entries[name])
    op.require(target.tell() <= 16 * 1024**2, "Installer exceeds the bootstrap limit.")
    return target.getvalue(), op.digest(inner)


def build(directory, output, *, verify=False):
    builder._destination(output)
    op.require(output.suffix == ".pyz" and not output.is_relative_to(directory), "Choose a separate .pyz.")
    expected, kit_pin = archive(directory)
    if not verify:
        with output.open("xb") as stream:
            stream.write(expected)
            stream.flush()
            os.fsync(stream.fileno())
        op.sync(output.parent)
    return builder._compare(output, expected), kit_pin


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--wheels", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify", action="store_true", help="compare a rebuild without writing anything")
    args = parser.parse_args()
    try:
        op.require(__debug__ and sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.no_site
                   and sys.version_info[:2] == (3, 14), "Use Python 3.14 -IBS.")
        installer, kit = build(args.wheels, args.output, verify=args.verify)
        print("Installer SHA-256", installer)
        print("Embedded kit SHA-256", kit)
        return 0
    except (op.Refused, OSError, ValueError, RuntimeError, KeyError, BadZipFile):
        print("Build refused. Review the source, wheel pins and destination.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
