"""Build or byte-verify the offline Console installer using only a trusted checkout and pinned wheels."""
import argparse
from email.parser import BytesParser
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
IDENTITY_PINS = "deploy/console_install/identity.sha256"
SUPPLEMENTS = {
    "THIRD-PARTY.txt": "f6330fddb6970b307dd2ef73ca8951a42092d03a25f4a6ef989a3ca202863003",
    "dependency-sources.json": "8e3f7bd461fa4ff96fef1dd450919a8eef92e621a89c0857cd336e89c1f9e05d",
}
# Explicitly reviewed input files only. Do not walk the operator's checkout,
# copy the demo app or include arbitrary sibling files, credentials or stores.
IDENTITY = (
    bootstrap.ACCOUNTS, IDENTITY_PINS,
    "identity/first_run.py", "deploy/console_install/wizard.py", "docs/First-install.md",
    "deploy/console_install/onboarding.py", "deploy/console_install/services.py",
    "deploy/console_install/workers.py", "docs/Data-onboarding.md", "docs/Clean-install-lab.md",
    "docs/Service-setup.md", "docs/Worker-startup.md",
    "deploy/console_install/accounts_proxy.py", "docs/Admin-center.md", "docs/Accounts-proxy.md",
    "docs/Console-installation.md", "docs/Console-accounts.md", "docs/Sample-investigation.md",
    "docs/Identity-signin-lab.md", "docs/Upgrade-and-recovery.md", "docs/Report-only.md",
    "research_console/sample_investigation.py",
    *("identity/usermgr/" + name for name in """
        __init__.py __main__.py apps.py auth.py console.py manage.py manager_cleanup.py
        manager_directory.py recheck.py store.py static/logo.svg static/style.css
        static/workspace-v1.css static/workspace-v1.svg
    """.split()),
    *("identity/usermgr/templates/" + name + ".html" for name in """
        account administration apps audit base edit error home launch_retry login_code login
        otp password qr secret setup signout two_step users unified/entry unified/icons unified/landscape
    """.split()),
)
# Keep the predecessor identity inventory immutable. The original site
# migration and its rollback use it independently of this combined package.
OPERATIONS = (
    "docs/Configurable-collections.md", "identity/usermgr/libraries.py",
    "identity/usermgr/templates/libraries.html", "identity/usermgr/templates/manage_libraries.html",
    "deploy/console_install/documents.py", "deploy/console_install/document_client.py",
    "deploy/console_install/document_plan.py", "deploy/console_install/document_host.py",
    "deploy/console_install/document_backend.py", "deploy/console_install/document_engine.py",
    "docs/Managed-documents.md", "docs/Third-party.md",
    "docs/Document-install.md", "docs/Component-checks.md", "docs/Administration.md",
    "identity/usermgr/operations.py", "identity/usermgr/component_checks.py",
    "identity/usermgr/templates/documents.html", "identity/usermgr/templates/updates.html",
    "identity/usermgr/static/operations.css",
)
DOCUMENTS = (
    *("deploy/document_readers/" + name + ".py" for name in
      ("__init__", "gateway", "runtime", "service", "site_web")),
    *("research_console/" + name + ".py" for name in """
        __init__ access applications catalog live_shell module_catalog records
        finance_edge finance_wire module_ingress case_reference document_worker
        document_reference document_search document_compat document_handoff
        document_web document_case_service
    """.split()),
    *("research_console/templates/" + name + ".html" for name in
      ("document_search", "document_download", "document_unavailable", "unified/icons")),
    "research_console/static/document_search.css", "research_console/static/document_search.js",
)
COMBINED = IDENTITY + OPERATIONS + DOCUMENTS
_NATIVE = {
    "argon2_cffi_bindings": ("cp310-abi3", "manylinux_2_26_x86_64.manylinux_2_28_x86_64"),
    "cffi": ("cp314-cp314", "manylinux2014_x86_64.manylinux_2_17_x86_64"),
    "sqlcipher3": ("cp314-cp314", "manylinux_2_28_x86_64"),
}
_LICENSES = {"argon2_cffi": "MIT", "argon2_cffi_bindings": "MIT", "cffi": "MIT-0",
             "pycparser": "BSD-3-Clause", "pyotp": "MIT", "qrcode": "BSD-3-Clause",
             "sqlcipher3": None}  # The binding includes LICENSE but no SPDX expression.


def source(name):
    return builder.host._read(ROOT, name)


def portable(name, data):
    """Keep only public viewer routes. Never infer a remote engine or local backing store."""
    if name == "research_console/document_reference.py":
        start = data.index(b"_TARGETS = {")
        end = data.index(b"\n_HEX =", start)
        portable_targets = b"""_TARGETS = {
    "filestore": ("/sist2-api", 8444, None, None, None, None),
    "legiview-search": ("/legiview-search", 8445, None, None, None, None),
}"""
        op.require(data[start:end] == portable_targets or op.digest(data[start:end]) ==
                   "07e0dbef07654b8430ae4958d4a6420ec95d20da5076e22469b9ee01995a50d9",
                   "Review the document target selection.")
        return data[:start] + portable_targets + data[end:]
    if name == "deploy/document_readers/site_web.py":
        public = b"InaccessiblePaths=-/var/lib/rc-finance -/var/lib/usermgr -/var/lib/osint"
        lines = [line for line in data.splitlines() if line.startswith(b"InaccessiblePaths=-/var/lib/rc-finance ")]
        op.require(len(lines) == 1 and (lines[0] == public or op.digest(lines[0]) ==
                   "060ff16f288cd83ca76d18e82fcbb2441a926f428dc231d136b30acf556035bf"),
                   "Review the document service confinement.")
        return data.replace(lines[0], public)
    return data


def pins(raw):
    files = {}
    for line in raw.decode("ascii").splitlines():
        checksum, _, name = line.partition("  ")
        op.require(name not in files and re.fullmatch("[a-z0-9_]+-[0-9.]+-[a-zA-Z0-9_.-]+[.]whl", name),
                   "Unexpected wheel name.")
        files[name] = op.pin(checksum)
    op.require(list(files) == sorted(files) and len(files) == 10,
               "Expected the complete pinned wheel set.")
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
            # Werkzeug's debugger images carry a separate attribution outside
            # dist-info. Preserve that notice alongside the package license.
            entries = [n for n in archive.namelist() if not n.endswith("/")
                       and any(label in n.rsplit("/", 1)[-1].lower()
                               for label in ("license", "copyright", "notice", "copying"))]
            op.require(any(".dist-info/" in n for n in entries), "Missing wheel notice.")
            if name == "werkzeug":
                op.require("werkzeug/debug/shared/ICON_LICENSE.md" in entries, "Missing icon attribution.")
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


def identity_pins():
    """Use the common service versions and Waitress on both supported platforms."""
    fixed = {}
    for line in source("identity/requirements.txt").decode("ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        spec, _, marker = line.partition(" ; ")
        name, version = spec.lower().replace("-", "_").split("==")
        if name in ("gunicorn", "packaging") and marker == 'sys_platform == "linux"':
            continue  # Alternate Linux runner and its dependency, outside this installer.
        op.require(name not in fixed and marker == ('sys_platform == "win32"' if name == "colorama" else "")
                   and re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", version), "Review the account dependency list.")
        fixed[name] = version
    shared = {key: version for key, (version, _, _) in requirements().items() if key != "waitress"}
    op.require(fixed.keys() == shared.keys() | _LICENSES.keys() and
               all(fixed[key] == value for key, value in shared.items()), "Conflicting account dependencies.")
    expected = set()
    for name in _LICENSES:
        tags = ["py3-none-any"]
        if name in _NATIVE:
            abi, linux = _NATIVE[name]
            tags = [abi + "-" + linux, abi + "-win_amd64"]
        expected.update(f"{name}-{fixed[name]}-{tag}.whl" for tag in tags)
    hashes = pins(source(IDENTITY_PINS))
    op.require(hashes.keys() == expected, "Missing account wheel, version or platform.")
    return hashes


def identity_wheel(filename, data, checksum):
    """Read the reviewed distribution notice only after authenticating the entire wheel."""
    op.require(op.digest(data) == checksum, "Incorrect account wheel digest.")
    name, version, tags = filename[:-4].split("-", 2)
    abi, platforms = tags.rsplit("-", 1)
    prefix = f"{name}-{version}.dist-info/"
    with ZipFile(BytesIO(data)) as archive:
        names = archive.namelist()
        op.require(len(set(names)) == len(names) and all(
            not n.startswith("/") and "\\" not in n and ":" not in n and ".." not in n.split("/")
            for n in names), "Unsafe account wheel.")
        metadata = BytesParser().parsebytes(archive.read(prefix + "METADATA"))
        wheel = BytesParser().parsebytes(archive.read(prefix + "WHEEL"))
        op.require(metadata.get("Name", "").lower().replace("-", "_") == name
                   and metadata.get("Version") == version
                   and set(wheel.get_all("Tag", [])) == {abi + "-" + p for p in platforms.split(".")}
                   and metadata.get("License-Expression", metadata.get("License")) == _LICENSES[name]
                   and metadata.get_all("License-File") == ["LICENSE"], "Unexpected account metadata.")
        notice = archive.read(prefix + "licenses/LICENSE")
        op.require(0 < len(notice) <= 256 * 1024 and b"\0" not in notice, "Missing account wheel notice.")
    platform = "win64/" if platforms == "win_amd64" else "linux64/" if platforms != "any" else ""
    return f"notices/{name}-{version}/{platform}LICENSE", notice


def identity_payload(directory):
    op.plain(directory, directory=True)
    bootstrap.validate_members(COMBINED)
    entries = {name: portable(name, source(name)) for name in COMBINED}
    checksums = {}
    for filename, checksum in identity_pins().items():
        data = op.read(directory / filename, 8 * 1024**2)
        target, notice = identity_wheel(filename, data, checksum)
        op.require(target not in entries, "Duplicate account notice.")
        entries[target] = notice
        entries["wheels/" + filename] = data
        name, version, _ = filename.split("-", 2)
        checksums.setdefault(name.replace("_", "-") + "==" + version, []).append(checksum)
    lines = [name + "".join(" --hash=sha256:" + pin for pin in sorted(hashes))
             for name, hashes in sorted(checksums.items())]
    return entries, ("\n".join(lines) + "\n").encode("ascii")


def supplements():
    """The reviewed texts travel with both installer variants, outside wheel notices."""
    records = {}
    for name, digest in SUPPLEMENTS.items():
        data = source("deploy/console_install/" + name)
        op.require(op.digest(data) == digest, "Review the changed third-party records.")
        records[name] = data
    return records


def archive(directory, *, identity_wheels=None):
    inner = builder._archive()
    op.require(console_release.package(inner) == builder._runtime(), "Runtime changed while building.")
    entries = {
        "LICENSE": source("LICENSE"),
        "Console-installation.md": source("docs/Report-only.md"),
        "deploy/__init__.py": b"# Bundled deployment utilities.\n",
        "deploy/console_install/__init__.py": b"# Console installer.\n",
        **{name: source(name) for name in (*HOST, *OPERATOR)},
        **supplements(),
        **wheel_payload(directory),
        bootstrap.KIT: inner,
    }
    if identity_wheels is not None:
        optional, lock = identity_payload(identity_wheels)
        op.require(not entries.keys() & optional.keys(), "Conflicting account payload.")
        entries.update(optional)
        entries["deploy/single_host/__init__.py"] = b"# Offline host profile validation.\n"
        entries["Console-installation.md"] = (
            b"# Research Console\n\n[Guided first installation](docs/First-install.md)"
            b" | [Bring your own data](docs/Data-onboarding.md)"
            b" | [Configure services](docs/Service-setup.md)"
            b" | [Document search](docs/Document-install.md)"
            b" | [Configure collections](docs/Configurable-collections.md)"
            b" | [Administration](docs/Administration.md)"
            b" | [Software checks](docs/Component-checks.md)"
            b" | [Install and verify the combined package](docs/Console-installation.md)"
            b" | [First account](docs/Console-accounts.md) | [Training site](docs/Sample-investigation.md)"
            b" | [Upgrade and recovery](docs/Upgrade-and-recovery.md)"
            b" | [Software and licenses](docs/Third-party.md)"
            b" | [Third-party credits](THIRD-PARTY.txt) | [Dependency sources](dependency-sources.json)\n"
        )
        entries["requirements.lock"] += lock
    receipt = json.dumps({k: op.digest(v) for k, v in entries.items()}, sort_keys=True).encode("ascii")
    main = source("deploy/console_install/bootstrap.py")
    marker = b"PAYLOAD = {}"
    op.require(main.count(marker) == 1, "Bootstrap header changed.")
    entries["__main__.py"] = main.replace(marker, b"PAYLOAD = " + receipt)
    bootstrap.validate_members(entries)
    target = BytesIO()
    # Store the already compressed kit and wheels unchanged. No paths,
    # timestamps or user information from this workstation enter the ZIP.
    with ZipFile(target, "w", allowZip64=False) as output:
        for name in sorted(entries):
            member = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | 0o644) << 16
            output.writestr(member, entries[name])
    op.require(target.tell() <= bootstrap.limit(entries), "Installer exceeds the bootstrap limit.")
    return target.getvalue(), op.digest(inner)


def build(directory, output, *, verify=False, identity_wheels=None):
    builder._destination(output)
    op.require(output.suffix == ".pyz" and not output.is_relative_to(directory), "Choose a separate .pyz.")
    op.require(identity_wheels is None or not output.is_relative_to(identity_wheels),
               "Keep the installer outside the account wheel directory.")
    expected, kit_pin = archive(directory, identity_wheels=identity_wheels)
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
    parser.add_argument("--identity-wheels", type=Path,
                        help="also include the account service, training data tool and 10 pinned wheels")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify", action="store_true", help="compare a rebuild without writing anything")
    args = parser.parse_args()
    try:
        op.require(__debug__ and sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.no_site
                   and sys.version_info[:2] == (3, 14), "Use Python 3.14 -IBS.")
        installer, kit = build(args.wheels, args.output, verify=args.verify, identity_wheels=args.identity_wheels)
        print("Installer SHA-256", installer)
        print("Embedded kit SHA-256", kit)
        return 0
    except (op.Refused, OSError, ValueError, RuntimeError, KeyError, BadZipFile):
        print("Build refused. Review the source, wheel pins and destination.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
