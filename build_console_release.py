"""Build a new offline Research Console .pyz or verify it against this checkout."""

import argparse
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import re
import stat
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

if __name__ == "__main__":
    # Support an isolated interpreter (-IBS) without installing the builder.
    sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))

import build_module_host as host


_RESERVED = re.compile(r"(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³])", re.I)


def _component(name):
    if (not name or not name.isprintable() or name.endswith((" ", "."))
            or any(char in name for char in '<>:"/\\|?*')
            or _RESERVED.fullmatch(name.partition(".")[0].rstrip(" "))):
        raise ValueError("Unsafe path component")


def _destination(path):
    if (not isinstance(path, Path) or not path.is_absolute() or not path.name
            or path.anchor.startswith(("//", "\\\\"))):
        raise ValueError("Use an absolute local destination")
    for part in path.parts[1:]:
        _component(part)
    for directory in reversed(path.parents):
        host._check_path(directory, directory=True)


def _runtime():
    # Check names before asking the host builder to read its fixed source list.
    # Reject aliases even when building on a case-sensitive file system.
    names = (*host.FILES, host.MANIFEST)
    paths = {}
    for name in names:
        parts = name.split("/")
        for index, part in enumerate(parts, 1):
            _component(part)
            if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", part):
                raise ValueError("Nonportable runtime name")
            prefix = "/".join(parts[:index])
            key = prefix.casefold()
            directory = index != len(parts)
            if key in paths and (not directory or paths[key] != (prefix, True)):
                raise ValueError("Conflicting runtime paths")
            paths[key] = (prefix, directory)
    runtime = host._selection()
    if runtime.keys() != set(names):
        raise ValueError("Unexpected module host selection")
    return runtime


def _archive():
    entries = {
        "__main__.py": host._read(host.PROJECT, "console_release.py"),
        "release_selections.py": host._read(host.PROJECT, "release_selections.py"),
    }
    entries.update(("runtime/" + name, data) for name, data in _runtime().items())
    # Match the release operator's limits before creating any output file.
    if len(entries) >= 256 or sum(map(len, entries.values())) >= 16_777_216:
        raise ValueError("Release exceeds operator limits")
    output = BytesIO()
    with ZipFile(output, "w", allowZip64=False) as package:
        for name in sorted(entries):
            member = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | 0o644) << 16
            package.writestr(member, entries[name], compress_type=ZIP_DEFLATED, compresslevel=9)
    if output.tell() > 8_388_608:
        raise ValueError("Release exceeds operator limits")
    return output.getvalue()


def _compare(path, expected):
    # Never import, extract or interpret a file presented for verification.
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != len(expected)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or path.resolve(strict=True) != path):
        raise ValueError("Unexpected release file")
    with path.open("rb") as stream:
        if (not os.path.samestat(info, os.fstat(stream.fileno()))
                or stream.read(len(expected) + 1) != expected or not os.path.samestat(info, path.lstat())):
            raise ValueError("Release differs from this checkout")
    return sha256(expected).hexdigest()


def build(destination: Path) -> str:
    """Create one new file. An existing destination is never replaced."""
    _destination(destination)
    expected = _archive()
    with destination.open("xb") as output:
        output.write(expected)
        output.flush()
        if os.name == "posix":
            os.fchmod(output.fileno(), 0o644)
        os.fsync(output.fileno())
    return _compare(destination, expected)


def verify(destination: Path) -> str:
    """Rebuild in memory and compare every byte, including the ZIP metadata."""
    _destination(destination)
    return _compare(destination, _archive())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--verify", action="store_true", help="compare an existing .pyz without writing")
    parser.add_argument("destination", type=Path, help="absolute path under an existing local directory")
    args = parser.parse_args(argv)
    try:
        digest = (verify if args.verify else build)(args.destination)
    except (OSError, RuntimeError, ValueError):
        print("Release check failed. Keep unverified files out of service.", file=sys.stderr)
        return 1
    print(f"Verified Research Console .pyz SHA-256 {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
