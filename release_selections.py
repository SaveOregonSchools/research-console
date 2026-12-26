"""Offline transfer of reviewed module selections into an unpublished candidate.

The caller pins the packaged runtime and snapshot digest, keeps source and
candidate separate, and publishes only after successful preparation. No source
paths, configuration, credentials, account permissions or workspaces travel.
"""

from dataclasses import replace
import json
import os
from pathlib import Path
import secrets
import stat

from research_console import module_registry as registry
from research_console.module_bundles import BUNDLED, EXPANDED, CFOR, IRS990


MAX_BYTES = 16_384
_FORMAT = "rc-module-selections-v1"
_CURRENT = {m.module_id: m for m in EXPANDED}
_FILES = {f"rc-module-{name}.json": name for name in _CURRENT}
# Fixed M18 extensions. Do not infer prior authority by accepting a subset
# of the installed tool list or by trusting the version string on its own.
_PRIOR = (
    replace(IRS990, version="1.2.0", tools=IRS990.tools + (
        "ngo_ein_by_name", "ngo_core_data_lookup", "nonprofit_deep_dive",
        "ngo_grants_out", "ngo_grants_in", "ngo_grants_io", "lobbying_political_activity",
        "olms_grants_paid", "olms_counterparty_explorer", "olms_union_deep_dive",
        "olms_irs_match_audit", "olms_import_audit", "investigative_discovery", "fraud_risk_dashboard",
    )),
    replace(CFOR, version="1.4.0", tools=CFOR.tools + (
        "filer_lookup", "filer_year_summary", "filer_money_flow_summary", "address_search", "entity_summary",
        "penalty_notices", "reporting_review", "contribution_clusters", "outside_money", "spending_review",
        "rapid_transfers", "investigation_patterns", "committee_activity_patterns", "coordination_patterns",
    )),
)
_KNOWN = {(m.module_id, m.version): m for m in (*BUNDLED, *_PRIOR, *EXPANDED)}


def _check(condition):
    if not condition:
        raise ValueError("Invalid or incompatible module selections")


def _parse(raw):
    _check(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES)
    try:
        return json.loads(raw.decode("ascii"))
    except (ValueError, RecursionError):
        raise ValueError("Invalid module selections") from None


def _descriptor(name, version, state):
    _check(type(name) is str and type(version) is str and type(state) is str
           and state in ("enabled", "disabled") and name in _CURRENT)
    module = _KNOWN.get((name, version))
    _check(module and module.api == registry.API and module.grant == name == _CURRENT[name].grant)
    return module


def _canonical(record):
    _check(type(record) is dict)
    module = _descriptor(record.get("module"), record.get("version"), record.get("state"))
    revision = record.get("revision")
    _check(type(revision) is str and registry._REVISION.fullmatch(revision))
    return registry._encode(module, record["state"], revision)


def _envelope(records):
    # Rebuild exclusively from the release's trusted descriptors. Retain the
    # old revisions in the snapshot for drift checks, never for installation.
    entries = [json.loads(_canonical(records[key])) for key in sorted(records)]
    raw = (json.dumps({"format": _FORMAT, "modules": entries}, sort_keys=True, separators=(",", ":"))
           + "\n").encode("ascii")
    _check(len(raw) <= MAX_BYTES)
    return raw


def decode(raw: bytes) -> dict[str, tuple[str, str]]:
    """Require byte-for-byte canonical descriptors, order and envelope."""
    data = _parse(raw)
    _check(type(data) is dict and data.get("format") == _FORMAT and type(data.get("modules")) is list
           and len(data["modules"]) <= len(_CURRENT))
    records = {}
    for entry in data["modules"]:
        _check(type(entry) is dict)
        key = entry.get("module")
        _check(type(key) is str and key not in records)
        records[key] = entry
    _check(raw == _envelope(records))
    return {key: (entry["version"], entry["state"]) for key, entry in records.items()}


def _path(path):
    registry._local(path)
    _check(all(part.isprintable() and ":" not in part and "\\" not in part
               and not part.endswith((" ", ".")) for part in path.parts[1:]))
    if os.name == "nt":
        import ctypes
        # Reject mapped network drives as well as UNC and device prefixes.
        if ctypes.windll.kernel32.GetDriveTypeW(path.anchor) not in (2, 3, 6):
            raise PermissionError("Local registry required")


def _directory(path):
    # Check ancestors from the anchor down before resolving the actual path.
    for parent in (*reversed(path.parents), path):
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise PermissionError("Redirected module registry")
        if os.name == "posix" and (info.st_uid not in (0, os.geteuid())
                                   or info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
            raise PermissionError("Unsafe registry ancestor")
    return registry._plain(path, directory=True)


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, getattr(info, "st_file_attributes", 0), info.st_ctime_ns)


def _file(path):
    # Check redirects before any resolution of the file's target.
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError("Unsafe selection file")
    return _stamp(registry._plain(path))


def _inventory(root):
    before = _stamp(_directory(root))
    files = {}
    with os.scandir(root) as entries:
        for item in entries:
            if item.name == ".rc-module-write":
                raise RuntimeError("Module registry busy")
            _check(item.name in _FILES and item.name not in files)
            files[item.name] = _file(root / item.name)
    _check(before == _stamp(_directory(root)))
    return before, files


def _read(path, stamp):
    _check(_file(path) == stamp)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = _stamp(os.fstat(stream.fileno()))
        # Windows may report different ctimes by name and handle after an
        # atomic replacement. Keep full path/path and handle/handle checks.
        _check(stamp == opened or os.name == "nt" and stamp[:-1] == opened[:-1])
        raw = stream.read(registry._LIMIT + 1)
        _check(len(raw) <= registry._LIMIT and opened == _stamp(os.fstat(stream.fileno())))
    _check(stamp == _file(path))
    return raw


def capture(root: Path) -> bytes:
    """Read twice without taking or creating a lock, rejecting any observed drift."""
    _path(root)
    inventory = _inventory(root)
    _, files = inventory
    records = {}
    for name, stamp in files.items():
        raw = _read(root / name, stamp)
        entry = _parse(raw)
        _check(raw == _canonical(entry) and entry["module"] == _FILES[name])
        records[entry["module"]] = entry
    result = _envelope(records)
    _check(_inventory(root) == inventory)
    for name, stamp in files.items():
        _check(_read(root / name, stamp) == _canonical(records[_FILES[name]]))
    _check(_inventory(root) == inventory)
    return result


def prepare(root: Path, selected: dict[str, tuple[str, str]], *, upgrade: bool = False) -> None:
    """Create a fresh registry inside an operator's unpublished candidate only.

    A failed candidate must be discarded. Never replace an existing registry,
    even if empty. Legacy financial selections require explicit opt-in.
    """
    _path(root)
    _check(type(selected) is dict and len(selected) <= len(_CURRENT) and type(upgrade) is bool)
    records = {}
    for key, pair in selected.items():
        _check(type(pair) is tuple and len(pair) == 2)
        module = _descriptor(key, *pair)
        current = _CURRENT[key]
        _check(upgrade or module == current)
        records[key] = json.loads(registry._encode(current, pair[1], secrets.token_hex(16)))
    expected = _envelope(records)
    parent = _directory(root.parent)
    registry.Registry(root, EXPANDED).initialize()
    created = _directory(root)
    _check(os.path.samestat(parent, _directory(root.parent)))
    for key, record in records.items():
        _check(os.path.samestat(created, _directory(root)))
        # Exclusive creation keeps disabled selections disabled even if a
        # preparation fails between files. No install-then-disable interval.
        path = root / f"rc-module-{key}.json"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags, 0o644), "wb") as stream:
            stream.write(_canonical(record))
            stream.flush()
            os.fsync(stream.fileno())
    _check(capture(root) == expected and os.path.samestat(created, _directory(root))
           and os.path.samestat(parent, _directory(root.parent)))
