"""Local installation state for reviewed, bundled modules.

Only the release supplies descriptors and handlers. The registry can select a
known version, never supply paths, executable code, settings or user grants.
Readers take a fresh per-module snapshot without acquiring the writer lock.
"""

import json
import os
import re
import secrets
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path


API = 1
_ID = re.compile(r"[a-z][a-z0-9-]{0,63}")
_TOOL = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}")
_REVISION = re.compile(r"[0-9a-f]{32}")
_LIMIT = 16384


@dataclass(frozen=True, slots=True)
class Module:
    module_id: str
    title: str
    version: str
    grant: str
    tools: tuple[str, ...]
    api: int = API

    def __post_init__(self):
        if not (all(type(k) is str and _ID.fullmatch(k) and k != "research-console"
                    for k in (self.module_id, self.grant))
                and type(self.title) is str and 0 < len(self.title) <= 100
                and self.title.isprintable() and self.title == self.title.strip()
                and type(self.version) is str and _VERSION.fullmatch(self.version)
                and type(self.api) is int and 1 <= self.api <= 65535
                and type(self.tools) is tuple and 1 <= len(self.tools) <= 128
                and all(type(t) is str and _TOOL.fullmatch(t) for t in self.tools)
                and len(set(self.tools)) == len(self.tools)):
            raise ValueError("Invalid module descriptor")


@dataclass(frozen=True, slots=True)
class Status:
    module: Module
    state: str
    revision: str = ""


def _local(path):
    if (not isinstance(path, Path) or not path.is_absolute() or not path.name
            or ".." in path.parts or path.anchor.startswith(("//", "\\\\"))):
        raise ValueError("Use an absolute local module directory")


def _plain(path, *, directory=False):
    info = path.lstat()
    if (path.resolve(strict=True) != path
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or (directory and not stat.S_ISDIR(info.st_mode))
            or (not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                                   or info.st_size > _LIMIT))
            or (os.name == "posix" and (info.st_uid not in (0, os.geteuid())
                                        or info.st_mode & 0o022))):
        raise PermissionError("Unsafe module registry")
    return info


def _encode(module, state, revision):
    # Pin contract fields as well as version. A changed grant or set of tools
    # must never inherit an earlier installation of the same ID.
    data = dict(format=1, module=module.module_id, api=module.api, version=module.version,
                grant=module.grant, tools=module.tools, state=state, revision=revision)
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _read(path, module):
    try:
        path.lstat()
    except FileNotFoundError:
        return Status(module, "available")
    before = _plain(path)
    with path.open("rb") as file:
        if not os.path.samestat(before, os.fstat(file.fileno())):
            raise PermissionError("Module selection changed")
        raw = file.read(_LIMIT + 1)
    if not os.path.samestat(before, _plain(path)):
        raise PermissionError("Module selection changed")
    data = json.loads(raw.decode("ascii"))
    if (type(data) is not dict or data.get("state") not in ("enabled", "disabled")
            or type(data.get("revision")) is not str or not _REVISION.fullmatch(data["revision"])):
        return Status(module, "invalid")
    # Exact canonical bytes also reject duplicate or extra fields, and bools
    # where JSON would otherwise compare them equal to integer 0 or 1.
    if raw != _encode(module, data["state"], data["revision"]):
        return Status(module, "incompatible")
    return Status(module, data["state"], data["revision"])


@contextmanager
def _writer(root):
    # Atomic directory creation serializes local operators across platforms.
    # A stale lock blocks changes, never reads. No automatic lock stealing.
    lock = root / ".rc-module-write"
    try:
        lock.mkdir(mode=0o700)
    except FileExistsError:
        raise RuntimeError("Module registry busy") from None
    original = _plain(lock, directory=True)
    try:
        yield
    finally:
        if os.path.samestat(original, _plain(lock, directory=True)):
            lock.rmdir()


def _publish(path, data):
    temp = path.with_name(".rc-module-" + secrets.token_hex(16) + ".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _plain(temp)
        os.replace(temp, path)
        if os.name == "posix":
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        temp.unlink(missing_ok=True)


class Registry:
    """One state file per bundled ID. No directory discovery or import hooks."""

    def __init__(self, root: Path, catalog: tuple[Module, ...]):
        _local(root)
        if (type(catalog) is not tuple or not all(type(m) is Module for m in catalog)
                or len({m.module_id for m in catalog}) != len(catalog)):
            raise ValueError("Invalid bundled module catalog")
        self.root = root
        self._modules = {m.module_id: m for m in catalog}

    def initialize(self):
        """Create exactly one new directory. No default installations."""
        if self.root.parent.resolve(strict=True) != self.root.parent:
            raise PermissionError("Unsafe registry parent")
        self.root.mkdir(mode=0o755)
        _plain(self.root, directory=True)

    def _path(self, module):
        return self.root / f"rc-module-{module.module_id}.json"

    def _status(self, module):
        if module.api != API:
            return Status(module, "incompatible")
        try:
            _plain(self.root, directory=True)
            return _read(self._path(module), module)
        except (OSError, ValueError, RuntimeError):
            return Status(module, "invalid")

    def status(self):
        return tuple(self._status(m) for m in self._modules.values())

    def snapshot(self):
        return tuple((s.module, s.revision) for s in self.status() if s.state == "enabled")

    def active(self):
        return tuple(module for module, _ in self.snapshot())

    def revision(self, module_id):
        if type(module_id) is str and module_id in self._modules:
            status = self._status(self._modules[module_id])
            if status.state == "enabled":
                return status.revision
        raise PermissionError("Module unavailable")

    def install(self, module_id, version):
        return self._change(module_id, "install", version)

    def disable(self, module_id):
        return self._change(module_id, "disabled")

    def enable(self, module_id):
        return self._change(module_id, "enabled")

    def _change(self, module_id, action, version=None):
        if type(module_id) is not str or module_id not in self._modules:
            raise ValueError("Unknown module")
        module = self._modules[module_id]
        if (module.api != API or action == "install" and
                (type(version) is not str or version != module.version)):
            raise ValueError("Unsupported module version")
        _plain(self.root, directory=True)
        with _writer(self.root):
            current = self._status(module)
            if action == "install":
                if current.state != "available":
                    raise ValueError("Refusing to overwrite module selection")
                action = "enabled"
            elif current.state not in ("enabled", "disabled"):
                raise ValueError("Module is not installed or incompatible")
            if action == current.state:
                return current
            revision = secrets.token_hex(16)
            _publish(self._path(module), _encode(module, action, revision))
            return Status(module, action, revision)
