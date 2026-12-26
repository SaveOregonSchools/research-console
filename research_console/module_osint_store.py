"""Resolve one verified account in a *published* OSINT release.

The offline publisher is trusted. The receipt binds an exported database to
its owner and release, guarding against accidental swaps. This reader never
provisions, repairs or opens the writable native capture store.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from threading import Lock
from uuid import UUID

from .module_snapshot import Snapshot


_REGISTRY = {"owners": frozenset(("user_id", "stamp")), "enrollments": frozenset(("user_id", "stamp"))}
_TAG = "rc-osint-v1"
_DIGEST = re.compile(b"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True, repr=False)
class Binding:
    scope: str
    epoch: str
    database: Path


def _require(valid):
    if not valid:
        raise RuntimeError("Source unavailable")


def _signature(info, directory=False):
    _require(not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    if directory:
        _require(stat.S_ISDIR(info.st_mode))
    else:
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    if os.name == "posix":
        _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600))
    # Windows lstat and fstat can have different ctime semantics.
    changed = info.st_ctime_ns if os.name == "posix" else getattr(info, "st_birthtime_ns", None)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, changed


def _absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    _require(False)


def _database(path):
    for suffix in ("-journal", "-shm", "-wal"):
        _absent(path.with_name(path.name + suffix))
    info = path.lstat()
    _require(info.st_size >= 512)
    return _signature(info)


@contextmanager
def _read(path, expected):
    flags = os.O_RDONLY | os.O_NONBLOCK if os.name == "posix" else os.O_RDONLY | os.O_BINARY
    with os.fdopen(os.open(path, flags | getattr(os, "O_NOFOLLOW", 0)), "rb", buffering=0) as stream:
        _require(_signature(os.fstat(stream.fileno())) == expected)
        yield stream
        _require(_signature(os.fstat(stream.fileno())) == expected)
    _require(_signature(path.lstat()) == expected)


def _small(path, size):
    info = path.lstat()
    _require(info.st_size == size)
    identity = _signature(info)
    with _read(path, identity) as stream:
        data = stream.read(size + 1)
        _require(len(data) == size)
    return identity, data


def _header(stream):
    head = stream.read(20)
    _require(head[:16] == b"SQLite format 3\0" and head[18:] == b"\x01\x01")
    return head


def _checksum(path, expected):
    with _read(path, expected) as stream:
        digest = sha256(_header(stream))
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
        return digest.hexdigest().encode("ascii")


def _mapping(index, owner, release_id):
    identity = _database(index)
    with _read(index, identity) as stream:
        _header(stream)
    registry = Snapshot(index, release_id)
    with registry.open(set(_REGISTRY), columns=_REGISTRY) as db:
        current = db.execute("SELECT user_id, stamp FROM owners WHERE user_id COLLATE BINARY=? LIMIT 2",
                             (owner,)).fetchall()
        prior = db.execute("SELECT user_id, stamp FROM enrollments WHERE user_id COLLATE BINARY=? LIMIT 2",
                           (owner,)).fetchall()
    _require(len(current) == 1 and current == prior and current[0]["user_id"] == owner)
    stamp = current[0]["stamp"]
    _require(type(stamp) is str and re.fullmatch("[0-9a-f]{64}", stamp))
    _require(identity == _database(index))
    return registry, f"{owner}:{stamp}".encode("ascii")


class Store:
    """A path supplied by the operator. Access requires a fresh verified UUID."""

    def __init__(self, root: Path, release_id: str):
        if (not isinstance(root, Path) or not root.is_absolute() or not root.name
                or root.anchor.startswith(("//", "\\\\")) or ".." in root.parts
                or any(":" in part for part in root.parts[1:])
                or type(release_id) is not str or not re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,47}", release_id)):
            raise ValueError("Invalid published workspace configuration")
        self.root = root
        self.release_id = release_id
        self._lock = Lock()
        self._verified = {}

    def _selection(self, owner):
        root = self.root
        for ancestor in reversed(root.parents):
            info = ancestor.lstat()
            _require(stat.S_ISDIR(info.st_mode)
                     and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
        root_id = _signature(root.lstat(), directory=True)
        _require(root.resolve(strict=True) == root)
        # Refuse a native tree before opening a registry or looking at users.
        label = f"{_TAG}:{self.release_id}\n".encode("ascii")
        tag_id, tag = _small(root / ".osint-release", len(label))
        _require(tag == label)
        users = root / "users"
        users_id = _signature(users.lstat(), directory=True)
        registry, entry = _mapping(root / "owners.sqlite", owner, self.release_id)
        directory = users / owner
        folder_id = _signature(directory.lstat(), directory=True)
        _absent(directory / "osint_cache.db")
        marker_id, marker = _small(directory / ".owner", len(entry))
        _require(marker == entry)
        scope = sha256(b"rc-private-osint-v1\0" + marker).hexdigest()
        prefix = f"{_TAG}:{owner}:{scope}:{self.release_id}:".encode("ascii")
        receipt_id, receipt = _small(directory / ".receipt", len(prefix) + 65)
        expected = receipt[len(prefix):-1]
        _require(receipt.startswith(prefix) and receipt.endswith(b"\n") and _DIGEST.fullmatch(expected))
        database = directory / "observations.sqlite"
        identity = _database(database)
        epoch = sha256(repr((root_id, tag_id, users_id, registry.release(), folder_id, marker_id,
                             receipt_id, receipt, identity)).encode()).hexdigest()
        return Binding(scope, epoch, database), identity, expected

    def resolve(self, owner: str, *, verify_file=False) -> Binding:
        """Revalidate membership and receipt every time. Only reports read the cache."""
        try:
            _require(type(owner) is str and len(owner) == 36 and UUID(owner).int and str(UUID(owner)) == owner
                     and type(verify_file) is bool)
            selection = self._selection(owner)
            binding, identity, expected = selection
            if verify_file:
                # Cache only verified identity digests, never rows or grants. Windows
                # lacks a portable metadata-change timestamp, so hash again there.
                with self._lock:
                    verified = binding.epoch in self._verified
                if not verified:
                    _require(_checksum(binding.database, identity) == expected)
                _require(self._selection(owner) == selection)
                if not verified and os.name == "posix":
                    with self._lock:
                        if len(self._verified) >= 64:
                            self._verified.pop(next(iter(self._verified)))
                        self._verified[binding.epoch] = True
            return binding
        except (OSError, RuntimeError, ValueError, OverflowError):
            raise RuntimeError("Source unavailable") from None
