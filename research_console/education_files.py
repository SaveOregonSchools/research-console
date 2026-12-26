"""Deliver reviewed school board PDFs from individual read-only mounts."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat


ROOT = Path("/opt/rc-board-pilot-m30")
MAX_FILE = 8 * 1024**2
_IDS = ("district_id", "board_source_id", "meeting_id", "document_id", "version_id", "version_number")


def version_request(columns, row):
    record = dict(zip(columns, row, strict=True))
    if not all(re.fullmatch("[1-9][0-9]{0,18}", record[k]) and int(record[k]) < 2**63 for k in _IDS):
        return None
    size, digest = record["size_bytes"], record["file_sha256"]
    if not (re.fullmatch("[1-9][0-9]{0,6}", size) and int(size) <= MAX_FILE
            and re.fullmatch("[a-f0-9]{64}", digest)):
        return None
    return {**{k: record[k] for k in _IDS}, "digest": digest, "size": size}


def _require(ok):
    if not ok:
        raise ValueError("Board file unavailable")


def _identity(entry):
    _require(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1)
    return entry.st_dev, entry.st_ino, entry.st_size, entry.st_mtime_ns, entry.st_ctime_ns


def _read(path, limit):
    _require(path.is_absolute() and path.resolve(strict=True) == path)
    before = _identity(path.lstat())
    _require(0 < before[2] <= limit)
    with path.open("rb") as source:
        opened = _identity(os.fstat(source.fileno()))
        _require(opened[:4] == before[:4])
        body = source.read(limit + 1)
        _require(opened == _identity(os.fstat(source.fileno())))
    _require(before == _identity(path.lstat()) and len(body) == before[2])
    return body


class BoardFiles:
    """Only the operator supplies paths. Reports supply exact public version keys."""

    def __init__(self, catalog):
        entries = json.loads(_read(catalog, 256 * 1024))
        _require(type(entries) is list and 0 < len(entries) <= 256)
        self._versions = {}
        for entry in entries:
            name = entry["file"]
            _require(re.fullmatch(r"or-[0-9]{7}/agenda-[0-9]{4}-[0-9]{2}-[0-9]{2}\.pdf", name))
            record = entry["record"]
            expected = version_request(tuple(record), tuple(record.values()))
            _require(expected and expected["version_id"] not in self._versions)
            self._versions[expected["version_id"]] = expected, ROOT / name

    def supports(self, request, *, name=None):
        fixed = self._versions.get(request.get("version_id"))
        return bool(fixed and fixed[0] == request
                    and (name is None or fixed[1].relative_to(ROOT).as_posix() == name))

    def __call__(self, request):
        _require(self.supports(request))
        fixed, path = self._versions[request["version_id"]]
        body = _read(path, int(fixed["size"]))
        _require(body.startswith(b"%PDF-") and len(body) == int(fixed["size"])
                 and sha256(body).hexdigest() == fixed["digest"])
        return body
