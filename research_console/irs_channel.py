"""One request per local connection. No cookies, case data or provider credentials."""
from dataclasses import asdict
import json
from pathlib import Path
import re
import socket
from time import monotonic

FILES = "/run/rc-irs-files.sock"
LDA = "/run/rc-irs-lda.sock"
MAX_ZIP = 16 * 1024**2
MAX_JSON = 512 * 1024


def stamp(path):
    info = path.stat()
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def read_frame(stream, limit, deadline):
    def read(count):
        result = bytearray()
        while len(result) < count:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError()
            stream.settimeout(remaining)
            chunk = stream.recv(min(count - len(result), 65536))
            if not chunk:
                raise ValueError("Incomplete reply")
            result.extend(chunk)
        return bytes(result)
    size = int.from_bytes(read(4), "big")
    if not 0 < size <= limit:
        raise ValueError("Invalid length")
    return read(size)


def frame(blob):
    return len(blob).to_bytes(4, "big") + blob


def call(endpoint, query, limit):
    try:
        encoded = encode(query)
        if len(encoded) > 8192:
            raise ValueError("Request too large")
        deadline = monotonic() + 21
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(2)
            stream.connect(endpoint)
            stream.sendall(frame(encoded))
            return read_frame(stream, limit, deadline)
    except (OSError, ValueError) as exc:
        raise RuntimeError("IRS operation unavailable") from exc


def cells(items, count):
    if (type(items) is not list or len(items) != count
            or any(type(v) is not str or len(v) > 1024 or v and not v.isprintable() for v in items)):
        raise RuntimeError("Unexpected provider record")
    return tuple(items)


class Services:
    def __init__(self, main):
        self.main = Path(main)

    def archive(self, ein, expected):
        pin = stamp(self.main)
        data = call(FILES, ["archive", pin, ein, list(expected)], MAX_ZIP)
        if data[:4] != b"PK\x03\x04" or stamp(self.main) != pin:
            raise RuntimeError("Filing release changed")
        return data

    def matches(self, name):
        from .irs_specialists import Candidate
        data = json.loads(call(LDA, ["matches", name], MAX_JSON))
        if type(data) is not list or len(data) > 100:
            raise RuntimeError("Invalid candidates")
        result = []
        for row in data:
            match = Candidate(**row)
            cells([match.name, match.state, match.registrant], 3)
            if (match.role not in ("registrant", "client") or not match.name
                    or type(match.entity_id) is not int or not 0 < match.entity_id < 2**63):
                raise RuntimeError("Invalid identifier")
            result.append(match)
        return tuple(result)

    def filings(self, candidate):
        from .irs_specialists import HEADERS
        data = json.loads(call(LDA, ["filings", asdict(candidate)], MAX_JSON))
        if type(data) is not list or len(data) > 100:
            raise RuntimeError("Invalid filing list")
        rows = tuple(cells(row, len(HEADERS)) for row in data)
        if any(row[-1] and not re.fullmatch(r"https://lda\.gov/filings/public/filing/[0-9a-f-]{36}/print/", row[-1])
               for row in rows):
            raise RuntimeError("Unexpected filing link")
        return rows
