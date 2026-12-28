"""Read-only component release discovery for a separate operator process.

No credentials, commands, user-provided URLs or local artifact access. A release
record is a lead for testing. It can never authorize an installation or modify
the reader's compatibility policy. The web process can use report() without IO.
"""
from datetime import UTC, datetime
from http.client import HTTPException, HTTPSConnection
import json
import os
import re
import socket
import ssl
import sys
from threading import Timer
from time import monotonic, time


PROJECTS = {
    "sist2": ("SIST2", "sist2app/sist2"),
    "elasticsearch": ("Elasticsearch", "elastic/elasticsearch"),
    "browsertrix": ("Browsertrix Crawler", "webrecorder/browsertrix-crawler"),
    "console": ("Research Console", "SaveOregonSchools/research-console"),
}
KEYS = tuple(PROJECTS)
COLLECTIONS = ("filestore", "legiview-search")
# This mirrors the reader's independent runtime policy. Never edit that policy
# in response to catalog data. An offline regression checks them for drift.
REHEARSED = frozenset({("4.2.3", "elasticsearch", "8.19.17")})
LIMIT = 12 * 1024
STALE = 7 * 86400
_PAGE = 50
_PAGES = 4
_BYTES = 2 * 1024 * 1024
_HOST = "api.github.com"
_NUMBER = r"(?:0|[1-9][0-9]{0,5})"
_VERSION = re.compile(rf"v?({_NUMBER})\.({_NUMBER})\.({_NUMBER})")
_CONSOLE = re.compile(rf"v?({_NUMBER})\.({_NUMBER})(?:\.({_NUMBER}))?(?:-rc\.({_NUMBER}))?")
_ETAG = re.compile(r'(?:W/)?"[a-f0-9]{16,128}"')
_SHA = re.compile("[a-f0-9]{40}")
_ERROR = {
    "": "",
    "network": "GitHub could not be reached. Check network access and retry.",
    "tls": "The HTTPS connection could not be verified. Check the clock and trust store.",
    "rate": "GitHub limited public requests. Wait at least an hour before trying again.",
    "status": "GitHub refused the request or redirected it. Check the upstream project.",
    "format": "Upstream metadata was incomplete, too large or unexpected. Review the release list.",
    "timeout": "The check timed out. Retry later or review offline metadata.",
    "ref": "The public tag reference could not be confirmed. Review it before testing.",
}


def _require(value):
    if not value:
        raise ValueError("Invalid software inventory or release catalog")


def _timestamp(value):
    return type(value) is int and 0 <= value <= 253402300799


def _parse(key, value):
    if type(value) is str and len(value) <= 40:
        match = (_CONSOLE if key == "console" else _VERSION).fullmatch(value)
        if match:
            major, minor, patch = match.groups()[:3]
            rc = match[4] if key == "console" else None
            return int(major), int(minor), int(patch or "0"), rc is None, int(rc or "0")
    return None


def _stable(key, value):
    parsed = _parse(key, value)
    return parsed if parsed and parsed[3] else None


def _json(data):
    def unique(items):
        result = dict(items)
        _require(len(result) == len(items))
        return result

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                          parse_constant=lambda _: _require(False))
    except (ValueError, OverflowError, RecursionError):
        raise ValueError("Invalid JSON release metadata") from None


def _record(checked=0, tag="", *, complete=False, source="releases", published=0,
            release_id=0, sha="", etag="", conflict=False, anomaly=False, error=""):
    return {"checked_at": checked, "tag": tag, "complete": complete, "source": source,
            "published_at": published, "release_id": release_id, "sha": sha, "etag": etag,
            "conflict": conflict, "anomaly": anomaly, "error": error}


def validate_catalog(value):
    """Validate an untrusted cache and return a detached copy. Never follow URLs."""
    _require(type(value) is dict and set(value) == {"schema", "offline", "results"}
             and type(value["schema"]) is int and value["schema"] == 1
             and type(value["offline"]) is bool and type(value["results"]) is dict
             and value["results"].keys() <= PROJECTS.keys())
    rows = {}
    for key, row in value["results"].items():
        _require(type(row) is dict and row.keys() == _record().keys())
        _require(all(type(row[n]) is bool for n in ("complete", "conflict", "anomaly"))
                 and all(type(row[n]) is str for n in ("tag", "error", "sha", "etag", "source")))
        _require(row["source"] in ("releases", "tags", "offline") and row["error"] in _ERROR
                 and _timestamp(row["checked_at"]) and _timestamp(row["published_at"])
                 and row["published_at"] <= row["checked_at"] + 300
                 and type(row["release_id"]) is int and 0 <= row["release_id"] < 2**63
                 and (not row["etag"] or _ETAG.fullmatch(row["etag"]))
                 and (not row["sha"] or _SHA.fullmatch(row["sha"])))
        if row["tag"]:
            _require(_stable(key, row["tag"]) and row["checked_at"] > 0)
            if row["source"] == "releases":
                _require(row["release_id"] and row["published_at"])
        else:
            _require(not any(row[n] for n in ("sha", "published_at", "release_id", "conflict", "anomaly")))
        _require(not row["etag"] or row["source"] == "releases" and row["complete"])
        _require(row["source"] != "offline" or value["offline"])
        rows[key] = row.copy()
    return {"schema": 1, "offline": value["offline"], "results": rows}


def load_offline(raw):
    """Import bounded version notices. Import never turns them into online checks."""
    _require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    data = _json(raw)
    _require(type(data) is dict)
    if set(data) == {"schema", "checked_at", "versions"}:
        _require(type(data["schema"]) is int and data["schema"] == 1
                 and _timestamp(data["checked_at"]) and 0 < data["checked_at"] <= int(time()) + 300
                 and type(data["versions"]) is dict and 0 < len(data["versions"]) <= len(PROJECTS))
        result = {}
        for key, tag in data["versions"].items():
            _require(key in PROJECTS and _stable(key, tag))
            result[key] = _record(data["checked_at"], tag, source="offline")
        return {"schema": 1, "offline": True, "results": result}
    catalog = validate_catalog(data)
    _require(catalog["results"])
    catalog["offline"] = True
    for row in catalog["results"].values():
        _require(row["checked_at"] <= int(time()) + 300)
        row.update(etag="", complete=False)
    return catalog


class _Failure(Exception):
    pass


def _remaining(deadline):
    interval = deadline - monotonic()
    if interval <= 0:
        raise _Failure("timeout")
    return interval


def _fetch(path, deadline, etag=""):
    """Direct TLS, fixed host and paths assembled only from local project IDs.

    Redirects, proxy environment variables, .netrc and upstream pagination links
    never select the next request. Limit partial reads and total elapsed time.
    """
    if os.environ.get("SSLKEYLOGFILE"):
        raise _Failure("tls")
    headers = {"Accept": "application/vnd.github+json", "Accept-Encoding": "identity",
               "Connection": "close", "User-Agent": "research-console-release-check"}
    if etag:
        _require(_ETAG.fullmatch(etag))
        headers["If-None-Match"] = etag
    ctx = ssl.create_default_context()
    _require(ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED and not ctx.keylog_filename)
    conn = HTTPSConnection(_HOST, 443, timeout=min(6, _remaining(deadline)), context=ctx)

    def stop():
        try:
            if conn.sock:
                conn.sock.shutdown(socket.SHUT_RDWR)
        except (AttributeError, OSError):
            pass

    timer = Timer(_remaining(deadline), stop)
    timer.daemon = True
    timer.start()
    try:
        conn.request("GET", path, headers=headers)
        with conn.getresponse() as response:
            if response.status == 304 and etag:
                return None, "", False
            if response.status in (403, 429):
                raise _Failure("rate")
            if response.status != 200:
                raise _Failure("status")
            _require(response.headers.get_content_type() == "application/json"
                     and response.headers.get("Content-Encoding", "identity") == "identity")
            listed = response.headers.get("Content-Length")
            if listed is not None:
                _require(re.fullmatch("[0-9]{1,8}", listed) and int(listed) <= _BYTES)
            body = bytearray()
            while True:
                _remaining(deadline)
                chunk = response.read1(min(_BYTES + 1 - len(body), 65536))
                if not chunk:
                    break
                body.extend(chunk)
                _require(len(body) <= _BYTES)
            _require(listed is None or len(body) == int(listed))
            _remaining(deadline)
            token = response.headers.get("ETag", "")
            return (_json(body), token if _ETAG.fullmatch(token) else "",
                    'rel="next"' in response.headers.get("Link", ""))
    finally:
        timer.cancel()
        conn.close()


def _published(value):
    _require(type(value) is str and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value))
    date = int(datetime.fromisoformat(value).timestamp())
    _require(0 < date <= int(time()) + 300)
    return date


def _entry(key, source, row):
    _require(type(row) is dict)
    if source == "releases":
        _require(type(row.get("draft")) is bool and type(row.get("prerelease")) is bool)
        if row["draft"] or row["prerelease"]:
            return None
        tag = row.get("tag_name")
        _require(type(tag) is str)
        version = _stable(key, tag)
        if not version:
            return None
        release_id = row.get("id")
        _require(type(release_id) is int and 0 < release_id < 2**63)
        return version, tag, _published(row.get("published_at")), release_id, ""
    tag = row.get("name")
    _require(type(tag) is str)
    version = _stable(key, tag)
    if not version:
        return None
    commit = row.get("commit")
    _require(type(commit) is dict and type(commit.get("sha")) is str and _SHA.fullmatch(commit["sha"]))
    return version, tag, 0, 0, commit["sha"]


def _listing(key, previous, deadline, source="releases"):
    repo = PROJECTS[key][1]
    entries, etag, conflict, scanned = {}, "", False, 0
    cached = previous.get("etag", "") if source == "releases" else ""
    for page in range(1, _PAGES + 1):
        path = f"/repos/{repo}/{source}?per_page={_PAGE}&page={page}"
        rows, token, more = _fetch(path, deadline, cached if page == 1 else "")
        if rows is None:
            _require(page == 1 and cached)
            return previous | {"checked_at": int(time()), "error": ""}
        _require(type(rows) is list and len(rows) <= _PAGE)
        scanned += len(rows)
        for row in rows:
            item = _entry(key, source, row)
            if item:
                version = item[0]
                if version in entries:
                    conflict = True
                entries[version] = item
        # Even without a Link header, a completely full page might have a successor.
        if not more and len(rows) < _PAGE:
            if page == 1 and source == "releases":
                etag = token
            break
    else:
        more = True
    if not scanned and source == "releases":
        # A project may publish no GitHub releases at all. Do not promote
        # prereleases to stable tags when any published release list exists.
        return _listing(key, previous, deadline, "tags")
    if not entries:
        return _record(int(time()), source=source, complete=not more, etag=etag)
    _, tag, published, release_id, sha = entries[max(entries)]
    return _record(int(time()), tag, source=source, complete=not more, etag=etag,
                   published=published, release_id=release_id, sha=sha, conflict=conflict,
                   anomaly=any(row[2] > published for row in entries.values()))


def _reference(key, tag, deadline):
    _require(_stable(key, tag))
    row, _, _ = _fetch(f"/repos/{PROJECTS[key][1]}/git/ref/tags/{tag}", deadline)
    _require(type(row) is dict and row.get("ref") == "refs/tags/" + tag)
    obj = row.get("object")
    _require(type(obj) is dict and obj.get("type") in ("tag", "commit")
             and type(obj.get("sha")) is str and _SHA.fullmatch(obj["sha"]))
    return obj["sha"]


def _refresh(key, previous):
    deadline = monotonic() + 18
    try:
        updated = _listing(key, previous, deadline)
    except _Failure as exc:
        return previous | {"error": exc.args[0]}
    except ssl.SSLError:
        return previous | {"error": "tls"}
    except TimeoutError:
        return previous | {"error": "timeout"}
    except (HTTPException, OSError):
        return previous | {"error": "network"}
    except (ValueError, OverflowError):
        return previous | {"error": "format"}
    if not updated["tag"]:
        return updated
    same = _stable(key, updated["tag"]) == _stable(key, previous["tag"])
    if updated["source"] == "releases":
        try:
            updated["sha"] = _reference(key, updated["tag"], deadline)
        except (_Failure, ValueError, OSError, HTTPException):
            updated.update(error="ref", sha=previous["sha"] if same else "")
    if same:
        updated["conflict"] |= (previous["conflict"] or previous["tag"] != updated["tag"]
                                or previous["source"] != updated["source"]
                                or previous["release_id"] != updated["release_id"]
                                or bool(previous["sha"] and updated["sha"]
                                        and previous["sha"] != updated["sha"]))
    return updated


def discover(previous=None):
    """Operator only. Bound request volume and retain prior observations on failure."""
    cache = validate_catalog(previous) if previous is not None else None
    history = cache["results"] if cache and not cache["offline"] else {}
    result = {}
    for key in KEYS:
        result[key] = _refresh(key, history.get(key, _record()))
    return validate_catalog({"schema": 1, "offline": False, "results": result})


def _installed(key, inventory):
    raw = inventory.get(key)
    if type(raw) is str:
        raw = {"version": raw}
    if type(raw) is not dict:
        return "", ""
    version, digest = raw.get("version"), raw.get("digest")
    known = version.removeprefix("v") if _parse(key, version) else ""
    if type(digest) is str and re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", digest):
        return known, "sha256:" + digest.removeprefix("sha256:")
    return known, ""


def _pair(inventory, key, version):
    sist, elastic = ("sist2", "elasticsearch")
    backend = inventory.get("backend", elastic)
    if type(backend) is not str or backend != elastic:
        return "unsupported"
    left = version if key == sist else _installed(sist, inventory)[0]
    right = version if key == elastic else _installed(elastic, inventory)[0]
    if not left or not right:
        return "unknown"
    return "rehearsed" if (left, backend, right) in REHEARSED else "untested"


def _compatibility(key, inventory, version, latest):
    if key in ("sist2", "elasticsearch"):
        messages = {
            "rehearsed": "Version pair matches the isolated search rehearsal.",
            "unknown": "Both search versions are needed to check this collection.",
            "untested": "Version pair outside the document reader allowlist.",
            "unsupported": "The document reader requires the Elasticsearch backend.",
        }
        installed = _pair(inventory, key, version)
        target = _pair(inventory, key, latest) if latest else "unknown"
        action = ("Check mapping changes. Build a disposable index and test search, ranges, "
                  "downloads, access withdrawal and citations before any switch.")
        candidate = messages[target] if latest else "No stable candidate to check."
        if key == "elasticsearch" and latest and version and _parse(key, latest)[0] != _parse(key, version)[0]:
            action = "Major Elasticsearch change. Review the migration path and restore a test snapshot first."
        return messages[installed], candidate, action
    if key == "browsertrix":
        return ("Crawler image and browser behavior need isolated testing.",
                "The 1.14.3 fixture checked script mounts only. No crawler release is approved here.",
                "Use a private test site. Compare exit codes, WACZ replay, archive links, "
                "older captures, owner access and downloads.")
    return ("The Console follows a separate release review.",
            "A release tag cannot prove that the installer matches this deployment.",
            "Verify source, platform and dependencies. Rehearse an upgrade and restore "
            "with fictional accounts, sessions and private cases.")


def _row(key, scope, inventory, info, offline, now):
    label, repo = PROJECTS[key]
    installed, digest = _installed(key, inventory)
    current = _parse(key, installed)
    tag = info["tag"]
    latest = tag.removeprefix("v")
    available = _stable(key, tag)
    base = "https://github.com/" + repo
    link = base + ("/releases/tag/" + tag if tag and info["source"] == "releases" else
                   "/tree/" + tag if tag and info["source"] == "tags" else "/releases")
    checked = info["checked_at"]
    stale = bool(checked and (checked > now + 300 or now - checked > STALE))
    error = _ERROR[info["error"]]
    warnings = []
    if offline:
        warnings.append("Offline metadata is unverified.")
    if stale:
        warnings.append("Outdated check or incorrect clock. Check again.")
    if info["source"] == "tags":
        warnings.append("Public tag only. Confirm that the publisher released this version.")
    if checked and not info["complete"] and not offline:
        warnings.append("Limited release history. A newer version may exist.")
    if info["conflict"]:
        warnings.append("Duplicate version or changed tag. Verify its history before testing.")
    if info["anomaly"]:
        warnings.append("A lower version was published later. Check maintenance branches.")
    if checked and not available:
        warnings.append("No stable version was found in the reviewed records.")
    if not current or not available:
        state = "unknown"
    elif info["conflict"] or stale or error:
        state = "review"
    elif available > current:
        state = "available"
    elif offline or not info["complete"] or info["source"] != "releases" or not info["sha"]:
        state = "review"
    elif available < current:
        state = "ahead"
    else:
        state = "current"
    compat, candidate, action = _compatibility(key, inventory, installed, latest)
    return dict(key=key, scope=scope, label=label, installed=installed, digest=digest, latest=latest,
                checked_at=checked, published_at=info["published_at"], link=link, state=state,
                compatibility=compat, candidate=candidate, action=action, stale=stale,
                error=error, warning=" ".join(warnings), offline=offline, source=info["source"],
                complete=info["complete"])


def report(inventory, catalog=None):
    """Produce fixed, HTML-independent labels. Never return raw inventory or upstream text."""
    _require(type(inventory) is dict)
    cache = validate_catalog(catalog) if catalog is not None else {"results": {}, "offline": False}
    now = int(time())
    groups = []
    for name in COLLECTIONS:
        if name in inventory:
            entry = inventory[name]
            groups.append((name, entry if type(entry) is dict else {}, KEYS[:2]))
    groups.append(("site", inventory, KEYS[2:] if groups else KEYS))
    return [_row(key, scope, data, cache["results"].get(key, _record()), cache["offline"], now)
            for scope, data, keys in groups for key in keys]


def main(args):
    if args not in (["--discover"], ["--previous"], ["--offline"]):
        raise SystemExit("Choose --discover, --previous or --offline.")
    try:
        if args == ["--discover"]:
            result = discover()
        else:
            raw = sys.stdin.buffer.read(LIMIT + 1)
            _require(0 < len(raw) <= LIMIT)
            result = load_offline(raw) if args == ["--offline"] else discover(_json(raw))
        print(json.dumps(result, separators=(",", ":"), sort_keys=True))
    except ValueError:
        raise SystemExit("Invalid software catalog") from None


if __name__ == "__main__":
    main(sys.argv[1:])
