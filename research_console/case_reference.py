"""Closed citation format and short-lived, source-issued selection codes.

Loaded as a standalone module by the native presentation adapters. A code
contains the displayed metadata, never a session handle, raw file or authority
to open a case. The private web service must independently authorize its use.
"""

import base64
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from uuid import UUID


PANELS = ("legiview", "edscanner", "osint")
DOCUMENTS = ("filestore", "legiview-search")
SOURCES = PANELS + DOCUMENTS
LABELS = dict(zip(SOURCES, ("Legislature", "Education", "Open source intelligence",
                            "Document library", "Legislative documents")))
# These grants are already compulsory for the financial workspace. They
# never become optional edge grants or go through document helper sockets.
SPECIALISTS = {
    "irs990": ("ngo_contractors_out", "olms_vendors_paid", "filings_by_eins",
               "ngo_related_orgs_sched_r", "olms_filing_compliance"),
    "cfor": ("contributor_payee_search", "amended_transaction_chains", "committee_statement_history",
             "transactions_search", "committee_transfers", "committee_reconciliation", "filer_summary"),
}
# An in-process report can issue a saved observation without becoming an
# accepted cross-site handoff. Keep the original signed issuer list closed.
_STORED_REPORTS = {**SPECIALISTS, "irs990": (*SPECIALISTS["irs990"], "people_lookup_v2")}
LABELS.update(irs990="Nonprofits & unions · Specialist report", cfor="Campaign finance · Specialist report")
LIFETIME = 300
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
DIGEST = re.compile(r"[a-f0-9]{64}")


@dataclass(frozen=True, slots=True)
class Reference:
    source: str
    scope: str
    title: str
    locator: str
    version: str
    digest: str
    observed: str
    detail: str


def _check(valid):
    if not valid:
        raise ValueError("Invalid case reference")


def _json(item):
    return json.dumps(item, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def encode(item):
    _check(type(item) is Reference and all(type(v) is str for v in asdict(item).values()))
    _check((item.source in SOURCES or item.source in SPECIALISTS)
           and ((item.source in ("osint", "cfor", "edscanner") and DIGEST.fullmatch(item.scope))
                or (item.source != "osint" and item.scope == "public")))
    _check((not item.digest and item.source in PANELS) or DIGEST.fullmatch(item.digest))
    for text, maximum, optional in ((item.title, 200, False), (item.locator, 380, False),
                                    (item.version, 180, False), (item.observed, 64, True),
                                    (item.detail, 640, True)):
        _check(len(text) <= maximum and text == text.strip() and (optional or text)
               and text.isprintable() and not re.search(r"(?i)https?://|file://|\\\\", text))
    if item.source in SPECIALISTS:
        key, _, location = item.locator.partition(" · ")
        _check(key in _STORED_REPORTS[item.source] and location.strip() and item.detail
               and item.version.startswith("Report observation")
               and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", item.observed))
        datetime.strptime(item.observed, "%Y-%m-%dT%H:%M:%SZ")
        _check(item.digest == _observation_digest(item.source, item.title, item.locator,
                                                  item.version, item.detail))
    data = _json(asdict(item))
    _check(len(data.encode()) <= 2850)
    return data


def decode(body):
    try:
        _check(type(body) is str and len(body) <= 2850)
        ref = Reference(**json.loads(body))
        _check(encode(ref) == body)
        return ref
    except (TypeError, ValueError, RecursionError):
        raise ValueError("Invalid saved reference") from None


def osint_scope(user_id, directory):
    """Match the permanent workspace marker without exposing its secret stamp."""
    _check(str(UUID(user_id)) == user_id and directory.name == user_id)
    marker = directory / ".owner"
    for path, mode in ((directory, stat.S_IFDIR | 0o700), (marker, stat.S_IFREG | 0o600)):
        info = path.lstat()
        _check(path.resolve(strict=True) == path and info.st_uid == os.geteuid() and info.st_mode == mode)
    _check(info.st_nlink == 1 and info.st_size == 101)
    with os.fdopen(os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        _check(os.path.samestat(info, os.fstat(stream.fileno())))
        entry = stream.read(102)
    _check(re.fullmatch(user_id.encode() + rb":[0-9a-f]{64}", entry))
    return sha256(b"rc-private-osint-v1\0" + entry).hexdigest()


def _mac(key, source, actor, payload):
    uid, role, session = actor
    _check(type(uid) is str and str(UUID(uid)) == uid and UUID(uid).int and role in ("User", "Admin")
           and type(session) is str and TOKEN.fullmatch(session) and type(key) is str and TOKEN.fullmatch(key))
    prefix = _json(["rc-reference-v1", source, uid, role, session]).encode()
    return hmac.digest(key.encode(), prefix + b"\0" + payload, "sha256")


def _b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def issue(reference, actor, key):
    _check(reference.source in PANELS and (reference.source == "osint" or reference.scope == "public"))
    data = _json([int(time.time()), secrets.token_hex(16), json.loads(encode(reference))]).encode()
    signature = _mac(key, reference.source, actor, data)
    return ".".join(("RC1", reference.source, _b64(data), _b64(signature)))


def _credential(name):
    path = Path(os.environ["CREDENTIALS_DIRECTORY"]) / name
    st = path.lstat()
    _check(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISREG(st.st_mode)
           and st.st_nlink == 1 and st.st_size == 43 and st.st_uid in (0, os.geteuid())
           and not st.st_mode & 0o227)
    return path.read_text("ascii")


def issue_for_actor(reference, actor):
    source = reference.source
    _check(source == os.environ.get("RC_CASE_ISSUER") == actor.app_id and source in PANELS)
    return issue(reference, [actor.user_id, actor.role, actor.session_id], _credential("rc-case"))


def _observation_digest(source, title, locator, version, detail):
    # Never compare this value to file hashes or treat it as proof of identity.
    return sha256(_json(["report-v1", source, title, locator, version, detail]).encode()).hexdigest()


def issue_result(source, fields, actor, key):
    """Sign exactly the closed, visible projection. No raw query, filters or row."""
    _check(source in SPECIALISTS and type(fields) is dict
           and set(fields) == {"title", "locator", "version", "detail"}
           and all(type(v) is str for v in fields.values())
           and fields["locator"].partition(" · ")[0] in SPECIALISTS[source])
    issued = int(time.time())
    observed = datetime.fromtimestamp(issued, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    item = Reference(source=source, scope="public", observed=observed,
                     digest=_observation_digest(source, **fields), **fields)
    raw = _json([issued, secrets.token_hex(16), json.loads(encode(item))]).encode()
    signature = _mac(key, source, actor, b"RC2\0" + raw)
    code = ".".join(("RC2", source, _b64(raw), _b64(signature)))
    _check(len(code) <= 4300)
    return code


def issue_specialist(source, fields, actor):
    _check(source in SPECIALISTS and os.environ.get("RC_CASE_ISSUER") == source)
    return issue_result(source, fields, actor, _credential("rc-specialist"))


def redeem_result(code, source, actor, key, now):
    _check(type(code) is str and len(code) <= 4300 and source in SPECIALISTS)
    version, app, data, signature = code.split(".")
    _check(version == "RC2" and app == source and TOKEN.fullmatch(signature))
    raw = base64.b64decode(data + "=" * (-len(data) % 4), altchars=b"-_", validate=True)
    _check(data == _b64(raw) and hmac.compare_digest(signature, _b64(_mac(key, source, actor, b"RC2\0" + raw))))
    issued, nonce, item = json.loads(raw.decode("utf-8"))
    _check(type(issued) is int and issued - 5 <= now < issued + LIFETIME
           and type(nonce) is str and re.fullmatch("[0-9a-f]{32}", nonce))
    result = decode(_json(item))
    _check(result.source == source and result.scope == "public"
           and result.locator.partition(" · ")[0] in SPECIALISTS[source]
           and result.observed == datetime.fromtimestamp(
        issued, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    return result, issued + LIFETIME


def redeem(code, source, actor, key):
    """Check the app-scoped actor from trusted ingress, never from the code."""
    _check(type(code) is str and len(code) <= 4300 and source in PANELS)
    version, app, data, signature = code.split(".")
    _check(version == "RC1" and app == source and TOKEN.fullmatch(signature))
    raw = base64.b64decode(data + "=" * (-len(data) % 4), altchars=b"-_", validate=True)
    _check(data == _b64(raw) and hmac.compare_digest(signature, _b64(_mac(key, source, actor, raw))))
    issued, nonce, item = json.loads(raw.decode("utf-8"))
    _check(type(issued) is int and 0 <= time.time() - issued < LIFETIME
           and type(nonce) is str and re.fullmatch("[0-9a-f]{32}", nonce))
    ref = decode(_json(item))
    _check(ref.source == source and (source == "osint" or ref.scope == "public"))
    return ref, issued + LIFETIME
