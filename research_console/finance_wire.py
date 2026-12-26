"""Local, purpose-limited requests to independent financial data readers."""
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import struct
import time
from dataclasses import fields
from urllib.parse import urlsplit

from .access import canonical_id, valid_origin
from .records import Record


APPS = {"irs": "irs990", "cfor": "cfor"}
CONSOLE = "research-console"
ROLES = ("", "contributor", "payee", "employer", "statement")
TOKEN = re.compile(r"[a-zA-Z0-9_-]{43}")
MAX_REPLY = 524288


def require(ok):
    if not ok:
        raise PermissionError("Access unavailable")


def credential(name):
    # systemd LoadCredential, never a value from a request or environment.
    base = Path(os.environ["CREDENTIALS_DIRECTORY"])
    path = base / name
    st = path.lstat()
    require(base.is_absolute() and path.resolve(strict=True) == path
            and stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size == 43
            and st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o227)
    key = path.read_text(encoding="ascii")
    require(TOKEN.fullmatch(key))
    return key


def actor_ok(actor):
    return (type(actor) is list and len(actor) == 3 and canonical_id(actor[0])
            and actor[1] in ("User", "Admin") and type(actor[2]) is str
            and TOKEN.fullmatch(actor[2]) is not None)


def _distinct(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def grants(header, *, references=False):
    try:
        require(type(header) is str and 1 <= len(header) <= (2048 if references else 1024))
        raw = base64.b64decode(header, altchars=b"-_", validate=True)
        data = json.loads(raw, object_pairs_hook=_distinct)
        optional = set()
        if references:
            from .case_reference import SOURCES
            optional.update(SOURCES)
        required = {CONSOLE, *APPS.values()}
        require(type(data) is dict and required <= set(data) <= required | optional
                and all(map(actor_ok, data.values()))
                and len({x[0] for x in data.values()}) == 1
                and len({x[2] for x in data.values()}) == len(data))
        return data
    except (ValueError, TypeError, RecursionError):
        raise PermissionError("Invalid admission") from None


def manager_check(origin, app, key):
    require(valid_origin(origin) and urlsplit(origin).port is None
            and app in (CONSOLE, *APPS.values()) and TOKEN.fullmatch(key))
    context = ssl.create_default_context()
    host = urlsplit(origin).hostname

    def check(actor):
        require(actor_ok(actor))
        body = json.dumps(dict(app_id=app, user_id=actor[0], role=actor[1], session_id=actor[2]))
        connection = http.client.HTTPSConnection(host, timeout=3, context=context)
        try:
            connection.request("POST", "/usermgr/api/revalidate", body, {
                "Content-Type": "application/json", "Authorization": "Bearer " + key,
                "Connection": "close",
            })
            response = connection.getresponse()
            if response.status in (401, 403):
                raise PermissionError("Access withdrawn")
            if response.status != 204 or response.getheader("X-UserMgr-Result") != "active":
                raise OSError("Verification unavailable")
        finally:
            connection.close()
    return check


def validate(search, source):
    if search is None:
        return  # check the grant and source workspace only
    fields = {"term", "role", "offset"}
    optional = {"year", "exact", "statement_title", "filed_name"}
    require(type(search) is dict and source in APPS and fields <= set(search) <= fields | optional
            and ("year" not in search or type(search["year"]) is int and 1900 <= search["year"] <= 2099)
            and type(search["term"]) is str and 2 <= len(search["term"].strip()) <= 120
            and search["term"].isprintable() and search["role"] in ROLES
            and (source == "cfor" or not search["role"])
            and type(search["offset"]) is int and 0 <= search["offset"] <= 500)
    if "exact" in search:
        from . import cfor_matching
        require(source == "cfor" and search["exact"] is True
                and search["role"] in ("", "contributor", "payee")
                and not any(mark in search["term"] for mark in ";|")
                and cfor_matching.text(search["term"]))
    if "statement_title" in search:
        from .finance_cfor import STATEMENT_TITLES
        require(source == "cfor" and search["role"] == "statement"
                and type(search["statement_title"]) is str and search["statement_title"] in STATEMENT_TITLES)
    if "filed_name" in search:
        from .finance_irs import valid_filed_name
        require(source == "irs" and search["filed_name"] is True and valid_filed_name(search["term"]))


def valid_year_row(record, year) -> bool:
    """Require the source's actual date basis, including the full statement timestamp."""
    if (type(year) is not int or not 1900 <= year <= 2099 or type(record) is not Record
            or type(record.date) is not str):
        return False
    if record.source == "irs":
        return (record.date_kind == "Tax year" and record.role in ("contractor", "officer")
                and record.date == str(year))
    if record.source != "cfor" or record.active is not True:
        return False
    from .finance_cfor import valid_campaign_date

    if not valid_campaign_date(record.date, year, statement=False):
        return False
    try:
        effective = [v for k, v in record.details if k == "Effective at"]
    except (TypeError, ValueError):
        return False
    if record.date_kind == "Statement effective date":
        return (len(effective) == 1 and valid_campaign_date(effective[0], year, statement=True)
                and effective[0][:10] == record.date)
    return (not effective and record.date_kind == "Transaction date"
            and record.role in ("contributor", "payee", "employer", "other transaction"))


def party_reason(term, row):
    """Explain an exact normalized transaction hit from the reported party.

    This is transient search context. Keep it out of the source snapshot so
    the same citation found by a different route has the same digest.
    """
    from . import cfor_matching
    if (type(row) is not Record or row.source != "cfor" or row.active is not True
            or row.role not in ("contributor", "payee", "other transaction")
            or row.date_kind != "Transaction date" or type(row.name) is not str):
        return ""
    return cfor_matching.match_party(term, cfor_matching.text(row.name), cfor_matching.person(row.name),
                                     "exact", "auto")


def check_search_results(search, records):
    """Check scoped results against their reported fields on both sides."""
    if not search.keys() & {"year", "exact", "filed_name", "statement_title"}:
        return
    role = search["role"]
    for row in records:
        require(type(row) is Record)
        if "year" in search:
            require(valid_year_row(row, search["year"]))
        if "exact" in search:
            require(party_reason(search["term"], row))
        if "filed_name" in search:
            require(row.source == "irs" and row.role in ("contractor", "officer")
                    and row.name == search["term"] and row.date_kind == "Tax year")
        if "statement_title" in search:
            wanted = search["statement_title"]
            try:
                reported = [v for k, v in row.details if k == "Recorded role"]
            except (ValueError, TypeError):
                raise PermissionError("Access unavailable") from None
            require(row.source == "cfor" and row.active is True and row.amount_cents is None
                    and row.role == wanted.lower() and reported == [wanted])
        if role == "statement":
            require(row.date_kind == "Statement effective date")
        elif role:
            require(row.date_kind == "Transaction date" and row.role == role)


def validate_history(query, source):
    from .finance_history import valid_reference

    require(source == "cfor" and type(query) is dict
            and set(query) == {"transaction_id", "original_id", "filer_id", "digest"}
            and valid_reference(query["transaction_id"], query["original_id"], query["filer_id"])
            and query["transaction_id"] != query["original_id"]
            and type(query["digest"]) is str and re.fullmatch("[0-9a-f]{64}", query["digest"]))


def validate_revisit(query, source):
    from .finance_history import valid_reference

    require(source == "cfor" and type(query) is dict
            and set(query) == {"transaction_id", "original_id", "filer_id"}
            and valid_reference(query["transaction_id"], query["original_id"], query["filer_id"]))


def validate_labor(query, source):
    require(source == "irs" and type(query) is dict and set(query) == {"term", "mode", "offset"}
            and type(query["term"]) is str and type(query["mode"]) is str
            and type(query["offset"]) is int and 0 <= query["offset"] <= 500)
    from .finance_olms import validate as validate_query

    try:
        validate_query(query["term"], query["mode"], limit=26, offset=query["offset"])
    except ValueError:
        raise PermissionError("Invalid union report request") from None


def _scope(values):
    return (type(values) is list and len(values) == 3
            and all(type(v) is str and 0 < len(v) <= 160 for v in values))


def unpack(row, source, release):
    require(type(row) is dict and set(row) == {f.name for f in fields(Record)}
            and row["source"] == source and row["release"] == release
            and all(type(v) is str for k, v in row.items() if k not in ("amount_cents", "active", "details"))
            and type(row["amount_cents"]) in (int, type(None)) and type(row["active"]) is bool
            and type(row["details"]) is list and all(
                type(p) is list and len(p) == 2 and all(type(x) is str for x in p) for p in row["details"]))
    return Record(**{**row, "details": tuple(map(tuple, row["details"]))})


def read_bytes(sock, size):
    result = bytearray()
    while len(result) < size:
        block = sock.recv(size - len(result))
        if not block:
            raise OSError("Truncated message")
        result.extend(block)
    return bytes(result)


def send(sock, key, nonce, data):
    payload = json.dumps(data, separators=(",", ":"), allow_nan=False).encode()
    require(len(payload) <= MAX_REPLY)
    signature = hmac.digest(key, nonce + payload, "sha256")
    sock.sendall(struct.pack("!I", len(payload)) + signature + payload)


def receive(sock, key, nonce, maximum):
    size, = struct.unpack("!I", read_bytes(sock, 4))
    require(0 < size <= maximum)
    signature = read_bytes(sock, 32)
    payload = read_bytes(sock, size)
    require(secrets.compare_digest(signature, hmac.digest(key, nonce + payload, "sha256")))
    return json.loads(payload)


def check_claim(claim, source):
    require(type(claim) is dict and set(claim) == {"app", "actor", "action", "search", "at", "scope"}
            and claim["app"] == APPS[source] and actor_ok(claim["actor"])
            and type(claim["at"]) is int and 0 <= time.monotonic_ns() - claim["at"] < 5_000_000_000)
    if claim["action"] == "labor_check":
        require(source == "irs" and claim["search"] is None
                and (claim["scope"] is None or _scope(claim["scope"])))
    elif claim["action"] == "labor":
        validate_labor(claim["search"], source)
    elif claim["action"] == "history":
        validate_history(claim["search"], source)
    elif claim["action"] == "revisit":
        validate_revisit(claim["search"], source)
    else:
        validate(claim["search"], source)
        require(claim["action"] == ("check" if claim["search"] is None else "search"))
    if claim["search"] is not None:
        require(_scope(claim["scope"]))


class Readers:
    def __init__(self, keys):
        self.keys = keys
        require(set(keys) == set(APPS) and len(set(keys.values())) == 2)

    def __call__(self, source, actor, search=None, scope=None):
        validate(search, source)
        if search is None:
            return self._request(source, actor, "check", None, scope, limit=0)
        return self._request(source, actor, "search", search, scope, limit=26)

    def labor(self, actor, search=None, scope=None):
        """Use IRS admission and transport, with a separately pinned OLMS release."""
        require(actor_ok(actor) and (scope is None or _scope(scope)))
        if search is None:
            return self._request("irs", actor, "labor_check", None, scope, limit=0)
        require(_scope(scope))
        validate_labor(search, "irs")
        return self._request("irs", actor, "labor", search, scope, limit=26)

    def history(self, actor, record, scope=None):
        """Compare a current CFOR search hit, never browser-supplied transaction IDs."""
        from .finance_history import can_compare, valid_chain

        require(actor_ok(actor) and can_compare(record))
        if scope is None:
            scope, _ = self("cfor", actor)
        require(_scope(scope) and scope[0] == record.release)
        details = dict(record.details)
        query = dict(transaction_id=record.key, original_id=record.event,
                     filer_id=details["Filer ID"], digest=record.digest)
        values, records = self._request("cfor", actor, "history", query, scope,
                                        limit=int(details["Version count"]))
        require(not records or valid_chain(record, records))
        return values, records

    def revisit(self, actor, record, scope):
        """Recheck an eligible saved version against the authorized current release."""
        from .finance_history import MAX_VERSIONS, can_revisit, valid_revisit

        require(actor_ok(actor) and _scope(scope) and can_revisit(record))
        query = dict(transaction_id=record.key, original_id=record.event,
                     filer_id=dict(record.details)["Filer ID"])
        validate_revisit(query, "cfor")
        values, records = self._request("cfor", actor, "revisit", query, scope, limit=MAX_VERSIONS)
        require(values == scope and (not records or valid_revisit(**query, records=records)))
        return values, records

    def _request(self, source, actor, action, search, scope, *, limit):
        import socket
        key = self.keys[source]
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(8)
            sock.connect("/run/rc-finance-" + source + ".sock")
            # Fresh per-connection server challenge. One signed action per socket.
            nonce = read_bytes(sock, 32)
            claim = dict(app=APPS[source], actor=actor, action=action,
                         search=search, scope=scope, at=time.monotonic_ns())
            check_claim(claim, source)
            send(sock, key, b"query" + nonce, claim)
            answer = receive(sock, key, b"reply" + nonce, MAX_REPLY)
        require(type(answer) is dict and type(answer.get("status")) is int)
        if answer["status"] == 403:
            raise PermissionError("Access unavailable")
        if answer["status"] != 200:
            raise OSError("Source unavailable")
        require(set(answer) == {"status", "scope", "records"})
        values = answer["scope"]
        require(_scope(values) and (scope is None or scope == values))
        require(type(answer["records"]) is list and len(answer["records"]) <= limit)
        expected = "olms" if action == "labor" else source
        records = [unpack(row, expected, values[0]) for row in answer["records"]]
        if action == "labor":
            role = "union report" if search["mode"] == "union" else "union payee"
            require(all(row.role == role for row in records))
        elif action == "search":
            check_search_results(search, records)
        return values, records
