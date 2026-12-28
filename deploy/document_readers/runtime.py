"""Private worker factories. Importing this file never opens a socket or a vault.

The Console knows one reader credential and one issuer credential per enabled
collection. Only the original delivery process has the transient spool and its
signing key. Its restricted issue socket never receives search terms, case
information, title, preview text, browser cookies or unrelated grants.
"""
from contextlib import closing
import hmac
from pathlib import PurePosixPath
import secrets
from time import monotonic
from types import SimpleNamespace

from werkzeug.wrappers import Response

from research_console import document_worker as wire
from research_console.access import APP_ID
from research_console.case_reference import DIGEST, DOCUMENTS, TOKEN
from research_console.document_compat import compatible_index
from research_console.document_handoff import Tickets, protected_download
from research_console.document_reference import _TARGETS, _LIMIT
from research_console.document_search import Hit, _DOCUMENT
from research_console.finance_edge import _manager_host
from research_console.finance_wire import actor_ok, require
from research_console.module_ingress import MOUNT


def reader_handler(source, manager, recheck_key, rpc_key, *, connect=None):
    """Use the installed standard relay. The optional connector is for the isolated socket lab."""
    require(source in DOCUMENTS and type(recheck_key) is str and TOKEN.fullmatch(recheck_key)
            and type(rpc_key) is str and TOKEN.fullmatch(rpc_key) and rpc_key != recheck_key)
    host = _manager_host(manager)
    import delivery
    from usermgr_client import Revalidator, SessionIdentity
    target = delivery.TARGETS[source]
    require(target.app == source and (target.prefix, target.port, target.host, target.index,
                                      target.root, target.label) == _TARGETS[source])
    checker = Revalidator(manager, source, recheck_key)

    def active(actor):
        return actor.app_id == source and checker.is_active(
            SessionIdentity(actor.user_id, actor.role, actor.app_id, actor.session_id))

    relay = delivery.Delivery(target, f"{host}:{target.port}", SimpleNamespace(is_active=active))
    if connect is not None:
        require(callable(connect))
        relay.connect = connect
    index = compatible_index(source, relay)
    return lambda sock: wire.serve_one(sock, index, rpc_key)


def download_app(source, manager, index, proxy_key, tickets, *, bytes_per_second=0):
    require(source in DOCUMENTS and source == index.source == tickets.source)
    _manager_host(manager)

    def unavailable():
        # This can be a cookie-less request. Supply only known, public routes
        # for this origin. Never echo ticket data, a search, a name or an ID.
        return Response(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Download unavailable · Research Console</title></head>
<body><main><h1>Download unavailable</h1>
<p>The link may have expired or your access may have changed.</p>
<p>If you just received access, <a href="{manager}/usermgr/launch/{source}">Open full search</a>
to refresh your sign-in for this collection.</p>
<p>Return to your preview for a new link, or
<a href="{manager}{MOUNT}/pilot/module/{source}/search">start a fresh document search</a>.</p>
</main></body></html>""", mimetype="text/html")

    return protected_download(origin=manager + ":" + str(_TARGETS[source][1]), manager=manager, console=manager,
                              proxy_key=proxy_key, tickets=tickets, index=index, bytes_per_second=bytes_per_second,
                              rejection=unavailable)


def _secret(source, key):
    require(source in DOCUMENTS and type(key) is str and TOKEN.fullmatch(key))
    return hmac.digest(key.encode(), b"rc-document-issuer-v1:" + source.encode(), "sha256")


def _issue(tickets, value):
    require(type(value) is list and len(value) == 8)
    source, login, grant, publication, uid, size, mime, digest = value
    require(source == tickets.source and actor_ok(login) and actor_ok(grant)
            and login[0] == grant[0] and login[2] != grant[2])
    stamp = wire._stamp(source, publication)
    require(type(uid) is str and _DOCUMENT.fullmatch(uid) and uid.startswith(f"{stamp[1]:08x}.")
            and type(size) is int and 0 < size <= _LIMIT and mime in ("text/plain", "application/pdf")
            and type(digest) is str and DIGEST.fullmatch(digest))
    title = "document.pdf" if mime == "application/pdf" else "document.txt"
    hit = Hit(source, stamp, uid, title, "", "", size, mime)
    return tickets.issue({APP_ID: login, source: grant}, hit, digest)


def issuer_handler(tickets, key):
    """Serve one authenticated request. Recheck grants and the preview at redemption."""
    require(type(tickets) is Tickets)
    secret = _secret(tickets.source, key)

    def serve(sock):
        try:
            deadline = monotonic() + 3
            nonce = wire._read(sock, 32, deadline)
            challenge = secrets.token_bytes(32)
            session = hmac.digest(secret, nonce + challenge, "sha256")
            wire._timeout(sock, deadline)
            sock.sendall(challenge + hmac.digest(session, b"issuer", "sha256"))
            kind, payload = wire._receive(sock, session, 1024, deadline)
            require(kind == b"I")
            ticket = _issue(tickets, wire._unpack(payload))
            wire._send(sock, session, b"T", ticket.encode("ascii"), 43, deadline)
        except Exception:
            # The supervisor closes the connection. No payloads or secrets in logs.
            return
    return serve


class RemoteIssuer:
    """Remote equivalent of Tickets.issue. No other spool operation is exposed."""
    def __init__(self, source, path, key):
        endpoint = PurePosixPath(path)
        require(endpoint.anchor == "/" and len(endpoint.parts) > 1 and ".." not in endpoint.parts
                and "\0" not in str(endpoint) and len(str(endpoint).encode()) <= 107)
        self.source = source
        self._path = str(endpoint)
        self._secret = _secret(source, key)

    def issue(self, actors, hit, digest):
        require(type(hit) is Hit and hit.source == self.source and hit.available and APP_ID in actors
                and self.source in actors and type(digest) is str and DIGEST.fullmatch(digest))
        payload = wire._pack([self.source, actors[APP_ID], actors[self.source], hit.stamp,
                              hit.identifier, hit.size, hit.mime, digest])
        try:
            deadline = monotonic() + 3
            with closing(wire._connect(self._path, deadline)) as sock:
                nonce = secrets.token_bytes(32)
                wire._timeout(sock, deadline)
                sock.sendall(nonce)
                challenge = wire._read(sock, 32, deadline)
                session = hmac.digest(self._secret, nonce + challenge, "sha256")
                require(hmac.compare_digest(wire._read(sock, 32, deadline), hmac.digest(session, b"issuer", "sha256")))
                wire._send(sock, session, b"I", payload, 1024, deadline)
                kind, body = wire._receive(sock, session, 43, deadline)
                ticket = body.decode("ascii")
                require(kind == b"T" and TOKEN.fullmatch(ticket))
                return ticket
        except Exception:
            raise PermissionError("Download unavailable") from None
