"""Portable source-bound reader, original delivery and independent protected search page."""
from contextlib import closing, ExitStack
from html import escape
from http.client import HTTPConnection
import json
import logging
import os
from pathlib import Path
import secrets
import socket
import sys
from threading import Thread
from types import SimpleNamespace


HOME = Path("/opt/research-console-documents/client")
if __name__ == "__main__":
    if not (__debug__ and sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site
            and sys.dont_write_bytecode and os.geteuid() != 0 and Path(__file__) == HOME / "document_backend.py"):
        raise SystemExit("Use the installed private service.")
    sys.path[:0] = [str(HOME), str(HOME / "packages")]

from deploy.document_readers import runtime, service
from research_console.document_compat import compatible_index
from research_console.document_handoff import Tickets
from research_console.document_reference import _TARGETS
from research_console.document_search import Query, MAX_OFFSET, PAGE_SIZE
from research_console.document_worker import RemoteIndex, serve_one
from research_console.finance_edge import _manager_host, _cookie, _fields
from research_console.finance_wire import actor_ok, credential, require
from werkzeug.wrappers import Request, Response

if __package__:
    from .document_engine import SOURCES
else:
    from document_engine import SOURCES


class Recheck:
    def __init__(self, source, host, key):
        self.source, self.host, self.key = source, host, key

    def is_active(self, login):
        require(self.source == login.app_id)
        data = dict(app_id=self.source, session_id=login.session_id, user_id=login.user_id, role=login.role)
        headers = {"Host": self.host, "Content-Type": "application/json", "Connection": "close",
                   "X-Forwarded-Proto": "https", "Authorization": "Bearer " + self.key}
        with closing(HTTPConnection("127.0.0.1", 5190, timeout=2)) as conn:
            conn.request("POST", "/usermgr/api/revalidate", json.dumps(data).encode("ascii"), headers)
            with closing(conn.getresponse()) as reply:
                return (reply.status == 204 and reply.getheader("X-UserMgr-Result") == "active"
                        and reply.read(1) == b"")


def private(path, timeout):
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.settimeout(timeout)
        sock.connect(path)
        return sock
    except BaseException:
        sock.close()
        raise


def reader(source, origin, checker, path):
    """This process owns one isolated socket. No database, raw file mount or TCP engine address."""
    index, label = SOURCES[source]
    prefix, port = _TARGETS[source][:2]
    # Bind the generic public runtime contract in this dedicated reader process only.
    _TARGETS[source] = prefix, port, "unix", index, "/documents/", label
    target = SimpleNamespace(app=source, prefix=prefix, port=port, host="unix",
                             index=index, root="/documents/", label=label)

    def selection():
        with private(path, 2) as sock:
            sock.sendall(b"!")
            with sock.makefile("rb") as stream:
                raw = stream.read(513)
                require(len(raw) <= 512)
                return SimpleNamespace(**json.loads(raw))

    class Relay(HTTPConnection):
        def connect(self):
            self.sock = private(path, self.timeout)

    return compatible_index(source, SimpleNamespace(
        target=target, host=_manager_host(origin) + ":" + str(port), checker=checker,
        selection=selection, connect=lambda: Relay("localhost", timeout=2)))


def viewer_login(env, host, source):
    raw = _cookie(env.get("HTTP_COOKIE"))
    require(raw)
    headers = {"Host": host, "X-Forwarded-Proto": "https", "Connection": "close",
               "X-Original-URI": _TARGETS[source][0] + "/", "Cookie": "__Secure-usermgr=" + raw}
    with closing(HTTPConnection("127.0.0.1", 5190, timeout=2)) as conn:
        conn.request("GET", "/internal/check/" + source, headers=headers)
        with closing(conn.getresponse()) as reply:
            require(reply.status == 204)
            fields = _fields(reply)
    login = [fields["x-usermgr-" + k] for k in ("id", "role", "session")]
    require(fields["x-usermgr-app"] == source and actor_ok(login) and login[2] != raw)
    return login


def viewer(origin, index, key):
    """Search and retrieve within one collection without granting Console access or an engine API."""
    import hmac
    source = index.source
    label = SOURCES[source][1]
    host = _manager_host(origin)
    site = origin + ":" + str(_TARGETS[source][1])
    nonce = secrets.token_bytes(32)
    headers = {"Cache-Control": "private, no-store", "Referrer-Policy": "no-referrer",
               "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
               "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                                          "base-uri 'none'; frame-ancestors 'none'"}

    def page(env):
        require(env.get("PATH_INFO") == "/documents" and not env.get("QUERY_STRING")
                and "https://" + env.get("HTTP_HOST", "") == site
                and secrets.compare_digest(env.get("HTTP_X_RC_PROXY", ""), key))
        who = viewer_login(env, host, source)
        csrf = hmac.digest(nonce, who[2].encode("ascii"), "sha256").hex()
        request = Request(env)
        body = ""
        query = None
        if request.method == "POST":
            require(request.content_type == "application/x-www-form-urlencoded" and request.origin == site
                    and 0 < request.content_length <= 4096)
            form = request.form
            require(set(form) <= {"csrf", "words", "year", "exact", "offset", "original"}
                    and all(len(form.getlist(k)) == 1 for k in form)
                    and secrets.compare_digest(form["csrf"], csrf) and form.get("exact") in (None, "1"))
            query = Query(form["words"].strip(), form["year"].strip(), "exact" in form, int(form.get("offset", "0")))
            hits = index.search(who, query)
            if "original" in form:
                hit, = (item for item in hits.hits if item.identifier == form["original"] and item.available)
                content = index.original(who, hit)
                index.check(who, hits.stamp)
                require(viewer_login(env, host, source) == who)
                ext = "pdf" if hit.mime == "application/pdf" else "txt"
                return Response(content, content_type="application/octet-stream", headers={
                    **headers, "Content-Security-Policy": "sandbox",
                    "Content-Disposition": 'attachment; filename="document.' + ext + '"'})
            hidden = "".join(f'<input type="hidden" name="{k}" value="{escape(v)}">'
                             for k, v in (("csrf", csrf), ("words", query.words), ("year", query.year)))
            if query.exact:
                hidden += '<input type="hidden" name="exact" value="1">'
            body = f'<form method="post">{hidden}<input type="hidden" name="offset" value="{query.offset}">'
            if not hits.hits:
                body += "<p>No matching documents.</p>"
            for hit in hits.hits:
                body += f"<article><h2>{escape(hit.title)}</h2>{escape(hit.year)}<p>{escape(hit.snippet)}</p>"
                if hit.available:
                    body += f'<button name="original" value="{escape(hit.identifier)}">Download original</button>'
                body += "</article>"
            body += f'</form><form method="post">{hidden}'
            for offset, text in ((query.offset - PAGE_SIZE, "Previous"), (query.offset + PAGE_SIZE, "Next")):
                if 0 <= offset <= MAX_OFFSET and (offset < query.offset or hits.more):
                    body += f'<button name="offset" value="{offset}">{text}</button> '
            body += "</form>"
            index.check(who, hits.stamp)
            require(viewer_login(env, host, source) == who)
        else:
            require(request.method == "GET" and not request.content_length)
        return Response(f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{label} | Research Console</title>
<style>body{{margin:auto;max-width:58rem;padding:2rem;color:#153345;font:1rem/1.5 system-ui}}
a{{color:#13535c}}h1{{margin-bottom:.4rem}}h2{{font-size:1.12rem;margin-bottom:.1rem}}
input,button{{font:inherit;max-width:100%;padding:.45rem;border:1px solid #486470;border-radius:.3rem}}
button{{color:white;background:#156364;cursor:pointer}}article{{border-top:1px solid #c3d6db;padding:1rem 0}}
form{{margin:1.5rem 0}}label{{display:inline-block;margin:0 1rem .6rem 0}}</style>
<a href="{origin}/usermgr/">Research Console</a><h1>{label}</h1>
Search filenames and text in this collection. The year filters file modification dates.
<form method="post"><input type="hidden" name="csrf" value="{csrf}">
<label>Search terms<br><input name="words" maxlength="120" required value="{escape(query.words) if query else ''}"></label>
<label>Year<br><input name="year" size="4" maxlength="4" value="{query.year if query else ''}"></label>
<label><input type="checkbox" name="exact" value="1" {'checked' if query and query.exact else ''}> Exact phrase</label>
<button>Search</button></form>{body}</html>""", content_type="text/html; charset=utf-8", headers=headers)

    def application(env, start):
        try:
            result = page(env)
        except Exception:
            result = Response("Unavailable. Check your search and reopen this collection from Research Console.",
                              status=403, content_type="text/plain", headers=headers)
        return result(env, start)

    return application


def run(source, role, origin):
    import pwd
    from waitress import serve
    user = f"rc-doc-{source}-{role}"
    require(source in service.SOURCES and role in service.SOCKETS and os.geteuid() == pwd.getpwnam(user).pw_uid)
    host = _manager_host(origin)
    rpc = credential("rpc")
    with ExitStack() as stack:
        sockets = service.listeners(stack, source, role)
        if role == "reader":
            delivery = reader(source, origin, Recheck(source, host, credential("recheck")),
                              "/run/rc-doc-" + source + "-engine.sock")
            service._requests(sockets["read"], lambda s: serve_one(s, delivery, rpc))
            return
        spool = Path("/run/rc-doc-" + source + "-tickets")
        require(os.environ.get("RUNTIME_DIRECTORY") == str(spool))
        index = RemoteIndex(source, service.socket_path(source, "read"), rpc)
        tickets = Tickets(source, spool, secrets.token_bytes(32))
        issuer = runtime.issuer_handler(tickets, credential("issuer"))
        key = credential("proxy")
        download = runtime.download_app(source, origin, index, key, tickets)
        view = viewer(origin, index, key)

        def combined(env, start):
            return (view if env.get("PATH_INFO") == "/documents" else download)(env, start)

        def issue():
            try:
                service._requests(sockets["issue"], issuer)
            except Exception:
                os._exit(1)

        Thread(target=issue, daemon=True).start()
        serve(combined, sockets=[sockets["download"]], threads=3, connection_limit=12, channel_timeout=45,
              max_request_body_size=4096, max_request_header_size=16384, expose_tracebacks=False,
              outbuf_overflow=17 * 1024**2, outbuf_high_watermark=65536, clear_untrusted_proxy_headers=True)


if __name__ == "__main__":
    try:
        logging.disable(logging.CRITICAL)
        run(*sys.argv[1:])
    except Exception:
        raise SystemExit("Check the source-specific reader or download service.") from None
