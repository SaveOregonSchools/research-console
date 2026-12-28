"""Trusted Console adapter and exact nginx routes for opt-in document readers.

These functions return a WSGI application or private include text. Only the
site operator can enable endpoints. No browser input selects a socket, origin,
credential, upstream, role or mount. Never print or commit rendered includes.
"""
from dataclasses import dataclass
from pathlib import PurePosixPath
import re

from research_console.case_reference import DOCUMENTS, TOKEN
from research_console.document_reference import _TARGETS
from research_console.document_web import protected_documents
from research_console.document_worker import RemoteIndex
from research_console.finance_edge import _manager_host
from research_console.module_ingress import MOUNT

from .runtime import RemoteIssuer
from .service import require, socket_path


@dataclass(frozen=True, repr=False)
class Channel:
    """Console credentials for one source. No delivery-proxy or recheck key."""
    reader: str
    issuer: str


def _path(value):
    raw = str(value)
    path = PurePosixPath(raw)
    require(re.fullmatch(r"/[A-Za-z0-9._/-]{1,106}", raw) and path.anchor == "/"
            and ".." not in path.parts and str(path) == raw)
    return raw


def _credentials(*values):
    require(all(type(key) is str and TOKEN.fullmatch(key) for key in values)
            and len(values) == len(set(values)))


def _sources(enabled):
    keys = tuple(enabled)
    require(0 < len(keys) <= len(DOCUMENTS) and all(k in DOCUMENTS for k in keys)
            and len(set(keys)) == len(keys))
    return tuple(k for k in DOCUMENTS if k in keys)


def application(origin, proxy_key, channels, *, case_factory=None, endpoints=socket_path):
    """Build only the selected Console routes. The host provides the case client."""
    _manager_host(origin)
    sources = _sources(channels)
    require(all(type(channels[k]) is Channel for k in sources))
    _credentials(proxy_key, *(v for k in sources for v in (channels[k].reader, channels[k].issuer)))
    readers = {k: _path(endpoints(k, "read")) for k in sources}
    issuers = {k: _path(endpoints(k, "issue")) for k in sources}
    require(len(set(readers.values()) | set(issuers.values())) == 2 * len(sources))
    return protected_documents(origin=origin, manager=origin, proxy_key=proxy_key,
                               indexes={k: RemoteIndex(k, readers[k], channels[k].reader) for k in sources},
                               handoffs={k: RemoteIssuer(k, issuers[k], channels[k].issuer) for k in sources},
                               case_factory=case_factory)


def console_routes(origin, proxy_key, enabled, *, socket="/run/rc-documents.sock"):
    """Include only on the canonical TLS server. No engine routes are proxied."""
    _manager_host(origin)
    _credentials(proxy_key)
    paths = ["/documents", "/static/document_search.css", "/static/document_search.js",
             *("/pilot/module/" + k + "/search" for k in _sources(enabled))]
    return "".join(_bridge(MOUNT + uri, uri, _path(socket), origin, proxy_key) for uri in paths)


def download_route(origin, source, proxy_key, *, socket=None):
    """One location for the corresponding protected TLS viewer only."""
    _manager_host(origin)
    _credentials(proxy_key)
    require(source in DOCUMENTS)
    prefix, port = _TARGETS[source][:2]
    path = _path(socket_path(source, "download") if socket is None else socket)
    return _bridge(prefix + "/documents/download", "/documents/download", path,
                   f"{origin}:{port}", proxy_key)


def _bridge(path, uri, sock, origin, key):
    methods = {"/documents": "GET|POST", "/documents/download": "POST"}.get(uri, "GET")
    return f"""
    location = {path} {{
        if ($request_uri != "{path}") {{ return 404; }}
        if ($http_host != "{origin[8:]}") {{ return 403; }}
        if ($request_method !~ ^({methods})$) {{ return 403; }}
        if ($http_range != "") {{ return 403; }}
        if ($http_if_range != "") {{ return 403; }}
        if ($http_x_rc_proxy != "") {{ return 403; }}
        if ($http_transfer_encoding != "") {{ return 403; }}
        if ($http_x_usermgr_session != "") {{ return 403; }}
        access_log off;
        client_max_body_size 4096;
        client_body_buffer_size 8192;
        proxy_pass http://unix:{sock}:{uri};
        proxy_http_version 1.1;
        proxy_pass_request_headers off;
        proxy_set_header Connection close;
        proxy_set_header Host $http_host;
        proxy_set_header X-RC-Proxy {key};
        proxy_set_header Cookie $http_cookie;
        proxy_set_header Origin $http_origin;
        proxy_set_header Content-Type $http_content_type;
        proxy_set_header Content-Length $http_content_length;
        proxy_hide_header Set-Cookie;
        proxy_buffering off;
        proxy_cache off;
        proxy_next_upstream off;
        proxy_ignore_headers X-Accel-Redirect X-Accel-Buffering;
    }}
    """
