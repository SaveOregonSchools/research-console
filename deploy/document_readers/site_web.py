"""Private document web entry point. Only inherited, nginx-owned Unix traffic.

Rendering the units and building the allowlisted payload are offline operations.
The worker has no direct access to the search engines, case vaults or accounts.
"""
import logging
import os
from pathlib import Path, PurePath
import re
import socket
import stat
import sys


BASE = "/opt/research-console-documents"
KEYS = "/etc/research-console/document-keys"
CASE = "/run/rc-doc-cases/case.sock"
SOCKET = "/run/rc-documents.sock"
SOURCES = ("filestore", "legiview-search")


def _require(ok):
    if not ok:
        raise ValueError("Document web configuration unavailable")


def _sources(values):
    _require(type(values) in (list, tuple, set, frozenset, dict) and 0 < len(values) <= len(SOURCES)
             and all(k in SOURCES for k in values) and len(values) == len(set(values)))
    return tuple(k for k in SOURCES if k in values)


def _folder(sources):
    selection = sources[0] if len(sources) == 1 else "both"
    return f"{BASE}/{selection}/web"


def socket_unit():
    return f"""[Unit]
Description=Research Console private document pages

[Socket]
ListenStream={SOCKET}
FileDescriptorName=web
Service=rc-doc-web.service
SocketUser=root
SocketGroup=www-data
SocketMode=0660
Backlog=32
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
""".encode("ascii")


def unit(sources, origin, web_dir, epochs):
    selected = _sources(sources)
    directory = _folder(selected)
    _require((web_dir.as_posix() if isinstance(web_dir, PurePath) else web_dir) == directory
             and type(origin) is str and origin.startswith("https://") and len(origin) <= 261
             and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                     for part in origin[8:].split("."))
             and type(epochs) is dict and set(epochs) == set(selected)
             and all(type(value) is str and re.fullmatch("[a-f0-9]{32}", value) for value in epochs.values()))
    groups = ["rc-doc-case-client"]
    credentials = [f"LoadCredential=proxy:{KEYS}/proxy", f"LoadCredential=rc-doc-case:{KEYS}/case"]
    dependencies = ["rc-doc-web.socket", "usermgr-search-guard.service", "rc-doc-guard.service"]
    readers = []
    for source in selected:
        for name in ("read", "issue"):
            groups.append(f"rc-doc-{source}-{name}")
            readers.append(f"rc-doc-{source}-{name}.socket")
        for name in ("rpc", "issuer"):
            credentials.append(f"LoadCredential={source}-{name}:{KEYS}/{source}/{epochs[source]}/{name}")
    dependencies = " ".join(dependencies)
    readers = " ".join(readers)
    grants = "\n".join(credentials)
    return f"""[Unit]
Description=Research Console document search and preview
Requires={dependencies}
Wants={readers}
After={dependencies} {readers}
StartLimitBurst=4
StartLimitIntervalSec=60

[Service]
Type=exec
User=rc-doc-web
Group=rc-doc-web
SupplementaryGroups={' '.join(groups)}
WorkingDirectory={directory}
Sockets=rc-doc-web.socket
Environment=RC_DOCUMENT_ORIGIN={origin}
{grants}
ExecStart=/usr/bin/python3.14 -IBS {directory}/deploy/document_readers/site_web.py {' '.join(selected)}
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectProc=invisible
RestrictNamespaces=yes
LockPersonality=yes
RestrictSUIDSGID=yes
InaccessiblePaths=-/opt/usermgr-search -/opt/sist2 -/opt/filestore -/opt/legiview -/var/lib/research-console
InaccessiblePaths=-/var/lib/rc-finance -/var/lib/usermgr -/var/lib/osint
InaccessiblePaths=-/etc/usermgr -/etc/usermgr-search -/etc/rc-finance -/etc/rc-cite -/etc/nginx
InaccessiblePaths=-/etc/research-console/document-keys -/run/docker.sock -/run/containerd
InaccessiblePaths=-/var/lib/usermgr-search-delivery -/usr/local/lib/usermgr-search
InaccessiblePaths=-/run/rc-doc-filestore-tickets -/run/rc-doc-legiview-search-tickets
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
IPAddressDeny=any
IPAddressAllow=127.0.0.1/32
CapabilityBoundingSet=
LimitCORE=0
TasksMax=24
MemoryMax=512M
Restart=on-failure
RestartSec=3
TimeoutStopSec=30
""".encode("ascii")


def payload(project):
    """Only web runtime code, shared reader client dependencies and public assets."""
    root = Path(project).resolve(strict=True)
    names = [
        *("deploy/document_readers/" + name + ".py" for name in
          ("__init__", "gateway", "runtime", "service", "site_web")),
        *("research_console/" + name + ".py" for name in """
        __init__ access applications catalog live_shell module_catalog records
        finance_edge finance_wire module_ingress case_reference document_worker
        document_reference document_search document_compat document_handoff
        document_web document_case_service
        """.split()),
        *("research_console/templates/" + template + ".html" for template in
          ("document_search", "document_download", "document_unavailable", "unified/icons")),
        "research_console/static/document_search.css",
        "research_console/static/document_search.js",
    ]
    files = {}
    for name in sorted(names):
        path = root / name
        info = path.lstat()
        _require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
                 and info.st_nlink == 1 and 0 < info.st_size <= 1024 * 1024)
        data = path.read_text(encoding="utf-8").encode("utf-8")
        if name.endswith(".py"):
            compile(data, name, "exec")
        files[name] = data
    return files


def _listener():
    import grp
    _require(os.environ.get("LISTEN_PID") == str(os.getpid())
             and os.environ.get("LISTEN_FDS") == "1" and os.environ.get("LISTEN_FDNAMES") == "web")
    listener = socket.socket(fileno=3)
    try:
        listener.set_inheritable(False)
        _require(listener.family == socket.AF_UNIX and listener.type == socket.SOCK_STREAM
                 and listener.getsockname() == SOCKET
                 and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1)
        info = Path(SOCKET).lstat()
        _require(stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o660
                 and info.st_uid == 0 and info.st_gid == grp.getgrnam("www-data").gr_gid)
        return listener
    except Exception:
        listener.close()
        raise


def _application(sources, origin, credential):
    from deploy.document_readers import gateway
    from research_console.document_case_service import remote_factory

    channels = {k: gateway.Channel(credential(k + "-rpc"), credential(k + "-issuer"))
                for k in _sources(sources)}
    case_key = credential("rc-doc-case")
    proxy = credential("proxy")
    gateway._credentials(proxy, case_key, *(v for c in channels.values() for v in (c.reader, c.issuer)))
    return gateway.application(origin, proxy, channels, case_factory=remote_factory(CASE, case_key))


def main():
    import pwd
    _require(sys.platform == "linux" and os.geteuid() != 0 and os.geteuid() == pwd.getpwnam("rc-doc-web").pw_uid
             and sys.version_info[:2] == (3, 14) and __debug__ and sys.flags.isolated
             and sys.flags.no_site and sys.dont_write_bytecode)
    sources = _sources(sys.argv[1:])
    folder = Path(_folder(sources))
    _require(Path.cwd() == folder and Path(__file__) == folder / "deploy/document_readers/site_web.py"
             and Path(__file__).resolve(strict=True) == Path(__file__))
    os.umask(0o077)
    sys.path[:0] = [str(folder), BASE + "/packages"]
    logging.disable(logging.CRITICAL)
    from waitress import serve
    from research_console.finance_wire import credential

    with _listener() as listener:
        app = _application(sources, os.environ["RC_DOCUMENT_ORIGIN"], credential)
        serve(app, sockets=[listener], threads=4, connection_limit=24, channel_timeout=45,
              max_request_body_size=4097, max_request_header_size=16384,
              expose_tracebacks=False, clear_untrusted_proxy_headers=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Document web service failed admission.") from None
