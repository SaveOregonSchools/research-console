"""Portable isolated document infrastructure for fresh Linux service plans only."""
from hashlib import sha256
from pathlib import Path

from deploy.console_install import documents, prepare as op


def names(sources):
    for source in sources:
        name = "rc-doc-" + source
        for suffix in ("engine", "reader", "delivery"):
            yield name + "-" + suffix + ".service"
        for suffix in ("engine", "read", "issue", "download"):
            yield name + "-" + suffix + ".socket"
        yield source + "-viewer.conf"


def _socket(source, role):
    stem = "rc-doc-" + source + "-"
    target, group = {"engine": ("engine", stem + "reader"), "read": ("reader", stem + "read"),
                     "issue": ("delivery", stem + "issue"), "download": ("delivery", "www-data")}[role]
    return f"""[Unit]
Description=Research Console {source} {role} socket

[Socket]
ListenStream=/run/{stem}{role}.sock
FileDescriptorName={role}
SocketUser=root
SocketGroup={group}
SocketMode=0660
Service={stem}{target}.service
RemoveOnStop=yes
Backlog=24

[Install]
WantedBy=sockets.target
""".encode("ascii")


def _unit(source, role, origin):
    stem = "rc-doc-" + source + "-"
    user = stem + role
    sockets, keys = {"reader": (("read",), ("rpc", "recheck")),
                     "delivery": (("issue", "download"), ("rpc", "issuer", "proxy")),
                     "engine": (("engine",), ())}[role]
    required = " ".join(stem + sock + ".socket" for sock in sockets)
    order = required + " research-console-filter.service"
    load = "".join(f"LoadCredential={k}:{documents.CREDENTIALS}/{source}-{k}\n" for k in keys)
    # The engine checks its private loopback interface with if_nameindex().
    # Netlink is confined to that network namespace and no capabilities are retained.
    families = "AF_INET AF_INET6 AF_UNIX" + (" AF_NETLINK" if role == "engine" else "")
    command = f"/usr/bin/python3.14 -IBS {documents.WEB}/document_"
    if role == "engine":
        command += f"engine.py {source}"
        # The JVM resolves its own hostname during log startup. A cloud
        # host's name may require DNS, which is outside this private loop.
        confined = f"""PrivateNetwork=yes
ProtectHostname=yes:localhost
BindReadOnlyPaths=/srv/research-console-documents/{source}:/documents
StateDirectory={user}
StateDirectoryMode=0700
Environment="ES_JAVA_OPTS=-Xms512m -Xmx512m -XX:ActiveProcessorCount=2"
Environment=HOME=/var/lib/{user}
WorkingDirectory=/var/lib/{user}
LimitNOFILE=65536
TasksMax=400
MemoryMax=3G
"""
    else:
        command += f"backend.py {source} {role} {origin}"
        # No cross-collection service dependency. An outage fails closed
        # for the affected worker without stopping the shared client.
        confined = f"""WorkingDirectory={documents.WEB}
IPAddressDeny=any
IPAddressAllow=127.0.0.1/32
SocketBindDeny=any
InaccessiblePaths=-/srv/research-console-documents
MemoryMax=640M
TasksMax=32
"""
        if role == "delivery":
            confined += f"""SupplementaryGroups={stem}read
RuntimeDirectory={stem}tickets
RuntimeDirectoryMode=0700
"""
    return f"""[Unit]
Description=Research Console {source} {role}
Requires={order}
After={order}
StartLimitIntervalSec=180
StartLimitBurst=3

[Service]
Type=exec
User={user}
Group={user}
Sockets={required}
{load}{confined}ExecStart={command}
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies={families}
CapabilityBoundingSet=
InaccessiblePaths=/etc/research-console -/etc/nginx -/run/docker.sock -/run/containerd
LimitCORE=0
Restart=on-failure
RestartSec=6
TimeoutStopSec=60
KillMode=mixed
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
""".encode("ascii")


def _viewer(origin, listen, source):
    from deploy.document_readers import gateway
    host, port = origin[8:], documents.PORTS[source]
    # Reuse the exact header, request-size and method policy of the web client.
    path = documents.MOUNTS[source]
    route = gateway._bridge(path, "/documents", f"/run/rc-doc-{source}-download.sock",
                            f"{origin}:{port}", "x" * 43)
    page = documents._edge(route, source + "-proxy").decode("ascii")
    return f"""server {{
    listen {listen}:{port} ssl default_server;
    server_name _;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_reject_handshake on;
    return 403;
}}
server {{
    listen {listen}:{port} ssl;
    server_name {host};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate "/etc/research-console/fullchain.pem";
    ssl_certificate_key "/etc/research-console/tls.key";
    if ($ssl_server_name != "{host}") {{ return 403; }}
    if ($rc_allowed = 0) {{ return 403; }}
    access_log off;
    include "/etc/research-console/{source}-download.conf";
    {page}
    location / {{ return 404; }}
}}
""".encode("ascii")


def files(origin, listen, sources):
    from research_console.finance_edge import _manager_host
    _manager_host(origin)
    out = {}
    for source in documents.selection(sources):
        stem = "rc-doc-" + source + "-"
        for role in ("engine", "reader", "delivery"):
            out[stem + role + ".service"] = _unit(source, role, origin)
        for role in ("engine", "read", "issue", "download"):
            out[stem + role + ".socket"] = _socket(source, role)
        out[source + "-viewer.conf"] = _viewer(origin, listen, source)
    return out


def identities(sources):
    import pwd
    users = []
    for source in sources:
        name = "rc-doc-" + source + "-engine"
        user = pwd.getpwnam(name)
        import grp
        import os
        group = grp.getgrnam(name)
        op.require(user.pw_gid == group.gr_gid and not group.gr_mem
                   and user.pw_shell in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false")
                   and set(os.getgrouplist(name, user.pw_gid)) == {user.pw_gid}
                   and 0 < user.pw_uid < 65534 and user.pw_uid != os.geteuid()
                   and not any(other.pw_name != name and (other.pw_uid == user.pw_uid or other.pw_gid == user.pw_gid)
                               for other in pwd.getpwall()), "Use a separate private engine identity per source.")
        users.append(pwd.getpwnam("rc-doc-" + source + "-reader").pw_uid)
    return users


def augment(plan, sources, origin, listen, clients, runtime, home):
    selection = documents.selection(sources)
    plan.update(files(origin, listen, selection))
    ports = ", ".join(str(documents.PORTS[s]) for s in selection)
    conf = "".join(f'include "/etc/research-console/{s}-viewer.conf";\n' for s in selection)
    plan["https.conf"] += conf.encode("ascii")
    plan["restrict.nft"] += (
        f"add rule inet research_console inbound ip daddr {listen} tcp dport {{ {ports} }} "
        f"ip saddr != {{ {', '.join(clients)} }} drop\n").encode("ascii")
    plan["network.txt"] += (
        f"Fresh document installation. Apply the same client limits on TCP {ports}.\n"
        "Keep raw web, transport and index ports inside their private namespaces.\n"
        "Follow docs/Managed-documents.md before starting the site.\n").encode("ascii")
    for filename in ("document_engine.py", "document_backend.py"):
        runtime[filename] = op.read(Path(home) / "deploy/console_install" / filename, 131072)


def manifest(files, sources):
    selected = set(names(sources)) | {"rc-doc-web.service", "rc-doc-web.socket",
                                      "documents.conf", "document-runtime.sha256",
                                      *(s + "-download.conf" for s in sources)}
    return "".join(f"{sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(selected)).encode("ascii")
