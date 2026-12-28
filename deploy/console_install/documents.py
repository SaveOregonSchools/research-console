"""Optional Console client for independently supervised document backends.

The account registry and service preparation use these functions only for a
new installation. Importing this module never touches a host or an engine.
"""
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import sys
from zipfile import BadZipFile, ZipFile

from deploy.console_install import prepare as op
from deploy.single_host import profile


NAMES = {"filestore": "Document library", "legiview-search": "Legislative documents"}
PORTS = {"filestore": 8444, "legiview-search": 8445}
MOUNTS = {"filestore": "/sist2-api/", "legiview-search": "/legiview-search/"}
WEB = "/opt/research-console-documents/client"
CREDENTIALS = "/etc/research-console/document-keys"
WEB_USER = "rc-doc-web"


def supported():
    return sys.platform == "linux"


def selection(values):
    op.require(supported(), "The optional document client requires Linux service isolation.")
    op.require(type(values) in (list, tuple) and values
               and all(type(k) is str and k in NAMES for k in values)
               and tuple(values) == tuple(k for k in NAMES if k in values),
               "Select each document connection once in the displayed order.")
    return tuple(values)


def _keys(sources):
    return ["proxy", *(key + "-" + kind for key in sources for kind in ("rpc", "issuer", "proxy", "recheck"))]


def _header(key):
    return b"proxy_set_header X-RC-Proxy " + key + b";\n"


def initialize(keys, sources):
    """Separate directory, publication/RPC and viewer credentials. Never seed a grant."""
    sources = selection(sources)
    root = keys / "documents"
    profile.plain(keys, folder=True, private=True)
    root.mkdir(mode=0o700)
    profile.plain(root, folder=True, private=True)
    pins = {}
    for name in _keys(sources):
        value = secrets.token_urlsafe(32).encode("ascii")
        pin = sha256(value).hexdigest()
        op.require(pin not in pins.values(), "Document keys must be distinct.")
        profile.write_new(root / name, value)
        if name.endswith("proxy"):
            profile.write_new(root / (name + ".conf"), _header(value))
        pins[name] = pin
    op.sync(root)
    return {"sources": list(sources), "pins": pins}


def rechecks(policy):
    data = policy["documents"]
    op.require(type(data) is dict and set(data) == {"sources", "pins"} and policy.get("site_443") is True
               and policy["sample"] is None, "Use the dedicated HTTPS service for document connections.")
    sources = selection(data["sources"])
    pins = data["pins"]
    op.require(type(pins) is dict and set(pins) == set(_keys(sources))
               and all(op.pin(pin) for pin in pins.values())
               and len(set(pins.values())) == len(pins) and policy["directory"] not in pins.values(),
               "Review document credentials.")
    for source, mount in MOUNTS.items():
        expected = PORTS[source] if source in sources else None
        op.require(policy["ports"].get(mount) == expected, "Review document registrations and ports.")
    return {source: pins[source + "-recheck"] for source in sources}


def verify(state, keys):
    """Run as the installer only. The account process needs just the recheck digests."""
    policy = op.parse(profile.read(state / "identity.json", private=True))
    root = keys / "documents"
    if "documents" not in policy:
        op.require(not os.path.lexists(root), "Unexpected document key directory.")
        return ()
    sources = tuple(rechecks(policy))
    profile.plain(root, folder=True, private=True)
    pins = policy["documents"]["pins"]
    names = set(pins) | {k + ".conf" for k in pins if k.endswith("proxy")}
    op.require({p.name for p in root.iterdir()} == names, "Unexpected document key files.")
    for name, expected in pins.items():
        value = profile.read(root / name, 43, private=True)
        op.require(re.fullmatch(rb"[A-Za-z0-9_-]{43}", value) and sha256(value).hexdigest() == expected,
                   "Document credential mismatch.")
        if name.endswith("proxy"):
            op.require(profile.read(root / (name + ".conf"), 128, private=True) == _header(value),
                       "Document proxy header mismatch.")
    return sources


def _edge(text, name):
    # Staging must never copy a live key into a service plan.
    directive = "proxy_set_header X-RC-Proxy " + "x" * 43 + ";"
    op.require(directive in text, "Review document gateway version.")
    return text.replace(directive, f'include "{CREDENTIALS}/{name}.conf";').encode("ascii")


def edge_files(origin, sources):
    from deploy.document_readers import gateway
    sources = selection(sources)
    placeholder = "x" * 43
    files = {"documents.conf": _edge(gateway.console_routes(origin, placeholder, sources), "proxy")}
    for key in sources:
        files[key + "-download.conf"] = _edge(gateway.download_route(origin, key, placeholder), key + "-proxy")
    return files


def identities(sources, owner_uid, proxy_user):
    """Narrow installer support to the same Unix peer contract as the supplied sockets."""
    import grp
    import pwd
    sources = selection(sources)
    op.require(proxy_user == "www-data", "The document web socket requires a dedicated www-data nginx worker.")
    web, proxy = (pwd.getpwnam(name) for name in (WEB_USER, proxy_user))
    users = {WEB_USER: web}
    sockets = set()
    allowed = [web.pw_uid]
    for source in sources:
        for role in ("reader", "delivery"):
            name = f"rc-doc-{source}-{role}"
            user = users[name] = pwd.getpwnam(name)
            if role == "delivery":
                allowed.append(user.pw_uid)
        for name in ("read", "issue"):
            sockets.add(f"rc-doc-{source}-{name}")
    distinct = [owner_uid, proxy.pw_uid, *(u.pw_uid for u in users.values())]
    groups = {name: grp.getgrnam(name) for name in (users.keys() | sockets)}
    owners = {u.pw_gid: name for name, u in users.items()}
    ids = {g.gr_gid for g in groups.values()}
    op.require(all(0 < uid < 65534 for uid in distinct) and len(distinct) == len(set(distinct))
               and len(ids) == len(groups) and all(0 < g.gr_gid < 65534 and not g.gr_mem for g in groups.values())
               and all(u.pw_shell in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false")
                       and u.pw_gid == groups[name].gr_gid
                       and set(os.getgrouplist(name, u.pw_gid)) == {u.pw_gid} for name, u in users.items())
               # /etc/group's member field omits users with a group as their primary GID.
               and all(u.pw_gid not in ids or owners.get(u.pw_gid) == u.pw_name for u in pwd.getpwall()),
               "Use separate service users and private socket groups. Assign supplementary groups only in units.")
    return allowed


def web_unit(origin, sources):
    sources = selection(sources)
    profile.addresses(dict(manager=origin, origin=origin, port=15250))
    groups = [f"rc-doc-{key}-{kind}" for key in sources for kind in ("read", "issue")]
    sockets = " ".join(group + ".socket" for group in groups)
    credentials = ["proxy", *(key + "-" + kind for key in sources for kind in ("rpc", "issuer"))]
    loads = "".join(f"LoadCredential={name}:{CREDENTIALS}/{name}\n" for name in credentials)
    return f"""[Unit]
Description=Research Console document client
Requires=research-console-filter.service rc-doc-web.socket
Wants={sockets}
After=research-console-filter.service rc-doc-web.socket {sockets}
StartLimitIntervalSec=60
StartLimitBurst=4

[Service]
Type=exec
User=rc-doc-web
Group=rc-doc-web
SupplementaryGroups={' '.join(groups)}
Sockets=rc-doc-web.socket
WorkingDirectory={WEB}
{loads}ExecStart=/usr/bin/python3.14 -IBS {WEB}/document_client.py {origin} {' '.join(sources)}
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
RestrictAddressFamilies=AF_INET AF_UNIX
IPAddressDeny=any
IPAddressAllow=127.0.0.1/32
SocketBindDeny=any
CapabilityBoundingSet=
InaccessiblePaths=/etc/research-console -/etc/nginx -/run/docker.sock -/run/containerd
LimitCORE=0
TasksMax=24
MemoryMax=512M
Restart=on-failure
RestartSec=4
StandardOutput=null
StandardError=null
""".encode("ascii")


def runtime(home):
    """Only Console client sources and pinned Linux runtime wheels. Never include accounts."""
    from deploy.document_readers.site_web import payload

    files = payload(home)
    files["document_client.py"] = profile.read(home / "deploy/console_install/document_client.py")
    for line in profile.read(home / "deploy/console_install/wheels.sha256").decode("ascii").splitlines():
        pin, name = line.split("  ")
        op.require(name == Path(name).name and name.endswith(".whl"), "Unexpected runtime dependency.")
        if name.endswith("-win_amd64.whl"):
            continue
        raw = profile.read(home / "wheels" / name, 8 * 1024**2)
        op.require(op.pin(pin) == sha256(raw).hexdigest(), "Recheck the Linux document runtime wheels.")
        try:
            with ZipFile(BytesIO(raw)) as wheel:
                for item in wheel.namelist():
                    if item.endswith("/") or ".dist-info/" in item:
                        continue
                    path = PurePosixPath(item)
                    target = "packages/" + item
                    op.require(not path.is_absolute() and path.as_posix() == item and ".." not in path.parts
                               and re.fullmatch("[A-Za-z0-9_./-]+", item) and target not in files,
                               "Unexpected document runtime member.")
                    files[target] = wheel.read(item)
        except BadZipFile:
            raise op.Refused("Recheck the Linux document runtime wheels.") from None
    return files


def write_runtime(folder, files):
    folder.mkdir(mode=0o700)
    profile.plain(folder, folder=True, private=True)
    for name, data in files.items():
        path = folder / name
        op.require(path.is_relative_to(folder) and ".." not in path.parts, "Invalid client path.")
        for parent in reversed(path.parents):
            if parent.is_relative_to(folder) and parent != folder:
                parent.mkdir(mode=0o700, exist_ok=True)
                profile.plain(parent, folder=True, private=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        profile.plain(path, private=True)
        op.require(path.read_bytes() == data, "Document client changed during preparation.")
    op.sync(folder)
