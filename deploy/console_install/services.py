"""Prepare reviewed HTTPS and optional systemd configuration for a new guided site.

Run as the installation owner with the installed service interpreter and -IB.
This operator never changes a running service, firewall or existing directory.
"""
import argparse
import ipaddress
import os
from pathlib import Path
import re
import ssl
import sys


ROOT = Path(__file__).resolve(strict=True).parents[2]
if __name__ == "__main__":
    if not (__debug__ and sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.no_site):
        raise SystemExit("Run with the installed service interpreter and -IB.")
    sys.path.insert(0, str(ROOT))

from deploy.console_install import documents, prepare as op, workers
from deploy.single_host import profile


def networks(address, allowed):
    """Only explicit loopback, carrier-grade private overlay or LAN ranges."""
    limits = tuple(ipaddress.IPv4Network((n, bits)) for n, bits in (
        (0x7f000000, 8), (0x0a000000, 8), (0xac100000, 12), (0xc0a80000, 16), (0x64400000, 10)))
    try:
        listen = ipaddress.IPv4Address(address)
        ranges = [ipaddress.IPv4Network(n, strict=True) for n in allowed]
    except ValueError:
        raise op.Refused("Use one private IPv4 address and explicit IPv4 client networks.") from None
    op.require(str(listen) == address and any(listen in net for net in limits)
               and 1 <= len(ranges) <= 16 and len(set(ranges)) == len(ranges)
               and all(str(net) == value and any(net.subnet_of(limit) for limit in limits)
                       and net.is_loopback == listen.is_loopback for value, net in zip(allowed, ranges)),
               "Choose explicit private networks. Keep loopback separate.")
    # The report worker needs the site's own HTTPS address for the account directory.
    op.require(any(listen in n for n in ranges), "Include the server address for its own account checks.")
    return str(listen), [str(n) for n in ranges]


def safe(path):
    op.local(path)
    text = path.as_posix()
    op.require(re.fullmatch(r"(?:[A-Za-z]:)?/[A-Za-z0-9 _./#!{}-]+", text),
               "Use simple service paths without shell, variable or configuration characters.")
    return text


def tls(host, cert, key):
    """Test the exact name and key pairing in memory. Public trust is a separate check."""
    for path in (cert, key):
        safe(path)
        profile.plain(path, private=path == key)
    profile.private_acl([key])
    first = tuple(p.stat() for p in (cert, key))
    op.require(all(0 < s.st_size <= 1024**2 for s in first), "Check certificate and key sizes.")
    try:
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert, key, password=lambda: b"")
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.hostname_checks_common_name = False
        client.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        client.load_verify_locations(cafile=str(cert))
        a, b, c, d = (ssl.MemoryBIO() for _ in range(4))
        peers = [(client.wrap_bio(a, b, server_hostname=host), b, c),
                 (server.wrap_bio(c, d, server_side=True), d, a)]
        for _ in range(8):
            done = True
            for peer, output, target in peers:
                try:
                    peer.do_handshake()
                except ssl.SSLWantReadError:
                    done = False
                if output.pending:
                    target.write(output.read())
            if done:
                break
        op.require(done and all(os.path.samestat(s, p.stat()) and s.st_mtime_ns == p.stat().st_mtime_ns
                                for p, s in zip((cert, key), first)), "TLS inputs changed or verification failed.")
    except (OSError, ValueError):
        raise op.Refused("Check the TLS name, validity, certificate chain and matching unencrypted key.") from None


def https(host, listen, clients, cert, key, include):
    # Use a server-level check before even the short redirect locations.
    rules = "\n".join("    " + net + " 1;" for net in clients)
    return f"""# Include once inside http on a dedicated, directly connected nginx instance.
geo $remote_addr $rc_allowed {{
    default 0;
{rules}
}}
server {{
    listen {listen}:443 ssl default_server;
    server_name _;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_reject_handshake on;
    return 403;
}}
server {{
    listen {listen}:443 ssl;
    server_name {host};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate "{safe(cert)}";
    ssl_certificate_key "{safe(key)}";
    if ($ssl_server_name != "{host}") {{ return 403; }}
    if ($rc_allowed = 0) {{ return 403; }}
    include "{safe(include)}";
}}
""".encode("ascii")


def unit(home, keys, uid, report, tls_key, kit_pin, receipt, *, searches=()):
    state = home.parent / "site"
    # Both services run as the same UID. Keep /proc hidden, including other
    # processes' roots, descriptors and environments. Some distributions'
    # env and test binaries need /proc/self/exe even for simple operations.
    interpreter = f"{home}/service/bin/python"
    python = (f"{interpreter} -IBS -c 'import os,sys; "
              'os.execve(sys.argv[1],sys.argv[1:],dict(PATH="/usr/bin:/bin",LANG="C.UTF-8"))'
              f"' {interpreter}")
    target = home / "candidate/profile.json"
    data = state / ("cases" if report else "accounts")
    private = [home.parent / "proxy", Path("/etc/research-console")]
    if report:
        private.extend((keys, state / "accounts"))
        command = f'{python} -IB {home}/deploy/single_host/serve.py {target}'
        if searches:
            command += " --documents " + " ".join(documents.selection(searches))
        before = [f"{interpreter} -IBS -c 'import os,sys; "
                  "sys.exit(os.access(sys.argv[1],os.R_OK) or os.access(sys.argv[2],os.R_OK) "
                  f"or not os.access(sys.argv[3],os.W_OK))' {state}/accounts/users.db {keys}/usermgr.key {data}",
                  f"{python} -IB {home}/deploy/console_install/prepare.py verify --kit {home}/ResearchConsole.pyz "
                  f"--sha256 {op.pin(kit_pin)} --target {home}/candidate --pin {op.pin(receipt)}"]
        port = 15250
    else:
        # The account service checks the case directory itself, without reading its contents.
        if searches:
            private.append(keys / "documents")
        command = f'{python} -IB {home}/identity/setup_console.py serve --state {state} --keys {keys}'
        before = [command.replace("setup_console.py serve", "setup_console.py verify")]
        port = 5190
    name = "reports" if report else "accounts"
    after = "Wants=research-console-accounts.service\nAfter=research-console-accounts.service\n" if report else ""
    checks = "".join("ExecStartPre=" + line + "\n" for line in before)
    hidden = " ".join(str(p) for p in private)
    return f"""[Unit]
Description=Research Console {name}
Requires=research-console-filter.service
After=network.target research-console-filter.service
{after}StartLimitIntervalSec=120
StartLimitBurst=4

[Service]
Type=exec
User={uid}
WorkingDirectory={home}
UMask=0077
{checks}ExecStart={command}
Restart=on-failure
RestartSec=4s
TimeoutStopSec=30s
KillMode=control-group
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SocketBindDeny=any
SocketBindAllow=ipv4:tcp:{port}
InaccessiblePaths={hidden} /proc -{tls_key}
ReadWritePaths={data}
LimitCORE=0
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
""".encode("ascii")


def firewall(listen, clients, uid, proxy_uid, *, document_uids=()):
    """Additive restrictions for a dedicated listener. No global flush or allow rule."""
    networks = ", ".join(clients)
    op.require(all(type(u) is int and 0 < u < 65534 for u in document_uids)
               and len({uid, proxy_uid, *document_uids}) == 2 + len(document_uids),
               "Use distinct service identities.")
    callers = ", ".join(str(u) for u in (uid, proxy_uid, *document_uids))
    if document_uids:
        restricted = ", ".join(str(u) for u in document_uids)
        block = (f"add rule inet research_console local meta skuid {{ {restricted} }} ip daddr 127.0.0.1 "
                 f"tcp dport 5190 accept\nadd rule inet research_console local meta skuid {{ {restricted} }} drop\n")
    else:
        block = ""
    return f"""# Review with the current ruleset. Apply as a single nft batch only on a fresh site.
create table inet research_console
add chain inet research_console inbound {{ type filter hook input priority -5; policy accept; }}
add rule inet research_console inbound iifname != "lo" tcp dport {{ 5190, 15250 }} drop
add rule inet research_console inbound ip daddr {listen} tcp dport 443 ip saddr != {{ {networks} }} drop
add chain inet research_console local {{ type filter hook output priority -5; policy accept; }}
{block}add rule inet research_console local ip daddr 127.0.0.1 tcp dport 5190 meta skuid != {{ {callers} }} drop
add rule inet research_console local ip daddr 127.0.0.1 tcp dport 15250 meta skuid != {proxy_uid} drop
""".encode("ascii")


def filter_unit():
    """Never open workers on a fresh boot without the reviewed private-port restrictions."""
    return b"""[Unit]
Description=Research Console private listener restrictions
After=nftables.service
Before=research-console-accounts.service research-console-reports.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/usr/sbin/nft --check --file /etc/research-console/restrict.nft
ExecStart=/usr/sbin/nft --file /etc/research-console/restrict.nft
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
UMask=0077

[Install]
WantedBy=multi-user.target
"""


def linux_files(cfg, home, keys, listen, clients, proxy_user, tls_key, kit_pin, receipt, *, searches=(), managed=False):
    op.require(sys.platform == "linux", "Generate systemd configuration on its Linux host.")
    import pwd
    uid = os.geteuid()
    try:
        proxy_uid = pwd.getpwnam(proxy_user).pw_uid
    except KeyError:
        raise op.Refused("Supply the existing nginx worker account.") from None
    op.require(uid > 0 and proxy_uid not in (0, uid), "Use separate unprivileged site and nginx accounts.")
    op.require(re.fullmatch(r"/[A-Za-z0-9_./-]+", safe(tls_key)), "Use a simple TLS key path for systemd.")
    for path in (home, keys, *profile.paths(cfg)):
        op.require(re.fullmatch(r"/[A-Za-z0-9_./-]+", safe(path))
                   and path.parts[1] not in ("home", "root", "run", "tmp", "dev", "proc", "sys")
                   and not path.is_relative_to(Path("/var/tmp")),
                   "Use persistent service paths outside temporary and home folders, without spaces.")
    extras, allowed = {}, ()
    if searches:
        from deploy.document_readers import site_web
        allowed = documents.identities(searches, uid, proxy_user)
        if managed:
            from deploy.console_install import document_plan
            allowed.extend(document_plan.identities(searches))
        extras = {**documents.edge_files(cfg["origin"], searches),
                  "rc-doc-web.service": documents.web_unit(cfg["origin"], searches),
                  "rc-doc-web.socket": site_web.socket_unit()}
    return {
        **extras,
        "research-console-filter.service": filter_unit(),
        "research-console-accounts.service": unit(home, keys, uid, False, tls_key, kit_pin, receipt,
                                                  searches=searches),
        "research-console-reports.service": unit(home, keys, uid, True, tls_key, kit_pin, receipt,
                                                 searches=searches),
        "restrict.nft": firewall(listen, clients, uid, proxy_uid, document_uids=allowed),
    }


def configure(args):
    listen, clients = networks(args.listen, args.allow)
    cfg = workers.preflight(args.sha256, args.pin, args.keys)
    parent = ROOT.parent
    state, proxy = parent / "site", parent / "proxy"
    keys = args.keys or parent / "keys"
    searches = documents.verify(state, keys)
    managed = getattr(args, "managed_documents", False)
    op.require(not managed or searches, "Choose document collections in guided installation first.")
    op.require(not searches or args.proxy_user is not None, "Document connections require Linux system services.")
    cert, key, output = args.certificate, args.private_key, args.output
    host = cfg["manager"].removeprefix("https://")
    op.require(not re.fullmatch(r"[0-9.]+", host), "Use a DNS hostname with a matching TLS certificate.")
    op.require(cfg["manager"] == cfg["origin"], "Use a new shared HTTPS site.")
    external = [Path(src["path"]) for src in cfg["sources"].values()
                if not Path(src["path"]).is_relative_to(state)]
    separate = [output, cert, key, ROOT, keys, proxy, state, *external]
    profile.separate(separate)
    profile.plain(output.parent, folder=True, private=True)
    profile.private_acl([output.parent])
    op.destination(output)
    tls(host, cert, key)
    files = {}
    if args.proxy_user is not None:
        op.require(args.edge_root is None, "Linux system services use a fixed protected nginx directory.")
        files.update(linux_files(cfg, ROOT, keys, listen, clients, args.proxy_user, key, args.sha256, args.pin,
                                 searches=searches, managed=managed))
        edge = Path("/etc/research-console")
    else:
        edge = args.edge_root
    if edge is None:
        op.require(ipaddress.ip_address(listen).is_loopback,
                   "For a network site, choose protected edge storage or Linux services.")
        include = proxy / "nginx.conf"
    else:
        safe(edge)
        profile.separate([edge, *separate])
        include = edge / "nginx.conf"
        files["nginx.conf"] = profile.nginx(cfg, edge / "nginx-key.conf")
        cert, key = edge / "fullchain.pem", edge / "tls.key"
    files["https.conf"] = https(host, listen, clients, cert, key, include)
    files["network.txt"] = (
        f"Dedicated HTTPS site {host}\nBind {listen} TCP 443\nClients {', '.join(clients)}\n"
        "Private IPv4 loopback only, accounts 5190 and reports 15250. Do not open 8453.\n"
        "Keep other services and both document searches on their separately protected origins.\n"
        "No network rules have been installed. Check existing restrictions and local callers.\n"
    ).encode("ascii")
    if searches:
        runtime = documents.runtime(ROOT)
        files["nginx.conf"] += b'include "/etc/research-console/documents.conf";\n'
        files["network.txt"] += (
            "Protected document client on 443. Each viewer retains its own TLS server.\n"
            + "".join(f"{key} on TCP {documents.PORTS[key]} includes {key}-download.conf only.\n"
                      for key in searches)
            + "Review docs/Document-install.md. Never forward credentials between viewers.\n"
        ).encode("ascii")
        if managed:
            from deploy.console_install import document_plan
            document_plan.augment(files, searches, cfg["origin"], listen, clients, runtime, ROOT)
        files["document-runtime.sha256"] = "".join(
            f"{op.digest(data)}  {name}\n" for name, data in sorted(runtime.items())).encode("ascii")
        if managed:
            files["managed.sha256"] = document_plan.manifest(files, searches)
    output.mkdir(mode=0o700)
    profile.plain(output, folder=True, private=True)
    profile.private_acl([output])
    for name, body in files.items():
        profile.write_new(output / name, body)
    if searches:
        documents.write_runtime(output / "document-runtime", runtime)
    op.sync(output)
    op.sync(output.parent)
    return sorted([*files, *(("document-runtime",) if searches else ())])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("sha256", "pin", "listen"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--allow", action="append", required=True, help="authorized IPv4 CIDR, repeat as needed")
    for key in ("certificate", "private-key", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--keys", type=Path)
    parser.add_argument("--managed-documents", action="store_true",
                        help="prepare isolated engines, readers and viewers for a fresh Linux service installation")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--edge-root", type=Path, help="final, separate protected directory for a managed proxy")
    mode.add_argument("--proxy-user", help="Linux systemd and nftables plan for the dedicated nginx worker user")
    args = parser.parse_args(argv)
    try:
        files = configure(args)
        print("Prepared for review:", ", ".join(files))
        if args.managed_documents:
            print("Managed document plan SHA-256", op.digest(op.read(args.output / "managed.sha256", 65536)))
        print("No credentials copied or system settings changed. Follow docs/Service-setup.md.")
        return 0
    except op.Refused as exc:
        print("HOLD", exc, file=sys.stderr)
    except (ValueError, OSError, KeyError, RuntimeError):
        print("HOLD Check private paths, account permissions and the guided installation.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
