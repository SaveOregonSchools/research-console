"""Socket-activated Linux entry points. No automatic binding, admin commands or native viewer startup."""
from contextlib import ExitStack
from hashlib import sha256
import logging
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import sys
from threading import Thread


SOURCES = ("filestore", "legiview-search")
SOCKETS = {"reader": ("read",), "delivery": ("issue", "download")}
BASE = Path("/opt/research-console-documents")
DEPENDENCIES = Path("/usr/local/lib/usermgr-search")
PINS = {
    "delivery.py": "6158a71573cc3e559fa9098087f7c3c11ad90e627cd96ed52566e6393e3426aa",
    "search_gate.py": "8093778da9d7c0aba09a86ac25b078fc2bb33a6f4859eaae1a6acaa2769236e9",
    "usermgr_client.py": "2ae7acfe72b203ab7554ff0f9e06b8d39067a86500030bd4cd43ab73e043a21a",
}


def require(test):
    if not test:
        raise ValueError("Review the document worker configuration")


def socket_path(source, name):
    require(source in SOURCES and name in ("read", "issue", "download"))
    return f"/run/rc-doc-{source}-{name}.sock"


def listeners(stack, source, role):
    names = SOCKETS[role]
    require(os.environ.get("LISTEN_PID") == str(os.getpid())
            and os.environ.get("LISTEN_FDS") == str(len(names)))
    labels = os.environ.get("LISTEN_FDNAMES", "").split(":")
    require(sorted(labels) == sorted(names))
    sockets = {}
    for fd, name in enumerate(labels, 3):
        sock = stack.enter_context(socket.socket(fileno=fd))
        sock.set_inheritable(False)
        require(sock.family == socket.AF_UNIX and sock.type == socket.SOCK_STREAM
                and sock.getsockname() == socket_path(source, name)
                and sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1)
        info = Path(sock.getsockname()).lstat()
        require(stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o660)
        sockets[name] = sock
    return sockets


def _pinned_helpers(root):
    # Use exactly these three existing reviewed modules. No directory of
    # native user data, viewer settings or code from the other service role.
    require(root.resolve(strict=True) == root and not root.stat().st_mode & 0o022)
    for name, pin in PINS.items():
        path = root / name
        st = path.lstat()
        require(stat.S_ISREG(st.st_mode) and not st.st_mode & 0o022 and st.st_size <= 65536
                and sha256(path.read_bytes()).hexdigest() == pin)
    sys.path.insert(0, str(root))


def _requests(listener, serve):
    # The kernel backlog is bounded. Each peer gets one deadline-limited
    # exchange, with no protocol state or unbounded queue in the worker.
    while True:
        sock, _ = listener.accept()
        with sock:
            serve(sock)


def _delivery(source, origin, keys, sockets, rate):
    from waitress import serve
    from deploy.document_readers.runtime import download_app, issuer_handler
    from research_console.document_handoff import Tickets
    from research_console.document_worker import RemoteIndex

    spool = Path(f"/run/rc-doc-{source}-tickets")
    require(os.environ.get("RUNTIME_DIRECTORY") == str(spool))
    # Rotate on every start. Systemd clears the private runtime directory on
    # stop. Even a crash and immediate restart cannot revive an old ticket.
    tickets = Tickets(source, spool, secrets.token_bytes(32))
    reader = RemoteIndex(source, socket_path(source, "read"), keys["rpc"])
    app = download_app(source, origin, reader, keys["proxy"], tickets, bytes_per_second=rate)
    issuer = issuer_handler(tickets, keys["issuer"])

    def dispatch():
        try:
            _requests(sockets["issue"], issuer)
        except Exception:
            # A half-healthy service could accept ticket redemptions but
            # never issue new ones. Ask its own supervisor to restart it.
            os._exit(1)

    Thread(target=dispatch, daemon=True).start()
    serve(app, sockets=[sockets["download"]], threads=2, connection_limit=12, channel_timeout=45,
          max_request_body_size=1024, max_request_header_size=16384, expose_tracebacks=False,
          outbuf_overflow=17 * 1024**2, outbuf_high_watermark=65536, clear_untrusted_proxy_headers=True)


def run(source, role):
    from deploy.document_readers.runtime import reader_handler
    from research_console.finance_edge import _manager_host
    from research_console.finance_wire import credential

    require(source in SOURCES and role in SOCKETS)
    origin = os.environ["RC_DOCUMENT_ORIGIN"]
    _manager_host(origin)
    require(os.environ.get("RC_DOCUMENT_SOURCE") == source)
    names = ("rpc", "recheck") if role == "reader" else ("rpc", "issuer", "proxy")
    keys = {name: credential(name) for name in names}
    require(len(set(keys.values())) == len(names))
    with ExitStack() as stack:
        sockets = listeners(stack, source, role)
        if role == "reader":
            _pinned_helpers(DEPENDENCIES)
            handle = reader_handler(source, origin, keys["recheck"], keys["rpc"])
            _requests(sockets["read"], handle)
        else:
            value = os.environ.get("RC_DOCUMENT_BYTES_PER_SECOND", "0")
            require(re.fullmatch("0|[1-9][0-9]{0,18}", value))
            _delivery(source, origin, keys, sockets, int(value))


def main():
    require(sys.platform == "linux" and os.geteuid() != 0 and sys.version_info[:2] == (3, 14)
            and __debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
    require(len(sys.argv) == 3)
    source, role = sys.argv[1:]
    require(source in SOURCES and role in SOCKETS)
    release = Path(__file__).resolve(strict=True).parents[2]
    require(release.parent == BASE / source / "releases" and re.fullmatch("[0-9a-f]{64}", release.name)
            and Path(__file__) == release / "deploy/document_readers/service.py")
    os.umask(0o077)
    # Runtime wheels have their own installer pins. Keep them off the global interpreter.
    sys.path[:0] = [str(release), str(BASE / "packages")]
    logging.disable(logging.CRITICAL)
    run(source, role)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Document worker unavailable. Check the staged service and credentials.") from None
