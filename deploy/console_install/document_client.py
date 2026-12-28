"""Run the optional Linux document client with an inherited Unix socket only."""
import logging
import os
from pathlib import Path
import stat
import sys


HOME = Path("/opt/research-console-documents/client")


def require(ok):
    if not ok:
        raise ValueError("Document client unavailable")


def client(origin, sources, credential):
    from deploy.document_readers import gateway

    selected = gateway._sources(sources)
    require(tuple(sources) == selected)
    channels = {name: gateway.Channel(credential(name + "-rpc"), credential(name + "-issuer"))
                for name in selected}
    # Only the existing, separately protected original-file workers may issue
    # a download. The clean-install profile has no production case RPC peer.
    return gateway.application(origin, credential("proxy"), channels)


def main():
    import pwd

    require(__debug__ and sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site
            and sys.dont_write_bytecode and sys.version_info[:2] == (3, 14)
            and os.geteuid() != 0 and os.geteuid() == pwd.getpwnam("rc-doc-web").pw_uid
            and Path(__file__) == HOME / "document_client.py" and Path.cwd() == HOME)
    for path in (HOME, *HOME.parents, HOME / "packages"):
        info = path.lstat()
        require(info.st_uid == 0 and stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022)
    os.umask(0o077)
    logging.disable(logging.CRITICAL)
    sys.path[:0] = [str(HOME), str(HOME / "packages")]
    from deploy.document_readers.site_web import _listener
    from research_console.finance_wire import credential
    from waitress import serve

    with _listener() as sock:
        app = client(sys.argv[1], tuple(sys.argv[2:]), credential)
        serve(app, sockets=[sock], threads=4, connection_limit=24, channel_timeout=45,
              max_request_body_size=4097, max_request_header_size=16384,
              expose_tracebacks=False, clear_untrusted_proxy_headers=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Document client unavailable. Check the protected client deployment.") from None
