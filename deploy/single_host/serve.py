"""One private, authenticated listener for a fresh expanded Console release.

Start in an isolated service interpreter with -IB. No ambient RC variables,
service fallbacks, production case imports or plugin discovery.
"""
from importlib import metadata, util
import logging
import os
from pathlib import Path
import re
import socket
import sys


def _operator():
    # Isolated mode deliberately excludes the checkout from sys.path.
    path = Path(__file__).resolve(strict=True).with_name("profile.py")
    spec = util.spec_from_file_location("_rc_single_profile", path)
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


profile = _operator()


def accepts(env, origin, routes):
    method = env.get("REQUEST_METHOD")
    path = env.get("PATH_INFO")
    if (env.get("REMOTE_ADDR") != "127.0.0.1" or env.get("HTTP_HOST") != origin.removeprefix("https://")
            or env.get("REQUEST_URI") != path or env.get("SCRIPT_NAME") or env.get("QUERY_STRING")
            or path not in routes or any(k.startswith("HTTP_") and k not in (
                "HTTP_HOST", "HTTP_COOKIE", "HTTP_CONNECTION", "HTTP_ORIGIN", "HTTP_X_RC_PROXY") for k in env)):
        return False
    length = env.get("CONTENT_LENGTH")
    if method == "POST":
        return bool(routes[path] and env.get("HTTP_ORIGIN") == origin
                    and env.get("CONTENT_TYPE") == "application/x-www-form-urlencoded"
                    and type(length) is str and re.fullmatch("[1-9][0-9]{0,3}", length) and int(length) <= 8192)
    return (method in ("GET", "HEAD") and not env.get("CONTENT_TYPE") and length in ("", None, "0")
            and env.get("HTTP_ORIGIN") in (None, origin))


def guard(app, origin, routes):
    # Raw URI and method checks are repeated at this boundary. The wrapped
    # module_server alone authenticates cookies, proxies, grants and workspaces.
    def serve(env, respond):
        if not accepts(env, origin, routes):
            respond("403 Forbidden", [("Content-Length", "0"), ("Cache-Control", "private, no-store"),
                                      ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")])
            return [b""]
        return app(env, respond)
    return serve


def application(config):
    """Only call in a fresh isolated interpreter. Never serve the checkout."""
    profile.require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode
                    and not any(k.split(".", 1)[0] == "research_console" for k in sys.modules)
                    and not any(k.upper().startswith("RC_") for k in os.environ), "ambient Console")
    values = profile.environment(config)
    routes = profile.routes(config)
    runtime = Path(config["release"]) / "runtime"
    sys.path.insert(0, str(runtime))
    os.environ.update(values)

    from research_console import module_server
    profile.require(Path(module_server.__file__).resolve(strict=True) ==
                    runtime / "research_console/module_server.py", "unexpected module")
    return guard(module_server.application(), config["origin"], routes)


def listener(app, port):
    # One process with threads preserves the in-memory, one-use form store.
    # Bind before Waitress starts its thread pool. Never silently pick a port.
    profile.require(type(port) is int and 1024 <= port <= 65535 and port not in profile.RESERVED,
                    "listener port")
    dist = metadata.distribution("waitress")
    profile.require(dist.version == "3.0.2", "unexpected WSGI service version")
    import waitress
    profile.require(Path(waitress.__file__).resolve(strict=True) ==
                    Path(dist.locate_file("waitress/__init__.py")).resolve(strict=True), "WSGI origin")
    stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if os.name == "nt":
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        stream.bind(("127.0.0.1", port))
        stream.listen(32)
        return waitress.create_server(
            app, sockets=[stream], threads=6, connection_limit=48, backlog=32,
            channel_request_lookahead=0, channel_timeout=45, cleanup_interval=5,
            max_request_header_size=16384, max_request_body_size=8193,
            # No trusted_proxy. Keep unexpected client forwarding headers
            # visible to guard(), which rejects them before authentication.
            clear_untrusted_proxy_headers=False, log_untrusted_proxy_headers=False,
            log_socket_errors=False, expose_tracebacks=False, ident="",
        )
    except BaseException:
        stream.close()
        raise


def main():
    profile.require(len(sys.argv) == 2 and sys.flags.isolated and sys.dont_write_bytecode
                    and __debug__ and (os.name != "posix" or os.geteuid() != 0), "host service context")
    os.umask(0o077)
    file = Path(sys.argv[1])
    config = profile.load(file)
    # Do not expose private paths, cookie values or query text through
    # framework diagnostics. A supervisor can observe the exit state.
    logging.disable(logging.CRITICAL)
    app = application(config)
    server = listener(app, config["port"])
    print("Research Console listening on private IPv4 loopback", flush=True)
    try:
        server.run()
    finally:
        server.close()
        server.task_dispatcher.shutdown()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Research Console startup refused. Check the offline host profile and service environment.") from None
