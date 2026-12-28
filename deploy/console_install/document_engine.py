"""A single private, version-locked SIST2 publication. No network fetch or exposed TCP listener."""
from contextlib import closing, ExitStack
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import selectors
import signal
import socket
from socketserver import BaseRequestHandler
import stat
import subprocess
import sys
import time


SOURCES = {"filestore": ("rc-library", "Document library"),
           "legiview-search": ("rc-legislature", "Legislative documents")}
BASE = Path("/opt/research-console-documents/tools")
INPUT = Path("/documents")
ES = "elasticsearch-8.19.17"


def require(value):
    if not value:
        raise ValueError("Unavailable document generation")


def inventory(root, *, owner=0):
    """Refuse writable, linked or cross-volume inputs. Keep only a private metadata fingerprint."""
    device = root.lstat().st_dev
    stack, count, digest = [root], 0, sha256()
    while stack:
        folder = stack.pop()
        info = folder.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == owner and info.st_dev == device
                and not info.st_mode & 0o027)
        for path in sorted(folder.iterdir()):
            entry = path.lstat()
            require(entry.st_uid == owner and entry.st_dev == device and not entry.st_mode & 0o027)
            if stat.S_ISDIR(entry.st_mode):
                stack.append(path)
                continue
            require(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1)
            digest.update(os.fsencode(str(path.relative_to(root))) + b"\0")
            digest.update(f"{entry.st_ino}/{entry.st_size}/{entry.st_mtime_ns}/{entry.st_ctime_ns}\n".encode())
            count += 1
    require(count > 0)
    return count, digest.hexdigest()


def call(port, method, path, payload=None):
    body = None if payload is None else json.dumps(payload).encode("ascii")
    with closing(HTTPConnection("127.0.0.1", port, timeout=6)) as conn:
        conn.request(method, path, body, {"Content-Type": "application/json", "Connection": "close"})
        with closing(conn.getresponse()) as result:
            data = result.read(65537)
            require(result.status == 200 and len(data) <= 65536)
            return json.loads(data)


def process(stack, args, port, path):
    p = subprocess.Popen(args, stdin=subprocess.DEVNULL)

    def stop():
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)

    stack.callback(stop)
    end = time.monotonic() + 140
    while time.monotonic() < end:
        require(p.poll() is None)
        try:
            return p, call(port, "GET", path)
        except (ValueError, TimeoutError, ConnectionError):
            time.sleep(.5)
    raise TimeoutError()


def inspect_index(index, expected, sid):
    indices = call(9200, "GET", "/_cat/indices?format=json&h=index&expand_wildcards=all")
    require([item["index"] for item in indices if not item["index"].startswith(".")] == [index])
    settings = call(9200, "GET", "/" + index + "/_settings")
    require(settings[index]["settings"]["index"]["blocks"]["write"] == "true")
    for query in ({"match_all": {}}, {"term": {"index": str(sid)}}):
        response = call(9200, "POST", "/" + index + "/_count", {"query": query})
        shards = response["_shards"]
        require(response["count"] == expected and shards["failed"] == 0
                and shards["successful"] == shards["total"] > 0)


def start(stack, source, root, tools, work, *, owner=0):
    """Reopen only a matching immutable snapshot. An interrupted first scan stays closed."""
    index, label = SOURCES[source]
    binary = tools / "sist2"
    require(socket.if_nameindex() == [(1, "lo")] and os.geteuid() != 0
            and subprocess.check_output([binary, "--version"], timeout=10).strip() == b"4.2.3")
    count, signature = inventory(root, owner=owner)
    record, scan = work / "publication.json", work / "scan.sist2"
    initial = not record.exists()
    if initial:
        require(not any(work.iterdir()))
        (work / "state").mkdir(mode=0o700)
    else:
        saved = json.loads(record.read_bytes())
        require(saved["source"] == source and saved["inventory"] == signature and saved["count"] == count)
    options = ["node.name=" + index, "cluster.name=" + index, "discovery.type=single-node",
               "network.host=127.0.0.1", "http.port=9200", "transport.port=9300",
               "xpack.security.enabled=false", "xpack.security.autoconfiguration.enabled=false",
               "xpack.ml.enabled=false", "xpack.watcher.enabled=false", "ingest.geoip.downloader.enabled=false",
               "path.data=" + str(work / "state"), "path.logs=" + str(work / "logs"), "node.processors=2"]
    es, version = process(stack, [tools / ES / "bin/elasticsearch", *("-E" + s for s in options)], 9200, "/")
    require(version["version"]["number"] == "8.19.17")
    args = ["--es-url=http://127.0.0.1:9200", "--es-index=" + index]
    if initial:
        subprocess.run([binary, "scan", "--name=" + label, "--content-size=1024",
                        "--output=" + str(scan), str(root)], check=True)
        subprocess.run([binary, "index", *args, str(scan)], check=True)
        call(9200, "POST", "/" + index + "/_refresh")
        call(9200, "PUT", "/" + index + "/_settings", {"index": {"blocks.write": True}})
    else:
        require(call(9200, "GET", "/_cluster/health/" + index + "?wait_for_status=yellow&timeout=5s")[
            "timed_out"] is False)
    web, info = process(stack, [binary, "web", *args, "--bind=127.0.0.1:4091", str(scan)], 4091, "/i")
    item, = info["indices"]
    sid = item["id"]
    require(info["version"] == "4.2.3" and info["esVersion"] == "8.19.17"
            and info["searchBackend"] == "elasticsearch" and info["esIndex"] == index
            and item["name"] == label and item["root"] == str(root) + "/"
            and type(sid) is int and 0 <= sid < 2**32)
    inspect_index(index, count, sid)
    require(inventory(root, owner=owner) == (count, signature))
    if initial:
        with record.open("x", encoding="ascii") as stream:
            saved = dict(inventory=signature, source=source, sid=sid, count=count,
                         generation="auto-" + secrets.token_hex(16))
            json.dump(saved, stream)
            stream.flush()
            os.fsync(stream.fileno())
    require(saved["sid"] == sid)
    stamp = dict(app=source, count=count, sid=sid, generation=saved["generation"],
                 epoch=secrets.token_hex(16), boot=secrets.token_hex(16))
    return es, web, stamp


class Forward(BaseRequestHandler):
    """Only the corresponding reader can reach this private socket."""
    def handle(self):
        self.request.settimeout(10)
        if self.request.recv(1, socket.MSG_PEEK) == b"!":
            self.request.recv(1)
            self.request.sendall(self.server.stamp)
            return
        with socket.create_connection(("127.0.0.1", 4091), timeout=10) as web:
            with selectors.DefaultSelector() as watch:
                watch.register(self.request, selectors.EVENT_READ, web)
                watch.register(web, selectors.EVENT_READ, self.request)
                while events := watch.select(timeout=15):
                    for event, _ in events:
                        data = event.fileobj.recv(65536)
                        if not data:
                            return
                        event.data.sendall(data)


def run(source):
    import pwd
    from socketserver import ThreadingUnixStreamServer
    user = "rc-doc-" + source + "-engine"
    # Refuse an unsupported hostname namespace before creating any index state.
    require(socket.gethostname() == "localhost")
    require(sys.platform == "linux" and os.geteuid() == pwd.getpwnam(user).pw_uid != 0 and source in SOURCES
            and os.environ.get("LISTEN_PID") == str(os.getpid()) and os.environ.get("LISTEN_FDS") == "1"
            and os.environ.get("LISTEN_FDNAMES") == "engine" and os.statvfs(INPUT).f_flag & os.ST_RDONLY)
    os.umask(0o077)
    work = Path("/var/lib") / user
    config = work / "config"
    if not config.exists():
        import shutil
        shutil.copytree(BASE / ES / "config", config)
        config.chmod(0o700)
        for path in config.rglob("*"):
            path.chmod(0o700 if path.is_dir() else 0o600)
    state = work / "index"
    state.mkdir(mode=0o700, exist_ok=True)
    os.environ["ES_PATH_CONF"] = str(config)
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket(fileno=3))
        require(listener.family == socket.AF_UNIX and listener.getsockname() == "/run/" + user + ".sock"
                and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
        es, web, stamp = start(stack, source, INPUT, BASE, state)
        server = stack.enter_context(ThreadingUnixStreamServer(listener.getsockname(), Forward, bind_and_activate=False))
        server.socket.close()
        server.socket = listener
        server.stamp = json.dumps(stamp).encode("ascii")
        server.timeout = 2
        while es.poll() is None and web.poll() is None:
            server.handle_request()
        raise RuntimeError("Process unavailable")


if __name__ == "__main__":
    try:
        if not (__debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
            raise RuntimeError()
        signal.signal(signal.SIGTERM, lambda *args: sys.exit(0))
        run(*sys.argv[1:])
    except Exception:
        raise SystemExit("Check the isolated index, input inventory and reviewed engine versions.") from None
