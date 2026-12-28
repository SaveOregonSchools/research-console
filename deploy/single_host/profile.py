"""Validate one new-install Console host without importing application code.

Run this trusted operator from outside the staged release. The profile and
manifest pin are supplied by the installer, never discovered from a client.
"""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
from textwrap import indent
from urllib.parse import urlsplit
from uuid import UUID
from zipfile import BadZipFile, ZipFile


KEYS = {"release", "manifest", "origin", "manager", "installation", "cases",
        "proxy_file", "directory_file", "sources", "port"}
SOURCES = {"irs": "irs990", "union": "irs990", "cfor": "cfor",
           "legiview": "legiview", "edscanner": "edscanner", "osint": "osint"}
# Exact deployed EXPANDED module descriptors, normalized solely for the two
# per-installation fields. See the release-parity test before adding a tool.
DESCRIPTORS = {
    "irs990": "aa613d0ff6fdab23fdc5bd534e36a4647fe3519e44cf1d95b03e788262c5a50f",
    "cfor": "4a02688e035d4658fd0d654e5a83d3e5a4efdf3d58e0437cb8766ce73aebc886",
    "legiview": "24f990421e5879f064944494119dd675a367b83cd650083abed2afaf12ce59f8",
    "edscanner": "7ec0072fbbc483f7000c49c5ea6d7e940dfd7204fc7c8d2915792e659b2b6f3e",
    "osint": "48215ed3020957308b7b281a448ef2e4839cbeb80c137dd5e5d2b383e68cfa80",
}
MOUNT = "/research-console"
RESERVED = {443, 5190, 8444, 8445, 8446, 8447, 8450, 8451, 8452}


def require(value, reason="invalid host profile"):
    if not value:
        raise ValueError(reason)


def unique(items):
    values = dict(items)
    require(len(values) == len(items), "duplicate key")
    return values


def local(path):
    require(isinstance(path, Path) and path.is_absolute() and path.name and ".." not in path.parts
            and not path.anchor.startswith(("//", "\\\\")) and all(":" not in part and part.isprintable()
                                                                  for part in path.parts[1:]),
            "absolute local path required")


def plain(path, *, folder=False, private=False):
    local(path)
    for p in (*reversed(path.parents), path):
        s = p.lstat()
        require(not getattr(s, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
                "reparse point")
        if folder or p != path:
            require(stat.S_ISDIR(s.st_mode), "unsafe directory")
        else:
            require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1, "unsafe file")
        if os.name == "posix":
            require(s.st_uid in (0, os.geteuid()) and
                    (not s.st_mode & 0o022 or p != path and s.st_uid == 0 and s.st_mode & stat.S_ISVTX),
                    "unsafe owner or write access")
    require(path.resolve(strict=True) == path, "noncanonical path")
    if private and os.name == "posix":
        if folder:
            require(s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o700, "private directory")
        else:
            require(stat.S_IMODE(s.st_mode) in (0o400, 0o600), "private file")
    return s


def read(path, limit=65536, *, private=False):
    s = plain(path, private=private)
    require(0 < s.st_size <= limit, "file size")
    with path.open("rb") as f:
        require(os.path.samestat(s, os.fstat(f.fileno())), "file identity")
        raw = f.read(limit + 1)
    other = plain(path, private=private)
    require(os.path.samestat(s, other) and s.st_size == len(raw) == other.st_size
            and s.st_mtime_ns == other.st_mtime_ns and s.st_ctime_ns == other.st_ctime_ns, "changed file")
    return raw


def encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def source_offer(home, *, manifest=None):
    """Optional release-local link, never a client header, download handler or network request."""
    path = home / "source-offer.json"
    try:
        path.lstat()
    except FileNotFoundError:
        return None
    data = json.loads(read(path, 2048).decode("ascii"), object_pairs_hook=unique)
    require(type(data) is dict and data.keys() == {"url", "sha256", "kit_sha256"}
            and all(type(v) is str for v in data.values()), "source offer")
    kit = read(home / "ResearchConsole.pyz", 8 * 1024**2)
    require(re.fullmatch("[0-9a-f]{64}", data["sha256"])
            and data["kit_sha256"] == sha256(kit).hexdigest(),
            "source offer release mismatch")
    if manifest is not None:
        # A manually selected candidate can live outside the launcher home.
        # Use its validated runtime identity, independent of directory layout.
        try:
            with ZipFile(BytesIO(kit)) as z:
                name = "runtime/SHA256SUMS"
                require(z.namelist().count(name) == 1 and 0 < z.getinfo(name).file_size <= 65536
                        and sha256(z.read(name)).hexdigest() == manifest, "source offer runtime mismatch")
        except BadZipFile as error:
            raise ValueError("invalid source offer kit") from error
    # Static versioned archive. No userinfo, local paths, query tokens, URL
    # escapes, redirects handled by this server, or client-controlled labels.
    url = data["url"]
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    require(re.fullmatch(rf"https://(?:{label}\.)+[a-z]{{2,63}}(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)+[.]zip", url)
            and len(urlsplit(url).hostname) <= 253, "source offer URL")
    return data


def release(root, pin):
    plain(root, folder=True)
    require({p.name for p in root.iterdir()} == {"runtime", "registry", "READY"}, "kit root")
    runtime = root / "runtime"
    manifest = read(runtime / "SHA256SUMS")
    require(sha256(manifest).hexdigest() == pin
            and read(root / "READY") == ("research-console/1 " + pin + "\n").encode("ascii"), "kit pin")
    expected = {}
    for line in manifest.decode("ascii").splitlines():
        digest, sep, name = line.partition("  ")
        require(sep and re.fullmatch(r"[0-9a-f]{64}", digest)
                and re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", name)
                and all(k not in (".", "..") for k in name.split("/"))
                and name not in expected and name != "SHA256SUMS", "manifest entry")
        expected[name] = digest
    require(list(expected) == sorted(expected) and {"research_console/module_server.py",
            "research_console/module_bundles.py", "research_console/__init__.py"} <= expected.keys(),
            "runtime completeness")
    names = {runtime / name for name in expected}
    require(len(names) == len(expected), "manifest collision")
    folders = {p for name in expected for p in Path(name).parents}
    for rel in folders:
        base = runtime / rel
        plain(base, folder=True)
        allowed = {p.name for p in names if p.parent == base}
        allowed.update(p.name for p in folders if p != Path(".") and p.parent == rel)
        if rel == Path("."):
            allowed.add("SHA256SUMS")
        require({p.name for p in base.iterdir()} == allowed, "extra or missing file")
    for name, digest in expected.items():
        require(sha256(read(runtime / name, 1048576)).hexdigest() == digest, "changed kit file")


def selected(registry):
    plain(registry, folder=True)
    known = {"rc-module-" + k + ".json": k for k in DESCRIPTORS}
    result = {}
    for item in registry.iterdir():
        require(item.name in known, "registry busy or unknown entry")
        module = known[item.name]
        raw = read(item, 16384)
        reg = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
        require(type(reg) is dict and raw == encode(reg) and reg.get("state") in ("enabled", "disabled")
                and type(reg.get("revision")) is str and re.fullmatch("[0-9a-f]{32}", reg["revision"]),
                "module selection")
        canonical = encode(dict(reg, state="enabled", revision="a" * 32))
        require(sha256(canonical).hexdigest() == DESCRIPTORS[module], "changed tool or source grant")
        result[module] = tuple(reg["tools"]) if reg["state"] == "enabled" else ()
    return result


def addresses(cfg):
    authority = cfg["manager"].removeprefix("https://")
    require(cfg["manager"] == "https://" + authority and len(authority) <= 253
            and all(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in authority.split(".")), "manager address")
    origin = cfg["origin"]
    host = urlsplit(report_origin(cfg))
    require(host.port and 1024 <= host.port <= 65535 and host.port not in RESERVED
            and (origin == cfg["manager"] or origin == cfg["manager"] + ":" + str(host.port)),
            "console address")
    require(type(cfg["port"]) is int and 1024 <= cfg["port"] <= 65535
            and cfg["port"] not in RESERVED | {host.port}, "private port")


def report_origin(cfg):
    """The report worker retains its registration authority behind a shared HTTPS edge."""
    return cfg["manager"] + ":8453" if cfg["origin"] == cfg["manager"] else cfg["origin"]


def separate(paths):
    for n, path in enumerate(paths):
        local(path)
        require(all(not path.is_relative_to(p) and not p.is_relative_to(path) for p in paths[:n]),
                "overlapping release, storage or credential")


def paths(cfg):
    return [Path(cfg[k]) for k in ("release", "cases", "proxy_file", "directory_file")] + [
        Path(record["path"]) for record in cfg["sources"].values()]


def publication(key, path, label):
    """Shared by the offline wizard and every host profile check."""
    require(type(label) is str and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,47}", label), "snapshot label")
    if key == "osint":
        plain(path, folder=True, private=True)
        require(read(path / ".osint-release", 100, private=True)
                == ("rc-osint-v1:" + label + "\n").encode("ascii"), "published captures only")
    else:
        require(plain(path).st_size >= 100 and not any(os.path.lexists(str(path) + suffix)
                for suffix in ("-journal", "-wal", "-shm", ".schedule-r.db")), "open or missing snapshot")


def validate(cfg):
    require(type(cfg) is dict and cfg.keys() == KEYS
            and all(type(cfg[k]) is str for k in KEYS - {"port", "sources"}))
    addresses(cfg)
    ident = UUID(cfg["installation"])
    require(ident.int and str(ident) == cfg["installation"], "installation ID")
    require(re.fullmatch("[0-9a-f]{64}", cfg["manifest"]), "runtime manifest")
    sources = cfg["sources"]
    require(type(sources) is dict and sources.keys() <= SOURCES.keys()
            and ("union" not in sources or "irs" in sources), "source configuration")
    for record in sources.values():
        require(type(record) is dict and record.keys() == {"path", "label"}
                and type(record["path"]) is type(record["label"]) is str, "snapshot")
    inputs = paths(cfg)
    separate(inputs)
    root, cases, proxy, directory = inputs[:4]
    require(cases.name.casefold() != "module-cases-v1", "case root")
    plain(cases, folder=True, private=True)
    release(root, cfg["manifest"])
    modules = selected(root / "registry")
    require(all(SOURCES[key] in modules for key in sources), "uninstalled source")
    for key, src in sources.items():
        publication(key, Path(src["path"]), src["label"])
    first, second = (read(file, 43, private=True) for file in (proxy, directory))
    require(all(re.fullmatch(rb"[A-Za-z0-9_-]{43}", key) for key in (first, second))
            and not secrets.compare_digest(first, second), "distinct private credentials")
    return modules


def load(path):
    path = Path(path)
    cfg = json.loads(read(path, private=True).decode("utf-8"), object_pairs_hook=unique)
    validate(cfg)
    separate([path, *paths(cfg)])
    protected = [path, cfg["cases"], cfg["proxy_file"], cfg["directory_file"]]
    if "osint" in cfg["sources"]:
        protected.append(cfg["sources"]["osint"]["path"])
    private_acl(protected)
    return cfg


def environment(config):
    """Complete RC environment for a fresh, single module_server process."""
    validate(config)
    values = {
        "RC_ORIGIN": report_origin(config), "RC_MANAGER_ORIGIN": config["manager"],
        "RC_INSTALLATION": config["installation"], "RC_MODULE_REPORTS": "expanded",
        "RC_MODULE_REGISTRY": str(Path(config["release"]) / "registry"),
        "RC_MODULE_CASES": config["cases"], "RC_MODULE_PROXY_FILE": config["proxy_file"],
        "RC_MODULE_DIRECTORY_FILE": config["directory_file"],
    }
    if config["origin"] == config["manager"]:
        values["RC_SITE_443"] = "1"
    for key, source in config["sources"].items():
        prefix = "RC_MODULE_" + key.upper()
        values[prefix + ("_ROOT" if key == "osint" else "_DB")] = source["path"]
        values[prefix + "_RELEASE"] = source["label"]
        if key in ("cfor", "edscanner", "osint"):
            values[prefix + "_MODE"] = "published" if key == "osint" else "new"
    return values


def routes(config):
    """Map PATH_INFO after the trusted proxy removes the shared mount once."""
    modules = validate(config)
    paths = {"/" + page: False for page in ("", "guide", "tools", "account", "administration",
                                          "static/modules.css", "static/workspace.css", "static/workspace.js")}
    paths["/cases"] = True
    sources = config["sources"]
    for module in sorted(modules):
        if not modules[module] or not any(SOURCES[key] == module for key in sources):
            continue
        prefix = "/module/" + module
        paths[prefix] = False
        for key in modules[module]:
            if module == "irs990" and key.startswith("olms_") and "union" not in sources:
                continue
            paths[prefix + "/" + key] = True
    if "/module/irs990" in paths and "/module/cfor" in paths:
        paths["/combined"] = True
    return paths


def _pattern(paths):
    # The only punctuation in tool IDs is '_' or '-'. Literal dot in assets.
    require(paths and all(re.fullmatch("/[a-z0-9_./-]*", p) for p in paths))
    return "^" + MOUNT + "/(" + "|".join(p[1:].replace(".", "[.]") for p in paths) + ")$"


_HEADERS = """add_header Cache-Control "private, no-store" always;
add_header Referrer-Policy "same-origin" always;
add_header X-Robots-Tag "noindex, nofollow" always;
add_header X-Content-Type-Options nosniff always;"""


def _legacy_server(console):
    return f"""# M227. Include in one dedicated, private HTTPS server for {console}.
# The proxy header include is private and staged separately.
absolute_redirect off;
server_tokens off;
access_log off;
error_log {"NUL" if os.name == "nt" else "/dev/null"};
{_HEADERS}
if ($scheme != https) {{ return 403; }}
if ($http_host != "{console}") {{ return 403; }}
if ($http_authorization != "") {{ return 403; }}
if ($http_x_rc_proxy != "") {{ return 403; }}
if ($http_x_rc_grants != "") {{ return 403; }}
if ($http_x_usermgr_id != "") {{ return 403; }}
if ($http_x_usermgr_role != "") {{ return 403; }}
if ($http_x_usermgr_app != "") {{ return 403; }}
if ($http_x_usermgr_session != "") {{ return 403; }}
if ($http_transfer_encoding != "") {{ return 403; }}
if ($args != "") {{ return 403; }}
location = / {{ return 302 {MOUNT}/; }}
location = {MOUNT} {{ return 308 {MOUNT}/; }}
"""


def _site_server(manager):
    # The report-only kit is standalone. Only a combined site may import
    # the account routing from the same trusted installer.
    root = Path(__file__).resolve(strict=True).parents[2]
    plain(root / "deploy/console_install/accounts_proxy.py")
    if __name__ == "__main__":
        require(sys.flags.no_site, "use -IBS to render the combined site")
        sys.path.insert(0, str(root))
    from deploy.console_install import accounts_proxy
    require(Path(accounts_proxy.__file__).resolve(strict=True) == root / "deploy/console_install/accounts_proxy.py",
            "unexpected account renderer")
    return accounts_proxy.nginx(manager, combined=True).decode("ascii")


def nginx(config, key):
    paths = routes(config)
    admitted = _pattern(paths)
    writes = _pattern([p for p, post in paths.items() if post])
    manager = urlsplit(config["manager"]).netloc
    console = urlsplit(config["origin"]).netloc
    worker = urlsplit(report_origin(config)).netloc
    # No values here may introduce an nginx variable or directive.
    key = key.as_posix()
    require(re.fullmatch(r"(?:[A-Za-z]:)?/[A-Za-z0-9 _./#!{}-]+", key), "unsafe include path")
    shared = manager == console
    server = _site_server(manager) if shared else _legacy_server(console)
    # The shared server must allow exact account queries and bearer API requests.
    # Apply the separate report policy here. Validate the real browser Origin
    # first, before translating it to the grant-scoped worker's authority.
    checks = f"""    if ($http_authorization != "") {{ return 403; }}
    if ($http_x_rc_directory_nonce != "") {{ return 403; }}
    if ($args != "") {{ return 403; }}
{indent(_HEADERS, '    ')}
""" if shared else ""
    fallback = "" if shared else "location / { return 404; }\n"
    translate = f"""    set $rc_report_origin "";
    if ($http_origin = "https://{console}") {{ set $rc_report_origin "https://{worker}"; }}
""" if shared else ""
    return f"""{server}location = /_rc_single_check {{
    internal;
    proxy_pass http://127.0.0.1:5190/internal/check/research-console;
    proxy_method GET;
    proxy_pass_request_headers off;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host {manager};
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header Cookie $http_cookie;
    proxy_ignore_headers X-Accel-Redirect;
    proxy_cache off;
    proxy_next_upstream off;
    proxy_connect_timeout 2s;
    proxy_read_timeout 5s;
}}
location @rc_single_login {{
    if ($request_method != GET) {{ return 401; }}
    if ($request_uri != "{MOUNT}/") {{ return 401; }}
    if ($http_accept !~* "text/html") {{ return 401; }}
    return 302 https://{manager}/usermgr/launch/research-console;
}}
location ^~ {MOUNT}/ {{
{checks}    if ($request_uri !~ "{admitted}") {{ return 404; }}
    if ($request_method !~ "^(GET|HEAD|POST)$") {{ return 403; }}
    set $rc_single_post "$request_method|$http_origin|$http_content_type|$http_content_length";
    if ($rc_single_post !~ "^(?:POST[|]https://{console.replace('.', '[.]')}[|]application/x-www-form-urlencoded[|][1-9][0-9]{{0,3}}|(?:GET|HEAD)[|](?:https://{console.replace('.', '[.]')})?[|][|]0?)$") {{ return 403; }}
    set $rc_single_action "$request_method|$request_uri";
    if ($rc_single_action !~ "^(?:(?:GET|HEAD)[|]|POST[|]{writes[1:]})") {{ return 403; }}
{translate}    client_max_body_size 8k;
    client_body_buffer_size 16k;
    satisfy all;
    auth_request /_rc_single_check;
    error_page 401 = @rc_single_login;
    proxy_pass http://127.0.0.1:{config["port"]}/;
    proxy_http_version 1.1;
    proxy_pass_request_headers off;
    proxy_set_header Connection close;
    proxy_set_header Host {worker};
    proxy_set_header Cookie $http_cookie;
    proxy_set_header Origin {"$rc_report_origin" if shared else "$http_origin"};
    proxy_set_header Content-Type $http_content_type;
    proxy_set_header Content-Length $http_content_length;
    include "{key}";
    proxy_ignore_headers X-Accel-Redirect;
    proxy_hide_header Set-Cookie;
    proxy_hide_header Cache-Control;
    proxy_hide_header Referrer-Policy;
    proxy_hide_header Service-Worker-Allowed;
    proxy_hide_header Access-Control-Allow-Origin;
    proxy_hide_header Access-Control-Allow-Credentials;
    proxy_cache off;
    proxy_buffering off;
    proxy_next_upstream off;
    proxy_redirect off;
    proxy_connect_timeout 3s;
    proxy_read_timeout 45s;
}}
{fallback}""".encode("ascii")


def write_new(path, body):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())
    require(read(path, private=True) == body, "written configuration")


def render(config, destination):
    destination = Path(destination)
    body = nginx(config, destination / "nginx-key.conf")
    separate([destination, *paths(config)])
    plain(destination.parent, folder=True)
    destination.mkdir(mode=0o700)
    plain(destination, folder=True, private=True)
    write_new(destination / "nginx.conf", body)


def private_acl(files):
    """The web service and private proxy setup must not publish key material.

    Query existing Windows ACLs without altering them. POSIX checks in plain().
    """
    if os.name != "nt":
        return
    check_windows_acl(files)


def check_windows_acl(files):
    """Bound each fresh read without a shell, user profiles or cached decisions."""
    import subprocess
    from zipimport import zipimporter
    paths = list(map(str, files))
    require(paths, "missing private Windows ACL targets")
    try:
        if __spec__ is not None and isinstance(__spec__.loader, zipimporter):
            # During --setup this module is still inside the verified installer.
            # Its member name is not an executable filesystem path. Run the
            # same module in isolation before creating any installation files.
            archive = Path(__spec__.loader.archive).resolve(strict=True)
            require(archive.is_file() and archive.suffix == ".pyz"
                    and Path(__file__) == archive / "deploy/single_host/profile.py")
            worker = ["-c", "import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); "
                      "runpy.run_module('deploy.single_host.profile',run_name='__main__')", archive]
        else:
            worker = [Path(__file__).resolve(strict=True)]
        result = subprocess.run([sys.executable, "-IBS", *worker, "_private-acl"],
                                input=json.dumps(paths).encode("ascii"), timeout=60,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        raise ValueError("Windows folder permission check timed out. Keep this installation offline.") from None
    except OSError:
        raise ValueError("Windows folder permission check unavailable") from None
    require(result.returncode == 0 and result.stdout == b"verified", "private Windows ACL")


def _sid(raw, start):
    """Decode a bounded SID into (authority, subauthority, ...)."""
    import struct
    require(0 <= start <= len(raw) - 8 and raw[start] == 1)
    count = raw[start + 1]
    require(1 <= count <= 15 and start + 8 + 4 * count <= len(raw))
    return (int.from_bytes(raw[start + 2:start + 8], "big"), *struct.unpack_from(f"<{count}I", raw, start + 8))


def _check_descriptor(raw, user):
    """GetFileSecurityW returns a self-relative SECURITY_DESCRIPTOR with byte offsets."""
    import struct
    require(len(raw) >= 20)
    revision, _, flags, owner, _, _, acl = struct.unpack_from("<BBHIIII", raw)
    # SE_SELF_RELATIVE | SE_DACL_PRESENT. A null DACL would allow everyone.
    require(revision == 1 and flags & 0x8004 == 0x8004 and owner >= 20 and 20 <= acl <= len(raw) - 8)
    trusted = {user, (5, 18), (5, 32, 544)}  # Effective account, SYSTEM, Administrators
    require(_sid(raw, owner) in trusted)
    trusted.add((3, 4))  # OWNER RIGHTS is safe only after the explicit owner check.
    version, _, size, count, _ = struct.unpack_from("<BBHHH", raw, acl)
    end = acl + size
    require(version in (2, 4) and count and end <= len(raw))
    offset = acl + 8
    for _ in range(count):
        require(offset + 8 <= end)
        kind, _, length = struct.unpack_from("<BBH", raw, offset)
        # Examine both inherited and explicit access rules. Only ordinary
        # ACCESS_ALLOWED_ACE / ACCESS_DENIED_ACE layouts are supported.
        require(kind in (0, 1) and length >= 20 and offset + length <= end)
        sid = _sid(raw[offset:offset + length], 8)
        require(length == 16 + 4 * (len(sid) - 1) and (kind == 1 or sid in trusted))
        offset += length


def _read_windows_acls(paths):
    """Read the effective account and each live owner/DACL through system Win32 APIs."""
    import ctypes as c
    from ctypes.wintypes import BOOL, DWORD, HANDLE, LPCWSTR
    api = c.WinDLL("advapi32.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    api.GetTokenInformation.argtypes = (HANDLE, DWORD, c.c_void_p, DWORD, c.POINTER(DWORD))
    api.GetTokenInformation.restype = BOOL
    api.GetFileSecurityW.argtypes = (LPCWSTR, DWORD, c.c_void_p, DWORD, c.POINTER(DWORD))
    api.GetFileSecurityW.restype = BOOL
    api.IsValidSecurityDescriptor.argtypes = (c.c_void_p,)
    api.IsValidSecurityDescriptor.restype = BOOL

    # GetCurrentThreadEffectiveToken() pseudo-handle and TokenUser.
    used = DWORD()
    token = c.create_string_buffer(256)  # TOKEN_USER and SECURITY_MAX_SID_SIZE
    require(api.GetTokenInformation(-6, 1, token, len(token), c.byref(used)))
    address = c.c_void_p.from_buffer(token).value
    require(address and address >= c.addressof(token) + c.sizeof(c.c_void_p))
    user = _sid(token.raw[:used.value], address - c.addressof(token))
    require(paths)
    for path in paths:
        local(Path(path))
        # OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION. The ACL
        # length is a WORD. Refuse an oversized or unsuccessful response.
        descriptor = c.create_string_buffer(128 * 1024)
        require(api.GetFileSecurityW(path, 5, descriptor, len(descriptor), c.byref(used)))
        require(20 <= used.value <= len(descriptor) and api.IsValidSecurityDescriptor(descriptor))
        _check_descriptor(descriptor.raw[:used.value], user)


def stage_key(config, destination):
    """Separate explicit secret-bearing step, only in an unused private tree."""
    destination = Path(destination)
    expected = nginx(config, destination / "nginx-key.conf")
    separate([destination, *paths(config)])
    plain(destination, folder=True, private=True)
    require(list(destination.iterdir()) == [destination / "nginx.conf"] and
            read(destination / "nginx.conf", private=True) == expected, "mismatched proxy configuration")
    private_acl([destination, Path(config["proxy_file"])])
    token = read(Path(config["proxy_file"]), 43, private=True)
    require(re.fullmatch(rb"[A-Za-z0-9_-]{43}", token), "proxy token")
    write_new(destination / "nginx-key.conf", b"proxy_set_header X-RC-Proxy " + token + b";\n")


def main():
    args = sys.argv[1:]
    require(sys.flags.isolated and sys.dont_write_bytecode and __debug__, "isolated interpreter")
    if os.name == "nt" and args == ["_private-acl"]:
        require(sys.flags.no_site)
        _read_windows_acls(json.load(sys.stdin.buffer))
        sys.stdout.buffer.write(b"verified")
        return
    require((len(args) == 2 and args[0] == "check") or
            (len(args) == 3 and args[0] in ("render", "stage-key")), "usage")
    cfg = load(Path(args[1]))
    source_offer(Path(__file__).resolve(strict=True).parents[2], manifest=cfg["manifest"])
    if args[0] != "check":
        (render if args[0] == "render" else stage_key)(cfg, Path(args[2]))
    print("PASS M227", args[0])


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, OverflowError, RuntimeError):
        raise SystemExit("HOLD M227 host profile unavailable") from None
