"""Current login's navigation only. Never use this listing to authorize reads."""

from dataclasses import dataclass
from http.client import HTTPSConnection
import json
import re
import secrets
import ssl
from urllib.parse import urlsplit

from .access import APP_ID, Login, canonical_id, valid_origin


PATH = "/usermgr/api/console-directory"
DEFAULT_PORTS = {
    APP_ID: 8453, "irs990": 8446, "cfor": 8447, "legiview": 8451,
    "edscanner": 8450, "osint": 8452, "legiview-search": 8445, "filestore": 8444,
}
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
_USERNAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.@+-]{1,79}")
_FIELDS = {"version", "nonce", "username", "manager", "new_tabs", "console_port", "modules"}
_MAX = 1024


@dataclass(frozen=True)
class ModuleAccess:
    """A display snapshot, with no app roles, reusable tokens or target URLs."""

    modules: frozenset[str]
    manager: bool = False
    new_tabs: bool = True
    username: str = ""


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Ambiguous directory response")
    return result


def _listing(response, nonce, expected):
    headers = {}
    for name, value in response.getheaders():
        name = name.lower()
        if name in ("location", "set-cookie", "content-encoding", "transfer-encoding", "upgrade"):
            raise ValueError("Unexpected directory headers")
        if name in ("content-length", "content-type", "cache-control"):
            if name in headers:
                raise ValueError("Duplicate directory headers")
            headers[name] = value
    size = headers.get("content-length", "")
    if (response.status != 200 or headers.get("content-type") != "application/json"
            or "no-store" not in headers.get("cache-control", "").replace(" ", "").split(",")
            or not re.fullmatch("[1-9][0-9]{0,3}", size) or int(size) > _MAX):
        raise ValueError("Invalid directory response")
    body = response.read(_MAX + 1)
    if len(body) != int(size):
        raise ValueError("Invalid directory response length")
    data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
    if (type(data) is not dict or set(data) != _FIELDS
            or type(data["version"]) is not int or data["version"] != 1 or data["nonce"] != nonce
            or type(data["username"]) is not str or not _USERNAME.fullmatch(data["username"])
            or type(data["manager"]) is not bool or type(data["new_tabs"]) is not bool
            or type(data["console_port"]) is not int or data["console_port"] != expected[APP_ID]
            or type(data["modules"]) is not dict
            or any(key == APP_ID or key not in expected or type(port) is not int
                   or not 1 <= port <= 65535 for key, port in data["modules"].items())):
        raise ValueError("Invalid directory fields")
    ports = [data["console_port"], *data["modules"].values()]
    if len(set(ports)) != len(ports):
        raise ValueError("Duplicate directory port")
    # A changed registration cannot direct the browser to an unexpected port.
    shown = frozenset(k for k, port in data["modules"].items() if port == expected[k])
    return ModuleAccess(shown, data["manager"], data["new_tabs"], data["username"])


def directory_client(manager_origin, installation, key, *, expected_ports=None):
    """Build an uncached HTTPS lookup. Check equality again before rendering.

    A mismatched login or explicit denial returns None. An outage or malformed
    response raises RuntimeError. In neither case should private modules appear.
    Nonstandard ports can be configured by trusted registration ID at startup.
    """
    if (not valid_origin(manager_origin) or not canonical_id(installation)
            or type(key) is not str or not _TOKEN.fullmatch(key)):
        raise ValueError("Invalid directory settings")
    manager = urlsplit(manager_origin)
    if expected_ports is None:
        expected_ports = {}
    if type(expected_ports) is not dict or not expected_ports.keys() <= DEFAULT_PORTS.keys():
        raise ValueError("Unknown directory registration")
    ports = DEFAULT_PORTS | expected_ports
    if (not all(type(p) is int and 1 <= p <= 65535 for p in ports.values())
            or len(set(ports.values())) != len(ports) or (manager.port or 443) in ports.values()):
        raise ValueError("Invalid directory ports")
    tls = ssl.create_default_context()

    def lookup(site, actor):
        if (site != installation or type(actor) is not Login or not actor.valid()
                or not _TOKEN.fullmatch(actor.session_id)):
            return None
        nonce = secrets.token_urlsafe(32)
        body = json.dumps(dict(user_id=actor.user_id, app_id=APP_ID, role=actor.role,
                               session_id=actor.session_id)).encode("ascii")
        try:
            conn = HTTPSConnection(manager.hostname, manager.port or 443, timeout=3, context=tls)
            try:
                conn.request("POST", PATH, body, {
                    "Authorization": "Bearer " + key, "Content-Type": "application/json",
                    "X-RC-Directory-Nonce": nonce, "Connection": "close",
                })
                response = conn.getresponse()
                if response.status in (401, 403):
                    return None
                return _listing(response, nonce, ports)
            finally:
                conn.close()
        except Exception:
            raise RuntimeError("Module directory unavailable") from None

    return lookup
