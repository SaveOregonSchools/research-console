"""Exercise the emitted account include as text. No nginx, network, store or service."""

from pathlib import Path
import re
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from deploy.console_install import accounts_proxy as proxy, prepare


HOST = "console.invalid"
ORIGIN = "https://" + HOST
CONFIG = proxy.nginx(HOST).decode("ascii")
SITE = proxy.nginx(HOST, combined=True).decode("ascii")
FORM = {"Origin": ORIGIN, "Cookie": "__Secure-usermgr=" + "x" * 43, "Content-Length": "91",
        "Content-Type": "application/x-www-form-urlencoded"}
SERVICE = {"Content-Length": "205", "Content-Type": "application/json", "Authorization": "Bearer " + "a" * 43}
DIRECTORY = dict(SERVICE, **{"X-RC-Directory-Nonce": "s" * 43})
DIRECTORY_PATH = "/usermgr/api/console-directory"


def decision(method, path, headers=None, *, host=HOST, scheme="https", port="443", request=None, config=CONFIG):
    """Check the generated set and return conditions against literal requests.

    This evaluates the small subset emitted here. It cannot validate nginx
    syntax, header parsing, TLS, upstream behavior or access controls.
    """
    fields = {"http_" + k.lower().replace("-", "_"): v for k, v in (headers or {}).items()}
    values = dict(host=host, http_host=HOST, scheme=scheme, server_port=port, request_method=method,
                  request_uri=path, request=request or f"{method} {path} HTTP/1.1") | fields
    server, rest = config.split("\nlocation ^~ /usermgr/api/ {\n")
    api, rest = rest.split("\n}\n\nlocation ^~ /usermgr/ {\n")
    browser = rest.split("\n}\nlocation /")[0]
    alias = "\nlocation = " + path.partition("?")[0] + " {\n"
    if alias in config:
        area = config.split(alias)[1].split("\n}")[0]
    elif path.startswith("/usermgr/"):
        area = api if path.startswith("/usermgr/api/") else browser
    else:
        return 404
    for line in map(str.strip, (server + "\n" + area).splitlines()):
        if line.startswith("set "):
            name, text = re.fullmatch(r'set \$(\w+) "([^"]+)";', line).groups()
            values[name] = re.sub(r"\$(\w+)", lambda m: values.get(m[1], ""), text)
        elif line.startswith("if "):
            key, op, raw, code = re.fullmatch(
                r'if \(\$(\w+) (!=|!~) ("[^"]*"|\S+)\) \{ return (\d+); \}', line).groups()
            value = values.get(key, "")
            expect = raw.strip('"')
            if value != expect if op == "!=" else not re.search(expect, value):
                return int(code)
    return 0


class AccountsProxy(TestCase):
    def test_browser_routes_match_activation_scoped_launch_and_management(self):
        uid = "71b439a1-e6b7-447b-93dd-f6d11990c82b"
        shared = ("users/new", "users/" + uid, "apps", "login", "login?app=research-console", "login/code",
                  "activate", "setup", "setup?two_step=1", "account", "account/two-step")
        reads = ("", "administration", "connections", "users", "users?q=", "users?q=some%2Bname%40test.dev", "signout",
                 "audit", "audit?before=245", "launch/research-console?handoff=1", "launch/filestore",
                 "health", "account?saved=preferences", "static/workspace-v1.css", "static/logo.svg",
                 "static/workspace-v1.svg", "static/style.css")
        for route in (*reads, *shared):
            for method in ("GET", "HEAD"):
                self.assertEqual(decision(method, "/usermgr/" + route, {"Cookie": FORM["Cookie"]}), 0, route)
        for route in (*shared, "logout", "apps/irs990", "apps/legiview-search"):
            self.assertEqual(decision("POST", "/usermgr/" + route, FORM), 0, route)

    def test_site_shortcuts_are_local_get_only_and_cannot_carry_arguments(self):
        self.assertEqual(set(proxy.ALIASES), {
            "/", "/usermgr", "/research-console", "/login", "/dashboard", "/nonprofits",
            "/campaign-finance", "/legislature", "/education", "/intelligence", "/cases", "/account",
            "/admin", "/admin/users", "/admin/modules", "/connections", "/documents",
            "/documents/legislature", "/documents/filestore",
        })
        for path, target in proxy.ALIASES.items():
            self.assertRegex(target, r"^/(usermgr|research-console)/[a-z0-9/-]*$")
            location = SITE.split("\nlocation = " + path + " {\n")[1].split("\n}")[0]
            self.assertIn("return 302 " + target + ";", location)
            self.assertNotIn("proxy_pass", location)
            for method in ("GET", "HEAD"):
                self.assertEqual(decision(method, path, config=SITE), 0)
                self.assertEqual(decision(method, path + "?next=other", config=SITE), 404)
                self.assertEqual(decision(method, path, SERVICE, config=SITE), 403)
            self.assertEqual(decision("POST", path, FORM, config=SITE), 403)
        self.assertEqual(decision("GET", "/usermgr/connections", config=SITE), 0)
        self.assertEqual(decision("POST", DIRECTORY_PATH, DIRECTORY, config=SITE), 0)
        self.assertEqual(decision("POST", DIRECTORY_PATH, DIRECTORY | {"Cookie": "x"}, config=SITE), 403)
        self.assertEqual(decision("POST", "/usermgr/login", FORM | {"Origin": ORIGIN + ":8453"}, config=SITE), 403)
        self.assertEqual(decision("GET", "/usermgr/login", port="8453", config=SITE), 403)
        self.assertEqual(decision("GET", "/usermgr/login", request="GET https://other.invalid/usermgr/login HTTP/1.1",
                                  config=SITE), 404)

    def test_fail_closed_on_other_targets_and_noncanonical_aliases(self):
        for path in ("/", "/internal/check/research-console", "/usermgr", "//usermgr/login",
                     "/usermgr//login", "/usermgr/%6cogin", "/usermgr/../internal/check/irs990",
                     "/usermgr/./login", "/usermgr/login/", "/usermgr/userS", "/usermgr/apps/user",
                     "/usermgr/login?app=irs990&app=cfor", "/usermgr/launch/internal",
                     "/usermgr/launch/cfor?handoff=2", "/usermgr/users?q=reader%0a",
                     "/usermgr/users?q=%2F", "/usermgr/unknown", "/usermgr/static/other.svg",
                     "/usermgr/static/%2e%2e/secret", "/usermgr/activate?code=abc", "/usermgr/logout"):
            self.assertNotEqual(decision("GET", path), 0, path)
        login = "/usermgr/login"
        for method in ("PUT", "TRACE", "OPTIONS", "PATCH", "DELETE"):
            self.assertNotEqual(decision(method, login, FORM), 0, method)
        for route in ("signout", "health", "administration", "audit", "users", "launch/research-console"):
            self.assertNotEqual(decision("POST", "/usermgr/" + route, FORM), 0)
        self.assertEqual(decision("GET", login, request="GET https://other.invalid/usermgr/login HTTP/1.1"), 404)
        for field in ("Authorization", "X-RC-Directory-Nonce", "Content-Type", "Content-Length", "Origin"):
            self.assertEqual(decision("POST", login, FORM | {field: "invalid"}), 403)
        self.assertEqual(decision("POST", login, FORM | {"Origin": ORIGIN + ":8453"}), 403)
        self.assertEqual(decision("POST", login, FORM | {"Origin": "null"}), 403)

    def test_service_authorization_and_nonce_are_distinct_from_browser_authentication(self):
        for name, headers in (("register", SERVICE), ("revalidate", SERVICE), ("console-directory", DIRECTORY)):
            path = "/usermgr/api/" + name
            self.assertEqual(decision("POST", path, headers), 0)
            self.assertEqual(decision("GET", path, headers), 403)
            self.assertEqual(decision("POST", path + "?extra=1", headers), 404)
            for field in ("Origin", "Cookie"):
                for value in (FORM[field], "0", "null"):
                    self.assertEqual(decision("POST", path, headers | {field: value}), 403)
            self.assertEqual(decision("POST", path, headers | {"Authorization": "Bearer bad"}), 401)
            self.assertEqual(decision("POST", path, headers | {"Content-Type": "text/plain"}), 415)
        self.assertEqual(decision("POST", DIRECTORY_PATH, SERVICE), 403)
        self.assertEqual(decision("POST", "/usermgr/api/revalidate", DIRECTORY), 403)
        self.assertEqual(decision("POST", "/usermgr/api/extra", DIRECTORY), 404)

    def test_only_a_trusted_origin_and_the_required_headers_reach_loopback(self):
        for method, path, headers in (("POST", DIRECTORY_PATH, DIRECTORY), ("POST", "/usermgr/activate", FORM)):
            for args in (dict(host="other.invalid"), dict(port="8453"), dict(scheme="http")):
                self.assertEqual(decision(method, path, headers, **args), 403)
            for name in ("Host", "Forwarded", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host",
                         "X-Forwarded-Proto", "X-Forwarded-Port", "X-Original-URI", "X-UserMgr-Session",
                         "X-UserMgr-Role", "X-RC-Proxy", "X-RC-Grants", "Transfer-Encoding", "Content-Encoding"):
                self.assertEqual(decision(method, path, headers | {name: "forged"}), 403, name)
        for directive in ("proxy_pass http://127.0.0.1:5190;", "proxy_pass_request_headers off;",
                          "proxy_set_header Host console.invalid;", "proxy_set_header X-Real-IP $remote_addr;",
                          "proxy_set_header X-Forwarded-Proto https;", "proxy_set_header Cookie $http_cookie;",
                          "proxy_set_header Origin $http_origin;", "proxy_cache off;", "proxy_redirect off;",
                          "proxy_next_upstream off;", "proxy_ignore_headers X-Accel-Redirect;"):
            self.assertEqual(CONFIG.count(directive), 2, directive)
        self.assertEqual(CONFIG.count("proxy_set_header Authorization $http_authorization;"), 1)
        self.assertEqual(CONFIG.count("proxy_set_header X-RC-Directory-Nonce $http_x_rc_directory_nonce;"), 1)
        self.assertIn("location / { return 404; }", CONFIG)
        self.assertIn("access_log off;", CONFIG)
        self.assertNotIn("/internal/", CONFIG)
        self.assertNotRegex(CONFIG, r"(?i)proxy_(?:cookie|hide_header (?:Set-Cookie|Content-Security-Policy|"
                                    r"Cache-Control|Location|Referrer-Policy|X-UserMgr-Result))")

    def test_new_private_file_only_and_cease_on_invalid_inputs(self):
        folder = Path(self.enterContext(TemporaryDirectory())).resolve()
        target = folder / "accounts.conf"
        for host in ("", "https://service.invalid", "a:443", "a/b", "a.b\n#x", "a;bad",
                     "a.invalid$", "a..b", "*.invalid", "a.", "a_b", "Host.invalid", "a" * 64 + ".invalid"):
            with self.assertRaises(ValueError):
                proxy.render(host, target)
        for path in (Path("relative.conf"), folder / ".." / "file.conf", folder / "other.txt"):
            with self.assertRaises((prepare.Refused, ValueError)):
                proxy.render(HOST, path)
        with patch.object(proxy.profile, "private_acl", side_effect=ValueError("private directory")):
            with self.assertRaises(ValueError):
                proxy.render(HOST, target)
        self.assertFalse(target.exists())
        # No external ACL process under the offline test runner.
        with patch.object(proxy.profile, "private_acl") as check:
            proxy.render(HOST, target)
            self.assertEqual([call.args[0] for call in check.call_args_list], [[folder], [target]])
            with self.assertRaises(FileExistsError):
                proxy.render("other.invalid", target)
        self.assertEqual(target.read_bytes(), CONFIG.encode("ascii"))
        self.assertEqual(list(folder.iterdir()), [target])
