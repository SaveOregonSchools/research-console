"""Account routing for the Console edge. The CLI renders a legacy account-only include."""

import argparse
import os
from pathlib import Path
import subprocess
import sys

if __name__ == "__main__":
    if not (__debug__ and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode):
        raise SystemExit("Run with the trusted CPython 3.14 interpreter and -IBS.")
    sys.path.insert(0, str(Path(__file__).resolve(strict=True).parents[2]))

from deploy.console_install import prepare
from deploy.single_host import profile


# Match the entire original request target, including its one permitted
# query if applicable. Normalized locations alone cannot exclude aliases.
_APP = r"(?!(?:internal|usermgr)(?:[?]|$))[a-z][a-z0-9-]{1,47}"
_USER = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
_SEARCH = r"(?:[a-zA-Z0-9_.@+-]|%(?:40|2[Bb]|20)){0,80}"
_FORMS = (
    f"login(?:[?]app={_APP})?", "login/code", "activate", "setup(?:[?]two_step=1)?",
    "documents", "collections", "updates", "account", "account/two-step", "apps", f"users/(?:new|{_USER})",
)
_READS = (
    "", *_FORMS, "account[?]saved=preferences", "signout", "administration", "connections", "libraries", "health",
    f"users(?:[?]q={_SEARCH})?",
    "audit(?:[?]before=[1-9][0-9]{0,18})?", f"launch/{_APP}(?:[?]handoff=1)?",
    "(?:documents|updates)[?]result=(?:queued|busy|unavailable|registered|invalid)",
    "updates[?]export=(?:json|catalog)", "static/operations[.]css",
    "static/(?:logo[.]svg|workspace-v1[.]svg|style[.]css|workspace-v1[.]css)",
)
_WRITES = (*_FORMS, "logout", "apps/" + _APP)
_REJECT = (
    "forwarded", "x_real_ip", "x_forwarded_for", "x_forwarded_proto", "x_forwarded_host",
    "x_forwarded_port", "x_forwarded_prefix", "x_forwarded_server", "x_forwarded_ssl",
    "x_original_uri", "x_original_url", "x_rewrite_url", "x_scheme", "x_rc_proxy", "x_rc_grants",
    "x_usermgr_id", "x_usermgr_session", "x_usermgr_role", "x_usermgr_app",
    "transfer_encoding", "content_encoding", "upgrade",
)

# Only same-host, fixed GET destinations. The destination owns all grant checks.
# The document links launch independently protected connections, never a viewer proxy.
ALIASES = {
    "/": "/usermgr/", "/usermgr": "/usermgr/", "/research-console": "/research-console/",
    "/login": "/usermgr/login", "/dashboard": "/research-console/",
    "/nonprofits": "/research-console/module/irs990",
    "/campaign-finance": "/research-console/module/cfor",
    "/legislature": "/research-console/module/legiview",
    "/education": "/research-console/module/edscanner",
    "/intelligence": "/research-console/module/osint",
    "/cases": "/research-console/cases", "/account": "/usermgr/account",
    "/admin": "/research-console/administration",
    "/admin/users": "/usermgr/users", "/admin/modules": "/usermgr/apps",
    "/connections": "/usermgr/connections", "/documents": "/usermgr/connections",
    "/documents/filestore": "/usermgr/launch/filestore",
    "/documents/legislature": "/usermgr/launch/legiview-search",
}


def shortcuts() -> str:
    return "".join(f"""location = {path} {{
    if ($request_uri != "{path}") {{ return 404; }}
    if ($request_method !~ "^(GET|HEAD)$") {{ return 403; }}
    if ($http_authorization != "") {{ return 403; }}
    if ($http_x_rc_directory_nonce != "") {{ return 403; }}
    if ($http_content_length !~ "^0?$") {{ return 403; }}
    add_header Cache-Control "private, no-store" always;
    add_header Referrer-Policy "no-referrer" always;
    return 302 {target};
}}
""" for path, target in ALIASES.items())


def nginx(host: str, *, combined=False) -> bytes:
    # Reuse the installer's exact DNS validation before interpolating anything.
    origin = "https://" + host
    profile.addresses(dict(manager=origin, origin=origin, port=15250))
    reject = "\n".join(f'if ($http_{key} != "") {{ return 403; }}' for key in _REJECT)
    browser = (f"^(?:(?:GET|HEAD)[|]/usermgr/(?:{'|'.join(_READS)})"
               f"|POST[|]/usermgr/(?:{'|'.join(_WRITES)}))$")
    # Both locations use the original URI, strict input header selection and
    # application-supplied response headers, including all scoped Set-Cookies.
    forward = f"""    proxy_pass http://127.0.0.1:5190;
    proxy_http_version 1.1;
    proxy_pass_request_headers off;
    proxy_set_header Host {host};
    proxy_set_header Connection close;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header Cookie $http_cookie;
    proxy_set_header Origin $http_origin;
    proxy_set_header Content-Type $http_content_type;
    proxy_set_header Content-Length $http_content_length;
    proxy_ignore_headers X-Accel-Redirect;
    proxy_hide_header Access-Control-Allow-Origin;
    proxy_hide_header Access-Control-Allow-Credentials;
    proxy_hide_header Service-Worker-Allowed;
    proxy_cache off;
    proxy_buffering off;
    proxy_buffer_size 32k;
    proxy_buffers 4 32k;
    proxy_busy_buffers_size 64k;
    proxy_intercept_errors off;
    proxy_next_upstream off;
    proxy_redirect off;
    proxy_connect_timeout 2s;
    proxy_read_timeout 30s;"""
    return f"""# Include only inside the dedicated HTTPS server for {host} on port 443.
# No client or service credentials belong in this file.
absolute_redirect off;
server_tokens off;
access_log off;
error_log {"NUL" if os.name == "nt" else "/dev/null"};
client_max_body_size 16k;
client_body_buffer_size 32k;
client_body_in_file_only off;
if ($scheme != https) {{ return 403; }}
if ($server_port != 443) {{ return 403; }}
if ($host != "{host}") {{ return 403; }}
if ($http_host != "{host}") {{ return 403; }}
if ($request !~ "^(?:GET|HEAD|POST) {'/' if combined else '/usermgr/'}") {{ return 404; }}
{reject}

location ^~ /usermgr/api/ {{
    if ($request_method != POST) {{ return 403; }}
    if ($request_uri !~ "^/usermgr/api/(?:register|revalidate|console-directory)$") {{ return 404; }}
    if ($http_origin != "") {{ return 403; }}
    if ($http_cookie != "") {{ return 403; }}
    if ($http_content_type != "application/json") {{ return 415; }}
    if ($http_content_length !~ "^[1-9][0-9]{{0,4}}$") {{ return 403; }}
    if ($http_authorization !~ "^Bearer [A-Za-z0-9_-]{{43}}$") {{ return 401; }}
    set $rc_nonce "$request_uri|$http_x_rc_directory_nonce";
    if ($rc_nonce !~ "^/usermgr/api/(?:(?:register|revalidate)[|]|console-directory[|][A-Za-z0-9_-]{{43}})$") {{ return 403; }}
    proxy_set_header Authorization $http_authorization;
    proxy_set_header X-RC-Directory-Nonce $http_x_rc_directory_nonce;
{forward}
}}

location ^~ /usermgr/ {{
    set $rc_browser "$request_method|$request_uri";
    if ($rc_browser !~ "{browser}") {{ return 404; }}
    if ($http_authorization != "") {{ return 403; }}
    if ($http_x_rc_directory_nonce != "") {{ return 403; }}
    set $rc_form "$request_method|$http_origin|$http_content_type|$http_content_length";
    if ($rc_form !~ "^(?:POST[|]https://{host.replace('.', '[.]')}[|]application/x-www-form-urlencoded[|][1-9][0-9]{{0,4}}|(?:GET|HEAD)[|](?:https://{host.replace('.', '[.]')})?[|][|]0?)$") {{ return 403; }}
    proxy_set_header Sec-Fetch-Site $http_sec_fetch_site;
    proxy_set_header Sec-Fetch-Dest $http_sec_fetch_dest;
    proxy_set_header Sec-Fetch-Mode $http_sec_fetch_mode;
    proxy_set_header Sec-Fetch-User $http_sec_fetch_user;
    proxy_set_header Purpose $http_purpose;
    proxy_set_header Sec-Purpose $http_sec_purpose;
{forward}
}}
location / {{ return 404; }}
{shortcuts() if combined else ''}""".encode("ascii")


def render(host: str, output: Path):
    data = nginx(host)
    prepare.local(output)
    profile.require(output.suffix == ".conf", "choose a new .conf file")
    profile.plain(output.parent, folder=True, private=True)
    profile.private_acl([output.parent])
    profile.write_new(output, data)
    profile.private_acl([output])


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--host", required=True, help="canonical lowercase account DNS name without port")
    parser.add_argument("--output", type=Path, required=True, help="absolute new .conf file in a private directory")
    args = parser.parse_args()
    try:
        render(args.host, args.output)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError, prepare.Refused):
        raise SystemExit("HOLD Review the account host and private destination. Leave any output offline.") from None
    print("Rendered account HTTPS server include. Verify the complete configuration before activation.")


if __name__ == "__main__":
    main()
