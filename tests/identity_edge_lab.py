"""Opt-in Linux rehearsal of the installed services through nginx over TLS.

Use an unprivileged test identity inside a disposable loopback-only network
namespace with a private hosts entry for console.invalid. Never load a system
proxy configuration. The temporary authority is trusted only by test clients.
"""

import argparse
from contextlib import closing, contextmanager, ExitStack
import errno
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
import identity_signin_lab as lab


class Browser(lab.Browser):
    def connect(self, port):
        assert port == 443
        return http.client.HTTPSConnection(lab.NAME, port, timeout=30, context=self.context)


def digest(path):
    assert path.is_file() and not path.is_symlink() and path.stat().st_size < 32 * 1024**2
    return sha256(path.read_bytes()).hexdigest()


@contextmanager
def running(tmp, ports, *args, trust=False):
    env = lab.environment()
    if trust:
        env["SSL_CERT_FILE"] = str(tmp / lab.CERT)
    with subprocess.Popen(args, cwd=tmp, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL) as proc:
        try:
            for port in ports:
                for _ in range(200):
                    if proc.poll() is not None:
                        raise AssertionError("Listener startup failed")
                    try:
                        with socket.create_connection((lab.LOOPBACK, port), timeout=1):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    raise AssertionError("Listener timeout")
            yield
            assert proc.poll() is None
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise


def config(tmp):
    # All files, including nginx client-body and upstream buffers, are private.
    blocks = ["daemon off;", "master_process off;", f"pid {tmp}/nginx.pid;", "error_log stderr crit;",
              "events {}", "http {", "access_log off;", "server_tokens off;"]
    for directive in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
        blocks.append(f"{directive}_temp_path {tmp}/{directive};")
    blocks.extend(["server {", "listen 127.0.0.1:443 ssl;", f"server_name {lab.NAME};",
                   f"ssl_certificate {tmp}/training.crt;", f"ssl_certificate_key {tmp}/training.key;",
                   f"include {tmp}/site/nginx.conf;", "}"])
    (tmp / "edge.conf").write_text("\n".join([*blocks, "}", ""]), encoding="ascii")


def boundaries(browser):
    # Even a second socket opting into immediate restart cannot share a
    # running listener or split the in-process request ticket store.
    with socket.socket() as other:
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            other.bind((lab.LOOPBACK, 15250))
        except OSError as exc:
            assert exc.errno == errno.EADDRINUSE
        else:
            raise AssertionError("Second report listener admitted")
    # Test ordinary configuration mistakes without any real credentials.
    for path, target in (
            ("/dashboard", lab.MOUNT + "/"), ("/login", lab.LOGIN),
            ("/nonprofits", lab.MOUNT + "/module/irs990"), ("/campaign-finance", lab.MOUNT + "/module/cfor"),
            ("/account", "/usermgr/account"), ("/admin", lab.MOUNT + "/administration"),
            ("/admin/modules", "/usermgr/apps"), ("/admin/users", "/usermgr/users"),
            ("/connections", "/usermgr/connections"), ("/documents", "/usermgr/connections"),
            ("/documents/filestore", "/usermgr/launch/filestore"),
            ("/documents/legislature", "/usermgr/launch/legiview-search"), ("/cases", lab.CASES)):
        browser.request(path, status=302, redirect=target)
    browser.request("/dashboard", {"action": "submit"}, status=403)
    for origin in (lab.ACCOUNT + ":8453", lab.ACCOUNT + ":8444", "null", None):
        with closing(browser.connect(443)) as conn:
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            if origin is not None:
                headers["Origin"] = origin
            conn.request("POST", lab.CASES, b"action=open", headers)
            with conn.getresponse() as reply:
                assert reply.status == 403
    for path, fields, accepted in (
            ("/usermgr/login", [("X-Forwarded-For", "192.0.2.1")], (403,)),
            ("/usermgr/login", [("Origin", lab.ACCOUNT), ("Origin", lab.ACCOUNT)], (400, 403)),
            ("/usermgr/login", [("Host", lab.NAME)], (400,)),
            ("/usermgr/login?next=/", [], (404,)),
            ("/usermgr/api/register", [], (403,)),
            ("/usermgr/users", [], (303,)),
            (lab.CASES, [("Authorization", "Bearer secret")], (403,)),
            (lab.CASES, [("X-RC-Directory-Nonce", "x")], (403,)),
            (lab.CASES, [("Origin", lab.ACCOUNT), ("Origin", lab.ACCOUNT)], (400, 403)),
            (lab.CASES + "?q=private", [], (403,)),
            ("/%64ashboard", [], (404,)), ("/login?next=/", [], (404,)),
            ("/documents/legislature?query=case", [], (404,)),
            ("/internal/check/research-console", [], (404,))):
        with closing(browser.connect(443)) as conn:
            conn.putrequest("GET", path)
            for name, value in fields:
                conn.putheader(name, value)
            conn.endheaders()
            with conn.getresponse() as reply:
                assert reply.status in accepted, (path, reply.status)
    print("PASS exclusive listener, HTTPS forwarding, duplicate Origin and Host, query and route checks", flush=True)


def connections(tmp, manager):
    # These ports are fictional. Stop at the launch response and never
    # contact an index or follow any URL supplied by a registration client.
    registry, users = "/usermgr/apps", "/usermgr/users"
    first, second = "filestore", "legiview-search"
    apps = {first: ("/sist2-api/", 8444), second: ("/legiview-search/", 8445)}
    for name, (path, port) in apps.items():
        page = manager.request(registry)
        assert path in page
        values = dict(app_id=name, path=path, name="Fictional search " + name)
        if name == first:
            manager.request(registry, dict(csrf=lab.field(page, "csrf"), method="manual", **values),
                            status=303, redirect=registry)
        else:
            invitation = manager.request(registry, dict(csrf=lab.field(page, "csrf"), method="token",
                                                         app_id=name, path=path))
            token = re.search(r'<code class="secret">([^<]+)</code>', invitation)[1]
            for status in (201, 403):
                with closing(manager.connect(443)) as connection:
                    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
                    connection.request("POST", "/usermgr/api/register", json.dumps(values), headers)
                    with connection.getresponse() as result:
                        assert result.status == status and not result.getheader("Set-Cookie")
        row = manager.request(registry)
        assert f'name="grant" value="{name}"' not in manager.request(users + "/new")
        manager.request(registry + "/" + name, dict(csrf=lab.field(row, "csrf"), action="approve"),
                        status=303, redirect=registry)
        manager.request("/usermgr/launch/" + name, status=403)
    member = "second-researcher"
    roots = ["research-console", "irs990", "cfor"]
    new = users + "/new"
    receipt = manager.request(new, dict(action="save", username=member, csrf=lab.field(manager.request(new), "csrf"),
                                        grant=[*roots, first]))
    code = re.search(r'<code class="secret">([^<]+)</code>', receipt)[1]
    other = Browser(tmp)
    activate, setup = "/usermgr/activate", "/usermgr/setup"
    other.request(activate, dict(csrf=lab.field(other.request(activate), "csrf"), username=member, code=code),
                  status=303, redirect=setup)
    other.request(setup, dict(csrf=lab.field(other.request(setup), "csrf"), password=other.password,
                              repeat=other.password), status=303, redirect=lab.LAUNCH + "?handoff=1")
    assert "Administration center" not in other.launch()
    other.request(registry, status=403)
    other.request(lab.NAME_REPORT)
    other.request(lab.PARTIES)
    assert lab.CASE not in other.request(lab.CASES)
    def assign(grants):
        target = re.search(r'href="(/usermgr/users/[0-9a-f-]{36})"><bdi>' + member + '</bdi>',
                           manager.request(users))[1]
        row = manager.request(target)
        manager.request(target, dict(action="save", csrf=lab.field(row, "csrf"), version=lab.field(row, "version"),
                                     grant=grants), status=303, redirect=users)
    for allowed, denied in ((first, second), (second, first)):
        if allowed == second:
            assign([*roots, second])
        path, port = apps[allowed]
        tiles = other.request("/usermgr/connections")
        assert "/launch/" + allowed in tiles and "/launch/" + denied not in tiles
        other.request("/usermgr/launch/" + allowed, status=303, redirect=f"{lab.ACCOUNT}:{port}{path}")
        other.request("/usermgr/launch/" + denied, status=403)
    assign(["irs990"])
    other.request("/usermgr/launch/irs990", status=403)
    other.request(lab.NAME_REPORT, status=403)
    other.logout()
    manager.case()
    print("PASS two users, owner isolation, token replay, approval, independent search launches and withdrawal",
          flush=True)
    return member, other


def succession(run, setup, roots, successor, manager):
    """Exercise the local operator and verify authority with normal HTTPS logins."""
    name, reader = successor
    center = "/usermgr/administration"

    def login(browser, username, *, dashboard):
        fields = dict(csrf=lab.field(browser.request(lab.LOGIN), "csrf"), username=username,
                      password=browser.password, app="")
        target = lab.LAUNCH + "?handoff=1" if dashboard else "/usermgr/"
        browser.request(lab.LOGIN, fields, status=303, redirect=target)
        if dashboard:
            browser.launch()

    try:
        run(*setup, "demote", *roots, "--username", lab.MANAGER, refused=True)
    except subprocess.CalledProcessError as exc:
        assert exc.returncode == 1 and exc.stderr.startswith(b"Setup refused.")
    else:
        raise AssertionError("Last manager could be demoted")
    run(*setup, "promote", *roots, "--username", name)
    login(reader, name, dashboard=False)
    reader.request(center)
    reader.request("/usermgr/launch/research-console", status=403)
    login(manager, lab.MANAGER, dashboard=True)
    manager.request(center)
    run(*setup, "demote", *roots, "--username", lab.MANAGER)
    manager.request(center, status=303)
    manager.request(lab.CASES, status=401)
    login(manager, lab.MANAGER, dashboard=True)
    manager.request(center, status=403)
    manager.case()
    reader.request(center)
    manager.logout()
    reader.logout()
    print("PASS last-manager refusal, enrolled successor, targeted session revocation and owner continuity",
          flush=True)


def restore(tmp):
    """Cold restore only this lab's fictional state at its bound locations."""
    for folder in ("state", "keys"):
        target = tmp / folder
        saved = tmp / ("closed-" + folder)
        assert target.resolve(strict=True) == target
        assert all(not item.is_symlink() for item in target.rglob("*"))
        target.rename(saved)
        shutil.copytree(saved, target)
        for item in saved.rglob("*"):
            if item.is_file():
                copy = target / item.relative_to(saved)
                assert not item.samefile(copy) and digest(copy) == digest(item)
    print("PASS detached copies of cold account state, keys, sample and cases", flush=True)


def exercise(tmp, options):
    def run(*args, refused=False):
        return subprocess.run(args, cwd=tmp, env=lab.environment(), check=True, timeout=420,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE if refused else
                              subprocess.DEVNULL if args[0] == options.openssl else None).stdout

    assert digest(options.installer) == options.pin
    installer = tmp / "site.pyz"
    installer.write_bytes(options.installer.read_bytes())
    assert digest(installer) == options.pin
    lab.certificate(tmp, options, run)
    home, state, candidate = tmp / "software", tmp / "state", tmp / "software/candidate"
    run(sys.executable, "-IBS", installer, "--home", home)
    kit = home / "ResearchConsole.pyz"
    assert digest(kit) == options.kit_pin
    python = home / "service/bin/python"
    code = run(*lab.command(python, "initialize")).decode("ascii").strip()
    assert code and len(code) <= 60
    private = state / "identity.json"
    settings = json.loads(private.read_bytes())
    settings["ports"].update({"/sist2-api/": 8444, "/legiview-search/": 8445})
    private.write_text(json.dumps(settings), encoding="ascii")
    setup = (python, "-IB", home / "identity/setup_console.py")
    roots = ("--state", state, "--keys", tmp / "keys")
    run(*setup, "verify", *roots)
    operator = (python, "-IB", home / "deploy/console_install/prepare.py")
    args = ("--kit", kit, "--sha256", options.kit_pin)
    run(*operator, "install", *args, "--config", state / "host.json", "--output", candidate,
        "--modules", "irs990", "cfor")
    receipt = digest(candidate / "prepared.json")
    run(*operator, "check", *args, "--target", candidate, "--pin", receipt)
    profile = candidate / "profile.json"
    for step in ("render", "stage-key"):
        run(python, "-IBS", home / "deploy/single_host/profile.py", step, profile, tmp / "site")
    config(tmp)
    command = (options.nginx, "-e", "stderr", "-p", str(tmp) + "/", "-c", tmp / "edge.conf")
    run(*command, "-t", "-q")
    print("PASS clean offline installation and one nginx HTTPS site on port 443", flush=True)
    browser = Browser(tmp)
    for restart in (False, True):
        with ExitStack() as stack:
            stack.enter_context(running(tmp, [5190], *setup, "serve", *roots))
            stack.enter_context(running(tmp, [15250], python, "-IB", home / "deploy/single_host/serve.py",
                                          profile, trust=True))
            stack.enter_context(running(tmp, [443], *command))
            if restart:
                browser.revoke()
                succession(run, setup, roots, successor, browser)
            else:
                boundaries(browser)
                browser.sign_in(code)
                browser.save()
                successor = connections(tmp, browser)
        if not restart:
            restore(tmp)
            run(*setup, "verify", *roots)
    run(*setup, "verify", *roots)
    print("PASS installed services and test proxy stopped, account and sample verified", flush=True)


def main():
    if not (__debug__ and sys.platform == "linux" and sys.flags.isolated and sys.flags.dont_write_bytecode
            and sys.flags.no_site and sys.version_info[:2] == (3, 14) and os.geteuid() != 0
            and {name for _, name in socket.if_nameindex()} == {"lo"}
            and {a[-1][0] for a in socket.getaddrinfo(lab.NAME, 443)} == {lab.LOOPBACK}):
        raise SystemExit("Use a private Linux loopback namespace, unprivileged CPython 3.14 -IBS and local hosts file.")
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("installer", "openssl", "nginx"):
        parser.add_argument("--" + key, type=Path, required=True)
    for key in ("pin", "kit-pin"):
        parser.add_argument("--" + key, required=True)
    options = parser.parse_args()
    for path in (options.installer, options.openssl, options.nginx):
        assert path.resolve(strict=True) == path and path.is_file()
    os.umask(0o077)
    with TemporaryDirectory(prefix="rc-edge-", dir="/tmp") as folder:
        exercise(Path(folder), options)


if __name__ == "__main__":
    main()
