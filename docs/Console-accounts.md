# Set up Research Console accounts

The combined offline installer includes sign-in, registration, account recovery and the authenticated module directory. One site can run multiple restricted processes. Keep account storage and keys inaccessible to report, collector and external app processes. The existing /usermgr/ protocol and cookie paths allow upgrades without changing browser sessions.

The account component incorporates User Manager at revision `60b4a022d5014f306842d6362cb02b0b9d226b78` under the GNU AGPL v3. It includes the Console directory, integrated administration and scoped launches. Keep the corresponding source and license available with the release.

**First installation** · The [guided setup](First-install.md) creates the first account manager and gives you a one-time activation code. After setup, continue with [Connect the site](First-install.md#connect-the-site). Skip `init`. Only the wizard's training option can offer the first manager explicit User assignments for both fictional modules.

For manual installation, use a verified combined installer with the account dependencies. Run its `--home` option in an unused directory without `--config` first. Follow [the installation guide](Console-installation.md) for supported platforms and bundle verification. Use an unprivileged service identity and three separate protected locations for software, state and keys. Prepare private parent directories first. Restrict access on Windows to the intended owner, SYSTEM and administrators. On Linux use mode 0700.

## New site

From a private terminal inside the new software home, use the installed Python interpreter. Substitute the final DNS name covered by your certificate. Replace service/Scripts/python.exe with service/bin/python on Linux.

~~~powershell
$py = '.\service\Scripts\python.exe'
$site = @('--state', 'C:\ConsoleState\site', '--keys', 'D:\Restricted\site')
& $py -IB identity/setup_console.py init @site --host console.example.org --username initial-manager --modules irs990 cfor
if ($LASTEXITCODE -ne 0) { throw 'Check the private roots before retrying' }
& $py -IB identity/setup_console.py verify @site
if ($LASTEXITCODE -ne 0) { throw 'Keep the account service offline' }
~~~

Use `--sample` in place of `--modules` for an isolated fictional investigation. Use fresh roots, a distinct host and isolated service environment. The sample option builds three publications for two modules and writes their paths into `host.json`. The [sample guide](Sample-investigation.md) lists the expected findings. On a real site, supply each selected publication in the sources object in `host.json` before preparing the module host.

Keep the 24-hour, single-use activation code in that terminal until HTTPS is ready. There is no default password. Manual `init` gives the first manager Console User access only. Grant individual module roles under Administration after activation. Registering a module does not assign source permissions.

For the five built-in report modules, grant both **Research Console** and the chosen modules. Visit the bare HTTPS hostname on port 443. Signed-in users with Console access reach the dashboard, including from old `/usermgr/` bookmarks. Users without that grant retain access to their assigned connections. **My modules and connections** opens the permitted list explicitly at `/connections`. Built-in reports open under `/research-console/module/` on the same site.

The generated `identity.json` sets `site_443` to true. In `host.json`, `manager` and `origin` use the same bare HTTPS origin. Keep the distinct logical registration paths and port numbers in the private policy. They identify services during grant checks. No inbound ports are needed for these five report modules or for the internal Console registration on 8453. Legacy installations without the flag keep their separate report origin. The verify command checks that the two files agree.

## Protected services

Use the installed interpreter and the same `--state` and `--keys` as the verified account setup. Configure your supervisor to run the equivalent of this command from the installed software home.

~~~powershell
& $py -IB identity/setup_console.py serve @site
~~~

Keep the account worker on 127.0.0.1 port 5190. Limit callers to the trusted proxy and grant collector at the OS boundary. The [combined proxy](Accounts-proxy.md) routes the approved `/usermgr/` requests here. It preserves the canonical host, method, original request path, permitted query, form body, cookies and Origin. The machine APIs receive the appropriate Authorization and directory nonce. Browser credentials are rejected on those APIs. A separate loopback worker serves `/research-console/` after authorization. Never expose internal checks or either worker directly. Test unauthenticated denial, sign-in, grant removal and logout.

Reserve a separate same-host HTTPS port and one top-level path for each additional connected application. An operator must protect the upstream first and add its path and distinct port to the ports object in the private identity.json while offline. Use the approved path in Administration. Never point an arbitrary URL at an internal service or expose an unprotected backend. Both document search registrations require separate checks and grants. See Admin-center.md for registration steps.

## Operational recovery

Make a separate protected recovery copy of the database key. Back up the closed encrypted account store, configuration, client credentials, private cases and matching publications together. Verify recovery on a disconnected copy. Never initialize over an existing installation. Preserve the installation UUID and grant bindings through normal upgrades. For lost files or an unavailable key, follow [closed backup recovery](Upgrade-and-recovery.md#recover-from-a-closed-backup).

Use recover with --username from the same private terminal for a verified individual who has lost access. This removes that user's factor and sessions and issues a one-use setup code. It retains their roles. To change administrators, enroll a successor and use promote with --username, confirm access and then demote the predecessor. The last enrolled manager cannot be demoted. Secure access to this operator is administrative authority. A lost encryption key requires restoration from the protected copy.

~~~powershell
# Use the service interpreter, state and key locations for this one installation.
& $py -IB identity/setup_console.py recover @site --username verified-manager
# As a separate operation, after the successor has completed enrollment
& $py -IB identity/setup_console.py promote @site --username successor
# Confirm the successor can sign in and manage users before demoting the predecessor.
& $py -IB identity/setup_console.py demote @site --username verified-manager
~~~

These are independent operator actions. A forgotten passphrase and a staff departure call for different actions. Promote an existing verified, enrolled successor when the original manager has left. Document the change and disable the former account if appropriate. Do not share or reuse the departed manager’s login.

No service, firewall rule, proxy, real import or scheduled update is installed by these commands. Leave partially prepared sites offline. Do not copy any demonstration identity or case into a live deployment.
