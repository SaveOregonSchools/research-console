# HTTPS routing for Research Console

New combined installations use **one nginx HTTPS server on port 443**. The [profile renderer](../deploy/single_host/profile.py) includes the [account routes](../deploy/console_install/accounts_proxy.py), private grant check and report locations in one file. The operator still supplies TLS, network restrictions and service supervision. Rendering never starts a listener, changes a firewall or reloads nginx.

## Fresh combined site

For guided installations [generate the dedicated HTTPS servers](Service-setup.md) after staging the key. Include the generated `https.conf` once at the **http** level. It loads the appropriate server include itself. The instructions below cover manual placement.

With `--setup`, the wizard already rendered `proxy/nginx.conf`. Follow [Connect the site](First-install.md#connect-the-site) and skip the manual render step. For a manual installation, follow [Verify and connect](Console-installation.md#verify-and-connect) from the verified combined installer home. Render into a new absolute directory under a private parent.

Inspect `nginx.conf` before running `stage-key`. Stage the generated `nginx-key.conf` under the same protection as the report proxy credential. Include **only** `nginx.conf` in your dedicated server. It refers to the key file by its absolute path.

- The bare hostname goes to `/usermgr/`. With a Console grant, sign-in opens the dashboard. The account service repairs the session cookie only on an authorized launch. Users can still view assigned external connections through `/connections`.
- Fixed shortcuts such as `/dashboard`, `/cases`, `/campaign-finance`, `/admin` and `/documents` accept only GET and HEAD without arguments. They redirect locally. Each destination checks current permissions. Document launches continue to the independently protected search origins.
- The report location checks the original URI against installed routes, verifies the browser Origin for forms and asks the private account service for authorization. Only after validating the public origin does nginx translate the Host and form Origin for the report worker. Its logical registration still uses 8453. Leave that network port closed. Keep the real loopback listeners private.

## Existing split sites

For a site with an explicit separate report origin, retain the account-only server include on 443 and the report include on its original port. The following command is only for that split configuration. It reads no account settings, credentials, sessions or databases.

Use the trusted source checkout or combined installer home. Give the exact lowercase DNS name used at account setup, without a scheme, port or trailing slash. Choose an unused absolute `.conf` file under an existing private local directory. On Windows restrict the directory ACL to the current owner, administrators and SYSTEM. On Linux use mode 0700 as its owner.

~~~powershell
python -IBS deploy/console_install/accounts_proxy.py --host console.example.org --output C:/ConsoleStaging/accounts.conf
~~~

The renderer checks ownership and permissions and refuses replacement. Inspect the result offline. Keep any incomplete file out of service.

## Intended placement

- Include the reviewed file inside a **dedicated** TLS server listening on the intended private address on port 443. Configure the same server name, matching certificate chain and key, TLS policy, network access policy and default-host rejection separately. Use a protected configuration location readable by nginx. Do not combine this include with other locations or rewrites.
- Connect directly to this edge. It treats the socket peer as the client for sign-in throttling. Inherited real-IP rewrites, untrusted outer proxies, header injection, caching, debug logging or URI changes can invalidate that assumption. Inspect inherited settings too.
- The account entry is `/usermgr/login`. Activation, sign-out, account management, scoped launches and the four static assets use explicit paths. The renderer checks the original method and URI including supported form queries. Extra query parameters, encoded aliases and `/internal/` receive no upstream access.
- Machine callers use bearer-authenticated JSON POSTs for registration, revalidation or the Console directory. The directory also requires a fresh nonce. The include rejects browser cookie and origin values on these calls. Client-supplied forwarding, identity and proxy credentials are refused. Keep the application’s own validation in place. No application secret belongs in this include.
- Only the account service receives account requests on IPv4 loopback port 5190. Restrict local callers at the operating-system boundary. The report host still needs its own [Console listener and private proxy credential](Console-installation.md#verify-and-connect), access to the grant checks and HTTPS directory reachability. Protect each additional connected application and each document search independently.

## Before routing traffic

1. Check the complete candidate with the target nginx binary and its configuration test mode. Review actual TLS identity, ports, inherited directives and request limits. The fast tests exercise the matching rules. The optional [Linux rehearsal](Identity-signin-lab.md) also starts nginx with the generated combined configuration.
2. In a separate test installation verify unsigned denial, account activation, scoped cookies, ordinary sign-in, optional two-step challenges, sign-out, grants and revocation. Inspect responses for secure cookies, CSP, private cache policy, redirects and referrer policy. Verify machine endpoints reject unauthenticated or browser requests and accept the intended authenticated clients. Test duplicate and empty headers with the actual edge, since server versions differ in how they expose them.
3. Confirm requests to internal checks and unexpected paths fail from clients. Repeat the [sign-in rehearsal](Identity-signin-lab.md) checks through the actual HTTPS proxy before any cutover. Keep the previous reviewed configuration available for reversal. If a check fails, leave the candidate offline.

When [switching report releases](Upgrade-and-recovery.md#before-switching), render the configuration from the exact candidate profile. Regenerate the proxy after a module disable or any change in selected routes. A rollback uses current grants and module states. An earlier proxy configuration may offer obsolete routes.
