# Rehearse sign-in with the combined installer

The sign-in lab in the source checkout (`tests/identity_signin_lab.py`) builds a new combined installer, activates a temporary account and follows a fictional Form 990 contractor into Oregon campaign finance. Run it only on an isolated test machine. It requires no existing site, access tokens or user data.

To rehearse switching releases, use the [offline upgrade and recovery lab](Upgrade-and-recovery.md#run-the-disposable-rehearsal). It uses the same wheel sets and private parent. It requires no OpenSSL executable or listening ports.

## Prepare

- Use a reviewed checkout, standard 64-bit CPython 3.14 with `venv`, `ensurepip` and `sqlite3.Connection.serialize()`, and a trusted local OpenSSL executable. Use Windows x64 or Linux x86-64 with glibc 2.28 or newer.
- Use an unprivileged account. Choose a private local parent outside existing installations. On Windows restrict access to the current account, SYSTEM and administrators. On Linux use mode 0700.
- Supply the original wheels named in [wheels.sha256](../deploy/console_install/wheels.sha256) and [identity.sha256](../deploy/console_install/identity.sha256) in separate directories. Include both platforms. The builder checks every required file and the bootstrap installs without a package index.
- Keep normal inbound restrictions in place. The lab needs only temporary IPv4 loopback listeners and connections. No DNS entry, machine certificate, system service or firewall change is needed.

Run one of the following from the checkout. Substitute your absolute local paths.

**Linux guided setup** exercises the [first installation wizard](First-install.md) in a private pseudo-terminal. The lab answers the prompts automatically. Keep the transcript private.

~~~sh
python3.14 -IBS tests/identity_signin_lab.py --guided \
  --parent /srv/console-lab --wheels /srv/kits/host-wheels \
  --identity-wheels /srv/kits/account-wheels --openssl /usr/bin/openssl
~~~

The lab chooses training and keeps the default Console-only grant. It checks that the installation folders are absent before confirming `INSTALL`. After setup it checks the host receipt, sample manifest digest, one-time activation code and rendered `nginx.conf`. It leaves the proxy key unstaged. It also checks which training links appear before grants, with both grants and after withdrawing campaign access.

**Manual initialization** runs on Windows or Linux. On Linux omit `--guided` from the command above. This mode installs the software with `--home`, initializes the account with the sample option and prepares the report host separately. The activation code travels through a private pipe.

~~~powershell
python -IBS tests/identity_signin_lab.py --parent C:/ConsoleLab --wheels C:/Kits/host-wheels --identity-wheels C:/Kits/account-wheels --openssl C:/Tools/OpenSSL/bin/openssl.exe
~~~

## Checks

1. Build and verify the archive. Install a private service environment using the selected approach. Verify the account setup and check the two-module host.
2. Use a temporary client trust context, a one-day certificate for a reserved test hostname and a cookie jar. Verify the unsigned landing redirect. Activate the account, sign out and enter the password on the normal sign-in form. Confirm the old `/usermgr/` entry returns to the dashboard. Every browser request uses the same HTTPS origin on 443.
3. Confirm an account manager initially has no financial report access. Grant the two **User** roles in Administration. Read F1 and transaction 102 through the protected report forms and save their citations together.
4. Stop both service processes. Start new processes on different temporary listeners using the same installation, account store, keys and cases. Reopen the case with the original session. Withdraw the campaign role, check that the mixed case and combined search disappear, reject an outstanding print request, and confirm IRS access remains.
5. Restore the role, reopen the case and sign out. Stop the services and verify the fictional publications. A successful run exits with status zero. The temporary tree is removed on normal exit. Treat any interrupted run's files as private.

## Boundaries

The installed account and report applications run in separate Waitress processes on temporary IPv4 loopback ports. The browser substitute and the report service use Python’s SSL MemoryBIO to exchange HTTPS records with a test proxy in memory. This keeps the private certificate chain inside the rehearsal. Hostname and issuer verification remain enabled. Actual HTTP requests reach both Waitress processes over loopback, including the native grant checks. The exercise uses real session cookies, account-directory responses, case storage and citation tickets. It creates no permanent accounts or trust entries.

The HTTP client submits forms without a graphical browser. A test proxy models the relevant route and authorization checks. This rehearsal cannot establish the behavior of TLS over a network socket, a production proxy, DNS, antivirus interception, firewall, system trust store, real browser policies or service supervisor. The disposable manager uses passphrase-only setup. Verify authenticator enrollment, production routing and recovery separately.

## Rehearse the combined nginx site on Linux

The optional Linux edge test in the source checkout (`tests/identity_edge_lab.py`) exercises the generated combined nginx site using a previously verified installer. Use a disposable, unprivileged Linux x86-64 environment with only the loopback network interface. Reserve loopback ports 443, 5190 and 15250 inside the isolated namespace. Use a private hosts file mapping `console.invalid` only to `127.0.0.1`. Provide an empty private temporary directory at `/tmp` that permits execution, CPython 3.14 with venv and ensurepip, OpenSSL, and nginx with TLS, PCRE and the HTTP authorization request module. Allow binding port 443 only inside this disposable namespace. Never change the main system configuration, hostname mappings or trust store for this exercise.

Mount the two trusted lab scripts and the verified installer read-only. Supply the independently recorded installer digest and embedded kit digest. For example, run the following **inside** the private environment.

~~~sh
python3.14 -IBS /run/edge-lab/identity_edge_lab.py \
  --installer /run/edge-lab/ResearchConsole.pyz \
  --pin "$INSTALLER_SHA256" --kit-pin "$KIT_SHA256" \
  --openssl /usr/bin/openssl --nginx /usr/sbin/nginx
~~~

The exercise validates the combined server and private key includes, starts one HTTPS listener with a temporary certificate, and runs the actual account and report commands on their normal loopback ports. It checks fixed shortcuts, an exclusive report listener, rejection of untrusted forwarding, duplicate Host and Origin fields, unexpected routes and mismatched form origins. An account manager activates the site, grants specific financial modules and saves two citations. A second user has both source grants but cannot see the manager's case. The manager registers two fictional search connections using manual enrollment and a single-use token. The test verifies token replay denial, approval, separate assignments, launch redirects and withdrawal. It never follows the redirects to search engines.

With the services stopped, the test moves only its temporary fictional state and keys aside, restores byte-checked copies at the same paths, verifies the account store, immediately restarts both services and nginx, and checks the original session, citations, revocation and logout. A successful check does not certify external firewall rules, the live certificates, collection backends or production backup restoration.

The final succession check refuses demotion of the only enrolled manager, promotes the enrolled second user from the local operator, and proves the successor can sign in and administer users without an automatic dashboard grant. It then demotes the original manager, verifies only that account loses its session and checks that its case remains available after signing back in with the original source grants.
