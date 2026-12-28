# Configure HTTPS and services for a new site

Use this guide after **step 2** of [Connect the site](First-install.md#connect-the-site). Keep the site offline. Verify the original installer independently and protect the extracted software. Keep the embedded kit and host receipt digests from setup. Neither digest authenticates all installed scripts. Do not run the installer as root.

| Goal | Choose |
| --- | --- |
| Try fictional data on a private test machine | Loopback plan and [supervised training workers](Worker-startup.md) |
| Start automatically on a dedicated Linux host | [Linux services](#linux-services) with systemd and proposed nftables restrictions |
| Connect protected document services from Linux setup option 3 | [Optional document connections](Document-install.md) with separate grants and download origins |
| Prepare a managed HTTPS front end with your own service manager | [Custom supervisor](#custom-supervisor) |
| Update a site with accounts or cases | [Upgrade and recovery](Upgrade-and-recovery.md) |

The generator checks the fresh installation, receipt, account store, staged proxy pair and TLS certificate before writing a new private review folder. It never enables a service or executes a firewall command. No private keys are copied into the plan. It does not register document searches or schedule data updates.

## Prepare the connection

- Use a dedicated DNS hostname with a matching certificate subject alternative name. The client must send SNI. Obtain the PEM certificate chain with the leaf first and a matching private PEM key. Protect the unencrypted key. Use ordinary local files without links, outside the installation, data and review directories. On Linux the key must have mode `0600` or `0400`. On Windows restrict its ACL to the operator, administrators and SYSTEM.
- Use a private IPv4 address on the host and repeat `--allow` for each approved CIDR. Always include the host's own address because the report service checks the account directory through HTTPS. Use `/32` for one client. Only loopback, private LAN and shared-address overlay networks are supported. Keep loopback separate. Avoid inherited proxies or address rewriting.
- Run in `console` with its service interpreter. For a separately stored database key add `--keys` with the absolute path to the **keys folder**. Use the same setting for [worker commands](Worker-startup.md). Use an unused output name below an existing private directory.
- The generator verifies the certificate name, key pairing and handshake against the supplied files in memory. Verify the actual trust chain from the report service and client devices separately. Never disable verification. Use nginx with SSL, `ssl_reject_handshake`, `geo` and `auth_request` support.

## Loopback training

Use a private, isolated machine. Resolve the training hostname to the local loopback address only in that environment. Update the paths in one example. Supply your own independently recorded digests in lowercase.

~~~sh
(
  set -eu
  printf 'Embedded kit SHA-256 > '
  read -r kit
  printf 'Host receipt SHA-256 > '
  read -r receipt
  ./service/bin/python -IB deploy/console_install/services.py --sha256 "$kit" --pin "$receipt" \
    --listen 127.0.0.1 --allow 127.0.0.1/32 --certificate /srv/lab/tls.crt \
    --private-key /srv/lab/tls.key --output /srv/lab/review
)
~~~

~~~powershell
& {
  $ErrorActionPreference = 'Stop'
  $kit = Read-Host 'Embedded kit SHA-256'
  $receipt = Read-Host 'Host receipt SHA-256'
  .\service\Scripts\python.exe -IB deploy/console_install/services.py --sha256 $kit --pin $receipt --listen 127.0.0.1 --allow 127.0.0.1/32 --certificate C:/ConsoleLab/tls.crt --private-key C:/ConsoleLab/tls.key --output C:/ConsoleLab/review
  if ($LASTEXITCODE -ne 0) { throw 'Keep this installation offline' }
}
~~~

Review `network.txt` and `https.conf`. For an unprivileged test proxy, include only the absolute path of `https.conf` inside the dedicated nginx **http** context. It defines the servers and references the original proxy pair and training certificate. Keep the default server free for this site. For a privileged nginx master use the protected managed layout below. Test the configuration with `nginx -t` using the actual configuration file and prefix. Start the [training workers](Worker-startup.md), then the test proxy. Finish the [connection checks](#connection-checks). The [clean installation rehearsal](Clean-install-lab.md) automates this on isolated Linux.

## Linux services

Use a dedicated unprivileged installation account, a separate existing nginx worker account and persistent folders such as `/srv/console-lab`. Keep service paths free of spaces and outside home, run and temporary directories. Use a systemd host supporting mount namespaces and socket bind restrictions. The sample generates a plan for one private address. Replace it with the intended address. If another machine will connect, add its approved client range.

~~~sh
(
  set -eu
  printf 'Embedded kit SHA-256 > '
  read -r kit
  printf 'Host receipt SHA-256 > '
  read -r receipt
  printf 'Private host IPv4 address > '
  read -r address
  ./service/bin/python -IB deploy/console_install/services.py --sha256 "$kit" --pin "$receipt" \
    --listen "$address" --allow "$address/32" --proxy-user www-data \
    --certificate /srv/tls/fullchain.pem --private-key /srv/tls/tls.key \
    --output /srv/console-lab/review
)
~~~

Have the administrator check each generated file before activation. Stop if any target name, port, unit, firewall table or protected directory is already in use. Keep the prior network configuration and a separate administrative connection available.

1. Review both service files. Verify the numeric UID, all absolute paths and the two worker write locations. The account worker writes only to `site/accounts` within the application. The report worker writes to `site/cases`. It checks account and key denial and verifies the pinned release before starting. Systemd restarts either worker on failure with a bounded retry rate. Changes to the release or module selection require a fresh review. Never restore an old selection just to restart.
2. Review the generated nginx routes, credential path, client networks, TLS policy and redirects. In a **new**, root-controlled `/etc/research-console` directory install protected copies of `https.conf` and `nginx.conf` from the plan, `nginx-key.conf` from the staged proxy folder and the certificate and key as `fullchain.pem` and `tls.key`. Keep the directory and files private to the trusted nginx master. Review the copied bytes before use. Secure the original TLS key outside worker access. Include only `/etc/research-console/https.conf` in the dedicated nginx `http` context. Never include a worker-writable file in a privileged server. Keep document services on their own existing origins.
3. Validate the units with `systemd-analyze verify` and the complete nginx configuration with `nginx -t`. Check that the OS can enforce all unit directives. Test `nft --check --file restrict.nft` against the intended ruleset. Review the file with the network administrator. It adds a dedicated `inet research_console` table with drop rules only. It limits worker ports to loopback and restricts local connections by process UID. It does not override a default deny rule. If necessary, permit only the listed clients to reach this address on TCP 443 in the existing policy. Leave 8453 closed. Check any stricter existing restrictions, routing and local client identity. Apply the reviewed restrictions before accepting traffic and ensure they persist on reboot.
4. Use the generated filter service for a fresh, dedicated host with `/usr/sbin/nft`. Install the reviewed `restrict.nft` file under `/etc/research-console` as root, accessible only to root. Let this service be the sole loader of this table. If your firewall manager already handles it or reloads the entire ruleset, stop and integrate its policy separately before enabling the workers. Never flush existing rules.
5. Install reviewed, root-owned copies of all three units under `/etc/systemd/system`. Use `systemctl daemon-reload`, then `systemctl enable --now research-console-filter.service research-console-accounts.service research-console-reports.service`. Confirm all three are active. The workers require a successful filter start. The filter validates and creates a new table once per boot. A duplicate table or missing configuration prevents startup. Check the actual rules with `nft list table inet research_console`. Only then enable the dedicated nginx configuration. Keep unrelated sites untouched.
6. Repeat the connection checks after reboot and after firewall changes. The filter unit does not monitor rules removed by another process. Do not restart it over an existing table. Stop the two workers and isolate the proxy before a planned policy replacement.

## Custom supervisor

For a managed proxy on either platform add `--edge-root` with the final absolute protected directory in place of `--proxy-user`. Install the five protected files listed in Linux step 2 under that directory. This mode supplies nginx configuration and a network checklist. Set up the worker commands and isolation described in [Connect the site](First-install.md#connect-the-site) using the host's service manager. Test restart on failure and coordinated stop. On Windows this remains an operator-managed step for real sites. The foreground supervisor intentionally accepts fictional training sites only.

## Connection checks

1. Verify both private listeners are bound only to IPv4 loopback. For the foreground training pair, confirm that even the HTTPS listener is on loopback and that the machine is isolated and contains only disposable test material. The pair shares filesystem access.
2. For **all real data or network sites**, test the report worker under its actual restrictions before allowing clients. Require read denial on `site/accounts/users.db`, `keys/usermgr.key` and the private TLS key. Test access without displaying file contents. Confirm the worker can still read its publications and client credentials and write private cases.
3. Verify the allowed and denied client paths, host name, trust chain, internal URL denial and unsigned report denial. Follow [Sign in and open a report](First-install.md#sign-in-and-open-a-report) to activate, grant and test access. Verify a report and save a case. Recheck the case, current session and withdrawn access after restart. A form in progress may require reopening. Keep the installation offline if any applicable check fails.

## Reversal

Before activation, discard only the unused review folder. After activation, drain this site's traffic, disable only its newly installed proxy configuration and stop its two workers. Disable their startup and then the new filter service. Stopping the filter leaves its rules intact. After confirming the listeners are gone, inspect the dedicated table and remove only this installation's verified rules and new unit files. Reload the systemd configuration. Revert any site-specific persistent network changes. Preserve all state, publications, receipts, keys and protected backups. Follow [recovery](Upgrade-and-recovery.md) before restoring any prior installation.
