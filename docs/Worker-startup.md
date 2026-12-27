# Check and run the training workers

Use the [first installation wizard](First-install.md) in a private directory. Complete the account verification and proxy key staging steps. Then review the [service configuration](Service-setup.md). You still need a trusted HTTPS proxy and local access restrictions.

**`check`** verifies a fresh guided installation with either data choice. It checks the embedded kit and host receipt against your retained digests, the installed report host and selected modules, the encrypted account store, the private folders and both nginx includes. It opens no listeners. Keep the original trusted installer and protect all installed software from other users. These two digests identify the report kit and host configuration. They do not authenticate the entire software tree.

**`run`** repeats those checks and starts both workers for a dedicated fictional training installation. Both run under your account and share its filesystem permissions. Use this only on a private test machine with fictional accounts and case notes. For a real site use [separately restricted services](Service-setup.md) and verify that reports cannot open the account database or its key.

## Start

From the installed `console` directory, enter the independently recorded **embedded kit** and **host receipt** SHA-256 values in lowercase. If your key directory is elsewhere, add `--keys` and the absolute path of the directory containing `usermgr.key` to both commands. To check a site without starting either worker, run the first command only.

**Windows PowerShell**

~~~powershell
$kitPin = Read-Host 'Embedded kit SHA-256'
$receipt = Read-Host 'Host receipt SHA-256'
.\service\Scripts\python.exe -IB deploy/console_install/workers.py check --sha256 $kitPin --pin $receipt
if ($LASTEXITCODE -ne 0) { throw 'Keep the site offline' }
.\service\Scripts\python.exe -IB deploy/console_install/workers.py run --sha256 $kitPin --pin $receipt
~~~

**Linux**

~~~sh
printf 'Embedded kit SHA-256 > '
read -r kit_pin
printf 'Host receipt SHA-256 > '
read -r receipt
./service/bin/python -IB deploy/console_install/workers.py check --sha256 "$kit_pin" --pin "$receipt" &&
./service/bin/python -IB deploy/console_install/workers.py run --sha256 "$kit_pin" --pin "$receipt"
~~~

For the [isolated Linux rehearsal](Clean-install-lab.md), the report worker can use a training certificate authority supplied through `SSL_CERT_FILE`. Point it only at a single trusted local public PEM certificate in an absolute, operator-controlled `.crt` or `.pem` file with no links. Unset the variable in ordinary use. The account worker receives no certificate override.

## Confirm and stop

- Wait for **READY Research Console workers**. This means the account health check passed and the report worker denied an unsigned request. Both listen only on IPv4 loopback, on ports 5190 and 15250 respectively. Keep both private. Test actual HTTPS, sign-in, source access and revocation separately.
- Route the browser through the reviewed HTTPS site on port 443. The foreground command leaves the proxy, firewall, operating system startup, datasets and scheduled jobs alone.
- If a worker exits, its partner stops. The supervisor rechecks the site before trying to start both again. It allows two retries per invocation. Changed selections, mismatched settings or occupied ports can halt startup earlier. Check the reported issue before retrying. Use [upgrade and recovery](Upgrade-and-recovery.md) for existing or changed installations.
- Before stopping, finish reviews and save work. Press **Ctrl+C** in the foreground terminal, or send SIGTERM to the supervisor on Linux. Wait for **Stopped Research Console workers**. Windows PowerShell can report an interrupted pipeline even after that message. Verify both listeners are gone before reusing the ports. A restart can invalidate in-progress forms. Reopen saved citations from **My cases**.
