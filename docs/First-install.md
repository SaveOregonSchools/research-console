# Set up your first Research Console site

The **combined installer** creates an administrator, prepares your modules and checks the files offline. For a first look without preparing data, choose training. You'll set your passphrase in the browser after connecting HTTPS.

**Already have accounts or cases?** Use [upgrade and recovery](Upgrade-and-recovery.md). This wizard creates a separate site.

## Get ready

- Use standard 64-bit CPython 3.14 with `venv` and `ensurepip` on Windows x64 or Linux x86-64 with glibc 2.28 or newer. Training requires Python's `sqlite3.Connection.serialize()` method.
- Use a complete runtime. A minimal Linux image needs the glibc compatibility libraries (including `libpthread.so.0`), TLS support, a CA bundle and the distribution's Python virtual environment package. Supply a DNS hostname, with a certificate that lists it under Subject Alternative Name.
- Use an unprivileged account. Obtain the combined `.pyz` and its trusted SHA-256 digest independently, or [build and verify the installer](Console-installation.md#rebuild-and-verify-the-installer).
- Reserve a hostname, trusted certificate and HTTPS proxy on port 443. Allow time to activate the account within 24 hours. Keep training separate from real sites.
- Prepare an **existing private parent folder** on local storage. Use a short absolute path without links. On Windows, check the owner and inherited permissions. Limit access to the setup account, SYSTEM and administrators. On Linux, own the folder and use mode `0700`. Prepare a separate protected parent for the database key if desired.

## Run setup

Run the whole block for your system in a private terminal. Substitute your installer path. Avoid redirection, terminal recording and screen sharing. The final one-time code grants control of the new site.

**Windows PowerShell**

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $bundle = 'C:\Kits\ResearchConsole.pyz'
  $expected = Read-Host 'Trusted installer SHA-256'
  if ((Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash -ne $expected) { throw 'Installer mismatch' }
  python.exe -IBS $bundle --setup
  if ($LASTEXITCODE -ne 0) { throw 'Keep any incomplete installation offline' }
}
```

**Linux**

```sh
(
  set -eu
  bundle=/srv/kits/ResearchConsole.pyz
  printf 'Trusted installer SHA-256 in lowercase > '
  read -r expected
  test -n "$expected" && test "$(sha256sum "$bundle" | cut -d' ' -f1)" = "$expected" || exit 1
  python3.14 -IBS "$bundle" --setup
)
```

## Choose what to install

| Choice | What to provide | What you get |
| --- | --- | --- |
| **1. Training** (default) | No datasets. Type `yes` to give the first administrator **User** access to both sample modules. The default is no. | Fictional Form 990, union and Oregon campaign records for [a guided investigation](Sample-investigation.md). Only the exercise reports have sample coverage. |
| **2. Your own data** | Select module numbers separated by spaces or commas, or enter `all`. Enter each publication's absolute path and release label. | The selected reports and a new private case library. The first administrator starts with dashboard access only. |
| **3. Your own data and document connections** (Linux) | Check the [document backend requirements](Document-install.md) first. Select the library, legislative documents or both, then choose your reporting modules. | Adds the Console search, preview and download client for independently protected services. No collection permissions are granted automatically. |

For your own data, select only modules with [prepared publications](Console-installation.md#external-settings). For example, `1,2` selects Nonprofits and unions plus Oregon campaign finance. Supply three closed SQLite files (IRS, union and campaign records), each with a release label such as `2026-10`. Legislature and Education each need one SQLite file. Open source intelligence needs an owner-separated directory with a matching `.osint-release` label. Setup does not import raw files or schedule updates.

Follow [Bring your own data](Data-onboarding.md) to check each publication before installation. Setup also checks core tables, columns and required indexes, and warns about limited coverage. Confirm compatibility with known records after setup. For OSINT, keep the marker private (mode `0600` on Linux) and publish owner mappings for the new account IDs before opening captures. A module grant alone cannot transfer another account's captures.

Enter your private parent folder and press Enter to keep the keys under the same parent, or supply a second private parent. Enter the hostname alone (such as `console.example.org`) and a username (such as `alex`). Setup lowercases both. Use `:back` to return to the previous section or `:cancel` to stop.

Review the new folders, selected modules and grants. Enter `1` to revise data and modules, `2` for storage or `3` for site and administrator details. **Type `INSTALL` to write the files.** Pressing Enter without an answer at review cancels setup.

| New folder | Contents |
| --- | --- |
| `console` | Software, private Python environment and verified report candidate |
| `site` | Accounts, settings, client credentials, private cases and any training publications |
| `keys` | Database key, under the key parent you chose |
| `proxy` | A proposed nginx configuration for review |

Keep the printed activation code private. Record the embedded kit, host receipt and any sample manifest digests separately for [recovery](Upgrade-and-recovery.md#keep-a-recovery-set). The original installer and the embedded kit can have the same filename and will have different digests. If setup stops midway, keep the partial files private and offline. Review the failure before retrying with fresh locations.

## Connect the site

The site is still offline. Have the server operator complete these steps. Setup already initialized the accounts and rendered the proxy configuration.

1. Review `proxy/nginx.conf` and the [network restrictions](Console-installation.md#firewall-and-service-access). Choose the deployment path before starting services.

   - **Isolated training only** · On a private, loopback-only test machine with exclusively fictional users, publications and case notes, the foreground supervisor runs both workers under one account with shared file access. Never expose this pair on a network.
   - **Real data or network access** · Require OS restrictions that prevent the report process from reading `site/accounts` and `keys`. Changing the worker's user ID alone can break private folder ownership checks. Test denial under the actual restricted service before allowing clients.
2. From the new `console` folder, verify the account setup and stage the private proxy key once. Substitute your paths. These examples use the same parent for all four folders.

   ```powershell
   & {
     $ErrorActionPreference = 'Stop'
     .\service\Scripts\python.exe -IB identity/setup_console.py verify --state C:/ConsoleLab/site --keys C:/ConsoleLab/keys
     if ($LASTEXITCODE -ne 0) { throw 'Account verification failed' }
     .\service\Scripts\python.exe -IBS deploy/single_host/profile.py stage-key C:/ConsoleLab/console/candidate/profile.json C:/ConsoleLab/proxy
     if ($LASTEXITCODE -ne 0) { throw 'Proxy setup failed' }
   }
   ```

   ```sh
   ./service/bin/python -IB identity/setup_console.py verify --state /srv/console-lab/site --keys /srv/console-lab/keys &&
   ./service/bin/python -IBS deploy/single_host/profile.py stage-key /srv/console-lab/console/candidate/profile.json /srv/console-lab/proxy
   ```

3. Keep `nginx-key.conf` private. **Recommended** · [Generate the HTTPS configuration and service plan](Service-setup.md). This includes host verification and replaces the remaining manual steps in this section. Use [training startup](Worker-startup.md) for fictional data or isolated services for real data. Then continue to [Sign in and open a report](#sign-in-and-open-a-report).

   **Manual alternative** · Use the [dedicated HTTPS server](Accounts-proxy.md#fresh-combined-site) with reviewed, protected copies of the includes. Validate the complete configuration before routing traffic.
4. From `console`, repeat the [host verification checks](Console-installation.md#verify-and-connect). Enter the recorded **embedded kit** and **host receipt** digests in lowercase. Keep the site offline if either check fails.

   ```powershell
   & {
     $ErrorActionPreference = 'Stop'
     $kit = (Resolve-Path -LiteralPath '.\ResearchConsole.pyz').Path
     $candidate = (Resolve-Path -LiteralPath '.\candidate').Path
     $kitPin = Read-Host 'Embedded kit SHA-256'
     $receipt = Read-Host 'Host receipt SHA-256'
     $release = @('--kit', $kit, '--sha256', $kitPin, '--target', $candidate, '--pin', $receipt)
     foreach ($step in 'verify', 'check') {
       .\service\Scripts\python.exe -IB deploy/console_install/prepare.py $step @release
       if ($LASTEXITCODE -ne 0) { throw "Host $step failed" }
     }
   }
   ```

   ```sh
   (
     set -eu
     printf 'Embedded kit SHA-256 > '
     read -r kit_pin
     printf 'Host receipt SHA-256 > '
     read -r receipt
     for step in verify check
     do
       ./service/bin/python -IB deploy/console_install/prepare.py "$step" \
         --kit "$PWD/ResearchConsole.pyz" --sha256 "$kit_pin" \
         --target "$PWD/candidate" --pin "$receipt"
     done
   )
   ```

5. Use the installed Python and a service supervisor to start both workers from `console`. For the [account service](Console-accounts.md#protected-services) on `127.0.0.1:5190`, replace `verify` in step 2 with `serve`. For the report worker on `127.0.0.1:15250`, use `-IB deploy/single_host/serve.py` followed by the absolute path to `candidate/profile.json`. Clear inherited `RC_*` settings. Confirm unsigned report requests are denied.

## Sign in and open a report

1. Open the activation address shown in the terminal. Enter the username and one-time code. Choose **Continue**, set a unique passphrase of 15–256 characters and select **Activate and sign in**. Two-step verification is optional and recommended for administrators.
2. If you need module access, open **Administration center → Users and access** and choose your username. Keep **Research Console** checked. Check the box for each required module and leave its role set to **User**. For training, check **Nonprofits & unions** and **Oregon campaign finance**. Review all assignments before selecting **Save access**. Saving replaces the full set.
3. Return to **Dashboard**. On a training site, look for **Fictional training data** and expand **Try a first investigation**. Open **Contractors and officers** and [find the fictional contractor](Sample-investigation.md#your-first-two-citations) for EIN `000000001` in 2024. On a real site, verify a known record, a denied source and private case access before wider use.

If your activation code expires, follow [account recovery](Console-accounts.md#operational-recovery) for the verified site. Keep the existing installation intact.
