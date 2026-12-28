# Install Research Console offline

The **combined installer** includes sign-in, an administration center, the report host and a private case library. Choose any of the five research modules. The full selection includes 60 reports across nonprofit and union filings, Oregon campaign finance, legislation, education and open source intelligence. Sign-in and report queries run in separate processes with separate access to storage.

**Setting up a new site?** Follow the [first installation wizard](First-install.md). Run the verified combined installer with `--setup` in a private terminal. Choose a [fictional training exercise](Sample-investigation.md) or bring prepared data for selected modules. The wizard prepares the software, administrator, report host and proxy configuration offline. It leaves service startup, TLS and network controls to the operator.

**Already running Research Console?** Start with [upgrade and recovery](Upgrade-and-recovery.md) to preserve existing accounts, settings, grants and evidence. A fresh installation creates new identities and a new case library.

## Prepare the host

- Use standard 64-bit CPython 3.14 on Windows x64 or glibc Linux x86-64, with `venv` and `ensurepip`. Use local storage, an unprivileged service identity and a protected parent directory. Use a short path on Windows.
- Obtain a combined installer and its SHA-256 independently or [build from a trusted checkout](#rebuild-and-verify-the-installer). Verify the digest **before** invoking the Python archive. Opening an installer with Python can execute code even when inspecting it.
- Reserve one hostname covered by a trusted certificate. A fresh combined installation serves sign-in, administration, reports and cases together on HTTPS port 443. Keep the backing listeners on IPv4 loopback. Reserve distinct protected origins for connected services.
- Keep settings, credentials, the encrypted account store, private cases and read-only snapshots outside the software home. On Windows restrict private folders and files to the relevant service identity, SYSTEM and administrators. On Linux use mode 0700 for private directories and 0400 or 0600 for private files. Exclude report and collector processes from the account store and its key. Keep the database key separately protected. Restrict changes to the program and registry.

## Firewall and service access

For a fresh guided installation, [generate the service plan](Service-setup.md) after staging the proxy credential. It prepares HTTPS settings and optional systemd units and firewall restrictions for review. Activation remains an operator step. Verify each path from the actual service identity with its configured network restrictions. Include rejection tests from untrusted clients.

| Caller | Required destination | Installation check |
| --- | --- | --- |
| Authorized clients | HTTPS on 443 for the combined site | Restrict traffic to intended networks. Verify the certificate, login redirect and separate grants on additional origins. Leave 8453 closed on a new site. |
| Trusted reverse proxy | Account service on `127.0.0.1:5190` and the selected Console loopback listener | Require the Console proxy credential. Limit local callers and reject requests to private routes at the edge. |
| Authentication proxy and report grant collector | `127.0.0.1:5190/internal/check/` | Test an assigned report and a denied report. The report host collects grants in this configuration. |
| Report host | HTTPS on 443 for `/usermgr/api/console-directory` | Verify certificate validation, the directory credential and account-specific module visibility. |

Do not expose internal listeners remotely. Protect other connected services, document previews and downloads independently. Keep a rollback plan for any operator-applied firewall changes and repeat the checks after service restarts.

## One offline installation

This is the manual alternative to the [wizard](First-install.md). If you completed guided setup, continue with [Connect the site](First-install.md#connect-the-site). Use the manual `--home` step alone when preparing a new software home for an [upgrade](Upgrade-and-recovery.md).

Use an unused home under a protected parent. These examples inspect the verified bundle before installing. Confirm that the output includes **Account service included** for the combined route. Use a private terminal and substitute your own absolute paths.

```powershell
$ErrorActionPreference = 'Stop'
$bundle = 'C:\Kits\ResearchConsole.pyz'
$pin = Read-Host 'Expected installer SHA-256'
if ((Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash -ne $pin) { throw 'Installer mismatch' }
$homeDir = 'C:\Console\version-1'
python.exe -IBS $bundle --inspect
if ($LASTEXITCODE -ne 0) { throw 'Inspection failed' }
python.exe -IBS $bundle --home $homeDir
if ($LASTEXITCODE -ne 0) { throw 'Leave this candidate offline' }
```

Equivalent Linux commands use the same bundle.

```sh
set -eu
bundle=/srv/kits/ResearchConsole.pyz
test "$(sha256sum "$bundle" | cut -d' ' -f1)" = "$EXPECTED_INSTALLER_SHA256"
python3.14 -IBS "$bundle" --inspect
python3.14 -IBS "$bundle" --home /srv/console/version-1
```

Record the **embedded kit digest** separately. It identifies the inner report package. Bootstrap creates a private service environment from the verified wheels. No package index or separate installation of the five original websites is needed.

1. Follow [Set up Research Console accounts](Console-accounts.md) to initialize fresh state and keys in separate protected locations. Use `--modules` with the desired module IDs, or `--sample` on a separate training site. Verify the account service. Keep the single-use activation code private.
2. For your own data, complete `sources` in the generated `host.json` using the [external settings](#external-settings) below. Keep the generated installation UUID and credential paths. Training mode fills these fields for you.
3. Prepare the report host with the matching modules and configuration. Use the installed interpreter from the new home. For a two-module PowerShell example, substitute the recorded inner digest and your settings path.

```powershell
Set-Location -LiteralPath $homeDir
$py = '.\service\Scripts\python.exe'
$kit = (Resolve-Path -LiteralPath '.\ResearchConsole.pyz').Path
$kitPin = Read-Host 'Embedded kit SHA-256'
$candidate = Join-Path $homeDir 'candidate'
& $py -IB deploy/console_install/prepare.py install --kit $kit --sha256 $kitPin --output $candidate --config C:/ConsoleState/site/host.json --modules irs990 cfor
if ($LASTEXITCODE -ne 0) { throw 'Leave this candidate offline' }
```

Save the printed **host receipt digest** independently. It covers the candidate configuration, catalog, selected revisions and upgrade baseline. The inner kit's `READY` marker covers only staging. Continue to [Verify and connect](#verify-and-connect).

**Existing compatible account service.** A site running reports on a separate HTTPS port can use the [report-only installer](Report-only.md). It must already provide login, grants and the authenticated Console directory. For a fresh report host, supply existing private settings and the selected modules with `--home` using `--config` and `--modules` to prepare the candidate in one step. Skip account initialization. Keep the original report origin, authentication, service restrictions and protected state in place. A shared site requires the combined bundle to render its proxy.

## External settings

For the combined installer, edit only `sources` in the generated UTF-8 `host.json`. The following example shows the full shape for a new Linux host. On Windows use absolute local paths such as `C:/ConsoleState/cases`. If configuring an external account service, use the registered report origin and generate a unique installation UUID once. Preserve its binding across upgrades and recovery. Never reuse the example UUID for a live system.

```json
{
  "origin": "https://console.example.org",
  "manager": "https://console.example.org",
  "installation": "42e0312f-e5f0-4156-912e-f091e3042102",
  "port": 15250,
  "proxy_file": "/srv/console-state/client/proxy.key",
  "directory_file": "/srv/console-state/client/directory.key",
  "cases": "/srv/console-state/cases",
  "sources": {
    "irs": {"path": "/srv/published/filings.db", "label": "filings-01"},
    "union": {"path": "/srv/published/unions.db", "label": "unions-01"},
    "cfor": {"path": "/srv/published/campaign.db", "label": "campaign-01"},
    "legiview": {"path": "/srv/published/legislature.db", "label": "legislature-01"},
    "edscanner": {"path": "/srv/published/education.db", "label": "education-01"},
    "osint": {"path": "/srv/published/owners", "label": "captures-01"}
  }
}
```

Each credential file must hold a different 43-character URL-safe token without a newline. Provision these privately with the trusted proxy and directory service. Supply only paths in the JSON. The case directory must already exist under the web identity and be separate from the registry, release, credentials and all snapshots. OSINT requires a published, owner-separated store with the matching release marker. A live collection directory is unsuitable. Keep raw uploads and collection profiles elsewhere.

To select only campaign finance and the legislature, use `--modules cfor legiview` and keep only those two sources in the JSON. The full list is `irs990 cfor legiview edscanner osint`. Include both `irs` and `union` for `irs990`. Supply exactly the selected source paths and release labels. Every relational input must be a distinct, closed local SQLite publication. The installer checks the setup without running user queries. Check each source’s actual schema, selected release and permitted reads separately.

## Verify and connect

Use `service/Scripts/python.exe` on Windows or `service/bin/python` on Linux under the new home. Run from that home. All input and output locations must be absolute. The PowerShell example continues with the variables from the installation step.

```powershell
$receipt = Read-Host 'Host receipt SHA-256'
$release = @('--kit', $kit, '--sha256', $kitPin, '--target', $candidate, '--pin', $receipt)
& $py -IB deploy/console_install/prepare.py verify @release
if ($LASTEXITCODE -ne 0) { throw 'Candidate verification failed' }
& $py -IB deploy/console_install/prepare.py check @release
if ($LASTEXITCODE -ne 0) { throw 'Keep the candidate offline' }
```

In a Linux shell set `$py` to the installed interpreter, `$kit` to the inner `ResearchConsole.pyz`, and `$kitPin` to its recorded SHA-256. Set `$candidate` to the new home’s `candidate` directory and `$receipt` to its independently recorded digest.

```sh
"$py" -IB deploy/console_install/prepare.py verify --kit "$kit" --sha256 "$kitPin" --target "$candidate" --pin "$receipt"
"$py" -IB deploy/console_install/prepare.py check --kit "$kit" --sha256 "$kitPin" --target "$candidate" --pin "$receipt"
```

The first command compares the release, registry, receipt, profile, files and metadata. The second also checks the service environment and any previous selection. An activated application still needs the correct authenticated gateway, current grants, working sources, backup coverage and a successful restore rehearsal.

For a fresh combined installation, `manager` and `origin` in `host.json` share a single public address. This selects [one HTTPS server include](Accounts-proxy.md). Keep the matching `site_443` setting in `identity.json`. Repeat account verification after entering your sources. Start the verified account service under a protected supervisor as described in [account setup](Console-accounts.md#protected-services).

1. Stage the proxy fragment using `"$py" -IBS deploy/single_host/profile.py render "$candidate/profile.json" "$privateProxy"` in a new private directory. Review the selected host, exact routes and listener. Run `stage-key` with the same arguments only in the protected proxy setup. It writes a private include. Keep it out of shared logs, repositories and public web roots.
2. Include `$privateProxy/nginx.conf` once inside a dedicated HTTPS server block on port 443. Use the matching certificate and nginx HTTP authorization request module. This file contains both account and report routes and references the private key include. Validate the complete configuration before routing. Keep the two independent SIST2 services and grants separate.
3. Run `"$py" -IB deploy/single_host/serve.py "$candidate/profile.json"` under the protected service supervisor with no inherited `RC_*` settings. One threaded Waitress process listens only on IPv4 loopback. Keep its port inaccessible from the network. The installer itself never opens a listener.
4. On a new site, activate the first account privately within 24 hours. Visit the bare HTTPS hostname and confirm the dashboard opens after sign-in. Use the [administration center](Admin-center.md) to grant source access. The initial manager receives Console access only unless you explicitly granted both training modules in the wizard. Verify login, independent source grants, denial, mid-session revocation, owner separation, a representative query and download for each selected source, and a saved citation in a disposable case. Verify backup and recovery. Check the complete candidate again immediately before routing.

For an existing split site, keep its explicit report origin such as `https://console.example.org:8453` and use the existing report port for step 2. Keep the [separate account include](Accounts-proxy.md#existing-split-sites) on port 443. An ordinary upgrade preserves that topology.

## Upgrade and rollback

Keep [a recovery set](Upgrade-and-recovery.md#keep-a-recovery-set), including the retained digests, before changing an installation. Follow the [PowerShell or Linux staging procedure](Upgrade-and-recovery.md#stage-a-compatible-upgrade) to build a compatible candidate in an unused directory. A [one-release rollback](Upgrade-and-recovery.md#roll-back-one-report-release) uses the preceding report code with current module states. Keep the latest accounts, cases and grant decisions in place.

For damaged or missing storage, follow [closed backup recovery](Upgrade-and-recovery.md#recover-from-a-closed-backup). A host receipt cannot restore evidence.

## Rebuild and verify the installer

Use a reviewed checkout and unmodified wheels for **both platforms**. Put the ten shared wheels listed in [wheels.sha256](../deploy/console_install/wheels.sha256) in one directory and the ten additional account wheels listed in [identity.sha256](../deploy/console_install/identity.sha256) in another. The manifests identify exact filenames and expected digests. Wheels are obtained separately. Supply absolute paths and an unused output ending in `.pyz`.

```sh
python3.14 -IBS deploy/console_install/bundle.py --wheels "$wheels" --identity-wheels "$identityWheels" --output "$output"
python3.14 -IBS deploy/console_install/bundle.py --verify --wheels "$wheels" --identity-wheels "$identityWheels" --output "$output"
```

Verification rebuilds and compares the complete installer byte for byte. Keep source bytes, Python and compression library versions stable. The bundle includes the code license, third-party notices and platform-specific wheel hashes. Omitting `--identity-wheels` from both commands deliberately builds the report-only variant.

Record the build environment along with the two digests. Use `python -IBS -c "import sys,zlib; print(sys.version, zlib.ZLIB_RUNTIME_VERSION)"` with your build interpreter. Windows and Linux may use different compression implementations even with the same Python minor version. A locally rebuilt installer and its compressed inner kit can each have a different digest. Always verify a downloaded artifact against the trusted digest for that exact build. Stop on a mismatch. For a separate local build, verify it again with the original build environment and retain its own installer and kit receipts.

For a separate disposable check, run `python3.14 -IBS tests/identity_bundle_lab.py --wheels "$wheels" --identity-wheels "$identityWheels" --parent "$privateParent"` using an existing private parent. This builds and installs into temporary storage and checks the fictional publications. The [sign-in rehearsal](Identity-signin-lab.md) additionally runs temporary loopback services and verifies activation, account permissions, a saved case, restart and revocation. Both checks run from the source checkout.

## Offer the matching source

When sharing the installer, make the corresponding source and build instructions available alongside it. Keep the original notices and all needed dependency sources available. For a modified network service, offer all users the source for that exact version. Build a clean archive from reviewed source, including your modifications and their dates. Exclude keys, profiles, datasets, authentication state, cases and internal Git history. Never expose the software home, workspace or an archive of a running installation.

To display **Research Console source code (ZIP)** on sign-in and report pages, place an operator-controlled U.S. ASCII file named `source-offer.json` beside `ResearchConsole.pyz` in the new software home before starting the workers. The file is optional for an unmodified evaluation. It is public information. Keep the same ownership and write restrictions as the installer.

~~~json
{"url":"https://releases.example.invalid/download/ResearchConsole-v1.0-rc.6-source.zip","sha256":"REPLACE_WITH_SOURCE_ZIP_SHA256","kit_sha256":"REPLACE_WITH_INNER_REPORT_KIT_SHA256"}
~~~

Use a direct HTTPS ZIP URL on a trusted download host with a lower-case DNS name, no credentials, explicit port, query, fragment or percent escapes. Use letters, digits, underscores, hyphens and dots in path segments. Use the two corresponding lowercase 64-digit digests from the verified release records. The kit digest is for the inner report kit, distinct from the installer. A malformed descriptor or mismatched kit stops startup. Check it on a staged installation first.

Run the account verification and host check before startup. The report launcher also checks that the selected runtime manifest matches its local kit. With separate account and report versions, keep the matching source offer in each software home. Use the matching report launcher on upgrade and rollback, even when the candidate is in another directory.

The service never fetches this URL. Verify the downloaded ZIP against the stated source hash yourself, from a client without a session. Confirm access from the sign-in page and the dashboard. Repeat when the software changes, including after rollback. The link alone cannot verify that a remote archive matches a modified installation.
