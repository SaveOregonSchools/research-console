# Install the Research Console report host offline

RC-M229 prepares a new authenticated host with one local web listener. The full selection includes 60 reports across IRS990 and unions, Oregon campaign finance, LegiView, EdScanner and OSINT. Choose a smaller set when you install. Signing in and opening a report still require current User Manager access.

**This package is for a new installation.** It uses published snapshots, a separate case library and the new-install workspace rules. Keep published sources separate from live workspaces. The public source tree does not include any operator's data, network configuration or keys.

## Prepare the host

- Use standard 64-bit CPython 3.14 on Windows x64 or glibc Linux x86-64, with the standard `venv` and `ensurepip` modules. Use an unprivileged service account and a protected parent directory on local storage. Use a short path on Windows.
- Keep your User Manager registration and authenticated HTTPS proxy separate. The Console and User Manager share a hostname, with separate ports. User Manager serves HTTPS on 443. Its local checks must be reachable at 127.0.0.1 on port 5190. Provide its Console directory extension and an existing administrator. Installing modules never grants access.
- Obtain the installer and its SHA-256 independently. Verify the digest **before** invoking the Python archive. A Python archive runs code immediately. Never use an untrusted bundle to check itself.
- Keep credentials, datasets and cases outside all installation homes. On Windows restrict private folders and files to the service identity, SYSTEM and administrators. On Linux use mode 0700 for private directories and 0400 or 0600 for private files. Use read-only data mounts or equivalent protection for snapshots. Protect the program and registry against changes by other accounts.

## Firewall and service access

Before routing traffic, inventory the listener addresses, the accounts that actually run the proxy and workers, and any per-service network restrictions. Check reachability from those identities in their service environment.

| Caller | Required destination | Installation check |
| --- | --- | --- |
| Authorized clients | User Manager HTTPS on 443 and the selected Console HTTPS origin | Restrict incoming traffic to the intended networks. Verify host, certificate and login redirect. Retain separate grants on any additional specialist and document origins. |
| Trusted reverse proxy | Console's configured IPv4 loopback listener | Bind privately. Keep the application port and any rehearsal listener off external interfaces. Restrict local callers and require the proxy credential. |
| Authentication proxy and direct grant collector | User Manager on `127.0.0.1:5190` for `/internal/check/` | Keep this internal interface on loopback. Restrict local access to the intended callers. In a new M229 installation the Console host also collects report grants. Test a signed report as well as landing. |

Allow only the intended service identities to reach the loopback authentication endpoint. Do not expose the internal port remotely. The installer does not change firewall policy. Verify denial for untrusted callers and test login and revocation after restarts.

## One offline installation

Run the following in PowerShell, substituting your own paths and independently received digest. Start with an unused home under an existing protected parent. The examples stop on errors.

```powershell
$ErrorActionPreference = 'Stop'
$bundle = 'C:\Kits\ResearchConsole-M229.pyz'
$pin = Read-Host 'Expected installer SHA-256'
if ((Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash -ne $pin) { throw 'Installer mismatch' }
$homeDir = 'C:\Console\version-1'
python.exe -IBS $bundle --home $homeDir --config 'C:\ConsoleState\install.json'
if ($LASTEXITCODE -ne 0) { throw 'Leave this candidate offline' }
```

Equivalent Linux commands use the same bundle and a Linux profile.

```sh
set -eu
bundle=/srv/kits/ResearchConsole-M229.pyz
test "$(sha256sum "$bundle" | cut -d' ' -f1)" = "$EXPECTED_INSTALLER_SHA256"
python3.14 -IBS "$bundle" --home /srv/console/version-1 --config /srv/console-state/install.json
```

If the external settings are still being prepared, omit `--config` to bootstrap the private environment and tools alone. The installer uses only bundled wheels and compares every hash. No source checkout, package index or separate installation of the five original websites is needed. Use `--inspect` alone for a read-only package check.

Save the printed **embedded kit digest** and **host receipt digest** independently of the installed files. These identify different things. The first identifies the report package. The second covers this candidate’s configuration, catalog and state, including its selection revisions and any upgrade baseline. The underlying kit’s `READY` marker covers only staging.

## External settings

Supply a UTF-8 JSON object. Here is an example for a new Linux host. On Windows use absolute local paths such as `C:/ConsoleState/cases`. Generate a unique installation UUID once, bind it in User Manager, and keep it across upgrades and recovery. Never reuse the example UUID for a live system.

```json
{
  "origin": "https://console.example.org:8453",
  "manager": "https://console.example.org",
  "installation": "42e0312f-e5f0-4156-912e-f091e3042102",
  "port": 18253,
  "proxy_file": "/srv/console-state/keys/proxy",
  "directory_file": "/srv/console-state/keys/directory",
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

Use `service/Scripts/python.exe` on Windows or `service/bin/python` on Linux under the new home. Run from that home. All file arguments must be absolute. In these shell examples `$py` names this interpreter, `$kit` the absolute path to the inner `ResearchConsole.pyz`, and `$kitPin` its recorded SHA-256. Set `$candidate` to the new home’s `candidate` directory and `$receipt` to its independently recorded digest.

```sh
"$py" -IB deploy/console_install/prepare.py verify --kit "$kit" --sha256 "$kitPin" --target "$candidate" --pin "$receipt"
"$py" -IB deploy/console_install/prepare.py check --kit "$kit" --sha256 "$kitPin" --target "$candidate" --pin "$receipt"
```

The first command compares the release, registry, receipt, profile, files and metadata. The second also checks the service environment and any previous selection. An activated application still needs the correct authenticated gateway, current grants, working sources, backup coverage and a successful restore rehearsal.

If you bootstrapped the tools alone, first run `"$py" -IB deploy/console_install/prepare.py install --kit "$kit" --sha256 "$kitPin" --output "$candidate" --config "$settings"`. Review the printed receipt before using the checks above.

1. Stage the proxy fragment using `"$py" -IBS deploy/single_host/profile.py render "$candidate/profile.json" "$privateProxy"` in a new private directory. Review the selected host, exact routes and listener. Run `stage-key` with the same arguments only in the protected proxy setup. It writes a private include. Keep it out of shared logs, repositories and public web roots.
2. Use a dedicated HTTPS server block with the correct certificate, User Manager and the required Nginx authentication module. Validate configuration before routing. Keep the two independent SIST2 services and grants separate.
3. Run `"$py" -IB deploy/single_host/serve.py "$candidate/profile.json"` under the protected service supervisor with no inherited `RC_*` settings. One threaded Waitress process listens only on IPv4 loopback. Keep its port inaccessible from the network. The installer itself never opens a listener.
4. Verify login, independent source grants, denial, mid-session revocation, owner separation, a representative query and download for each selected source, and a saved citation in a disposable case. Verify backup and recovery. Check the complete candidate again immediately before routing.

## Upgrade and rollback

Keep the prior bundle, compatible interpreter, independent digests, private configuration and selected sources. Back up current cases, permissions, owner mappings and service settings under their existing protection. A registry receipt cannot restore evidence. Retain the installation UUID and newest case files, including changes made after an upgrade.

Bootstrap a different home **without** `--config` from the next verified bundle. In that home use its interpreter, kit and digest. Supply the existing installation’s `candidate` directory and recorded receipt as `$current` and `$currentPin`. Use an unused destination as `$next`.

```sh
"$py" -IB deploy/console_install/prepare.py upgrade --kit "$kit" --sha256 "$kitPin" --output "$next" --current "$current" --current-pin "$currentPin"
"$py" -IB deploy/console_install/prepare.py check --kit "$kit" --sha256 "$kitPin" --target "$next" --pin "$newReceipt" --current "$current" --current-pin "$currentPin"
```

Record the printed `$newReceipt` before the second command. Upgrades create fresh selection revisions and preserve source disables. A change to the current selection after preparation invalidates the baseline. Stage again. Added modules, re-enabling a disabled registration, changed descriptors or a different profile require separate review. Regenerate the proxy fragment and repeat the verification above before switching. Never repoint an existing login or case owner to a new identity.

To reverse a software change, use the immediately preceding **verified kit** and its compatible service environment. Repeat the commands above with `rollback` in place of `upgrade`, passing the currently active candidate as `$current`. Choose another unused destination. This stages old code with the latest compatible module states and fresh revisions. Never reselect the old registry, restore prior user permissions, or overwrite current case data. If the earlier reader cannot open newer evidence, keep a compatible reader available and stop the switch.

## Rebuild and verify the installer

Maintainers run both commands from a trusted checkout with the ten official wheels named in `deploy/console_install/wheels.sha256`. Set `$wheels` and `$output` to absolute paths. Choose an unused output filename ending in `.pyz`.

```sh
python3.14 -IBS deploy/console_install/bundle.py --wheels "$wheels" --output "$output"
python3.14 -IBS deploy/console_install/bundle.py --verify --wheels "$wheels" --output "$output"
```

The second command compares a complete rebuild byte for byte. Keep the checkout bytes, Python version and compression library stable when reproducing the inner kit. Wheel URLs are unnecessary during installation. The package includes its code license, each distribution’s original license notice and the platform-specific wheel hashes.
