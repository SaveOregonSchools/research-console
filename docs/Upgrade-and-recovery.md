# Upgrade and recover Research Console

Choose the procedure that matches the situation.

| Situation | Start here |
| --- | --- |
| New host and new accounts | [Install a fresh site](Console-installation.md#one-offline-installation) |
| Replace report software while keeping users and evidence | [Stage a compatible upgrade](#stage-a-compatible-upgrade) |
| Undo the last report software change | [Roll back one report release](#roll-back-one-report-release) |
| Restore lost or damaged files | [Recover from a closed backup](#recover-from-a-closed-backup) |
| Lost administrator credentials with a healthy store and key | [Recover one account](Console-accounts.md#operational-recovery) |
| Practice without an existing site | [Run the disposable rehearsal](#run-the-disposable-rehearsal) |

**Scope.** The installer stages a new report release alongside a compatible installation. It never patches a live directory, switches traffic or migrates a standalone application. Account services, collectors, imported databases, search indexes, service supervisors and firewall rules have their own lifecycles. Check account and case format compatibility separately before running a different service version against existing state.

## Keep a recovery set

Record these items before a change. Limit access to the operators responsible for each item.

| Keep | What it protects |
| --- | --- |
| Trusted installer, matching Python version, outer installer digest and embedded kit digest for each release | The ability to rebuild a verified software home. An installer and its inner `ResearchConsole.pyz` can have the same filename but have different digests. |
| Current candidate and its predecessor, including `prepared.json`, `profile.json`, `release/registry`, runtime and independently recorded host receipt digests | Selection history, original paths and the baseline required by `check`. Save the latest registry after any module disable. |
| Entire closed state directory, including `host.json`, `identity.json`, encrypted accounts, client credentials and private cases | Installation UUID, account identities, sessions, permissions and owner-bound evidence. Include any configured storage outside the directory. |
| Separate protected key backup, including `usermgr.key` | Opening the matching encrypted account database. A password reset cannot replace a lost database key. |
| Exact source publications, release labels, protected service settings, certificate arrangements and proxy configuration | Source provenance, directory and grant checks, TLS and service restoration. Include each external service's own recovery materials separately. |

Quiesce writes and stop the relevant workers before copying databases and case directories. Record the recovery time and the original absolute paths, owners and permissions. Keep the copies private and detached. Verify recovery on an isolated machine before a live switch. Never initialize accounts over a recovered store or copy training identities into it.

## Stage a compatible upgrade

1. Verify the next installer against its independent digest. [Bootstrap a fresh software home](Console-installation.md#one-offline-installation) with `--home` alone. Stop after recording its embedded kit digest. Skip `init`, `--sample` and `install` for the existing site.
2. Use the **new** service interpreter and inner kit. Supply the **active** candidate and its retained host receipt. The operator reads the current profile and registry. Editing a separate `host.json` does not reconfigure an upgrade. A new hostname, data location, module set or identity binding requires separate planning.
3. Follow the commands below. A failure leaves the candidate offline. Investigate the first failure and use a new destination for the retry.

### Windows PowerShell

Use absolute local paths. Replace the examples with your actual locations. Enter lowercase SHA-256 digests from the corresponding preparation records. These prompts never request login passwords or keys.

```powershell
$mode = 'upgrade'
$software = 'C:\Console\version-2'
$active = 'C:\Console\version-1\candidate'
$target = 'C:\Console\version-2\candidate'
$state = 'C:\ConsoleState\site'
$keys = 'D:\Restricted\site'
$py = Join-Path $software 'service\Scripts\python.exe'
$operator = Join-Path $software 'deploy\console_install\prepare.py'
$accounts = 'C:\Console\version-1'
$accountPy = Join-Path $accounts 'service\Scripts\python.exe'
$account = Join-Path $accounts 'identity\setup_console.py'
$kit = Join-Path $software 'ResearchConsole.pyz'
$kitPin = Read-Host 'Embedded kit SHA-256 for the selected software'
$activePin = Read-Host 'Active host receipt SHA-256'
$release = @('--kit', $kit, '--sha256', $kitPin)
$baseline = @('--current', $active, '--current-pin', $activePin)
& $accountPy -IB $account verify --state $state --keys $keys
if ($LASTEXITCODE -ne 0) { throw 'Account verification failed' }
& $py -IB $operator $mode @release --output $target @baseline
if ($LASTEXITCODE -ne 0) { throw 'Leave this candidate offline' }
```

Retain the **new host receipt** printed by the last command independently of the candidate. Then check it in the same terminal.

```powershell
$targetPin = Read-Host 'New host receipt SHA-256'
& $py -IB $operator verify @release --target $target --pin $targetPin
if ($LASTEXITCODE -ne 0) { throw 'Candidate verification failed' }
& $py -IB $operator check @release --target $target --pin $targetPin @baseline
if ($LASTEXITCODE -ne 0) { throw 'Do not switch traffic' }
```

### Linux

Use your absolute paths and set `kitPin` and `activePin` to the retained digests. Run in an unprivileged shell. Save the new receipt independently before entering it.

```sh
set -eu
mode=upgrade
software=/srv/console/version-2
accounts=/srv/console/version-1
active=/srv/console/version-1/candidate
target=/srv/console/version-2/candidate
state=/srv/console-state/site
keys=/srv/restricted/site
py="$software/service/bin/python"
kit="$software/ResearchConsole.pyz"
operator="$software/deploy/console_install/prepare.py"
"$accounts/service/bin/python" -IB "$accounts/identity/setup_console.py" verify --state "$state" --keys "$keys"
"$py" -IB "$operator" "$mode" --kit "$kit" --sha256 "$kitPin" --output "$target" --current "$active" --current-pin "$activePin"
printf 'New host receipt SHA-256? '
read -r targetPin
"$py" -IB "$operator" verify --kit "$kit" --sha256 "$kitPin" --target "$target" --pin "$targetPin"
"$py" -IB "$operator" check --kit "$kit" --sha256 "$kitPin" --target "$target" --pin "$targetPin" --current "$active" --current-pin "$activePin"
```

For [report-only installations](Report-only.md), omit the account command and check the external account service independently. The report operator uses the same arguments.

### Before switching

- Confirm the installation UUID, case root, private credentials, source labels and current module states. Fresh selection revisions are expected. The active registry may carry a later disable into the new candidate. A change after staging invalidates the baseline. Stage again.
- [Render the protected proxy](Console-installation.md#verify-and-connect) into a new private directory. Review the complete configuration, test it with the target proxy binary and verify the service identity can reach each dependency. Keep the previous configuration available.
- If you use managed document search, preserve the reviewed `documents.conf` include when replacing the proxy configuration. Verify every enabled search through its own protected origin, including a query and an authorized document open. Confirm each denied account stays denied. Check that retired viewers remain inaccessible after restart and rollback.
- Test with detached copies. Check login, an existing session, current source grants, a denied user, a recent private citation, an unrelated owner and both document searches where configured. Check that a withdrawn grant stays withdrawn. The command-line checks alone cannot establish these results.
- Repeat `check` immediately before switching. Stop or drain the old listener before starting its replacement. Select the new interpreter, worker and target profile together in your service supervisor. Change only the reviewed routing. Reopen a saved case and verify a representative report after switching. A form open during a restart may need to be reopened.

## Roll back one report release

If the candidate never served traffic, leave it offline and keep using the current site. If a switched release must be reversed, preserve any subsequent case writes and changes to permissions.

Repeat [the staging procedure](#stage-a-compatible-upgrade) with these changes.

| Setting | Rollback value |
| --- | --- |
| `mode` | `rollback` |
| `software` and `kitPin` | Trusted **immediately preceding** software home and its matching embedded kit digest |
| `active` and `activePin` | Currently serving candidate and its receipt, including when this is the version being reversed |
| `target` | A new unused directory outside every existing candidate, such as the sibling `rollback-1` |
| `accounts` | Current verified account service home |
| `state` and `keys` | Unchanged current locations |

The operator checks the predecessor digest and stages the older report code with the current compatible registry. Keep the current account service unless you have separately verified account compatibility. Use its interpreter for account verification. If the previous reader cannot handle newer evidence, keep a compatible reader available and stop the switch. Do not select the original candidate directory or restore a historical account database to reverse a software change.

## Recover from a closed backup

1. Keep the affected site offline. Preserve the original files. Restore detached copies of the same recovery set inside an isolated environment with the original absolute paths and permissions. Restore the matching account key separately. Block external clients, schedulers, outgoing collectors and real search endpoints.
2. Verify the software and digests. Rebuild the service environment from a verified installer where needed. Restore the original candidate, registry and predecessor at their bound locations. Never substitute a fresh installation UUID or recreated user.
3. Run the account `verify` command. Run the report `verify` and `check` commands against the recovered candidate and its retained receipt. Omit `--current` and `--current-pin` for a first installation. For a candidate prepared by upgrade or rollback, supply its **predecessor** and the retained predecessor receipt. These commands check an exact staged target. If the recovered registry includes a legitimate later disable, preserve it and stage a compatible replacement from the recovered candidate. Never undo the disable to satisfy a check.
4. Compare restored cases and citations with records from the recovery time. Review newer access changes, disabled accounts and session revocations before admitting clients. Restoring an older account snapshot can restore stale permissions or sessions. If you cannot reconcile the differences or verify ownership, keep the restored copy isolated.
5. Repeat the [pre-switch checks](#before-switching). Document the recovery point, missing changes, verification results and selected release. Recover each separately managed data source and search service under its own access controls.

## Run the disposable rehearsal

From a reviewed **source checkout**, provide both [pinned wheel sets](Console-installation.md#rebuild-and-verify-the-installer) and an existing private parent. The lab creates and removes its own temporary tree. Use an unprivileged account and standard CPython 3.14.

```powershell
python.exe -IBS tests/identity_upgrade_lab.py --parent C:/ConsoleLab --wheels C:/Kits/host-wheels --identity-wheels C:/Kits/account-wheels
```

```sh
python3.14 -IBS tests/identity_upgrade_lab.py --parent "$privateParent" --wheels "$wheels" --identity-wheels "$identityWheels"
```

Expect a successful exit after two compatible installations, a staged upgrade, rejection of an incorrect receipt and stale selection, a rollback and a detached restore. By default the two kits differ by a test-only stylesheet comment. A local account test client activates a fictional manager and checks the original session after a grant withdrawal. The installed case library reads synthetic report citations with the same owner and confirms a second owner cannot see them. The rehearsal checks that a newer citation and module disable survive rollback.

The lab introduces an unknown table in a separate disposable copy of the case database. The rollback reader must refuse both reads and edits, leaving the copy and the original files unchanged after each attempt. If a real reader refuses a case format, stop and use the compatible software with a verified recovery set. Never modify the case schema to force a rollback.

The lab also prepares one fictional OSINT observation for the same account UUID. It restores the private publication alongside the account and cases, verifies its receipt, reads the expected observation and checks that an unrelated UUID is denied. This exercises the offline publication reader without granting OSINT access or contacting any provider.

### Test an actual earlier installer

Use a trusted, compatible **combined** installer with a distinct report kit, the same account and case formats and support for the current training site. Supply the original absolute `.pyz` path and both independently retained lowercase SHA-256 digests together. Keep the installer in a protected local directory. The rehearsal checks both digests before invoking a private copy of the installer. It **runs that code** and builds the next release from the current checkout. Never use an untrusted archive or take the expected digests from the file you are testing.

```powershell
$prior = 'C:\Kits\previous\ResearchConsole.pyz'
$outer = Read-Host 'Previous installer SHA-256'
$inner = Read-Host 'Previous embedded kit SHA-256'
python.exe -IBS tests/identity_upgrade_lab.py --parent C:/ConsoleLab --wheels C:/Kits/host-wheels --identity-wheels C:/Kits/account-wheels --previous-bundle $prior --previous-pin $outer --previous-kit-pin $inner
```

On Linux, set the same three values and use absolute paths on the private Linux filesystem.

```sh
python3.14 -IBS tests/identity_upgrade_lab.py --parent "$privateParent" --wheels "$wheels" --identity-wheels "$identityWheels" --previous-bundle "$prior" --previous-pin "$outer" --previous-kit-pin "$inner"
```

The result applies only to the tested software pair and the disposable configuration. It does not certify a schema migration, a backup product or a running proxy. Use the [sign-in and HTTPS rehearsals](Identity-signin-lab.md) and a separate restore test of your own protected backups.
