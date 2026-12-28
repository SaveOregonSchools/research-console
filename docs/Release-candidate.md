# Research Console v1.0-rc.6

This is a development candidate for private evaluation. Publication and production cutover are separate decisions.

## Changes from RC5

The [fictional investigation](Sample-investigation.md) now identifies report links that open a new tab. **Return to results** reuses the last filters. **Refine in report** starts a blank form and explains what to enter again.

When you navigate by buttons, the save action includes the filing or transaction ID when available. In a private case, the comparison choices distinguish a contractor filing from a campaign transaction by record ID, role and amount. A shared name still leaves identity unresolved.

These changes were rehearsed with synthetic accounts, a keyboard and the Linux accessibility interface. Independent testing with a new researcher, a screen reader and a phone is still needed. Use a separate evaluation installation. Windows service supervision and recovery after reboot still need independent validation.

## Earlier installation and report improvements

Guided Windows setup now checks the permissions of the selected installation folder when launched from the packaged installer. A safe folder could previously be rejected during setup. Permission checks still stop the installation on an unsafe or unverifiable folder.

Combined financial reports have keyboard shortcuts in the form of links to each result table. Campaign actions identify the specific transaction and version for screen readers. Try following a contractor into campaign payments and returning to the same evidence after sign-in.

## Included since RC4

Administrators can register [additional prepared document collections](Configurable-collections.md), name them for their own site and manage their permissions independently. A new collection starts without grants. Users open authorized viewers from My document searches. The operator supplies a protected viewer and an independent authorization check for each collection. This installer does not include production archives or automatically enroll a data feed.

Windows setup now allows up to 60 seconds for a cold start of its folder permission check. An unreadable, unsafe or timed-out check still stops installation. Keep incomplete installations offline and resolve any reported access problem before connecting clients.

## Existing capabilities

Research Console includes optional document search connections, [administration tools](Administration.md), [component checks](Component-checks.md) and a single-click sign-out action. The document library and legislative documents keep separate permissions. A fresh installation leaves both connections off. The report-only build still requires its own authentication.

## What to try

- Follow the [first installation guide](First-install.md) in a private terminal. Choose the [fictional investigation](Sample-investigation.md) to try nonprofit, union and Oregon campaign reports. Follow a contractor into contributions and payments and reopen the saved citations after a restart.
- For your own data, [prepare and check publications](Data-onboarding.md) for the selected modules. The five modules cover nonprofits and unions, Oregon campaign finance, the legislature, education and open source intelligence. The package does not include real data or raw data importers.
- Review [service configuration](Service-setup.md) before connecting clients. Use the [foreground supervisor](Worker-startup.md) only for isolated, loopback-only fictional training. For a real site restrict each process separately. Keep document searches on their independent protected origins.
- For an existing search deployment follow [Document installation](Document-install.md). Verify access and revocation separately with the library, legislative documents and both together. Keep the original viewers available. You supply the engines, indexes and protected services.
- Check software versions and compatibility before considering any upgrade. A successful version lookup does not approve an upgrade. Use a separate test environment and retain the previous deployment until recovery has been verified.
- For an existing installation follow [upgrade and recovery](Upgrade-and-recovery.md). Rehearse restoration of accounts, permissions, cases and matching publications before changing any service. Never use first installation to replace an existing site.

## Verify the candidate

The release directory pairs an offline combined installer with the matching source archive, `LICENSE`, `clean_install_lab.py`, `THIRD-PARTY.txt`, `dependency-sources.json`, `release.json` and `SHA256SUMS`. The staged installer filename is `ResearchConsole-v1.0-rc.6.pyz`. Extract `ResearchConsole-v1.0-rc.6-source.zip` in a new private directory to read the guides and inspect or rebuild the application. The source archive includes the build scripts, both platform wheel manifests and the four fictional screenshots.

Obtain the SHA-256 of `SHA256SUMS` through a trusted channel independently of the files being checked. Keep raw file bytes unchanged. Run the relevant block from the release directory before executing any installer or test script. Stop on any mismatch.

~~~powershell
& {
  $ErrorActionPreference = 'Stop'
  $expected = Read-Host 'Trusted SHA-256 of SHA256SUMS'
  if ((Get-FileHash -LiteralPath SHA256SUMS -Algorithm SHA256).Hash -ne $expected) { throw 'Unverified checksum list' }
  foreach ($line in (Get-Content -LiteralPath SHA256SUMS)) {
    if ($line -cnotmatch '^([a-f0-9]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)$') { throw 'Unexpected entry' }
    if ((Get-FileHash -LiteralPath $Matches[2] -Algorithm SHA256).Hash -ne $Matches[1]) { throw 'File mismatch' }
  }
}
~~~

~~~sh
(
  set -eu
  printf 'Trusted SHA-256 of SHA256SUMS in lowercase > '
  read -r expected
  test "$(sha256sum SHA256SUMS | cut -d' ' -f1)" = "$expected"
  sha256sum --strict --check SHA256SUMS
)
~~~

Use the installer digest from the verified list for the installation guide. The embedded report kit has its own digest in `release.json`. See the [offline rebuild instructions](Console-installation.md#rebuild-and-verify-the-installer). The standalone [clean installation rehearsal](Clean-install-lab.md) uses the matching script, verified installer and a disposable Linux environment.

## Distribution review

Research Console includes the [GNU Affero General Public License v3](../LICENSE). Keep the exact corresponding application source available with each binary. If you modify the service, prepare the matching source and an accessible way for users to obtain it. Keep credentials, site settings, datasets and case material separate.

The installer retains 20 original wheels and 21 notice files, including the Werkzeug icon attribution. [Additional acknowledgements](../deploy/console_install/THIRD-PARTY.txt) cover embedded and derived software. [Dependency sources](../deploy/console_install/dependency-sources.json) identifies the 16 Python source packages, libffi, OpenSSL and the actual build recipe. Both files are also installed in the software home. Python and the operating system are provided by the operator.

The sqlcipher3 source package contains the SQLite/SQLCipher amalgamation and headers. The OpenSSL recipe describes upstream build changes. The Windows CFFI source includes a historical assembly object and its source. The Linux libffi attribution relies on upstream workflow records and comparison to release sources. These records do not establish reproducible upstream native builds or a signed publisher attestation.

Keep the exact application source, build instructions, notices and dependency sources available for as long as the binary is distributed. Verify the posted downloads independently. For modified network installations, follow the [source link instructions](Console-installation.md#offer-the-matching-source). Never offer the installation directory itself.
