# Research Console v1.0-rc.1

This is a development candidate for private evaluation. Publication and production cutover are separate decisions.

## What to try

- Follow the [first installation guide](First-install.md) in a private terminal. Choose the [fictional investigation](Sample-investigation.md) to try nonprofit, union and Oregon campaign reports. Follow a contractor into contributions and payments and reopen the saved citations after a restart.
- For your own data, [prepare and check publications](Data-onboarding.md) for the selected modules. The five modules cover nonprofits and unions, Oregon campaign finance, the legislature, education and open source intelligence. The package does not include real data or raw data importers.
- Review [service configuration](Service-setup.md) before connecting clients. Use the [foreground supervisor](Worker-startup.md) only for isolated, loopback-only fictional training. For a real site restrict each process separately. Keep document searches on their independent protected origins.
- For an existing installation follow [upgrade and recovery](Upgrade-and-recovery.md). Rehearse restoration of accounts, permissions, cases and matching publications before changing any service. Never use first installation to replace an existing site.

## Verify the candidate

The release directory pairs an offline combined installer with the matching source archive, `LICENSE`, `clean_install_lab.py`, `THIRD-PARTY.md`, `release.json` and `SHA256SUMS`. The staged installer filename is `ResearchConsole-v1.0-rc.1.pyz`. Extract `ResearchConsole-v1.0-rc.1-source.zip` in a new private directory to read the guides and inspect or rebuild the application. The source archive includes the build scripts, both platform wheel manifests and the four fictional screenshots.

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

The installer embeds the original pinned wheels, their license files and a separate icon notice from Werkzeug. The inventory records the license identifiers supplied by the wheels. Some metadata omits an expression. The `sqlcipher3` wheel carries a binding license. That text alone does not document every compiled component. Before making binaries public, confirm third-party redistribution terms, any additional notices and source requirements for the native libraries on both platforms, including SQLCipher, its cryptographic provider, Argon2, libffi and Pillow's codecs. Keep binary distribution on hold until review is complete.
