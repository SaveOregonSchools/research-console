# Research Console

**Under active development** · [GNU AGPL v3.0](LICENSE) · [Installation](docs/Console-installation.md) · [Upgrade and recovery](docs/Upgrade-and-recovery.md) · [Contributing](CONTRIBUTING.md)

[Read the candidate release notes](docs/Release-candidate.md) for testing instructions, distribution checks and outstanding limitations.

Research Console brings public records into one investigative workspace. Start with a contractor on a nonprofit’s Form 990, check Oregon campaign contributions and payments, and save the records that support a lead. You can also start with a campaign transaction and work back to a nonprofit filing.

A single HTTPS website on port 443 brings together research modules, private cases and independently protected document searches. Document viewers can run on separate protected origins. Each module keeps its own permissions. Administrators can [register additional document collections](docs/Configurable-collections.md) with site-specific names and independent access lists. More datasets and research tools can join the same workflow as the project grows.

![Research Console dashboard with research modules and starting points](docs/screenshots/dashboard.png)

## Follow a lead

The examples below use fictional records. Click a screenshot for the full view.

| 1. Start with a contractor | 2. Compare the records | 3. Review a possible match |
| --- | --- | --- |
| [![Form 990 contractor research](docs/screenshots/trace-contractor.png)](docs/screenshots/trace-contractor.png) | [![Comparing financial evidence](docs/screenshots/compare-records.png)](docs/screenshots/compare-records.png) | [![Reviewing identity evidence in a private case](docs/screenshots/review-citation.png)](docs/screenshots/review-citation.png) |
| Check the filing, period, amount and service. | Distinguish a contributor, payee and committee officer. | Keep the citations and record why you accepted, rejected or deferred a match. |

A shared name is a lead. Check addresses, dates, roles and original records before drawing conclusions. A filing total can cover several payments, and an amended transaction can replace an earlier version.

Try the [fictional contractor investigation](docs/Sample-investigation.md) on an isolated training site. Follow a name from a 990 filing to a campaign receipt, check its amendment history, then work back from campaign records to a nonprofit filing. Explore **Outside money** for a statewide starting point when you have no committee in mind.

## Modules and data

**Bring your own data.** The repository includes application code and small fictional test fixtures. You obtain the source records, import or convert them into compatible publications, and configure the selected modules. Raw XML or a downloaded spreadsheet needs preparation before the Console can query it.

| Module | What you can investigate | What you supply |
| --- | --- | --- |
| Nonprofits & unions | Officers, contractors, grants, related organizations and union spending | IRS Form 990 XML filings and U.S. Department of Labor OLMS reports, prepared as separate databases. See the [IRS990 and OLMS tool](https://github.com/SaveOregonSchools/irs990-tool). |
| Oregon campaign finance | Contributions, expenditures, amended transactions, committees and roles | Oregon campaign finance transaction and committee records imported into a compatible CFOR database. |
| LegiView | Bills, hearings, testimony and document versions | A prepared legislative records database. |
| EdScanner | Districts and public school board records | District data and a published collection of records. See [EdScanner](https://github.com/SaveOregonSchools/edscanner). |
| OSINT | Collected web material and capture history | An owner-separated publication of authorized captures. |

Availability depends on your installed modules, source coverage and account permissions. Collection jobs, specialist services and separately protected document search indexes require their own setup. The screenshots show the broader integrated interface. A fresh installation offers the configured reports and a new private case library.

### Optional document search

Connect the **Document library** and **Legislative documents** separately. Search one collection, inspect the source, then carry a draft query into another assigned collection. The installer keeps both off until you configure the [protected search connections](docs/Document-install.md). It ships no engine, search index, private document or site credential.

See [Administration](docs/Administration.md) for collection controls and [Software checks](docs/Component-checks.md) for version and compatibility review.

## Try the offline walkthrough

Use standard 64-bit CPython 3.14. From a checkout, create a virtual environment and install the pinned Python dependencies. The walkthrough uses disposable fixtures with simulated identities. It needs no source databases or running web server.

**Windows PowerShell**

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -IB check.py --walkthrough
```

**Linux**

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -IB check.py --walkthrough
```

Omit `--walkthrough` to run the included offline tests. The initial dependency installation may require internet access.

## Build or install

The [combined offline installer](docs/Console-installation.md) packages the report host and built-in account service together. Obtain a verified installer or [build one](docs/Console-installation.md#rebuild-and-verify-the-installer) from the two sets of pinned wheels. Follow the [first installation wizard](docs/First-install.md) with `--setup` in a private terminal. Choose fictional training records or select modules and enter your own publication paths. The [first account manager](docs/Console-accounts.md) activates with a one-time code and chooses a personal passphrase.

[Check your data](docs/Data-onboarding.md) · [Configure HTTPS and services](docs/Service-setup.md) · [Rehearse a clean installation](docs/Clean-install-lab.md)

Use the [administration center](docs/Admin-center.md) to create users, grant module access and review sign-ins. Account managers can register separately protected services. Users open assigned connections from **My modules and connections**. Two-factor authentication is optional and recommended, especially for administrators.

You supply the certificate, [HTTPS proxy](docs/Accounts-proxy.md), service configuration, protected storage and published data. Run the [isolated sign-in rehearsal](docs/Identity-signin-lab.md) to check a fresh install with fictional records. A [report-only build](docs/Report-only.md) remains available for sites with a separate report origin and compatible authentication.

**Updating an existing site?** The installer stages compatible report releases side by side. Follow the [upgrade and recovery guide](docs/Upgrade-and-recovery.md) to protect recent case changes, disabled modules and account permissions. Practice [upgrading, rolling back and restoring a closed copy](docs/Upgrade-and-recovery.md#run-the-disposable-rehearsal) offline using only disposable data.

Keep private cases, credentials, captured material and licensed data outside the checkout. Use fictional examples when reporting a problem.

## License

Research Console is distributed under the [GNU Affero General Public License, version 3.0](LICENSE). Source datasets and third-party software retain their own terms. See [Software and licenses](docs/Third-party.md) for the included Python packages, separately installed search and capture tools, and instructions for sharing a build. Keep the [additional credits](deploy/console_install/THIRD-PARTY.txt) and [dependency sources](deploy/console_install/dependency-sources.json) with the release.
