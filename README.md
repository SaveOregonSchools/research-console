# Research Console

**Under active development** · [GNU AGPL v3.0](LICENSE) · [Installation](docs/Console-installation.md) · [Contributing](CONTRIBUTING.md)

Research Console brings public records into one investigative workspace. Start with a contractor on a nonprofit’s Form 990, check Oregon campaign contributions and payments, and save the records that support a lead. You can also start with a campaign transaction and work back to a nonprofit filing.

The goal is a consolidated interface for financial, legislative, education and open-source research. Each module keeps its own source permissions. Additional datasets and research tools can join the same workflow as the project grows.

![Research Console dashboard with research modules and starting points](docs/screenshots/dashboard.png)

## Follow a lead

The examples below use fictional records. Click a screenshot for the full view.

| 1. Start with a contractor | 2. Compare the records | 3. Review a possible match |
| --- | --- | --- |
| [![Form 990 contractor research](docs/screenshots/trace-contractor.png)](docs/screenshots/trace-contractor.png) | [![Comparing financial evidence](docs/screenshots/compare-records.png)](docs/screenshots/compare-records.png) | [![Reviewing identity evidence in a private case](docs/screenshots/review-citation.png)](docs/screenshots/review-citation.png) |
| Check the filing, period, amount and service. | Distinguish a contributor, payee and committee officer. | Keep the citations and record why you accepted, rejected or deferred a match. |

A shared name is a lead. Check addresses, dates, roles and original records before drawing conclusions. A filing total can cover several payments, and an amended transaction can replace an earlier version.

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

The [installation guide](docs/Console-installation.md) covers building the offline installer from source, preparing an authenticated host and checking an upgrade. A working installation requires a compatible User Manager service with its Console directory extension, an HTTPS reverse proxy, per-source registrations, separate credentials and prepared data. This repository does not provision those services or include a default login.

Keep private cases, credentials, captured material and licensed data outside the checkout. Use fictional examples when reporting a problem.

## License

Research Console is distributed under the [GNU Affero General Public License, version 3.0](LICENSE). Source datasets and third-party software retain their own terms.
