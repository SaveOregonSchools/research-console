# Bring your own data into Research Console

A publication is a closed, versioned copy prepared for reports. The [installation wizard](First-install.md) checks existing publications. Import raw XML, spreadsheets and collector outputs with the corresponding source tools before running it. If you have no publications yet, choose the [fictional investigation](Sample-investigation.md) in a separate training site.

## Prepare an import

1. Pick a small, known group of records. Save their original identifiers and expected totals for comparison. Record the source, import date, covered dates, skipped records, corrections and publisher version in a private release log.
2. Use a new staging directory with enough space for the raw data, working database and closed export. Keep these outside the software, accounts, cases, proxy and key directories. Run the source tool's import, normalization and indexing steps. Review its warnings and reconcile the selected records.
3. Produce a separate, complete SQLite publication for each relational source below. Use a consistent export or backup, finish all transactions, checkpoint pending changes in the staging database and close writers before copying. Copying an active database or deleting its journal can lose records. Reject copies with linked paths, hard links, `-wal`, `-shm`, `-journal` or `.schedule-r.db` sidecars. Keep the publisher's working copy separate and make publications read-only to the report process.
4. Give each release a unique label such as `campaign-2026-09-r1`. Use 1–48 ASCII letters, digits, underscores, dots or hyphens, starting with a letter, digit or underscore. Keep the exact path, label and original export together for recovery. The label identifies the release you chose. It does not establish its coverage.
5. Choose **Your own published data** during first installation. Supply the absolute local paths and labels for only the selected modules. A source grant is separate from selection. Assign the minimum [User access](Admin-center.md) required for each person.

## Check compatibility offline

**Before installing** use the independently verified combined installer directly. These options create no installation. Replace the interpreter and paths as appropriate. The available keys are `irs`, `union`, `cfor`, `legiview`, `edscanner` and `osint`.

~~~sh
python3.14 -IBS ResearchConsole.pyz --requirements cfor
python3.14 -IBS ResearchConsole.pyz --check-data cfor /srv/published/campaign.db campaign-2026-09-r1
~~~

The wizard runs these checks before creating a site. You can also run the checker independently from the source checkout or the combined installer's `console` directory. Use the same unprivileged account that will read the files. The examples assume CPython 3.14. On Windows, substitute local paths such as `C:/Published/campaign.db`.

~~~sh
python3.14 -IBS deploy/console_install/onboarding.py cfor --requirements
python3.14 -IBS deploy/console_install/onboarding.py cfor /srv/published/campaign.db campaign-2026-09-r1
~~~

~~~powershell
python.exe -IBS deploy/console_install/onboarding.py cfor --requirements
python.exe -IBS deploy/console_install/onboarding.py cfor C:/Published/campaign.db campaign-2026-09-r1
~~~

Replace `cfor` with any source key below. **Requirements** lists the exact core columns, named indexes and leading keys without opening data. The checker inspects SQLite metadata only, in read-only mode. It does not import rows, rebuild indexes, start collectors, verify all record values or prove that every report is available.

- **HOLD** blocks setup. Check the source type, access controls, label and export version. If a table, column or index is missing, rebuild in staging with the matching source publisher. Avoid empty replacement tables and ad hoc index changes to published data.
- **Limited coverage** identifies missing indicators for other reports. Decide whether to re-export before proceeding. A successful core check can still describe an empty database. Check the reports you need before making the site available.

## Prepare and verify each module

### Nonprofits and unions · `irs` and `union`

This module requires both databases, even for a researcher who starts with just one.

1. Import the selected Form 990 XML archives into an IRS990 reporting database. Build the canonical filing selection for each EIN and tax year, retain prior filings, and generate contractor and officer tables with the name and filing indexes. Keep filing IDs, XML filenames and import row numbers. For grants and Schedule R, include the corresponding schedules and supporting indexes. No monthly update job is needed.
2. Import the corresponding OLMS filing, payment and code data separately. Build filing periods, latest-report links, compliance results and counterparty assignments. Preserve report IDs, file numbers, amendments, source rows and both period boundaries. Detailed disbursements, dues and proposed IRS matches need additional tables.
3. Check `irs` and `union` separately. In **Contractors and officers**, compare a known EIN and tax year with the source filing. In **Union vendors**, compare a known union file number and period end year with the latest report. An annual total and an itemized payment can describe the same money.

### Oregon campaign finance · `cfor`

1. Import transaction exports and committee statement history into a CFOR publication. Keep amendments, reversals and original IDs. Rebuild version ranks, disclosure and visibility flags, normalized names, role indexes and transaction date fields. A current-only list loses amendment evidence.
2. Include filer records, committee links, money edges, geography, purpose and date indexes for broader analysis. Penalties need a separate source table in the publication.
3. Run **Contributors and payees** with a known name and year. Compare transaction and filing dates, contribution and payment directions, and the original and current IDs. Check a known committee role's effective date. Verify **Outside money** against a short known interval before relying on statewide totals.

### Legislature · `legiview`

1. Export the LegiView database after session inventory and legislative collection finish. Include session archive state, measures, sponsors, committee meetings, hearing agenda links, document metadata and version history. Keep identifiers and version order intact.
2. Run **Session coverage**, then **Bills and measures** with a known session and measure. Follow a hearing to **Testimony and documents** and compare a document ID in **Document versions**. Metadata alone does not provide access to separately protected document files.

### Education · `edscanner`

1. Import the district directory and complete the selected board collections. Export the screened reporting database with district IDs, sources, meetings, agenda items, documents, version history and labor agreement tables. Keep seven-digit NCES codes as text. Separate raw downloads, discovery results, operational notes and credentials.
2. In **Districts**, enter a state and known district ID. Follow the local district ID to **Board meetings**, then compare an agenda item and a document version. Check coverage dates and failed sources before interpreting missing results.

### Open source intelligence · `osint`

Supply a protected **published directory** with `.osint-release`, `users` and `owners.sqlite`. The checker verifies its marker, private paths and the schema of `owners` and `enrollments`. It never enumerates owners or opens an individual's capture database. No account receives another person's material by matching a display name.

For an authorized offline collection export, use the separate `prepare_osint.py` utility in the trusted source checkout. Its source must already have verified account UUID mappings in `owners.sqlite`, the corresponding `users/<uuid>/.owner` markers and closed `osint_cache.db` files. The private `.osint-offline` roster starts with `rc-osint-offline-v1:captures-01` followed by one line per selected account containing the canonical UUID, a space and the independently verified lowercase SHA-256 of its closed cache. Keep the roster and inputs private. Use a new destination under a protected parent.

The cache includes eligible Web Page Inspector findings alongside X and YouTube records. To include **Saved web archives** for an owner, add a closed copy of that owner's `job_queue.sqlite` beside their cache. Append a space and the independently verified lowercase SHA-256 of this queue as the third field on that owner's roster line. Omit the third field to skip archive jobs. Use detached copies only. No WACZ files are needed for publication.

The queue checksum verifies the input to the publisher. A report's archive checksum is the one the job recorded for the whole WACZ file. Keep originals and access to the protected download service separate. The report cannot determine whether an archive is still available.

~~~sh
python3.14 -IB prepare_osint.py --source /srv/offline/captures --destination /srv/published/captures-01 --release captures-01
python3.14 -IBS deploy/console_install/onboarding.py osint /srv/published/captures-01 captures-01
~~~

Keep the label identical in the roster, published marker and site selection. On Linux use directory mode `0700` and file mode `0600` for this private store. On Windows restrict access to the service identity, administrators and SYSTEM. New site accounts have new IDs. Plan an authorized owner enrollment and publication separately if those IDs do not yet exist. Defer this module if no compatible publication exists. A grant alone cannot create the mapping. Confirm **Retained captures** and **Capture details** under the owner’s account and check that another user cannot retrieve those captures.

## Before wider use

For each selected module, compare the result and a permitted download with the known example. Check the release label in a saved citation where available. Verify that an account without the source grant cannot run the report, then withdraw a test grant and repeat. Use a disposable test case to confirm isolation between owners. Record any missing coverage alongside the release log.

Treat a replacement publication as a separate operational change. Keep the previous closed files available, take a [recovery copy](Upgrade-and-recovery.md), and verify the intended selection and its reports before switching traffic. Never overwrite an in-use snapshot or rerun first installation against existing accounts and cases.
