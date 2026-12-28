# Component release checks

Administrators can compare installed versions against published releases or preview a small offline catalog. Use the result to decide what to test. The check never downloads software, changes a service, registers a collection or schedules an update. A newer stable version can require a data migration or an incompatible index format.

## Optional isolated trials

Some installations provide a separate operator for **Test an update**. A release check still downloads metadata only. Downloading software and running a trial each require a separate administrator action. The standard installer gives the account service no direct access to the container runtime. Offline notices never enable a download.

1. Check the reviewed version and expected image digests. Compare these with your operator's approved registry records. An approved version can appear in a partial release history. This does not establish that it is the newest version.
2. Select **Download for testing**. The host downloads only the exact approved image, verifies its identity and leaves the live software in place. The image may remain cached. Approval for a trial expires after seven days. Refresh the inventory and check for updates if the release information is stale.
3. Select **Run isolated test**. The test uses fictional data in disposable containers. If the installed version fails, the candidate test stops. Refresh the page to check the status, then download the compatibility report to keep a record.
4. A successful result covers only the checks listed for that trial. A crawler test still needs real-world workflow review. A search trial still needs a migration rehearsal, current access and recovery checks, and an independent test for each protected collection. An administrator must separately approve any deployment.

## Reading the results

- **Current** requires a fresh, complete online listing, an exact installed-version match and a resolved tag reference. This describes a version comparison. It cannot certify the binary on disk.
- **Available** means that a higher stable version was observed. If the history was incomplete, there may be a newer release. **Ahead** means that the installed version sorts above the latest stable record.
- **Review** marks conditions such as a changed tag, expired observation or a listing that could not be checked completely. Retry a failed network check. Review an unexpected tag change with the publisher before selecting an artifact.
- **Unknown** means that the check lacks a comparable installed version or a stable candidate. Missing inventory is never filled in from a test fixture.

Check each collection independently. The installed search versions and each possible single-component upgrade are compared with the exact rehearsed SIST2 and Elasticsearch pair. Keep its original reader and index together for rollback. Before allowing a new pair, rebuild an isolated index and compare metadata, queries, ranges, downloads, revoked access and citations. Testing one combination does not approve its neighbors.

For Browsertrix Crawler, check the exit status, generated archive, replay and access boundaries on a private test site. A successful script mount alone cannot validate a crawl. The Console also needs a separate installer, account and recovery review.

## Offline review

Paste a UTF-8 JSON notice containing stable version numbers and the Unix timestamp of the observation. This is a format example with fictional release observations.

```json
{
  "schema": 1,
  "checked_at": 1704067200,
  "versions": {
    "sist2": "4.2.3",
    "elasticsearch": "8.19.17",
    "browsertrix": "1.14.3"
  }
}
```

A notice may include any of the three keys shown and `console`. The input limit is 12 KiB. Unknown keys, duplicate fields, invalid versions and future dates beyond five minutes are rejected. The preview treats even an imported online catalog as unverified. A redacted component review is for human review and differs from the portable catalog format.

## Operator checks

The standalone helper needs Python with its standard library. Only the first two commands contact GitHub. The second uses a prior, locally retained online catalog. The last command validates a notice or catalog without contacting a service.

```sh
python3 -IBS identity/usermgr/component_checks.py --discover
python3 -IBS identity/usermgr/component_checks.py --previous < previous-catalog.json
python3 -IBS identity/usermgr/component_checks.py --offline < notice.json
```

Run discovery as an unprivileged job with a separate wall-clock deadline, including DNS resolution. Do not supply application credentials or container access. It uses direct HTTPS to the public GitHub API for [SIST2](https://github.com/sist2app/sist2/releases), [Elasticsearch](https://github.com/elastic/elasticsearch/releases), [Browsertrix Crawler](https://github.com/webrecorder/browsertrix-crawler/releases) and [Research Console](https://github.com/SaveOregonSchools/research-console/releases). It sends no local versions, filenames, users or search terms. A repeated check can send the last upstream entity tag.

The checker reads at most four pages of 50 records per listing, limits each page to 2 MiB and budgets 18 seconds per component. It does not follow redirects or links from release notes. If a project has no published release records, a stable public tag is shown for review only. Drafts and prereleases are excluded. Stable records sort by numeric version, with warnings for date inversions, duplicate versions and changes to the leading tag. A tag reference identifies a Git object, never an executable digest or a signature.

Failed requests retain the most recent successful observation for that project when available. After seven days an observation is marked stale. Checks do not retry automatically. If GitHub limits requests, wait before trying again. Offline data cannot replace a trusted conditional request cache.
