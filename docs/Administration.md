# Administration center

Open the account menu and select **Administration**. Only account managers can manage registrations or request software and publication checks. Grant access separately to every collection. A module administrator cannot manage the site with a module role alone.

## Document collections

1. Configure independent protected viewer origins, reader and delivery services, then configure the collection in the installer. Reserve **Document library** for Filestore and **Legislative documents** for the legislative index.
2. On **Document collections**, submit a missing registration for the configured route. Review it in **Module registry**. Enabling a registration does not grant access. In **Users and access**, select the Console and each required collection for the intended user.
3. **Refresh status** reads the last indexed scan, published file count, prior copy, service status and backup time on a configured host. A recent check can still describe an older scan. Start new scans in the indexing service. The dashboard does not start a crawl.
4. On hosts with a publisher, **Publish completed index** is available to an account manager with Admin access to that collection when a completed job is pending and conditions permit. The service checks the selection again before publishing. If busy, wait and refresh. Leave the other collection alone.
5. Treat a missing admission or unsupported component pair as a reason to investigate. Keep the earlier generation and its compatible software together. Before recovery, verify the backup on a separate read-only mount and test permissions and a known file. Never replace a running index with an unverified copy.

## Software updates

**Check for updates** requests stable public release metadata for the supported components. Review each candidate alongside its installed version, retained image ID and compatibility notes. A higher version alone does not establish compatibility. Software checks never upgrade a component, start a capture or refresh a dataset. Only use a separate test environment for new builds.

On a host configured for **Test an update**, the site operator selects exact images for testing. **Download for testing** fetches the reviewed platform image into the local cache. Refresh the page after the download finishes. **Run isolated test** exercises the installed version first, then the candidate with the same synthetic inputs. Review the result before considering an upgrade. Neither action installs the candidate into a running service.

If a control is unavailable, refresh inventory and check for updates again. The trial requires a matching installed version, a verified release reference and enough free space. A different upstream tag or component combination requires review by the site operator. The [software checks guide](Component-checks.md) explains the limits of the results.

**Download compatibility report** exports the review without account names, credentials, document contents or local paths. To carry metadata between installations use **Download offline catalog** and paste its JSON into **Load an offline catalog**. An offline result is temporary and unverified. The live catalog and compatibility policy are preserved.

The standard installer does not give its account service operating-system administration privileges. Without the optional operations service, the registration tools and offline comparison are available. Online discovery, live publication, installed-image detection and backup telemetry require a configured host adapter. An unavailable value is shown as unknown.

## Signing out

Choose **Sign out** in the Console account menu. A normal same-origin click in a modern browser submits the protected sign-out form immediately and clears this browser's scoped sessions. A direct link, untrusted navigation or browser without the required navigation metadata may show the safe manual form. **Sign out everywhere** in My account remains a separate action.
