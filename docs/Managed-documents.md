# Install document search on a fresh Linux site

Use this option on a dedicated x86-64 Linux host with systemd, a trusted CPython 3.14 at /usr/bin/python3.14, nginx and nftables. It starts with new accounts and closed, read-only copies of PDF and text documents. The Console still requires at least one reporting module. For an existing protected search system use the [connection-only procedure](Document-install.md). Never apply this fresh installation to a running site.

Each collection gets a separate Elasticsearch node, SIST2 scanner and web process in its own loopback-only network, read-only source mount, reader, delivery worker, ticket storage, TLS viewer and grant. The independent viewer supports keyword and phrase search, year filters, paging and protected downloads. Raw Elasticsearch queries and the upstream administration interface are unavailable from the browser. Private document attachments and automatic republication of replacement snapshots require separate site integration.

## 1. Select and review inputs

Use systemd with private network and hostname namespaces, including support for `ProtectHostname=yes:localhost` (tested with systemd 259). Keep the standard loopback mapping for `localhost`. The engine uses this private hostname so that Elasticsearch can initialize while disconnected from DNS. It checks the hostname before creating index state. The machine's hostname and hosts file stay unchanged. Treat warnings about unsupported unit settings as a failed preflight.

Follow [first installation](First-install.md), choose option 3 and select one or both collections. The examples below select both. For a single collection remove the other registration ID in every command and omit its folders and units. Use the selected names in this order.

| Registration | Viewer | Private input folder |
| --- | --- | --- |
| filestore | TCP 8444 | /root/rc-documents/inputs/filestore |
| legiview-search | TCP 8445 | /root/rc-documents/inputs/legiview-search |

Make a backup of the original data. Reserve room for the staged input, its private deployment copy and index, plus at least 3 GiB of memory per engine. Check the Elasticsearch host prerequisites and free space before proceeding. The installer never edits global kernel settings. Obtain these exact Linux builds separately and review [Software and licenses](Third-party.md) before installing them. The local operator verifies their hashes and does not fetch software.

| File under /root/rc-documents/tools | Digest |
| --- | --- |
| sist2 (4.2.3 executable) | SHA-256 28c76880aaf9e792443d727d10e33413173f5cc0161212de2939aaae69cf3c73 |
| elasticsearch-8.19.17-linux-x86_64.tar.gz | SHA-512 b86b48797374efaef8221f0b01e4c846999abf590c04839582d78cd634ca484e784aac2c39d165d2ef05acab8d9c6142724859c41d01e8aa19a196fe34242d54 |

Use a trusted, independently verified release copy of [document_host.py](../deploy/console_install/document_host.py) installed as /root/document_host.py, mode 0500. Never run an interpreter or script controlled by the site worker as root. As root prepare /root/rc-documents with mode 0700 and the required tools and inputs subfolders. Use root-owned, private ordinary files on local storage. Keep inputs unchanged throughout installation. Links, hard-linked files, empty collections, nested devices and incomplete scans are refused. Use curated documents, one regular file per expected search record. Archive expansion, unindexable formats or additional system files can change that count and block publication.

Run this once on the fresh host as root. It creates non-login operating-system identities only. It will refuse existing accounts, socket names and document deployments.

~~~sh
/usr/bin/python3.14 -IBS /root/document_host.py users filestore legiview-search
~~~

## 2. Generate the service plan

As the unprivileged site owner use [Linux services](Service-setup.md#linux-services). Add **--managed-documents** to the services.py command with **--proxy-user www-data**. Keep the generated SHA-256 for managed.sha256. Review the complete output before activating anything.

Have the system administrator verify the plan against the trusted release, including the full document-runtime tree, its manifest, selected sources, service identities, absolute paths, headers, network limits and all nginx locations. The plan digest binds this review to the install. A digest supplied by an untrusted party alone cannot establish authenticity. Stage reviewed root-owned copies of the generated review folder as /root/rc-documents/plan and the contents of the guided keys/documents directory as /root/rc-documents/keys. Keep the latter directory mode 0700 and its files mode 0400. Check the key fingerprints against the private identity configuration. Keep all rendered proxy header files private.

Follow the base service guide to prepare /etc/research-console, its protected proxy credentials, the certificates, nginx.conf, the reviewed https.conf, restrict.nft and three base units. Leave the proxy and workers stopped. The generated https.conf already includes the selected viewer configuration. Add no second viewer block. The per-source TCP ports use the exact same client ranges and certificate as 443. Do not open any raw engine, index transport, account or report port. Do not flush an existing firewall.

## 3. Verify and install offline

Run these commands as root. Supply the digest from the independent review. Verification reads inputs without staging a deployment. Installation checks again, expands the exact local artifacts, copies each closed collection preserving modification times, installs the reviewed client, readers, TLS routes, credentials and systemd units, and leaves services stopped. It never replaces an existing installation.

~~~sh
printf 'Reviewed managed plan SHA-256 > '
read -r pin
/usr/bin/python3.14 -IBS /root/document_host.py verify filestore legiview-search --sha256 "$pin" &&
/usr/bin/python3.14 -IBS /root/document_host.py install filestore legiview-search --sha256 "$pin"
~~~

Check nginx syntax with the actual private configuration. Verify all generated units. Complete the main service guide's firewall and base worker activation before starting the following document units. Inspect the active nftables table. The web, delivery and reader accounts should have permission only to reach the loopback identity port. The raw engine loops stay inside separate private network namespaces.

~~~sh
systemctl daemon-reload
systemctl enable --now rc-doc-filestore-engine.service rc-doc-legiview-search-engine.service
systemctl enable --now rc-doc-filestore-read.socket rc-doc-filestore-issue.socket rc-doc-filestore-download.socket
systemctl enable --now rc-doc-legiview-search-read.socket rc-doc-legiview-search-issue.socket rc-doc-legiview-search-download.socket
systemctl enable --now rc-doc-web.socket
~~~

The engine service requires its own private socket and automatically starts it. Each first start scans only its own read-only mount, indexes it, blocks further index writes and checks the version, root, index, generation and counts. Wait for the private publication receipt under /var/lib/rc-doc-SOURCE-engine/index/publication.json for each selected source. Do not print the document tree or sensitive fields to shared logs. Check that each service remains active. A later start requires the same inventory and previously write-blocked index. Starting an engine rotates the admission epoch. Reopen stale previews.

## 4. Acceptance and recovery

The inventory checks physical file identity, size and timestamps. Even a byte-identical file-level restore can change inode numbers or change times. Rehearse a consistent volume restore, or build a new isolated index from the restored snapshot. Do not edit the receipt to make it match a copy.

Enable only the reviewed private proxy and run the [access and rollback checks](Document-install.md#acceptance-and-rollback). Include a user with just one viewer grant and no Console grant. Dashboard access, the opposite search, the wrong viewer port and expired downloads must remain blocked. Recheck the assigned viewer, then test Console search with both the Console and collection grants. Verify source-specific withdrawal and a cold restart before allowing general access.

Keep the full account database, earlier installation, credentials and cases separate from the engine state. Back up the exact deployed document snapshot together with its index. If indexing is interrupted or inventory checks fail, keep the affected collection closed. Stop only that collection's new units and retain the rejected state for diagnosis. A changed snapshot requires a new isolated generation, full verification and separate cutover. Never bypass validation or delete the only copy. A failed fresh installation can leave staged files and operating-system accounts. Review them before retrying. Disable the newly added sockets, services and proxy routes before reversing the dedicated firewall additions. Do not apply this operator as an upgrade or a recovery command.
