# Optional document connections on a new Linux site

For a directory of protected searches or a separately provisioned viewer, see [Configurable document collections](Configurable-collections.md). The two built-in connections below are optional.

Choose **3** in [First installation](First-install.md) to connect the document library, legislative documents, or both. Select at least one reporting module with its published data. The normal training and own-data options leave document connections off. The Windows installer and the report-only package do not offer this Linux service option.

**For a fresh Linux host** follow [managed document installation](Managed-documents.md) to provision the engines, independent viewers and document services from separately obtained, pinned local software.

**For existing backends** use the default connection-only service plan below. It installs the Console client and expects the protected services described here. A raw search engine URL or a directory full of files is insufficient. A fresh account store and new credentials require a separate deployment of those services. Do not point a new store at a working site's sockets or swap that site's keys.

Each selected collection gets a separate registration and service credentials. The first administrator receives only Research Console User access. Assign each collection explicitly in **Administration** after the service checks. A Console administrator has no implicit document grant. Search, preview and protected original downloads use one collection at a time. The standard report host has its own case store. This optional client does not connect a private case writer or expose document attachments to that store.

## Backend contract

Use one host with the selected private HTTPS name, an unprivileged site owner, dedicated nginx worker `www-data` and a separate non-login client identity `rc-doc-web` with its own private group. Create no broad group memberships. Each source requires distinct non-login `rc-doc-SOURCE-reader` and `rc-doc-SOURCE-delivery` users. Substitute the exact registration ID for `SOURCE`. Use non-overlapping service UIDs. Each backend must enforce its own current login, grant, publication and file checks. Never send search terms or file identifiers through the account service.

| Registration ID | Protected viewer | Include only on this TLS server |
| --- | --- | --- |
| `filestore` | Port 8444 under `/sist2-api/` | `filestore-download.conf` |
| `legiview-search` | Port 8445 under `/legiview-search/` | `legiview-search-download.conf` |

Require each viewer to authenticate via the new site's account service on its own registration and scoped session. Protect its TLS origin and firewall independently, even for a single collection. Do not expose raw engine, index or account listener ports. **Open full search** uses the corresponding viewer. The service plan configures the Console's 443 server only. Operators are responsible for each protected viewer and its matching TLS and client restrictions.

Each selected backend supplies three systemd sockets. Use a root-owned Unix stream socket at `/run/rc-doc-SOURCE-ROLE.sock`, mode 0660 and unit name `rc-doc-SOURCE-ROLE.socket`. The backend contract is the Console reader and issuer protocol, with the separately authenticated one-use download route. Do not substitute an unauthenticated HTTP or engine socket.

| Role | Group | Service contract |
| --- | --- | --- |
| `read` | `rc-doc-SOURCE-read` | Only this collection's read-only reader. Authenticate requests with the source RPC credential. Recheck current access and the publication before and after reading. |
| `issue` | `rc-doc-SOURCE-issue` | Authenticated issuer in this collection's delivery process. Issue one short-lived opaque ticket bound to the login, source and file observation. |
| `download` | `www-data` | Same delivery process. Accept only a same-site authorized POST under the viewer origin. Require the correct proxy credential, current session and grant. Reject reused or expired tickets. |

Use a private primary group named for each document service user. Leave the separate read and issue groups empty. Assign the source read group to its own delivery worker through systemd. Give no service filesystem access to another collection's credentials, data or ticket store. The client unit adds only the required read and issue groups. The two download daemons must each use private volatile ticket storage and check the local account service on 127.0.0.1 port 5190. Run backend publication and compatibility checks separately. Each reader must have its own restricted network path to its engine and the canonical account HTTPS endpoint. Keep unsupported engine versions unavailable.

## Prepare and review before activation

1. Run the normal guided steps, stage the private report proxy key and generate the [Linux service plan](Service-setup.md#linux-services) with `--proxy-user www-data`. The service owner prepares files offline. The plan verifies the account policy, per-source credential hashes, private directories, distinct service identities and offline wheel pins. It never writes into a running installation or tests a live engine.
2. Review the generated `restrict.nft` together with the host policy. The document client and selected delivery UIDs are restricted to the loopback account checks. No engine or viewer listener is opened. Never copy this policy over the firewall of an existing site. Follow the main service guide for the account and report units, their private paths, proxy, TLS and inbound client limits.
3. Verify every member of `document-runtime` against `document-runtime.sha256` from the trusted review output. Reject extra files and symbolic links. Have a trusted administrator install those exact files at `/opt/research-console-documents/client`, root-owned and read-only to the web worker, with directories traversable. Keep the service owner, web worker and document readers unable to modify that tree. Use a trusted system Python 3.14 at `/usr/bin/python3.14`. Install `rc-doc-web.service` and `rc-doc-web.socket` in the system unit directory. The web worker runs with the packaged Python libraries and an inherited socket.
4. Stage the exact files from the guided site's private `keys/documents` directory under `/etc/research-console/document-keys`. Use a root-only directory and root-owned files with mode 0400. Keep the originals protected offline. Never include credential contents or rendered nginx configuration in a ticket, shared archive or debugging transcript. Use systemd credentials to pass keys to the intended worker only.

| Private file | Recipient |
| --- | --- |
| `proxy` and `proxy.conf` | Web client and corresponding 443 nginx location |
| `SOURCE-rpc` | Client, matching reader and matching delivery worker |
| `SOURCE-issuer` | Client and matching issuer |
| `SOURCE-proxy` and `SOURCE-proxy.conf` | Matching delivery worker and its viewer's download location |
| `SOURCE-recheck` | Matching reader for the account service's source revalidation endpoint |

5. Install `documents.conf` in the protected nginx configuration directory `/etc/research-console`. The generated `nginx.conf` includes it on port 443. Add only the corresponding download include inside each selected viewer server. Inspect all locations and reject broader aliases to document endpoints. The service plan contains references to private header includes, never their values.
6. Validate nginx syntax and the complete unit dependencies. Check socket ownership and active network restrictions before starting either protected viewer or client. Enable the client socket after the account service and selected backend checks pass. Keep the site private until the following tests pass.

## Acceptance and rollback

- Use a disposable ordinary user. Confirm sign-in without collection access shows no search links and direct access fails. Assign one collection and check its link, search, preview, full viewer and original file independently. Repeat with the other grant. Confirm cross-collection downloads, a replayed ticket and a ticket older than 30 seconds fail.
- Withdraw one grant with a preview open. Its pending actions must fail while the sibling collection continues. Remove temporary access, disable the test user, and check administrator and other user sessions.
- Keep private backup copies of configuration, service credentials and account keys separately from public releases. Rebuild volatile sockets and ticket stores empty. Never restore a ticket spool. Revalidate each backend against its publication.
- For an unsuccessful first installation, leave the site offline. Remove only the newly staged document routes, socket, unit and UID-specific network additions after confirming the workers have stopped. Restore the exact previous settings if any. Do not remove a native viewer, its dataset, an account store or an existing case file. Never run first installation over a live site.
