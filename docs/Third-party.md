# Software and licenses

Research Console uses the [GNU Affero General Public License version 3](../LICENSE). This guide covers the combined RC3 installer. Recorded versions describe specific builds reviewed here. Check the exact software at your own site before distributing copies, making changes or offering a hosted service.

## What comes with the installer

The installer includes the application, its account service, a protected document viewer and 20 original Python wheels for 16 packages across Windows and Linux. The source ZIP includes the application and build scripts. It lists the wheel inputs so you can obtain them separately.

| Python packages | Main package terms |
| --- | --- |
| argon2-cffi 25.1.0, argon2-cffi-bindings 26.2.0, blinker 1.9.0, pyotp 2.12.5 | MIT |
| cffi 2.1.1 | MIT-0 |
| click 8.5.1, colorama 0.4.6, Flask 3.1.3, itsdangerous 2.2.0, Jinja2 3.1.6, MarkupSafe 3.0.4, pycparser 3.12, qrcode 8.3.1, Werkzeug 3.1.9 | BSD-3-Clause |
| sqlcipher3 0.6.5 | zlib terms for the Python binding |
| Waitress 3.0.2 | Zope Public License 2.1 |

The full notices govern. Look in the following places to check a particular file.

- In the release folder, `release.json` lists each wheel, its digest, original notice paths and upstream source filename. A package can have additional terms even where its metadata names one license.
- Inside the installer and in the installed software home, `notices/` holds 21 original notice files. Keep these with the wheels. The Werkzeug debugger includes **Silk icons 1.3 by Mark James**, offered under [CC BY 2.5](https://creativecommons.org/licenses/by/2.5/) or [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/). Retain `ICON_LICENSE.md`. The Console uses system fonts. The four example screenshots in the source ZIP show fictional records.
- `THIRD-PARTY.txt` contains additional notices for CPython and optparse, Waitress and its contributors, Kazuhiko Arase's QR code work, Argon2 and BLAKE2, CFFI and libffi, the database binding, SQLCipher Community Edition by Zetetic, OpenSSL and its Conan build recipe. Preserve the source headers, modification notes and notices for both platforms.
- `dependency-sources.json` lists the 16 Python source archives and five native build inputs with URLs, sizes and digests. Both this file and `THIRD-PARTY.txt` are in the release folder, the installer and the software home. In the source ZIP look under `deploy/console_install/`.

## Software supplied by the site

The installer ships no search engine, crawler image, archive player or document collection. An administrator can connect existing protected services or supply verified tools for a [fresh Linux document installation](Managed-documents.md). Keep original licenses, notices, download records, build identifiers and any applicable source with those tools. Each search needs its own access controls even when the same software serves both.

| Separate software | What to review |
| --- | --- |
| [SIST2 4.2.3](https://github.com/sist2app/sist2/tree/v4.2.3) | The scanner and web service use [GNU GPL v3](https://github.com/sist2app/sist2/blob/v4.2.3/LICENSE). The fresh installation copies a site-supplied executable. Retain its license separately. When conveying binaries or built viewer assets, preserve applicable notices and make matching source and build instructions available under the GPL. Identify and date modifications, including changes to upstream pages. |
| Elasticsearch 8.19.17 | The official default distribution uses the [Elastic License 2.0](https://www.elastic.co/licensing/elastic-license). The [source repository](https://github.com/elastic/elasticsearch/blob/v8.19.17/LICENSE.txt) has different choices by file. Preserve notices and license controls. Review the [hosted-service restrictions](https://www.elastic.co/licensing/elastic-license/faq) before offering third parties substantial engine functionality. Keep the distribution's bundled runtime and component notices. |
| Webrecorder Browsertrix Crawler | Optional site workers may use the crawler. The [1.14.3](https://github.com/webrecorder/browsertrix-crawler/blob/v1.14.3/README.md) and [1.15.6](https://github.com/webrecorder/browsertrix-crawler/blob/v1.15.6/README.md) releases specify [AGPL v3 or later](https://github.com/webrecorder/browsertrix-crawler/blob/v1.15.6/LICENSE). Check the exact image, its browser, libraries and base layers separately. For a modified network service provide its corresponding source to remote users. |
| Host and test tools | Obtain [CPython](https://docs.python.org/3.14/license.html), the OS, [nginx](https://nginx.org/LICENSE), systemd and nftables from appropriate suppliers. Container trials can use a separate [Docker CLI](https://github.com/docker/cli/blob/master/LICENSE) and [engine](https://github.com/moby/moby/blob/master/LICENSE). [Docker Desktop](https://docs.docker.com/subscription-billing/desktop-license/) has separate subscription terms. |

An entry in [software checks](Component-checks.md) indicates neither permission to redistribute a product nor compatibility with an existing index. Recheck terms and dependencies for each new version. Archive downloads do not include a replay engine. Review any player you add, such as [ReplayWeb.page](https://github.com/webrecorder/replayweb.page/blob/main/LICENSE), independently.

## If you share a build or run a modified site

1. For an online installer distribution, provide equivalent access to the exact corresponding source alongside the installer at no extra charge. Include required build and installation scripts, dated changes, notices and the license. Verify access to required dependency sources for as long as you distribute the build. A file list or digest alone cannot deliver source.
2. For a modified Console that users interact with over a network, prominently offer those users the running version's corresponding source at no charge. Configure the [source link](Console-installation.md#offer-the-matching-source) on sign-in and reports. Check access as a user after every upgrade and rollback. Verify separate viewers and other modified services individually. Never expose a working directory, private configuration, user data or keys.
3. Before shipping an appliance, image or offline bundle that adds external tools, inventory every layer, including browser assets, native libraries and runtimes. Check redistribution rights, source obligations, notices, license-key controls and service restrictions against the exact builds. Obtain appropriate permission or leave the component for the site to obtain separately.
4. Assess permissions for documents, captures, indexes, thumbnails and exports independently. Software licenses do not grant rights to republish collected material.
