# Configurable document collections

**My document searches** lists the active collections assigned to the signed-in researcher. An empty list is normal on a new site. An account manager can open **Administration center → Document collections → Manage collections and prepared viewers** to review the site's choices. This is part of the combined installation.

| Choice | What the operator supplies | Where researchers work |
| --- | --- | --- |
| No documents | Nothing. This is the default. | Reporting modules only |
| Optional built-in connections | On Linux, select one or both in [Document installation](Document-install.md). Follow its managed installation or existing-backend instructions. | Console document tools and each protected full viewer |
| Another collection | A separately provisioned viewer and gateway, a reviewed approval file and an independent access list | The collection's own protected viewer, launched from the account directory |

The built-in IDs are `filestore` and `legiview-search`. They are optional even when adding other viewers. Rename a collection to describe your own records. This changes its account directory label. A built-in tool may still use its standard name on the dashboard. The package includes no site collection inventory, documents, index, gateway keys or grants.

Additional viewers require a real-data site using the combined account service on HTTPS 443. Training sites reject these approvals. The report-only package has no account service. The operator command registers a binding only. It does not install a search engine, generate a viewer, open ports, copy documents, schedule indexing, connect a collector, grant access or add a new native report. No working gateway means no new collection.

## 1. Prepare and verify each viewer separately

Use a trusted same-host HTTPS gateway with a dedicated port in the range 8600–8699 and a permanent ID starting with `docs-`. After the prefix, use 1–43 lowercase letters, numbers or hyphens starting with a letter or number. The suffix `-feed` is reserved. Use exactly `/<id>/` for the route and cookie path. Each viewer needs a separate read-only document root, isolated index, service identity and recheck secret. Use a unique opaque root ID, 2–48 lowercase letters, numbers or hyphens beginning with a letter. Check the actual locations independently for overlap. A name alone cannot establish isolation.

An ordinary SIST2 web interface cannot perform these checks on its own. Require a gateway implementing the following `rc-recheck/v1` contract before submitting an approval.

1. Use the installation's exact DNS name, trusted TLS certificate and a dedicated HTTPS listener. Allow only intended clients. Deny alternative hosts, routes, ambiguous or encoded path substitutions, direct engine access, gateway bypasses and unprotected previews, files or downloads. Keep proxy, account and engine listeners private. Validate that the existing local filtering rules allow only the trusted gateway process to contact the private authorization service. Do not relax those rules for a raw viewer.
2. For every request use a trusted loopback authorization subrequest to `GET /internal/check/<id>` at the private account listener. Set the manager Host without a port, the HTTPS scheme and the exact validated request URI in `X-Original-URI`. Supply only the scoped `__Secure-usermgr` cookie. Reject duplicate credentials and strip client-provided identity, proxy and routing headers. Never forward account cookies to the engine or accept viewer cookies that could replace account cookies. No public route may expose this internal check.
3. Accept only HTTP 204 with the expected `X-UserMgr-App` and valid `X-UserMgr-Id`, `X-UserMgr-Role` and `X-UserMgr-Session` values. Keep the returned session handle server-side. Require a fresh, successful service recheck before serving protected results or data, including delayed actions and downloads. Send a POST to `/usermgr/api/revalidate` with the viewer's own Bearer secret, no browser cookies or Origin, and JSON containing exactly `app_id`, `user_id`, `role` and `session_id` from those trusted headers. Require HTTP 204 and `X-UserMgr-Result: active`. Deny expired, revoked, unavailable and ambiguous results. Never cache authorization or protected responses.
4. Separately validate the gateway's document, index, file and publication restrictions. Prevent access to other collections, including through search parameters, cached results and download links. Serve untrusted content safely and keep executable uploads off the shared sign-in host. Do not register an untrusted gateway. Cookies are scoped by path and host, **not by port**.

This feature makes no firewall changes. For each externally provisioned listener, record its host, port, client allowlist, gateway process and rollback rule in your site's restricted operations notes. Keep it restricted to test clients until the checks below pass.

## 2. Approve the binding at the server console

Generate a fresh URL-safe token using 32 random bytes (43 ASCII characters without padding). Retain it only at the protected viewer. Use the lowercase SHA-256 digest of those exact ASCII bytes, without a trailing newline, in the approval. Never use the account database key, a browser cookie or another service's token.

The following is a **nonworking example**. Replace the fictional host, IDs, port and digest placeholder. Write one private JSON file per viewer with no additional fields, at most 2 KiB. Use a canonical absolute file path, mode 0600 on Linux or the installer's restricted ACL on Windows.

~~~json
{
  "schema": 1,
  "id": "docs-county",
  "origin": "https://console.invalid",
  "port": 8601,
  "root_id": "county-records",
  "protocol": "rc-recheck/v1",
  "recheck_sha256": "REPLACE_WITH_64_LOWERCASE_HEX_CHARACTERS"
}
~~~

Use the installation's protected identity and installed interpreter, with a verified backup. From the installer directory, substitute the actual absolute locations for the variables below. Run the command once per approval.

~~~sh
"$PY" -IB identity/setup_console.py add-viewer --state "$STATE" --keys "$KEYS" --viewer "$APPROVAL"
"$PY" -IB identity/setup_console.py verify --state "$STATE" --keys "$KEYS"
~~~

The command validates the descriptor and records a new binding in the encrypted account store. It does not contact or attest the remote service. IDs, root IDs, credentials and ports stay reserved, including after retirement. The limit is 32 bindings per installation, including retired ones. Restart the account service to load the reviewed routes and recheck digests. Use the matching combined proxy configuration that allows `/usermgr/libraries` and `/usermgr/collections`. Never hand-edit an existing registration to point at another collection.

## 3. Review access and test revocation

1. As an account manager, open **Manage collections and prepared viewers**. Verify the ID, port and route. Choose a distinct name, select **Add for review**, then **Approve collection**. Approval alone grants nobody access.
2. In **Users and access**, assign User access only to a test account for the new collection. Confirm its directory shows only its assigned collections. Test a known search, preview and download. An unassigned account, including an administrator, must be denied at the viewer and on direct document requests.
3. Remove that one grant while keeping the user signed in. Verify that the collection disappears, the previous handle and download fail, and a separately granted collection still works. Restore the grant and confirm the old handle stays invalid. Verify the same behavior on pause and reactivation. Test failure of authorization and rejection of another viewer's credentials before allowing normal clients.
4. **Pause collection** stops access and clears its existing viewer handles. Other sessions and grants stay in place. Review assignments before restoring. For built-in connections use **Module registry** to disable or restore the registration.
5. To withdraw an additional viewer permanently, pause it and confirm its ID under **Retire permanently**. Retain its history and files according to your storage policy. Remove obsolete assignments separately. Stop the independent viewer and remove its firewall rule when appropriate. A new binding needs a new ID, port, root ID and credential.

Include the encrypted account database, separate keys, gateway configuration, protected viewer credentials, document roots and indexes in the site's [recovery plan](Upgrade-and-recovery.md). Verify in isolation before reopening access. Restoring an earlier database can restore earlier assignments or undo a retirement. Reconcile all access decisions against current policy first.
