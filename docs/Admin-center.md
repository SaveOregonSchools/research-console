# Research Console administration center

Account managers open **Administration center** at `/usermgr/administration`. It brings together accounts, registrations, recent activity and personal security. A module's Admin role applies only to that module. Account managers need separate grants for the dashboard, each research module and each search.

The summary counts all accounts, enabled accounts, enabled managers who completed setup and enabled accounts using two-factor authentication (2FA). Role totals include retained assignments to disabled services. External connections include the active document searches. Pending approval counts submitted registrations only.

## Give someone access

1. In **Users and access** (`/usermgr/users`), choose **New user** or open a username.
2. Check the dashboard and each service the person needs. Select User or Admin separately. Saving applies the complete set of checked assignments. Unchecking removes access. If another manager edited the account, reload and review it before saving.
3. For a new account, send the setup link and one-time code privately to the verified person. Copy the code when shown. It expires in 24 hours.
4. Have the user open **My modules and connections** (`/usermgr/connections`). Only assigned, active services should appear. **Dashboard** requires its own assignment. Verify access to the intended collection and denial at any other collection.

**Manage 2FA** takes each person to their own account settings. An authenticator is optional for everyone and particularly recommended for administrators. Turning 2FA on or off requires the current passphrase and a fresh authenticator code. A successful change renews the current session and ends the others.

**Account controls** can end sessions or disable a member. Disabling retains assignments. Review them before enabling again. A credential reset signs the member out and replaces their passphrase, authenticator and setup code. Verify their identity first. Appointing or recovering an account manager requires the server console.

## Connect a service

The **Module registry** (`/usermgr/apps`) controls registration and approval. The operator installs the service and configures its private backend, protected gateway route, HTTPS origin, firewall and per-request authorization separately. Confirm those protections before approval.

1. In a scoped installation, configure a unique path and HTTPS port in the protected `identity.json` ports object while the new account service is offline. Existing supervised installations can supply `USERMGR_APP_PORTS` directly. **Register a connection** lists unused configured paths and ports. Reserved module paths have fixed IDs.
2. Choose **Add manually** for a service without a registration client, or **Invite with a token** for a client. The single-use token appears once and expires in 15 minutes. The client submits the bearer token to `POST /usermgr/api/register` with exactly the JSON fields `app_id`, `path` and `name`. The ID and path must match the invitation. Cancel unused invitations to release the route.
3. Under **Review registration**, verify the service, ID and protected path. **Approve** makes the service available for assignment. Assign each person under **Users and access**.
4. Use **Manage access** to disable a registration for everyone. Check retained assignments before choosing **Restore access**.

### Two separate SIST2 searches

The built-in Document library (`filestore`, `/sist2-api/`) and Legislative documents (`legiview-search`, `/legiview-search/`) have independent registrations and grants. Additional indexes can use distinct connections. The following ports are examples.

| Illustrative ID | Protected path | HTTPS port |
| --- | --- | --- |
| `press-archive` | `/press-archive/` | 9041 |
| `public-minutes` | `/public-minutes/` | 9042 |

These additional registrations appear under **Connected apps**. They retain their own interfaces. Protect every search, preview and download route and isolate each backend. Test an account with just one assignment in both directions. Shared sign-in grants no cross-index access.

## Review changes

**Activity history** (`/usermgr/audit`) shows the newest events first, 50 per page, with UTC timestamps. Check the actor, action and target. Failed sign-ins use a reference instead of the entered username. **Last proxy check** includes denials. Its timestamp alone cannot establish that access succeeded or that every service route is protected.

## Local checks

From the repository root, use Python with the dependencies in `identity/requirements.txt`.

```text
python -IB tests/admin_center.py
python -IB tests/admin_center.py --browser
```

The browser check also requires Node, Playwright and Chromium. Supply `--executable PATH` if Chromium is outside the default Windows Playwright cache. Tests create disposable identities and grants under `.local/`. The browser harness intercepts requests and follows verified local redirects through the WSGI test client, which owns the synthetic session cookies. It exercises keyboard navigation, layouts from 320 to 1440 pixels, registration, grants and account screens. Live TLS, proxy, browser cookie delivery and real search services require separate installation checks.

The native templates and bundled `workspace-v1.css` and `workspace-v1.svg` use the Console theme directly. The older runtime theme adapter is unnecessary for this component.
