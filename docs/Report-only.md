# Install the report-only package

Use this variant only if a compatible account service already provides sign-in, current grants and the authenticated Console directory on port 443. The report-only package uses a separate HTTPS report origin on that hostname. For a fresh single-site installation, choose the combined installer instead.

## Before installation

- Use standard x64 CPython 3.14 with `venv` and `ensurepip` on Windows or glibc Linux. Use an unprivileged service identity and local, access-restricted paths. Verify the installer digest against an independently trusted value before invoking it.
- Have the operator provision a Console registration and a distinct grant for each selected module. Keep the existing account service, network restrictions, sessions and keys intact.
- Supply an existing private settings file with a bare HTTPS `manager` and an explicit separate `origin` such as `https://console.example.org:8453`. Keep the installation UUID, loopback `port`, `cases` directory, `proxy_file`, `directory_file` and `sources` outside the software home. Each credential file must contain its own different 43-character URL-safe token without a newline.
- Include exactly the selected published sources, each with its own absolute `path` and release `label`. The `irs990` module requires both `irs` and `union`. The remaining module IDs are `cfor`, `legiview`, `edscanner` and `osint`. Use closed read-only databases and a published owner-separated OSINT directory. Keep live collection workspaces separate.

## Prepare a fresh report host

Use absolute paths for the verified installer, an unused software home and private settings. These example commands use a shell on Linux. On Windows invoke `python.exe` for the installer and use `service\Scripts\python.exe` in the new home for subsequent operations.

```sh
set -eu
python3.14 -IBS "$installer" --inspect
python3.14 -IBS "$installer" --home "$software" --config "$settings" --modules irs990 cfor
```

Retain the printed embedded kit digest and host receipt independently as `kitPin` and `receipt`. Set `proxy` to a new private directory path under an existing protected parent.

```sh
py="$software/service/bin/python"
kit="$software/ResearchConsole.pyz"
operator="$software/deploy/console_install/prepare.py"
candidate="$software/candidate"
profile="$software/deploy/single_host/profile.py"
"$py" -IB "$operator" check --kit "$kit" --sha256 "$kitPin" --target "$candidate" --pin "$receipt"
"$py" -IBS "$profile" render "$candidate/profile.json" "$proxy"
```

Review the generated `nginx.conf` before staging its private credential. Keep the key include outside public paths and logs.

```sh
"$py" -IBS "$profile" stage-key "$candidate/profile.json" "$proxy"
```

Validate the proxy configuration inside a dedicated HTTPS server block on the registered report port. Keep the private account service on IPv4 loopback port 5190 and restrict both backend listeners to their intended callers. The report worker needs HTTPS access to the account directory. Supervise the following command with no inherited `RC_*` settings.

```sh
"$py" -IB "$software/deploy/single_host/serve.py" "$candidate/profile.json"
```

Test login, independent module grants, revocation, a report query and private case isolation before routing users. The installer does not activate services or configure firewall rules.

## Replace or recover a release

Preserve an independently verified closed backup of every private directory, key, publication, account store, current candidate and predecessor. Keep the original absolute paths and retained receipts. Restore detached copies in isolation and confirm owner access, recent evidence and current permissions before admitting clients.

For a compatible upgrade use `--home` alone to prepare a different software home. Set `py`, `operator`, `kit` and `kitPin` for that home. Set `active` and `activePin` from the current candidate and its retained receipt. Choose an unused `target` separate from current releases.

```sh
mode=upgrade
"$py" -IB "$operator" "$mode" --kit "$kit" --sha256 "$kitPin" --output "$target" --current "$active" --current-pin "$activePin"
printf 'New host receipt SHA-256? '
read -r targetPin
"$py" -IB "$operator" check --kit "$kit" --sha256 "$kitPin" --target "$target" --pin "$targetPin" --current "$active" --current-pin "$activePin"
```

Retain the new receipt. Repeat the proxy and application checks with the target profile. A change to the active registry after staging requires a fresh candidate. To reverse the last software change, use `mode=rollback` and the immediately preceding verified kit and service environment with the currently active candidate as the baseline. This stages compatible report code alongside the installation with current module states. Preserve all later user changes and case writes. Never select an older account database or case directory just to change software.
