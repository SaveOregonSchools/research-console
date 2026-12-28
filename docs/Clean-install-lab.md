# Rehearse a first installation from a release bundle

Use this Linux check to find packaging or startup mistakes before involving real users. It needs the reviewed `clean_install_lab.py` acceptance script and a separately verified combined `.pyz`. The script uses only the Python standard library. It installs into a fresh temporary folder, exercises the installed commands and submits forms over HTTPS. No development checkout, wheel directory, existing accounts or datasets are needed.

## Prepare a disposable test machine

- Use an unprivileged account on Linux x86-64 with glibc 2.28 or newer, standard CPython 3.14 with `venv`, `ensurepip`, TLS and SQLite serialization, OpenSSL and nginx. The nginx build needs HTTP SSL with `ssl_reject_handshake`, `geo` and `auth_request`.
- Use an isolated test network with only the active loopback interface. Only inside that test environment, map `console.invalid` to `127.0.0.1` and allow the test user to bind local port 443. Leave ports 443, 5190 and 15250 free. Keep the host network, firewall, DNS and certificate store unchanged.
- Provide a private Linux process namespace with its own mounted `/proc`, pseudo-terminals, and support for `pidfd_open` and `pidfd_send_signal`. The lab uses these to identify and interrupt exactly one of its own workers.
- Create a private local folder owned by the test user with mode `0700`. Use physical absolute paths without spaces, symlinks or shared writable ancestors. The ordinary sticky `/tmp` parent is supported.
- Copy the trusted installer and acceptance script into the disposable environment. Obtain the installer's lowercase SHA-256 digest independently from the release owner. The installer, embedded kit and host receipt each have a different digest.

## Run the check

From the directory containing the script inside the test environment, substitute the absolute paths to your private parent, combined installer and binaries.

~~~sh
(
  set -eu
  printf 'Trusted installer SHA-256 > '
  read -r pin
  python3.14 -IBS clean_install_lab.py \
    --bundle /srv/kits/ResearchConsole.pyz --pin "$pin" \
    --parent /srv/console-lab --nginx /usr/sbin/nginx --openssl /usr/bin/openssl
)
~~~

The installer runs in a private pseudo-terminal. The lab chooses the training site and opts into both fictional source grants. It verifies the settings and receipt digests, stages the private proxy credential, generates short-lived TLS credentials and tests the new nginx configuration. All traffic stays on loopback. The activation code, passphrase and browser session stay out of the command line and console output.

## Expected outcome

1. nginx denies a second loopback client connecting from `127.0.0.2`. The approved client uses `127.0.0.1`. Anonymous case access and unsigned requests to the report worker are denied. The administrator activates the new account, signs out and signs in with a private password.
2. The dashboard offers both fictional reports. The lab finds a Form 990 contractor, reviews filing F1 and adds a citation to a new private case. It searches the same name in Oregon campaign records, checks the amended contribution 102 against original ID 101 and adds a second citation.
3. The lab interrupts its own report worker. The training supervisor rechecks the site and replaces both processes. The same session can still see the case.
4. After both the supervisor and nginx restart, that same session reopens both citations. An ordinary request for the sign-out link leaves the session active. The lab then sends the browser headers for a menu click, checks the automatic form and its matching content security policy nonce, and submits its anti-forgery token. The signed-out session cannot access cases. This checks HTTP behavior without running JavaScript in a browser.
5. The installed account and sample verification command succeeds again.

A successful run exits with status zero after stopping the test services and removing the temporary site. On failure, keep the environment isolated and discard it after reviewing the failed step. Never copy a test key or private site into production.

This check exercises the foreground training supervisor and the generated HTTPS site. Production service-manager restrictions, external network admission, real data imports and independent usability review need separate verification.
