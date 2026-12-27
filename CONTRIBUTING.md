# Contributing to Research Console

Try the [offline walkthrough](README.md#try-the-offline-walkthrough) first. Run the same command without `--walkthrough` for the complete public test selection.

For a new report, describe the question it answers, the source fields it uses and how it treats dates, amounts, duplicate records and corrections. Add a small fictional fixture with the expected result and a denial test for missing access. Preserve stable source identifiers and keep uncertain identity matches visible for review.

For an interface change, include a screenshot with fictional data. Check keyboard navigation and narrow screens. Keep the original workflow usable when a module is missing or access changes during a session.

Never submit credentials, personal workspaces, actual case exports, raw collections or private deployment records. Report security concerns privately to the maintainers. Avoid opening a public issue containing sensitive details.

To verify a source kit, choose a new absolute path outside the checkout and use the environment's interpreter.

```sh
python -IBS build_console_release.py /absolute/path/console.pyz
python -IBS build_console_release.py --verify /absolute/path/console.pyz
```

The source kit and the [combined offline installer](docs/Console-installation.md#rebuild-and-verify-the-installer) are separate artifacts. The latter uses both sets of pinned third-party wheels and includes the native account service.

For account work, run the [administration checks](docs/Admin-center.md#local-checks) with the account dependencies in a separate virtual environment. Use the [sign-in rehearsal](docs/Identity-signin-lab.md) for an end-to-end check with disposable accounts and publications. Verify independent grants, revocation and recovery before making an installation available.

The optional [Linux nginx rehearsal](tests/identity_edge_lab.py) exercises the generated account and report proxy configurations over TLS. Use only a disposable loopback-only namespace with a private hosts entry for `console.invalid`, a verified installer and its matching installer and inner kit digests. Keep the test certificate and services inside that environment.
