# Follow a fictional contractor into Oregon campaign filings

**All names, identifiers, dates and amounts in this exercise are invented.** Start with a Form 990, find the current version of a contribution, then follow the name back. The goal is a private case with two citations and an open identity question.

If you already have a training site, sign in and expand **Try a first investigation** on the dashboard. Each link tells you if it opens another tab. You see only the reports you can use. If one or both links are missing, ask your account manager for [module access](First-install.md#sign-in-and-open-a-report). The full exercise needs User access to Research Console and both sample modules.

For a new site, use [guided setup](First-install.md) and choose training. For an offline demonstration without installing a host, run `python -IB check.py --walkthrough` in the prepared project environment. That demonstration uses separate disposable fixtures.

## Your first two citations

1. Open **Contractors and officers** in **All tools**. Set the filer EIN to `000000001`, tax year to `2024` and role to contractor. Keep the default name matching. Select **Run report**. North Example Fund reports **Casey R Vale Jr** for **$125,000** in consulting compensation. Filing **F1**, Part VII B covers a period ending December 31, 2024. The payment date is unknown.
2. Choose **Save to private case**. Check F1, import row 1 and the fictional release label. Type `Fictional contractor review` under **New case title** and choose **Create case and save**. This saves a dated summary. There is no original XML in the kit.
3. Choose **Return to results** and then **Follow name**. Look at the starting record, another officer filing and the campaign records. This broad search compares prefixes. It can also find a business. A name match leaves identity unresolved.
4. Open **Contributors and payees**. Enter `Casey R Vale Jr`, year `2024` and **Exact normalized name**. Keep both roles and leave all other fields blank. Expect three current transactions for committee **77**.

| ID | Reported name | Committee record | What to check |
| --- | --- | --- | --- |
| 102 | Casey R Vale Jr | Received $125 on June 4 | The amendment filed June 10 replaces 101. |
| 103 | Casey R Vale Jr | Paid $600 on June 17 | Keep payments separate from contributions. |
| 104 | Casey T Vale Sr | Received $75 on June 8 | Initial and suffix differ. Exact normalization can omit both. |

5. On row **102**, choose **Amendment history**. Check transaction `102`, original `101` and filer `77`, then run the report. The superseded $100 and current $125 represent **one** contribution. “Current in this release” refers to the imported snapshot. A later filing could change it.
6. Choose **Return to results**, then **Save to private case** on 102. Confirm the original ID and source line 103. Select your **Existing case** and **Save to case**.
7. From **Evidence saved**, choose **Return to results**. Select **Follow name** on 102. Refine **Contractors and officers** with the full filed name, **Exact filed name**, both roles and year `2024`. Expect F1 and **F2**, an officer listing at West Example Fund. Neither the officer nor either campaign role is automatically attributable to the contractor.
8. Reopen **My cases**. Check the F1 and 102 citations and their distinct release labels. In **Compare saved evidence**, both choices show the same name. Use the IDs, roles and amounts to tell the $125,000 contractor filing from the $125 contribution. Leave the identity question open. A second training researcher with the same grants should see neither your case title nor either private citation.

**If you lose your place** use **Browse reports** and repeat step 1 or 4. This also works on the original v1.0-rc.1 build. On newer builds **Return to results** runs the previous search with the same filters. Use it once within five minutes of the search, while your session, access and the imported release are unchanged. It does not save evidence. Browser Back can reopen an expired form.

## Explore the other leads

- **Committee roles**. Use the full name, statement year `2024` and title **Treasurer**. Find committee 77, effective June 1, 2024 at 09:00, with **First source row** 2. Its effective date alone cannot establish tenure. There is no payment amount.
- **Contributors and payees**. Try `Casey Vale LLC` with exact normalized matching in 2024. Transaction 105 records a $900 payment to the business. In **Union vendors**, search file `123456` and year `2024`. Report 81 lists the same business name and an annual total of $4,200 through June 30. Treat the business and people separately.
- **Outside money**. Choose **Transfer leads**, June 4–19, 2024, and leave the other defaults. Committee 77 has $15,000 in qualifying gross receipts. Choose **Follow the money**. Committee 88 reported $18,000 from a Washington organization on June 11 (201). Its June 13 payment (202) and the recipient’s receipt (203) are two reports of one possible transfer. The dates cannot show whose funds paid the later vendors.

## Prepare a separate training installation

**Guided setup** · Use a verified combined installer with [the first installation wizard](First-install.md). Choose **1** for training. To start exploring as the first administrator, explicitly grant both sample modules by typing `yes`. Finish [connecting the site](First-install.md#connect-the-site), activate your account and return to [Your first two citations](#your-first-two-citations). The remaining setup instructions are for manual installations only.

Use a disposable host, its own trusted HTTPS proxy and a new installation UUID. Keep the training account storage, keys, private cases and software separate from production. Restrict Windows ACLs as in the [installation guide](Console-installation.md). On Linux use mode 0700 for private directories. Use CPython 3.14 with SQLite serialization support. Avoid shared drives, links and synchronized folders.

**With the combined installer** use its `--home` option first. Follow the [account setup guide](Console-accounts.md) in a private terminal. For the initial `init` command use `--sample` in place of `--modules`. This creates the three fictional publications under the new state directory in `rc-fictional` and fills in `host.json`. Record the `sample` digest from the private `identity.json` separately. Keep the rest of that file private. Use the installed Python to prepare the report host from `host.json`. For example, from the installer home in PowerShell, substitute your actual state path and the embedded kit digest recorded at bootstrap.

```powershell
$py = '.\service\Scripts\python.exe'
$kit = (Resolve-Path .\ResearchConsole.pyz).Path
$candidate = Join-Path (Get-Location).Path 'candidate'
& $py -IB deploy/console_install/prepare.py install --kit $kit --sha256 KIT_DIGEST --output $candidate --config C:/ConsoleTraining/host.json --modules irs990 cfor
```

**With an independently prepared training account service** use the offline [generator](../research_console/sample_investigation.py) from a trusted source checkout. Create a new directory named `rc-fictional` under an existing private parent. This alternative generates data only. Skip this step if you chose `--sample` above.

```powershell
python -IBS research_console/sample_investigation.py create C:/ConsoleTraining/rc-fictional
```

Save the printed manifest digest separately. Copy only the printed `installation` and `sources` properties into the **new training** settings in the [installation guide](Console-installation.md#external-settings). Bind that fresh installation UUID in the training directory service and prepare the installer with `--config` and `--modules irs990 cfor`.

**For either route** follow the [verification and connection steps](Console-installation.md#verify-and-connect). Grant each temporary researcher **User** access to **Research Console**, **IRS990** and **CFOR** independently. Verify that an unsigned request is denied. Sign in normally. Check for the `fictional-` release labels before proceeding. The closed, read-only SQLite files contain only the schemas needed for the guided reports. Other reports may be unavailable. There are no live imports or automatic updates.

## Remove the sample publications

Withdraw temporary grants, stop the training services and confirm that no service shares these files. From the same trusted source directory or installer home, substitute the actual sample path and **original digest** for `DIGEST` in both commands. Stop if verification fails. The `--stopped` flag is your confirmation. The tool does not control services. An account service created with `--sample` requires the original publications for verification. Remove them only when retiring the training site.

```powershell
python -IBS research_console/sample_investigation.py verify C:/ConsoleTraining/rc-fictional --sha256 DIGEST
python -IBS research_console/sample_investigation.py remove C:/ConsoleTraining/rc-fictional --sha256 DIGEST --stopped
```

Removal checks the manifest, absolute paths, contents, file types and link counts again. It unlinks only `irs.db`, `union.db`, `cfor.db` and `fictional.json`, then removes the empty directory. A partial operation needs manual inspection. Keep the training installation offline. Retain or dispose of its private cases, accounts and credentials separately according to your policy. Confirm that normal users, publications and cases remain unchanged.
