"""Interactive first installation. All questions and validation precede the first write."""
import os
from pathlib import Path
import re
import subprocess
import sys

from deploy.console_install import documents, onboarding, prepare as op
from deploy.single_host import profile


MODULES = {
    "irs990": "Nonprofits and unions",
    "cfor": "Oregon campaign finance",
    "legiview": "Legislature",
    "edscanner": "Education",
    "osint": "Open source intelligence",
}
INPUTS = {
    "irs": "IRS filings", "union": "Union reports", "cfor": "Campaign transactions",
    "legiview": "Legislative records", "edscanner": "Education records", "osint": "Owner-separated captures",
}
TRAINING = ("irs990", "cfor")
FOLDERS = {"home": "console", "state": "site", "proxy": "proxy", "keys": "keys"}
FIELDS = {*FOLDERS, "host", "admin", "modules", "sources", "sample", "sample_grants"}
PRIVATE = "Use an existing private folder owned by the service account. Check permissions and links."


def _identity(host, admin):
    op.require(type(host) is str and type(admin) is str, "Check the site and administrator.")
    op.require(not re.fullmatch(r"[0-9.]+", host), "Use a DNS hostname for TLS, without an IP literal.")
    try:
        origin = "https://" + host
        profile.addresses({"manager": origin, "origin": origin, "port": 15250})
    except ValueError:
        raise op.Refused("Enter the DNS name only, for example console.example.org.") from None
    op.require(re.fullmatch(r"[a-z0-9][a-z0-9_.@+-]{1,79}", admin),
               "Use 2-80 letters or digits, with . _ @ + or - after the first character.")


def _publication(key, source, *, explain=False):
    op.require(type(source) is dict and source.keys() == {"path", "label"}
               and all(type(s) is str for s in source.values()), "Supply a publication path and label.")
    path = Path(source["path"])
    notices = onboarding.check(key, path, source["label"])
    if explain:
        print("Core schema checked. Confirm coverage with a known record after activation.")
        for note in notices:
            print("  " + note)
    return path


def _data(plan):
    if "documents" in plan:
        documents.selection(plan["documents"])
        op.require(not plan["sample"], "Keep document connections separate from fictional training.")
    modules, sources = plan["modules"], plan["sources"]
    op.require(type(plan["sample"]) is bool and type(plan["sample_grants"]) is bool
               and type(modules) is list and modules and all(type(k) is str and k in MODULES for k in modules)
               and len(modules) == len(set(modules)) and type(sources) is dict, "Check module selection.")
    if plan["sample"]:
        op.require(modules == list(TRAINING) and not sources, "Training uses only the bundled fictional records.")
        return []
    expected = [k for k, m in profile.SOURCES.items() if m in modules]
    op.require(not plan["sample_grants"] and sources.keys() == set(expected),
               "Supply exactly the selected publications. Assign source permissions after activation.")
    return [_publication(k, sources[k]) for k in expected]


def _storage(paths, publications, installed):
    try:
        profile.separate([*paths.values(), *publications])
        parents = set()
        for key, path in paths.items():
            op.local(path)
            parent = path.parent
            profile.plain(parent, folder=True, private=True)
            parents.add(parent)
            # Also reject unused names nested inside a working or partial site.
            for ancestor in (parent, *parent.parents):
                op.require(not any(os.path.lexists(ancestor / name) for name in
                                   ("identity.json", "host.json", "usermgr.key", "nginx-key.conf", "nginx.conf",
                                    "service/pyvenv.cfg", "module-cases-v1", ".osint-release", "fictional.json")),
                           "Choose a separate location outside existing installations and private stores.")
            if installed and key == "home":
                profile.plain(path, folder=True, private=True)
                parents.add(path)
                op.destination(path / "candidate")
            else:
                op.destination(path)
        op.require(re.fullmatch(r"(?:[A-Za-z]:)?/[A-Za-z0-9 _./#!{}-]+",
                                (paths["proxy"] / "nginx-key.conf").as_posix()), "Use a proxy-safe directory name.")
        profile.private_acl(parents)
    except (ValueError, OSError, subprocess.SubprocessError):
        raise op.Refused(PRIVATE + " Keep publications, keys and site folders separate.") from None


def validate(plan, *, installed=False):
    """Recheck the complete plan on each side of the private setup pipe."""
    op.require(type(plan) is dict and plan.keys() in (FIELDS, FIELDS | {"documents"})
               and all(type(plan[k]) is str for k in FOLDERS),
               "Invalid first installation settings.")
    _identity(plan["host"], plan["admin"])
    _storage({k: Path(plan[k]) for k in FOLDERS}, _data(plan), installed)
    op.require(len(op.canonical(plan)) <= 16384, "Use shorter paths.")


def selection(value):
    if value.lower() == "all":
        return list(MODULES)
    indices = value.replace(",", " ").split()
    op.require(re.fullmatch(r"[1-5](?:(?:\s*,\s*|\s+)[1-5])*", value)
               and len(set(indices)) == len(indices), "Choose distinct module numbers from 1 to 5, or all.")
    return [m for i, m in enumerate(MODULES, 1) if str(i) in indices]


class Back(Exception):
    pass


class Cancel(Exception):
    pass


def ask(prompt):
    answer = input(prompt + " ").strip()
    if answer.lower() == ":cancel":
        raise Cancel
    if answer.lower() == ":back":
        raise Back
    op.require(len(answer) <= 2048 and (not answer or answer.isprintable()), "Use plain text.")
    return answer


def choose_data():
    print("\n1 of 3   Choose your data\n"
          "  1   Try a fictional investigation with IRS, union and Oregon campaign records\n"
          "  2   Use your own published data and select modules")
    if documents.supported():
        print("  3   Use published data with protected document searches (Linux)")
    mode = ask("Choose [1]").lower() or "1"
    op.require(mode in ("1", "2") or mode == "3" and documents.supported(), "Enter a listed option.")
    if mode == "1":
        print("This creates a separate training site. Only the guided reports have sample coverage.")
        return dict(sample=True, modules=list(TRAINING), sources={})
    connections = {}
    if mode == "3":
        print("\nChoose new isolated engines with --managed-documents in the Linux service plan,\n"
              "or supply existing protected document backends. See docs/Managed-documents.md.\n"
              "Document case attachments are unavailable "
              "on this host profile.\n"
              "  1   Document library (Filestore)\n"
              "  2   Legislative documents (LegiView Search)")
        value = ask("Choose 1, 2 or both").lower()
        op.require(value in ("1", "2", "both"), "Choose one collection or both.")
        connections["documents"] = [k for i, k in enumerate(documents.NAMES, 1)
                                    if value in (str(i), "both")]
    print("\nUse closed publications. Import raw files separately before setup.")
    for i, (key, title) in enumerate(MODULES.items(), 1):
        needs = ", ".join(INPUTS[k] for k, m in profile.SOURCES.items() if m == key)
        print(f"  {i}   {title} ({needs})")
    modules = selection(ask("Select numbers such as 1,2 or type all"))
    if "osint" in modules:
        print("Setup checks the OSINT release marker. Publish owner mappings for the new "
              "accounts separately before using captures.")
    sources = {}
    for key, module in profile.SOURCES.items():
        if module not in modules:
            continue
        kind = "published directory" if key == "osint" else "SQLite file"
        while True:
            print("\n" + INPUTS[key])
            item = {"path": ask(f"Absolute path to the {kind}"), "label": ask("Release label")}
            try:
                _publication(key, item, explain=True)
                profile.separate([Path(x["path"]) for x in (*sources.values(), item)])
            except op.Refused as error:
                print(error)
            except ValueError:
                print("Use a separate publication for each source.")
            else:
                sources[key] = item
                break
    return dict(sample=False, modules=modules, sources=sources, **connections)


def choose_storage(data):
    print("\n2 of 3   Choose private storage\n"
          "Use an existing private folder. Setup creates console, site, proxy and keys below it.\n"
          "You can keep the keys under another private folder.")
    parent = Path(ask("Absolute path to the private folder"))
    op.local(parent)
    separate = ask("Parent folder for keys [same folder]")
    paths = {k: (Path(separate) if k == "keys" and separate else parent) / v for k, v in FOLDERS.items()}
    _storage(paths, [Path(x["path"]) for x in data["sources"].values()], False)
    return {k: str(p) for k, p in paths.items()}


def choose_site(data):
    print("\n3 of 3   Set up the first administrator\n"
          "The account owner chooses a password privately during activation. Two-factor sign-in is optional.")
    host = ask("HTTPS site name without scheme or port (for example console.example.org)").lower()
    admin = ask("Administrator username").lower()
    _identity(host, admin)
    grants = False
    if data["sample"]:
        print("The manager starts with Research Console access. You can grant access later in Administration.")
        answer = ask("Also give this administrator User access to BOTH fictional modules? [yes/no, default no]").lower()
        op.require(answer in ("yes", "no", ""), "Enter yes or no.")
        grants = answer == "yes"
    return dict(host=host, admin=admin, sample_grants=grants)


def review(plan):
    print("\nReview your new Research Console site")
    print("  Data            " + ("Fictional training records" if plan["sample"] else "Your publications"))
    for name in plan["modules"]:
        print("  Module          " + MODULES[name])
        for key, src in plan["sources"].items():
            if profile.SOURCES[key] == name:
                print(f"    {INPUTS[key]} [{src['label']}]  {src['path']}")
    for key, name in (("home", "Software"), ("state", "State and cases"), ("keys", "Keys"), ("proxy", "Proxy files")):
        print("  " + name.ljust(16) + plan[key])
    for key in plan.get("documents", ()):
        print("  Document search " + documents.NAMES[key] + " (separate permission required)")
    print("  Website         https://" + plan["host"])
    print("  Administrator   " + plan["admin"])
    print("  User access     Research Console" + (", Nonprofits and unions, Oregon campaign finance"
                                                   if plan["sample_grants"] else " only"))
    print("\nSetup prepares files and checks them offline. You still need HTTPS and supervised services.\n"
          "Keep the one-time activation code private. It expires in 24 hours.\n"
          "Edit a section with 1, 2 or 3. Press Enter to cancel.")
    return ask("Type INSTALL to create the site")


def collect():
    print("\nResearch Console   /   First installation\n"
          "For new sites only. Use the upgrade guide for existing installations.\n"
          "Enter :back for the previous section or :cancel to quit. No changes until you confirm.")
    step, plan = 1, {}
    try:
        while True:
            try:
                if step == 1:
                    data = choose_data()
                    plan.pop("documents", None)
                    if plan.get("sample") != data["sample"]:
                        plan.pop("sample_grants", None)
                    plan.update(data)
                elif step == 2:
                    plan.update(choose_storage(plan))
                elif step == 3:
                    plan.update(choose_site(plan))
                else:
                    try:
                        validate(plan)
                    except op.Refused as error:
                        print("Review your settings.", error)
                        try:
                            _data(plan)
                        except op.Refused:
                            step = 1
                        else:
                            step = 2
                            for key in FOLDERS:
                                plan.pop(key, None)
                        continue
                    choice = review(plan)
                    if choice == "INSTALL":
                        validate(plan)
                        return plan
                    if not choice:
                        raise Cancel
                    if choice in ("1", "2", "3"):
                        step = int(choice)
                        continue
                    print("Type INSTALL exactly or select a section.")
                    continue
                step = 2 if "home" not in plan else 3 if "sample_grants" not in plan else 4
            except Back:
                if step == 1:
                    raise Cancel
                step -= 1
            except op.Refused as error:
                print("Please check your entry.", error)
    except (Cancel, EOFError, KeyboardInterrupt):
        print("\nSetup cancelled. No installation files were written.")
        return None
