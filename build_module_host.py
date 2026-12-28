"""Build a fresh offline module host directory, or verify it against this release."""

import argparse
from hashlib import sha256
from pathlib import Path
import stat
import sys


PROJECT = Path(__file__).resolve(strict=True).parent
# Shared financial types include both record formats. No original application,
# live readers, operator settings, private selections or source databases.
RUNTIME = """
    __init__.py live_shell.py access.py applications.py catalog.py workspace.py
    module_access.py module_catalog.py module_registry.py module_bundles.py
    module_api.py module_host.py module_ingress.py module_vault.py module_snapshot.py
    module_server.py module_irs.py module_irs_compat.py module_union.py module_people.py specialist.py
    irs_specialists.py irs_channel.py
    module_query.py query_filers.py query_grants.py query_union.py query_screening.py
    query_campaign.py query_reporting.py query_patterns.py query_spending.py
    outside_data.py outside_money.py outside_host.py outside_review.py outside_trail.py
    templates/modules/outside.html templates/modules/trail_review.html
    query_flows.py query_activity.py query_law.py advanced_query.py
    module_cfor.py module_committees.py
    legislative.py module_legiview.py module_edscanner.py module_links.py campaign_review.py
    education_files.py education_review.py templates/modules/education_coverage.html
    board_text.py templates/modules/board_text.html
    legislative_collection.py templates/modules/legislative_collection.html
    legislative_coverage.py templates/modules/legislative_coverage.html
    legislative_status.py templates/modules/legislative_status.html
    education_collection.py templates/modules/education_collection.html
    education_status.py templates/modules/education_status.html
    owner_jobs.py templates/modules/owner_jobs.html
    vendor_items.py templates/modules/vendor_items.html
    campaign_status.py campaign_preparation.py templates/modules/campaign_status.html
    filing_status.py templates/modules/filing_status.html templates/modules/publication_review.html
    capture_review.py templates/modules/capture_compare.html templates/modules/capture_plan.html
    retained.py module_osint.py module_osint_store.py module_archives.py owner_capture.py
    case_reference.py finance_cases.py finance_edge.py finance_report.py finance_wire.py
    cfor_matching.py finance_cfor.py finance_compare.py finance_history.py finance_irs.py
    finance_olms.py records.py reference_links.py version_index.py
    finance_connections.py relationships.py
    static/workspace.js static/workspace.css static/modules.css
    templates/modules/host.html templates/reports/case.css templates/reports/case.html
    templates/version_index.html templates/reference_comparison.html
    templates/unified/frame.html templates/unified/icons.html
    templates/unified/landscape.html templates/unified/pages.html
""".split()
FILES = tuple(sorted(("LICENSE", "requirements.txt", "manage_modules.py",
                      *("research_console/" + name for name in RUNTIME))))
MANIFEST = "SHA256SUMS"


def _check_path(path, *, directory):
    info = path.lstat()
    if (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or (directory and not stat.S_ISDIR(info.st_mode))
            or (not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                                   or not 0 < info.st_size <= 1_048_576))
            or path.resolve(strict=True) != path):
        raise ValueError("Unsafe release path")


def _read(root, name):
    path = root / name
    for folder in path.relative_to(root).parents:
        _check_path(root / folder, directory=True)
    _check_path(path, directory=False)
    data = path.read_bytes()
    if "\0" in data.decode("utf-8"):
        raise ValueError("Unexpected binary file")
    return data


def _selection():
    contents = {name: _read(PROJECT, name) for name in FILES}
    lines = [f"{sha256(data).hexdigest()}  {name}\n" for name, data in contents.items()]
    contents[MANIFEST] = "".join(lines).encode("ascii")
    return contents


def _verify(root, expected):
    directories = {parent for name in expected for parent in Path(name).parents}
    # Enumerate only approved output directories. Never open unexpected entries.
    for relative in sorted(directories, key=lambda p: len(p.parts)):
        folder = root / relative
        _check_path(folder, directory=True)
        allowed = {name.name for name in directories if name != Path(".") and name.parent == relative}
        allowed.update(Path(name).name for name in expected if Path(name).parent == relative)
        if allowed != {entry.name for entry in folder.iterdir()}:
            raise ValueError("Incomplete package or unexpected entries")
    for name, data in expected.items():
        if _read(root, name) != data:
            raise ValueError(f"Changed release file {name}")


def package(root: Path, *, verify_only=False):
    """No replacement or cleanup of existing directories, even on errors."""
    if (not isinstance(root, Path) or not root.is_absolute() or not root.name
            or ".." in root.parts or root.anchor.startswith(("//", "\\\\"))):
        raise ValueError("Use an absolute local destination")
    _check_path(root.parent, directory=True)
    expected = _selection()
    if not verify_only:
        root.mkdir(mode=0o700)
        for name, data in expected.items():
            path = root / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            _check_path(path.parent, directory=True)
            with path.open("xb") as handle:
                handle.write(data)
    _verify(root, expected)
    return sha256(expected[MANIFEST]).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("destination", type=Path, help="absolute path to a new local directory")
    parser.add_argument("--verify", action="store_true", help="compare an existing package without writing")
    args = parser.parse_args()
    try:
        digest = package(args.destination, verify_only=args.verify)
    except (ValueError, OSError, RuntimeError):
        print("Release check failed. Keep incomplete output out of service.", file=sys.stderr)
        return 1
    print(f"Verified {len(FILES)} files. SHA256SUMS digest {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
