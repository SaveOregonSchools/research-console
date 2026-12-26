"""Reviewed L1 destinations. No hosts, credentials, assignments or source permissions."""

from dataclasses import dataclass

from .applications import ADMIN_PATHS, Application, Directory


@dataclass(frozen=True)
class Destination:
    application: Application
    mount: str
    https_port: int
    app_recheck: bool  # An app-specific verifier was configured in addition to gateway authorization.


RESEARCH = "Research applications"
DOCUMENTS = "Document search"

# RC-19 inventory. These paths and ports describe the expected registration
# for review. The browser goes through User Manager by ID, never directly here.
DESTINATIONS = (
    Destination(Application("irs990", "IRS990", "Review nonprofit filings, contractors and officers.", RESEARCH),
                "/irs990/", 8446, True),
    Destination(Application("cfor", "CFOR", "Trace Oregon campaign contributions, payments and committee roles.", RESEARCH),
                "/cfor/", 8447, True),
    Destination(Application("legiview", "LegiView archive", "Browse legislation, hearings and testimony.", RESEARCH),
                "/legiview/", 8451, True),
    Destination(Application("edscanner", "EdScanner", "Find school board records and labor agreements.", RESEARCH),
                "/edscanner/", 8450, True),
    Destination(Application("osint", "OSINT", "Review captures in your private workspace.", RESEARCH),
                "/osint/", 8452, True),
    Destination(Application("legiview-search", "LegiView Search", "Search the text of legislative documents.", DOCUMENTS),
                "/legiview-search/", 8445, False),
    Destination(Application("filestore", "Filestore Search", "Search files in the published collection.", DOCUMENTS),
                "/sist2-api/", 8444, False),
)
CATALOG = tuple(item.application for item in DESTINATIONS)


def manager_directory(origin, *, lookup=None):
    """Use My apps alone unless a trusted listing for this exact login is supplied."""
    return Directory(origin=origin, catalog=CATALOG, lookup=lookup, admin_paths=ADMIN_PATHS)
