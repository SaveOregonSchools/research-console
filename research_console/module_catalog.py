"""Reviewed navigation for the unified Console. This catalog never grants access.

The caller filters MODULES by the current login's verified directory. Links are
for explicit navigation only. Do not prefetch them. Some native applications
initialize a personal workspace when the user first opens a page.
"""

from dataclasses import dataclass
import os
import re
from types import MappingProxyType

from .catalog import DESTINATIONS


@dataclass(frozen=True)
class Tool:
    key: str
    title: str
    summary: str
    path: str  # Registered mount plus the fixed GET route, never user input.


@dataclass(frozen=True)
class Group:
    title: str
    tools: tuple[Tool, ...]


@dataclass(frozen=True)
class Module:
    app_id: str
    title: str
    summary: str
    icon: str
    groups: tuple[Group, ...]

    @property
    def tools(self) -> tuple[Tool, ...]:
        return tuple(tool for group in self.groups for tool in group.tools)


_DESTINATIONS = {entry.application.app_id: entry for entry in DESTINATIONS}


def _module(app_id, title, summary, *sections):
    """Three fields select a query form by META key. A fourth gives a static page."""
    mount = _DESTINATIONS[app_id].mount
    groups = []
    keys = set()
    for heading, *entries in sections:
        tools = []
        for key, label, description, *page in entries:
            suffix = page[0] if page else "query/" + key
            if (key in keys or not re.fullmatch("[a-z][a-z0-9_-]*", key) or len(page) > 1
                    or (suffix and not re.fullmatch("[a-z0-9_-]+(?:/[a-z0-9_-]+)*", suffix))):
                raise ValueError("Invalid module entry")
            keys.add(key)
            tools.append(Tool(key, label, description, mount + suffix))
        groups.append(Group(heading, tuple(tools)))
    return Module(app_id, title, summary, app_id, tuple(groups))


# Only ordinary-user navigation. Leave imports, job controls, exports, provider
# calls and all other actions in their native, independently protected flows.
MODULES = (
    _module(
        "irs990", "Nonprofits & unions",
        "Explore Form 990 filings, nonprofit finances and union reports.",
        ("Nonprofit filings",
         ("ngo_ein_by_name", "Find an organization", "Look up an EIN by name, state or filing year."),
         ("nonprofit_deep_dive", "Nonprofit profile", "Compare annual financial figures for a single EIN."),
         ("filings_by_eins", "Filings by EIN", "List returns for one or more organizations."),
         ("ngo_core_data_lookup", "Financial summary", "Compare core filing data by EIN and tax year."),
         ("investigative_discovery", "Filing screening", "Choose local indicators to find filings for further review.")),
        ("People & payments",
         ("people_lookup_v2", "People in filings", "Find officers, contractors and other named people."),
         ("ngo_contractors_out", "Contractors", "Review services and compensation reported by a filer."),
         ("ngo_related_orgs_sched_r", "Related organizations", "Inspect relationships reported on Schedule R."),
         ("lobbying_political_activity", "Political activity", "Review lobbying and campaign activity on Schedule C.")),
        ("Grants on Form 990",
         ("ngo_grants_io", "Grants paid and received", "Follow grants between nonprofits in their filings."),
         ("ngo_grants_in", "Grants received", "Find payments reported by grant makers to selected recipients."),
         ("ngo_grants_out", "Grants paid", "Review the recipients and amounts a nonprofit reported paying.")),
        ("Union reports",
         ("olms_union_deep_dive", "Union profile", "Explore labor organization reports and annual trends."),
         ("olms_vendors_paid", "Union vendors", "Find contractors and payments reported by unions."),
         ("olms_grants_paid", "Union grants", "Inspect grants and contributions by recipient."),
         ("olms_counterparty_explorer", "Recipient lookup", "Find unions that reported paying a named recipient."),
         ("olms_filing_compliance", "Filing history", "Review filing dates and possible gaps in coverage."),
         ("olms_irs_match_audit", "Union and IRS matches", "Examine links between OLMS file numbers and EINs."),
         ("olms_import_audit", "Union data quality", "Check source coverage, skipped records and import issues.")),
    ),
    _module(
        "cfor", "Oregon campaign finance",
        "Follow contributions, spending, amendments and committee roles.",
        ("Transactions",
         ("transactions_search", "Contributions and spending", "Look up a reported name and narrow by role or year."),
         ("contributor_payee_search", "Contributors and payees", "Search a reported name and compare spellings."),
         ("amended_transaction_chains", "Amendment history", "Compare versions of the same original transaction."),
         ("address_search", "Address search", "Find transactions sharing a street, city or ZIP code."),
         ("entity_summary", "Name and address groups", "Compare records grouped by normalized name and address.")),
        ("Filers & committees",
         ("committee_statement_history", "Committee roles", "Review people and roles on statements of organization."),
         ("filer_lookup", "Find a filer", "Identify a campaign filer by name."),
         ("filer_summary", "Filer summary", "Check reported receipts and spending by filer ID."),
         ("filer_year_summary", "Annual finances", "Compare receipts and payments by year and transaction type."),
         ("filer_money_flow_summary", "Money in and out", "Review who paid a filer and who received its payments."),
         ("committee_transfers", "Committee transfers", "Find transactions naming another committee."),
         ("committee_reconciliation", "Compare committee reports", "Check expenditures against reported receipts.")),
        ("Financial patterns",
         ("contribution_clusters", "Employer clusters", "Look for groups of contributions by reported employer."),
         ("rapid_transfers", "Rapid transfers", "Review payments made soon after incoming funds."),
         ("investigation_patterns", "Transfer paths", "Follow two-step transfers, return flows and committee cycles."),
         ("committee_activity_patterns", "Committee activity", "Review repeated amounts and changes in annual activity."),
         ("coordination_patterns", "Transfer timing", "Compare funding bursts and payments close together in time."),
         ("spending_review", "Spending review", "Compare repeat payees and committee roles on payment dates.")),
        ("Reporting & review",
         ("penalty_notices", "Penalty notices", "Check final orders, amounts and case status."),
         ("reporting_review", "Filing review", "Look at reporting delays and selected amendments."),
         ("oregon_law_review", "Disclosure review", "Compare reported records with cited criteria for further review."),
         ("investigations", "Campaign investigations", "Reopen findings in the selected campaign workspace.",
          "investigations")),
    ),
    _module(
        "legiview", "Legislature",
        "Find Oregon measures, sponsors, testimony and hearing materials.",
        ("Legislative archive",
         ("bills", "Bills and measures", "Search by session, chamber, sponsor or enactment status.", "bills"),
         ("documents", "Testimony and documents", "Find records by bill, organization, submitter or position.",
          "documents"),
         ("sessions", "Session coverage", "Check the archive inventory for each legislative session.", "session-status")),
    ),
    _module(
        "edscanner", "Education",
        "Explore school districts, board meetings and labor agreements.",
        ("School boards",
         ("board_search", "Search board records", "Find text in stored meeting records and documents.",
          "school-boards/search"),
         ("meetings", "Board meetings", "Browse agendas, minutes and attachments by district.", "school-boards/meetings"),
         ("sources", "Board sources", "Check platform and coverage for each district.", "school-boards/sources")),
        ("Districts & agreements",
         ("districts", "District directory", "Look up agencies, enrollment and district websites.", "districts"),
         ("contracts", "Labor agreements", "Browse archived agreements by district, unit or union.", "contracts"),
         ("search", "District website search", "Choose districts and review the scope before running a search.", "search"),
         ("history", "My website searches", "Return to previous district search results.", "history")),
    ),
    _module(
        "osint", "Open source intelligence",
        "Research public sources and check the context of online evidence.",
        ("Public records on the web",
         ("osint_wayback_lookup", "Wayback Machine", "Check a public URL for archived versions."),
         ("osint_common_crawl_lookup", "Common Crawl", "Look for historical web captures by URL."),
         ("osint_gdelt_search", "News coverage", "Search GDELT for reporting on a topic."),
         ("google_ads_transparency_link_builder", "Ad transparency", "Build links to research ads on Google.")),
        ("Public posts & evidence",
         ("bluesky_keyword_search", "Bluesky posts", "Prepare a keyword search for public posts."),
         ("youtube_keyword_search", "YouTube videos", "Prepare a search for videos by keyword."),
         ("resources", "Resources & checklist", "Review saved captures, evidence preservation steps and reference resources.", "resources")),
    ),
    _module(
        "filestore", "Document library",
        "Search the published collection of indexed files.",
        ("Full text",
         ("search", "Search the library", "Find files by content and inspect available previews.", "")),
    ),
    _module(
        "legiview-search", "Legislative documents",
        "Search the text of indexed legislative materials.",
        ("Full text",
         ("search", "Search legislative documents", "Find passages in the legislative collection.", "")),
    ),
)
BY_ID = MappingProxyType({module.app_id: module for module in MODULES})


def site_443():
    """Browser navigation only. Registration and internal authorities stay scoped."""
    return os.environ.get("RC_SITE_443") == "1"


def tool_url(app_id: str, key: str, origin: str) -> str:
    """Resolve a catalog key on a trusted, bare HTTPS manager origin.

    Only use following a current directory check of the app ID, mount and
    registered port. The destination independently authorizes the request.
    Full-text collection roots always launch through the manager by ID.
    """
    if type(app_id) is not str or type(key) is not str or app_id not in BY_ID:
        raise ValueError("Unknown module or tool")
    if (type(origin) is not str or not origin.startswith("https://") or len(origin) > 261
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in origin[8:].split("."))):
        raise ValueError("Expected a canonical manager origin")
    entry = _DESTINATIONS[app_id]
    for tool in BY_ID[app_id].tools:
        if tool.key == key:
            if tool.path == entry.mount:
                return f"{origin}/usermgr/launch/{app_id}"
            if site_443() and app_id in {"irs990", "cfor", "legiview", "edscanner", "osint"}:
                return origin + tool.path
            return f"{origin}:{entry.https_port}{tool.path}"
    raise ValueError("Unknown module or tool")


def specialist_url(app_id, key, origin, grants):
    """Fixed launch only. No search, identity, SQL, workspace ID or case in the URL."""
    available = {"irs990": ("ask_database", "federal_lobbying"),
                 "cfor": ("ask_database", "saved_findings")}
    if (type(app_id) is not str or type(key) is not str or type(grants) is not frozenset
            or app_id not in grants or key not in available.get(app_id, ())):
        raise ValueError("Unavailable specialist")
    # Reuse the catalog's origin, registered port and mount checks.
    base = tool_url(app_id, BY_ID[app_id].tools[0].key, origin)
    return base.rsplit("/query/", 1)[0] + "/query/" + key


_CAMPAIGN_REVIEW = frozenset({
    "investigations", "saved_findings", "investigation_patterns", "rapid_transfers",
    "contribution_clusters", "spending_review", "committee_activity_patterns",
    "coordination_patterns", "oregon_law_review", "reporting_review", "outside_money",
})


def campaign_review_url(key, origin, grants):
    """Open a fixed CFOR page on explicit navigation. Never prefetch workspace views."""
    if (type(key) is not str or key not in _CAMPAIGN_REVIEW
            or type(grants) is not frozenset or "cfor" not in grants):
        raise ValueError("Unavailable campaign review")
    if key == "saved_findings":
        return specialist_url("cfor", key, origin, grants)
    if key == "outside_money":
        # Without this fixed mode CFOR runs a statewide ranking on GET.
        base = tool_url("cfor", "investigation_patterns", origin).rsplit("/", 1)[0]
        return base + "/outside_money?mode=advanced"
    return tool_url("cfor", key, origin)


def education_collection_urls(origin, grants, role):
    """Open reviewed GET pages only after checking the EdScanner role and workspace.

    These links never include a district, owner, job or search. The destination
    rechecks access and owns all collection actions and schedules.
    """
    if (type(grants) is not frozenset or "edscanner" not in grants
            or type(role) is not str or role not in ("User", "Admin")):
        raise ValueError("Unavailable education collection")
    contracts = tool_url("edscanner", "contracts", origin)
    links = {
        "sources": tool_url("edscanner", "sources", origin),
        "meetings": tool_url("edscanner", "meetings", origin),
        "search": tool_url("edscanner", "board_search", origin),
        "archive": contracts + "#archive",
    }
    if role == "Admin":
        boards = links["sources"].rsplit("/", 1)[0]
        for page in ("discover", "sync", "runs", "schedules"):
            links[page] = boards + "/" + page
        links["discovery"] = contracts + "#discovery"
    return links


# Freeze reviewed GET forms independently of provider discovery. The catalog
# must also load on hosts without an installed capture reader.
_OSINT_REVIEW = frozenset({
    "jobs", "resources", "social_media_archive",
    "x_recent_search", "x_conversation_replies_scan", "x_full_archive_search",
    "x_user_timeline_scan", "youtube_keyword_search", "youtube_channel_scan",
    "youtube_video_comments_scan",
})


def osint_review_url(key, origin, grants):
    """Explicit navigation after a workspace check. Never prefetch the personal queue."""
    if (type(key) is not str or key not in _OSINT_REVIEW
            or type(grants) is not frozenset or "osint" not in grants):
        raise ValueError("Unavailable OSINT review")
    resources = tool_url("osint", "resources", origin)
    if key == "resources":
        return resources + "#evidence-checklist"
    base = resources.rsplit("/", 1)[0]
    if key == "jobs":
        return base + "/jobs"
    # A blank form only. Collection, archive submission and file downloads
    # require separate actions in the protected source workspace.
    return base + "/query/" + key
