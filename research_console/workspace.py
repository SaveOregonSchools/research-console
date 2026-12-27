"""Navigation from an already verified directory. A link confers no record access."""
from dataclasses import dataclass
import re
from urllib.parse import urlsplit

from .access import valid_origin
from .module_access import ModuleAccess
from .module_catalog import BY_ID, MODULES, site_443, tool_url


MOUNT = "/research-console"
PAGES = {"dashboard": "", "finance": "finance", "cases": "finance/cases",
         "saved": "finance/saved", "tools": "tools", "guide": "guide",
         "admin": "administration"}
ACCOUNT = {"account": "account", "signout": "signout", "users": "users",
           "registry": "apps", "audit": "audit", "security": "account",
           "assigned": "", "admin_center": "administration"}
LABELS = {"cfor": "Campaign finance", "osint": "Open source intelligence",
          "legiview-search": "Legislative documents"}

# Only reviewed, blank specialist forms. The record selects a category.
# Nothing from a citation, release or private case is part of a destination.
_FILING = ("filings_by_eins", "Compare the filer EIN, tax year and filing ID. Check for another return.")
_ACTIVITY = ("transactions_search", "Check the filer, date, amount and direction of the transaction.")
_HISTORY = ("amended_transaction_chains", "Compare the original ID and filer across versions. Keep amounts separate.")
_UNION = ("olms_union_deep_dive", "Check the union file number and reporting period against the report ID.")
_REPORTS = {
    "contractor": ("irs990", ("ngo_contractors_out", "Compare the service, reported name and compensation for the period."), _FILING),
    "officer": ("irs990", ("people_lookup_v2", "Check the reported role and filing year for each similar name."), _FILING),
    "statement": ("cfor", ("committee_statement_history", "Compare the role, effective date and expiration on each statement."),
                  ("filer_lookup", "Confirm the committee ID. Different committees can share a name.")),
    "payment": ("cfor", ("contributor_payee_search", "Check name variants and whether the party gave or received money."), _HISTORY),
    "mention": ("cfor", ("transactions_search", "Check the actual contributor or payee. An employer mention attributes no payment."), _HISTORY),
    "transaction": ("cfor", _ACTIVITY, _HISTORY),
    "union report": ("irs990", _UNION, ("olms_filing_compliance", "Compare receipt dates and look for gaps in filing history.")),
    "union payee": ("irs990", ("olms_vendors_paid", "Check payee spelling and the annual total. Itemized amounts can be part of that total."), _UNION),
}


@dataclass(frozen=True)
class WorkspaceUI:
    access: ModuleAccess
    manager: str
    finance: bool = False
    preview: bool = False
    base: str = MOUNT
    labor: bool = False

    def __post_init__(self):
        if (type(self.labor) is not bool or type(self.access) is not ModuleAccess or type(self.access.modules) is not frozenset
                or not self.access.modules.issubset(BY_ID)
                or type(self.access.manager) is not bool or type(self.access.new_tabs) is not bool
                or type(self.access.username) is not str or not valid_origin(self.manager)
                or urlsplit(self.manager).port is not None):
            raise ValueError("Unverified directory")
        if (self.access.username and not self.preview
                and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@+-]{1,79}", self.access.username)):
            raise ValueError("Invalid username")
        if self.base != MOUNT and self.base != self.manager + ":8453" + MOUNT:
            raise ValueError("Unexpected workspace")
        if self.base != MOUNT and site_443():
            # Internal selection still has to match the registered authority.
            # All five native pages and the Console now share a browser mount.
            object.__setattr__(self, "base", MOUNT)

    @property
    def can_search(self):
        return self.finance and {"cfor", "irs990"} <= self.access.modules

    @property
    def modules(self):
        return tuple(m for m in MODULES if m.app_id in self.access.modules)

    @property
    def cards(self):
        return tuple(m for m in self.modules
                     if m.app_id != "legiview-search" or "legiview" not in self.access.modules)

    @property
    def name(self):
        return self.access.username or "My account"

    @property
    def initials(self):
        name = self.name.partition("@")[0].replace(".", " ").replace("-", " ").split()
        return "".join(s[0].upper() for s in name[:2]) or "RC"

    def label(self, module):
        return LABELS.get(module.app_id, module.title)

    def link(self, key):
        if key in {"admin", "admin_center", "users", "registry", "audit"} and not self.access.manager:
            raise ValueError("Unassigned administration")
        if key in {"finance", "cases", "saved"} and not self.can_search:
            raise ValueError("Unassigned finance")
        if key in self.access.modules and key in BY_ID:
            path = "module/" + key
        elif key in PAGES:
            path = PAGES[key]
        elif key in ACCOUNT:
            path = "connections" if key == "assigned" and site_443() else ACCOUNT[key]
            return "#" + key if self.preview else self.manager + "/usermgr/" + path
        else:
            raise ValueError("Unassigned module")
        return "#" + key if self.preview else self.base + "/" + path

    def launch(self, module):
        if module not in self.modules:
            raise ValueError("Unassigned module")
        if self.preview:
            return "#report/" + module.app_id + "/" + module.tools[0].key
        return self.manager + "/usermgr/launch/" + module.app_id

    def tool(self, module, tool):
        if module not in self.modules or tool not in module.tools:
            raise ValueError("Unassigned report")
        if self.preview:
            return "#report/" + module.app_id + "/" + tool.key
        return tool_url(module.app_id, tool.key, self.manager)

    def reference_tool(self, source, locator=""):
        """A source grant alone never constructs a URL from saved record data."""
        routes = {
            "legiview": ("documents", "Find the measure and compare the testimony ID, position and archive version."),
            "edscanner": ("meetings", "Locate the district and meeting. Compare the document and version numbers."),
            "osint": ("resources", "Review saved captures by provider and item ID. Check the capture time."),
            "filestore": ("search", "Find the file in the current library. An older document ID can expire."),
            "legiview-search": ("search", "Check the current legislative collection. An older document ID can expire."),
        }
        if source in ("irs990", "cfor"):
            from .case_reference import SPECIALISTS
            key = locator.partition(" · ")[0]
            if key in SPECIALISTS[source]:
                routes[source] = (key, "Repeat the original report with the appropriate filters. Check IDs and source dates.")
        if not self.can_search or source not in routes or source not in self.access.modules:
            return None
        module = BY_ID[source]
        key, hint = routes[source]
        tool = next(t for t in module.tools if t.key == key)
        return self.tool(module, tool), tool.title, hint

    def source_reports(self, source, role, date_kind):
        if not self.can_search:
            return ()
        if source == "irs" and date_kind in ("Tax year", "Tax period end") and role in ("contractor", "officer"):
            category = role
        elif source == "cfor" and date_kind == "Statement effective date":
            # A recorded title is free text. Never use it to pick a destination.
            category = "statement"
        elif source == "cfor" and date_kind == "Transaction date":
            if role in ("contributor", "payee"):
                category = "payment"
            elif role in ("employer", "other transaction"):
                category = "mention" if role == "employer" else "transaction"
            else:
                return ()
        elif (source == "olms" and self.labor and date_kind == "Reporting period end"
              and role in ("union report", "union payee")):
            category = role
        else:
            return ()
        app_id, *choices = _REPORTS[category]
        module = BY_ID[app_id]
        tools = {t.key: t for t in module.tools}
        return tuple((self.tool(module, tools[key]), tools[key].title, hint) for key, hint in choices)
