"""Private WSGI factory for a new, account-required Research Console installation."""

from dataclasses import replace
import os
from pathlib import Path
import re
import secrets
import stat
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit

from .access import APP_ID
from .case_reference import DIGEST
from .finance_wire import _scope, require, Readers, TOKEN, actor_ok
from .module_access import directory_client
from .module_api import ARCHIVES, check_archive, observation
from .module_bundles import BUNDLED, CFOR, CFOR_REPORTS, EDSCANNER, EXPANDED, IRS990, IRS_REPORTS, LEGIVIEW, OSINT
from .module_host import create_host
from .module_ingress import protected
from .module_registry import Registry


def _source(path, label, registry_root, case_root):
    if path is None and label is None:
        return None
    if (not isinstance(path, Path) or not path.is_absolute() or ".." in path.parts
            or path.anchor.startswith(("//", "\\\\")) or ":" in path.name
            or path.is_relative_to(registry_root) or path.is_relative_to(case_root)
            or type(label) is not str or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,47}", label)):
        raise ValueError("Expected a separate local snapshot and release label")
    return path, label


def _labelled(item, release):
    if item is None:
        return None
    # The release label is operator supplied. The online release check uses
    # the actual file identity as well. Never include a local path in a case.
    fields = dict(title=item.title, locator=item.locator, version=item.version, detail=item.detail)
    suffix = " · Release " + release
    if item.source in ARCHIVES:
        # Preserve the exact reported version and the type of its checksum.
        labelled = replace(item, detail=item.detail + suffix)
        try:
            check_archive(labelled)
        except ValueError:
            return None
        return labelled
    target = "version" if len(item.version + suffix) <= 180 else "detail"
    fields[target] += suffix
    try:
        return observation(item.source, fields)
    except ValueError:
        return None


class _Reports:
    """Load only the queried reader. Never discover native web apps or private stores."""

    def __init__(self, groups):
        self.reports = tuple(report for group, _ in groups for report in group.reports)
        self.configured = {report.key: (group, source) for group, source in groups
                           if source is not None for report in group.reports}
        self.labels = {key: source[1] for key, (_, source) in self.configured.items()}
        self._readers = {}
        self._pins = {}
        self._lock = Lock()

    def _reader(self, key):
        # No database open on install, login, navigation or unauthorized requests.
        group, source = self.configured[key]
        with self._lock:
            if group not in self._readers:
                self._readers[group] = group(*source)
            reader = self._readers[group]
            current = reader.release()
            if self._pins.setdefault(source, current) != current:
                raise RuntimeError("Reopen the selected release")
            return reader

    def release(self):
        return self.release_for(self.module.tools[0])

    def release_for(self, key):
        reader = self._reader(key)
        if hasattr(reader, "release_for"):
            return reader.release_for(key)
        return reader.release()

    def run(self, tool, values):
        batch = self._reader(tool).run(tool, values)
        return replace(batch, evidence=tuple(_labelled(item, self.labels[tool]) for item in batch.evidence))

    def ask(self, values, authorize):
        # Never forward a statement to the ordinary report or full export path.
        return self._reader("ask_database").run("ask_database", values, authorize=authorize)


class Nonprofits(_Reports):
    module = IRS990

    def complete(self, tool, values):
        if tool == "ask_database":
            raise ValueError("Preview only")
        return self._reader(tool).run(tool, values, limit=10000)

    def __init__(self, main, labor=None, *, expanded=False):
        from .module_irs import IRSReports
        from .module_people import People
        from .module_union import UnionReports

        self.description = ("Find Form 990 filings, contractors, officers and related organizations."
                            + (" Review annual union vendors and filing history." if labor else ""))
        groups = ((IRSReports, main), (People, main), (UnionReports, labor))
        if expanded:
            from .query_filers import FilerQueries
            from .query_grants import GrantQueries
            from .query_screening import ScreeningQueries
            from .advanced_query import IRSQueries
            from .query_union import UnionQueries
            self.module = IRS_REPORTS
            self.description = ("Find organizations, compare annual finances and trace grants and lobbying."
                                + (" Explore union filings, payments and counterparties." if labor else ""))
            groups += ((FilerQueries, main), (GrantQueries, main), (UnionQueries, labor),
                       (ScreeningQueries, main), (IRSQueries, main))
        super().__init__(groups)


class _WorkspaceReports(_Reports):
    """Existing sites must verify their own personal binding, even for shared reports."""

    def __init__(self, source, workspace, readers):
        if workspace is not None and not callable(workspace):
            raise ValueError("Invalid workspace verifier")
        self.workspace = workspace
        self.expected_release = source[1]
        super().__init__(tuple((reader, source) for reader in readers))

    def access(self, actor):
        if self.workspace is None:
            return "public", "new"
        # Same contract as a protected reader check. Never enroll on first access.
        scope, records = self.workspace(self.module.grant, list(actor))
        require(_scope(scope) and scope[0] == self.expected_release and records == []
                and all(DIGEST.fullmatch(v) for v in scope[1:]))
        return tuple(scope[1:])


def campaign_binding(key, label):
    """Use only the existing signed scope check. No personal records or enrollments."""
    require(type(key) is str and TOKEN.fullmatch(key) and re.fullmatch(r"CFOR-[0-9a-f]{16}", label))

    class Check(Readers):
        def __init__(self):
            self.keys = {"cfor": key.encode("ascii")}

        def __call__(self, source, actor):
            require(source == "cfor" and actor_ok(actor))
            scope, records = self._request("cfor", actor, "check", None, None, limit=0)
            require(_scope(scope) and scope[0] == "CFOR - " + label[5:] and records == [])
            return [label, scope[1], scope[2]], []
    return Check()


class CampaignFinance(_WorkspaceReports):
    module = CFOR
    description = "Follow contributions, spending, committee roles, amendments and transfers in Oregon."

    def __init__(self, source, workspace=None, *, expanded=False):
        from .module_cfor import CampaignReports, ExpandedCampaignReports
        from .module_committees import CommitteeReports, ExpandedCommitteeReports
        readers = (ExpandedCampaignReports if expanded else CampaignReports,
                   ExpandedCommitteeReports if expanded else CommitteeReports)
        if expanded:
            from .query_campaign import CampaignQueries
            from .query_reporting import ReportingQueries
            from .query_patterns import PatternQueries
            from .query_spending import SpendingQueries
            from .query_flows import FlowQueries
            from .query_activity import ActivityQueries
            from .query_law import LawQueries
            from .advanced_query import CampaignQueries as CampaignSQL
            self.module = CFOR_REPORTS
            readers += (CampaignQueries, ReportingQueries, PatternQueries, SpendingQueries,
                        FlowQueries, ActivityQueries, LawQueries, CampaignSQL)
        super().__init__(source, workspace, readers)

    def outside_snapshot(self):
        # Same pattern reader and release guard as the single-filer report.
        require(self.module == CFOR_REPORTS and "outside_money" in self.configured)
        return self._reader("outside_money")._snapshot

    def can_complete(self, tool):
        return self.module == CFOR_REPORTS and tool in self.configured and tool != "ask_database" and (
            tool not in CFOR.tools or tool in ("transactions_search", "contributor_payee_search",
                                                "committee_statement_history", "filer_summary",
                                                "committee_transfers", "committee_reconciliation"))

    def complete(self, tool, values):
        if not self.can_complete(tool):
            raise ValueError("Preview only")
        return self._reader(tool).run(tool, values, limit=10000)


class Legislature(_Reports):
    module = LEGIVIEW
    description = "Explore Oregon measures, sponsors, hearings and versions of written testimony."

    def __init__(self, source):
        from .module_legiview import LegiViewReports
        super().__init__(((LegiViewReports, source),))

    def coverage(self, session):
        from .legislative_coverage import summary
        return summary(self._reader("sessions"), session)

    def measure_coverage(self, session, measure):
        from .legislative_coverage import measure_summary
        return measure_summary(self._reader("bills"), session, measure)

    def complete(self, tool, values):
        if tool not in self.configured:
            raise ValueError("Unknown legislative report")
        return self._reader(tool).run(tool, values, limit=10000)


class Education(_WorkspaceReports):
    module = EDSCANNER
    description = "Find school districts, board meetings, agenda items, documents and labor agreements."

    def __init__(self, source, workspace=None):
        from .module_edscanner import EdScannerReports
        super().__init__(source, workspace, (EdScannerReports,))
        self._limits = {}

    def coverage(self, batch):
        return self._reader("districts").coverage(batch)

    def complete(self, tool, values):
        if tool != "districts":
            raise ValueError("Preview only")
        return self._reader(tool).run(tool, values, limit=10000)

    def admit(self, actor, export):
        # Same one-process sliding windows as the source, across all sessions
        # of this account. Console Admin is not an Education Admin.
        owner, role, _ = actor
        if role == "Admin":
            return True
        with self._lock:
            now = monotonic()
            while self._limits and next(iter(self._limits.values()))[-1] <= now - 60:
                self._limits.pop(next(iter(self._limits)))
            key = owner, export
            times = [t for t in self._limits.get(key, ()) if t > now - 60]
            if len(times) >= (5 if export else 120):
                return False
            self._limits.pop(key, None)
            self._limits[key] = [*times, now]
            return True


class _PersonalCaptures:
    """Request-local reader. The shared adapter never holds a 'current' owner."""
    module = OSINT

    def __init__(self, reader, release):
        self.reader = reader
        self.reports = reader.reports
        self.label = release
        self.labels = dict.fromkeys(self.module.tools, release)

    def release(self):
        return self.reader.release()

    def run(self, tool, values):
        batch = self.reader.run(tool, values)
        return replace(batch, evidence=tuple(_labelled(i, self.label) for i in batch.evidence))


class OwnerReports:
    """Grant and owner checks are separate from explicitly running a report."""
    module = OSINT
    description = "Review your saved web archives, Inspector findings, X posts and YouTube records. No provider is contacted."
    personal_reports = True

    def __init__(self, gate):
        from .module_osint import CaptureReports
        if not callable(gate):
            raise ValueError("Missing owner verifier")
        self.reports = CaptureReports.reports
        self.gate = gate

    def access(self, actor):
        scope, version, batch = self.gate(list(actor))
        require(type(scope) is tuple and len(scope) == 2
                and all(type(s) is str and DIGEST.fullmatch(s) for s in scope)
                and version == "" and batch is None)
        return scope

    def bind(self, actor, expected):
        require(self.access(actor) == expected)
        return _OwnerQuery(self, actor, expected)


class _OwnerQuery:
    """One request only. The worker does not keep personal results for later downloads."""
    module = OSINT
    personal_reports = True

    def __init__(self, source, actor, expected):
        self.source = source
        self.reports = source.reports
        self.actor = tuple(actor)
        self.expected = expected
        self.version = None

    def check(self, version):
        scope, current, batch = self.source.gate(list(self.actor), "_verify", None, self.expected)
        require(scope == self.expected and DIGEST.fullmatch(version) and current == version and batch is None)

    def release(self):
        if self.version is not None:
            self.check(self.version)
        return self.expected[1]

    def jobs(self):
        from datetime import datetime, timezone
        from .owner_jobs import validate

        require(self.version is None)
        scope, version, value = self.source.gate(list(self.actor), "_jobs", None, self.expected)
        require(scope == self.expected and version == "")
        if value is None:
            return None
        data = validate(value)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        jobs = []
        for row in data["latest"]:
            last = row["heartbeat_at"] or row["started_at"]
            late = bool(row["status"] == "running" and last and
                        (now - datetime.fromisoformat(last)).total_seconds() > 90)
            jobs.append(dict(row, late=late))
        return dict(counts=data["counts"], latest=jobs, checked=now.strftime("%Y-%m-%d %H:%M:%S UTC"))

    def run(self, tool, values):
        from .module_osint import _filters
        _filters(tool, values)
        scope, version, batch = self.source.gate(list(self.actor), tool, values, self.expected)
        require(scope == self.expected and type(version) is str and DIGEST.fullmatch(version)
                and self.version is None and batch is not None)
        self.version = version
        return batch


class Intelligence:
    module = OSINT
    description = "Review retained web archives, Inspector findings, X posts and YouTube records without contacting a provider."

    def __init__(self, source, workspace=None):
        from .module_osint import CaptureReports
        from .module_osint_store import Store
        if workspace is not None and not callable(workspace):
            raise ValueError("Invalid capture workspace verifier")
        self.workspace = workspace
        self.store = Store(*source)
        self.label = source[1]
        self.reader = CaptureReports
        self.reports = CaptureReports.reports

    def _resolve(self, actor, *, verify_file=False):
        if self.workspace is not None:
            # Existing protected sites must also check the live mapping.
            scope, rows = self.workspace("osint", list(actor))
            require(_scope(scope) and scope[0] == self.label and rows == []
                    and all(DIGEST.fullmatch(v) for v in scope[1:]))
        binding = self.store.resolve(actor[0], verify_file=verify_file)
        if self.workspace is not None:
            require(binding.scope == scope[1])
        epoch = (binding.epoch, scope[2] if self.workspace is not None else "")
        return binding, (binding.scope, epoch)

    def access(self, actor):
        return self._resolve(actor)[1]

    def bind(self, actor, expected):
        binding, access = self._resolve(actor, verify_file=True)
        require(access == expected)
        reader = self.reader(binding.database, self.label, binding.scope)
        require(self.access(actor) == expected)
        return _PersonalCaptures(reader, self.label)


def create_server(*, origin, manager, installation, registry_root, case_root, proxy_key,
                  irs_database=None, irs_release=None, union_database=None, union_release=None,
                  cfor_database=None, cfor_release=None, cfor_workspace=None,
                  legiview_database=None, legiview_release=None,
                  edscanner_database=None, edscanner_release=None, edscanner_workspace=None,
                  osint_root=None, osint_release=None, osint_workspace=None, directory=None, irs_pilot=False,
                  expanded=False, report_pilot=False, report_keys=None, intelligence_gate=None, campaign_desk=False,
                  irs_services=None, legislative_files=None, education_files=None, board_text=None,
                  legislative_status=None, education_status=None, owner_jobs=False, campaign_status=None,
                  filing_status=None):
    if type(expanded) is not bool or type(report_pilot) is not bool:
        raise ValueError("Invalid report catalog")
    registry = Registry(registry_root, EXPANDED if expanded else BUNDLED)
    if (not isinstance(case_root, Path) or not case_root.is_absolute()
            or case_root.is_relative_to(registry_root) or registry_root.is_relative_to(case_root)):
        raise ValueError("Separate the module registry and private case root")
    main = _source(irs_database, irs_release, registry_root, case_root)
    labor = _source(union_database, union_release, registry_root, case_root)
    campaign = _source(cfor_database, cfor_release, registry_root, case_root)
    legislature = _source(legiview_database, legiview_release, registry_root, case_root)
    if legislative_files is not None and not (legislature and report_pilot and callable(legislative_files)):
        raise ValueError("Invalid legislative delivery configuration")
    if legislative_status is not None and not (legislature and report_pilot and callable(legislative_status)):
        raise ValueError("Invalid legislative status reader")
    education = _source(edscanner_database, edscanner_release, registry_root, case_root)
    if education_status is not None and not (education and report_pilot and callable(education_status)
                                             and callable(edscanner_workspace)):
        raise ValueError("Invalid Education publication monitor")
    if education_files is not None and not (education and report_pilot and callable(education_files)
                                            and callable(edscanner_workspace)):
        raise ValueError("Invalid Education delivery configuration")
    if board_text is not None and education_files is None:
        raise ValueError("Board text requires protected Education delivery")
    captures = _source(osint_root, osint_release, registry_root, case_root)
    if intelligence_gate is not None and (not report_pilot or captures or not callable(intelligence_gate)):
        raise ValueError("Invalid owner reader configuration")
    if filing_status is not None and not (main and labor and report_pilot and callable(filing_status)):
        raise ValueError("Invalid filing status reader")
    if campaign_status is not None and not (campaign and report_pilot and callable(campaign_status)
                                            and callable(cfor_workspace)):
        raise ValueError("Invalid campaign status reader")
    if type(owner_jobs) is not bool or owner_jobs and intelligence_gate is None:
        raise ValueError("Missing private archive verifier")
    if type(irs_pilot) is not bool or irs_pilot and (not main or campaign or legislature or education or captures):
        raise ValueError("Report pilot requires an isolated IRS990 installation")
    if report_pilot and (irs_pilot or not expanded or not main or not labor or not campaign
                         or not callable(cfor_workspace) or (education and not callable(edscanner_workspace))
                         or captures or directory):
        raise ValueError("Report pilot requires both sources and a verified workspace")
    if labor and (not main or irs_database == union_database):
        raise ValueError("A separate union snapshot requires IRS990")
    if cfor_workspace is not None and not campaign:
        raise ValueError("Expected a separate campaign snapshot")
    if edscanner_workspace is not None and not education:
        raise ValueError("Expected a separate education snapshot")
    paths = [pair[0] for pair in (main, labor, campaign, legislature, education) if pair]
    if osint_workspace is not None and not captures:
        raise ValueError("Expected a private OSINT release")
    if captures and any(p.is_relative_to(osint_root) or osint_root.is_relative_to(p)
                        for p in (*paths, registry_root, case_root)):
        raise ValueError("Use a separate directory for private captures")
    if len(set(paths)) != len(paths):
        raise ValueError("Each dataset requires a separate snapshot")
    adapters = []
    if main:
        adapters.append(Nonprofits(main, labor, expanded=expanded))
    if campaign:
        adapters.append(CampaignFinance(campaign, cfor_workspace, expanded=expanded))
    if legislature:
        adapters.append(Legislature(legislature))
    if education:
        adapters.append(Education(education, edscanner_workspace))
    if captures:
        adapters.append(Intelligence(captures, osint_workspace))
    if intelligence_gate is not None:
        adapters.append(OwnerReports(intelligence_gate))
    app = create_host(origin=origin, manager=manager, installation=installation,
                      registry=registry, case_root=case_root, adapters=adapters, directory=directory,
                      irs_pilot=irs_pilot, report_pilot=report_pilot, report_keys=report_keys,
                      campaign_desk=campaign_desk, irs_services=irs_services, legislative_files=legislative_files,
                      education_files=education_files, board_text=board_text, legislative_status=legislative_status,
                      education_status=education_status, owner_jobs=owner_jobs,
                      campaign_status=campaign_status, filing_status=filing_status)
    return protected(app, origin=origin, manager=manager, proxy_key=proxy_key)


def _proxy(path):
    entry = path.lstat()
    if (not path.is_absolute() or path.resolve(strict=True) != path or not stat.S_ISREG(entry.st_mode)
            or entry.st_nlink != 1 or entry.st_size != 43
            or getattr(entry, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or (os.name == "posix" and
                (entry.st_uid not in (0, os.geteuid()) or entry.st_mode & 0o077))):
        raise ValueError("Invalid private proxy credential")
    with path.open("rb") as f:
        if not os.path.samestat(entry, os.fstat(f.fileno())):
            raise ValueError("Credential changed")
        return f.read(44).decode("ascii")


def application(*, campaign_gate=None, education_gate=None, intelligence_gate=None, report_keys=None):
    """Serve on a private proxy socket with one threaded worker. No dev server."""
    def path(key):
        return Path(os.environ[key]) if key in os.environ else None

    # Existing protected installations require their own trusted binding
    # callback in create_server. Never infer a new installation on failure.
    if "RC_MODULE_OSINT_ROOT" in os.environ and os.environ.get("RC_MODULE_OSINT_MODE") != "published":
        raise ValueError("Select a published private OSINT release or supply a verified workspace")
    paired = os.environ.get("RC_REPORT_PILOT")
    mode = os.environ.get("RC_MODULE_OSINT_MODE")
    if ("RC_MODULE_OSINT_JOBS" in os.environ and
            (os.environ["RC_MODULE_OSINT_JOBS"] != "owner" or mode != "owner" or paired != "readonly")):
        raise ValueError("Invalid archive job configuration")
    if ((mode == "owner") != callable(intelligence_gate)
            or mode == "owner" and paired != "readonly" or paired and mode not in (None, "owner")):
        raise ValueError("Missing retained capture verifier")
    if paired not in (None, "readonly") or (paired == "readonly") != callable(campaign_gate):
        raise ValueError("Missing report policy")
    if (paired == "readonly" and "RC_MODULE_EDSCANNER_DB" in os.environ) != callable(education_gate):
        raise ValueError("Missing Education workspace verifier")
    for source in ("CFOR", "EDSCANNER"):
        prefix = "RC_MODULE_" + source
        expected = "reader" if paired else "new"
        if prefix + "_DB" in os.environ and os.environ.get(prefix + "_MODE") != expected:
            raise ValueError("Select a new installation or supply a verified workspace for " + source)
    pilot = os.environ.get("RC_IRS_PILOT")
    catalog = os.environ.get("RC_MODULE_REPORTS")
    if catalog not in (None, "expanded"):
        raise ValueError("Invalid report catalog")
    if pilot not in (None, "readonly"):
        raise ValueError("Invalid pilot selection")
    origin, manager = os.environ["RC_ORIGIN"], os.environ["RC_MANAGER_ORIGIN"]
    installation = os.environ["RC_INSTALLATION"]
    proxy = _proxy(Path(os.environ["RC_MODULE_PROXY_FILE"]))
    directory = None
    if "RC_MODULE_DIRECTORY_FILE" in os.environ:
        key = _proxy(path("RC_MODULE_DIRECTORY_FILE"))
        if secrets.compare_digest(key, proxy):
            raise ValueError("Separate the directory and proxy credentials")
        directory = directory_client(manager, installation, key,
                                     expected_ports={APP_ID: urlsplit(origin).port or 443})
    services = None
    legislative_files = None
    legislative_status = None
    filing_status = None
    if "RC_MODULE_FILING_STATUS" in os.environ:
        if paired != "readonly" or catalog != "expanded" or not all(
                os.environ.get("RC_MODULE_" + name + "_RELEASE") for name in ("IRS", "UNION")):
            raise ValueError("Unexpected filing status configuration")
        from .filing_status import file_reader
        filing_status = file_reader(Path(os.environ["RC_MODULE_REGISTRY"]).parent.parent / "operations",
                                    os.environ["RC_MODULE_FILING_STATUS"], os.environ["RC_MODULE_IRS_RELEASE"],
                                    os.environ["RC_MODULE_UNION_RELEASE"])
    campaign_status = None
    if "RC_MODULE_CAMPAIGN_STATUS" in os.environ:
        if paired != "readonly" or catalog != "expanded" or not campaign_gate:
            raise ValueError("Unexpected campaign status configuration")
        from .campaign_status import reader as campaign_reader
        campaign_status = campaign_reader(Path(os.environ["RC_MODULE_REGISTRY"]).parent.parent / "operations",
                                          os.environ["RC_MODULE_CAMPAIGN_STATUS"],
                                          os.environ["RC_MODULE_CFOR_RELEASE"])
    if "RC_MODULE_LEGIVIEW_STATUS" in os.environ:
        if paired != "readonly" or catalog != "expanded":
            raise ValueError("Unexpected legislative status configuration")
        from .legislative_status import reader
        legislative_status = reader(Path(os.environ["RC_MODULE_REGISTRY"]).parent.parent / "operations",
                                    os.environ["RC_MODULE_LEGIVIEW_STATUS"],
                                    os.environ["RC_MODULE_LEGIVIEW_RELEASE"])
    education_files = None
    education_status = None
    if "RC_MODULE_EDSCANNER_STATUS" in os.environ:
        if paired != "readonly" or catalog != "expanded":
            raise ValueError("Unexpected Education status configuration")
        from .education_status import reader as education_reader
        education_status = education_reader(Path(os.environ["RC_MODULE_REGISTRY"]).parent.parent / "operations",
                                            os.environ["RC_MODULE_EDSCANNER_STATUS"],
                                            os.environ["RC_MODULE_EDSCANNER_RELEASE"])
    if "RC_MODULE_EDSCANNER_FILES" in os.environ:
        if paired != "readonly" or catalog != "expanded" or os.environ["RC_MODULE_EDSCANNER_FILES"] != "protected":
            raise ValueError("Unexpected Education file configuration")
        from .education_files import BoardFiles
        education_files = BoardFiles(Path(os.environ["RC_MODULE_REGISTRY"]).parent / "board-files.json")
    board_text = None
    if "RC_MODULE_EDSCANNER_TEXT" in os.environ:
        if education_files is None or os.environ["RC_MODULE_EDSCANNER_TEXT"] != "protected":
            raise ValueError("Invalid Education text configuration")
        from .board_text import BoardText
        board_text = BoardText(Path("/opt/rc-board-text-m58/board-text.json"), education_files)
    if "RC_MODULE_LEGIVIEW_FILES" in os.environ:
        if paired != "readonly" or catalog != "expanded" or os.environ["RC_MODULE_LEGIVIEW_FILES"] != "protected":
            raise ValueError("Unexpected legislative file configuration")
        from .irs_channel import call
        publication = os.environ["RC_MODULE_LEGIVIEW_RELEASE"]

        def legislative_files(request):
            return call("/run/rc-legislative-files.sock", [publication, request], 32 * 1024**2)
    if "RC_MODULE_IRS_AUX" in os.environ:
        if paired != "readonly" or catalog != "expanded" or os.environ["RC_MODULE_IRS_AUX"] != "protected":
            raise ValueError("Unexpected IRS service configuration")
        from .irs_channel import Services
        services = Services(Path(os.environ["RC_MODULE_IRS_DB"]))
    return create_server(
        origin=origin, manager=manager, installation=installation, proxy_key=proxy,
        directory=directory, irs_pilot=pilot == "readonly", expanded=catalog == "expanded",
        report_pilot=paired == "readonly", cfor_workspace=campaign_gate, report_keys=report_keys,
        campaign_desk=os.environ.get("RC_MODULE_CAMPAIGN_DESK") == "enabled",
        irs_services=services, legislative_files=legislative_files, education_files=education_files,
        board_text=board_text,
        legislative_status=legislative_status,
        education_status=education_status,
        owner_jobs="RC_MODULE_OSINT_JOBS" in os.environ,
        campaign_status=campaign_status, filing_status=filing_status,
        edscanner_workspace=education_gate,
        intelligence_gate=intelligence_gate,
        registry_root=Path(os.environ["RC_MODULE_REGISTRY"]), case_root=Path(os.environ["RC_MODULE_CASES"]),
        irs_database=path("RC_MODULE_IRS_DB"), irs_release=os.environ.get("RC_MODULE_IRS_RELEASE"),
        union_database=path("RC_MODULE_UNION_DB"), union_release=os.environ.get("RC_MODULE_UNION_RELEASE"),
        cfor_database=path("RC_MODULE_CFOR_DB"), cfor_release=os.environ.get("RC_MODULE_CFOR_RELEASE"),
        legiview_database=path("RC_MODULE_LEGIVIEW_DB"), legiview_release=os.environ.get("RC_MODULE_LEGIVIEW_RELEASE"),
        edscanner_database=path("RC_MODULE_EDSCANNER_DB"), edscanner_release=os.environ.get("RC_MODULE_EDSCANNER_RELEASE"),
        osint_root=path("RC_MODULE_OSINT_ROOT"), osint_release=os.environ.get("RC_MODULE_OSINT_RELEASE"))
