"""Fictional, in-memory proof for citing protected panels and search results.

The trusted fixture supplies fresh same-login checks and a new grant binding
after every permission change. Each search also needs a current admission
with a fresh epoch after reopening. This is not an authenticator or a handoff
protocol. There is no reader, import, file export, URL, endpoint or durable
store. Only the fixed examples below can enter a case.
"""

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from hashlib import sha256
from secrets import token_urlsafe
from threading import Lock
from time import monotonic

from . import education, legislative, retained


CONSOLE = "research-console"
# Preserve the three fixed examples in the standalone preview.
SOURCES = ("legiview", "edscanner", "osint")
APPS = (CONSOLE, *SOURCES)
DOCUMENTS = ("filestore", "legiview-search")
_ALL_SOURCES = (*SOURCES, *DOCUMENTS)
_COLLECTIONS = {"filestore": "Document library", "legiview-search": "Legislative documents"}
LIFETIME = 60
_OWNERS = {"owner": "1763bb48-ccde-49ac-885e-d613630e1371",
           "other": "fc745708-f5b8-4e49-977a-cb775aab543d"}
_WORKSPACES = {owner: "example-workspace-" + account for account, owner in _OWNERS.items()}


class Unavailable(PermissionError):
    def __init__(self):
        super().__init__("Unavailable")


def _require(ok):
    if not ok:
        raise Unavailable()


@dataclass(frozen=True, slots=True)
class Grant:
    app: str
    owner: str
    login: int  # shared login proof, distinct from the per-app binding
    role: str
    binding: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class Publication:
    app: str
    generation: str
    scan_id: int
    epoch: int


def fixture_publication(app, revision=1, *, epoch=1):
    """Only two reviewed scans per collection. Omit a closed gate from fixture_access."""
    _require(type(app) is str and app in DOCUMENTS and type(revision) is int and revision in (1, 2)
             and type(epoch) is int and epoch > 0)
    return Publication(app, f"{app}-sample-{revision}", 122 + revision, epoch)


@dataclass(frozen=True, slots=True)
class Access:
    installation: str
    owner: str
    login: int
    grants: tuple[Grant, ...] = field(repr=False)
    workspace_owner: str
    workspace: str
    provider: bool  # explicit permission for the one fictional capture plugin
    publications: tuple[Publication, ...] = field(default=(), repr=False)


def fixture_access(account="owner", *, apps=APPS, login=1, generation=1, role="User", provider=True,
                   publications=()):
    """Simulated trusted check only. Increment login on sign-in, generation on re-grant."""
    owner = _OWNERS[account]
    _require(type(generation) is int and generation > 0)
    grants = tuple(Grant(app, owner, login, role, f"{app}/{account}/{login}/{generation}") for app in apps)
    return Access("example-installation", owner, login, grants, owner, _WORKSPACES[owner], provider,
                  publications)


@dataclass(frozen=True, slots=True)
class Citation:
    source: str
    key: str
    title: str
    role: str
    name: str
    scope: str
    date_label: str
    date: str
    observed_label: str
    observed: str
    detail: str
    reference: str
    digest_label: str
    digest: str
    caution: str

    @property
    def version(self):
        # Exact panel projection, including displayed metadata. This stamp is
        # neither a file hash nor a credential. Never deserialize its input.
        return sha256(repr(self).encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class DocumentCitation(Citation):
    generation: str
    document_id: str
    path: str
    locator: str
    extraction: str


@dataclass(frozen=True, slots=True)
class Summary:
    id: str
    title: str
    count: int


@dataclass(frozen=True, slots=True)
class Case:
    id: str
    title: str
    citations: tuple[Citation, ...] = ()


@dataclass(frozen=True, slots=True)
class _Stored:
    installation: str
    owner: str
    case: Case
    workspace: str = ""


@dataclass(frozen=True, slots=True)
class _Pending:
    issued: float
    access: Access
    stored: _Stored
    selection: Citation


def _testimony(n):
    observed = f"2026-02-{12 + n}"
    version = legislative.DocumentVersion(70 + n, 11, n, observed, None, "downloaded", "valid",
                                          observed, 129, str(n) * 64)
    return legislative.Testimony(
        11, "2026R1", "HB100", "CommitteePublicTestimony", "301", "submitted_written_testimony",
        "School access", "Casey Vale", "Cedar Bridge Families", None, "Support" if n == 1 else "Neutral",
        "TEST", "School Access Committee", "2026-02-14", None, None, "2026-02-13", observed,
        "active", 1, observed, "downloaded", version, (),
    )


def _legislature(n):
    row = _testimony(n)
    v = row.version
    key = (f"{row.session_key} · {row.bill_id_compact} · {row.source_entity_type} {row.source_id} · "
           f"LegiView document {row.id}")
    reference = (f"Oregon Legislative Information System · {key} · Meeting {row.meeting_date} · "
                 f"Archive version {v.version_number} (ID {v.id}) · Observed {v.observed_at} · SHA-256 {v.sha256}")
    return Citation("legiview", key, "HB 100 testimony", "Testimony submitter", row.submitter,
                    row.session_key + " · " + row.committee_name, "Meeting date", row.meeting_date,
                    "Archive observation", v.observed_at,
                    f"{row.testimony_position} on behalf of {row.on_behalf_of}.",
                    reference, "Archive SHA-256", v.sha256,
                    "The meeting date does not establish a submission date or identify an account owner.")


def _board(n):
    # Match the synthetic EdScanner document history. A file version cannot
    # establish the meeting date, today's agenda association or a past title.
    observed = ("2026-04-09T15:30:00Z", "2026-04-14T18:30:00Z")[n - 1]
    digest = ("e", "f")[n - 1] * 64
    scope = "District 42 · Board source 7 · Meeting 72"
    key = f"{scope} · Document 201"
    reference = (f"EdScanner · {key} · File version {n} (ID {300 + n}) · "
                 f"First seen {observed} · File SHA-256 {digest}")
    v = education.DocumentVersion(300 + n, 201, n, digest, (16384, 18432)[n - 1],
                                  "extracted", observed, True, reference)
    return Citation("edscanner", key, "School board document 201", "File version", "", scope,
                    "Meeting date", "", "File first seen", v.first_seen_at,
                    f"File version {v.version_number} · {v.size_bytes:,} bytes · Text {v.text_extraction_status}.",
                    v.citation, "File SHA-256", v.sha256,
                    "This reference describes a file version only. No meeting date, vote or text is attached.")


def _post(n, owner):
    primary = owner == _OWNERS["owner"]
    item, author = ("701", "501") if primary else ("702", "502")
    excerpt = ("I am a different Casey Vale. I did not submit HB 100 testimony." if primary else
               "I attended a school access meeting.") + (" Update posted." if n == 2 else "")
    observed = f"2026-02-{14 + n}T13:00:00Z"
    digest = sha256(f"fictional capture {item}/{n}".encode()).hexdigest()
    # Same closed projection and provider constraints as the native panel.
    capture = retained._capture("X API", {retained._POST: "Post"}, (
        "X", retained._POST, item, author, "", "Casey Vale" if primary else "Taylor Finch",
        "2026-02-15T09:00:00Z", observed, excerpt, "", digest,
    ))
    _require(capture is not None)
    return Citation("osint", f"{capture.platform} · {capture.source_api} · {capture.platform_item_id}",
                    "Retained X post", "Account display name", capture.author_display_name,
                    f"{capture.provider} · Account {capture.author_id}", "Post created", capture.created_at,
                    "Captured UTC", capture.captured_at_utc, capture.text, capture.citation,
                    "Stored content hash", capture.content_hash,
                    "The account's statement is unverified. A display name cannot identify the operator. "
                    "The stored hash does not authenticate this excerpt.")


def _publication(access, app):
    matches = [p for p in access.publications if p.app == app]
    if len(matches) == 1:
        p = matches[0]
        if (type(p.scan_id) is int and p.scan_id in (123, 124) and type(p.generation) is str
                and type(p.epoch) is int and p.epoch > 0
                and p == fixture_publication(app, p.scan_id - 122, epoch=p.epoch)):
            return p
    return None


def _document(p):
    # Deliberate collisions across collections, as in test_document_grant_matrix.
    # Only the fixture constructs the relative path, bytes and locator.
    app = p.app
    label = _COLLECTIONS[app]
    path = "records/packet.txt"
    item = f"{p.scan_id:08x}.00000001"
    revised = p.scan_id == 124
    observed = "2026-05-08T10:00:00Z" if revised else "2026-05-01T10:00:00Z"
    data = (app + (" synthetic replacement" if revised else " synthetic original")).encode()
    digest = sha256(data).hexdigest()
    locator = f"Original file · bytes 0–{len(data) - 1} inclusive"
    extraction = "Unavailable" if revised else "Extracted"
    reference = (f"{label} ({app}) · Generation {p.generation} · Document {item} · {path} · "
                 f"{locator} · Observed {observed} · Text {extraction} · SHA-256 {digest}")
    return DocumentCitation(
        app, f"{app} · {path}", "packet.txt", "Document reference", "", label,
        "Document date", "", "Publication observed UTC", observed, f"Text extraction · {extraction}",
        reference, "Original file SHA-256", digest,
        "The observation does not date the document or establish authorship. No original file is retained.",
        p.generation, item, path, locator, extraction,
    )


def _allowed(access, app):
    grants = [g for g in access.grants if g.app == app]
    if len(grants) != 1:
        return False
    g = grants[0]
    return (type(g.owner) is str and g.owner == access.owner and type(g.login) is int and g.login == access.login
            and type(g.role) is str and g.role in ("User", "Admin")
            and type(g.binding) is str and bool(g.binding.strip())
            and sum(other.binding == g.binding for other in access.grants) == 1
            and (app not in DOCUMENTS or _publication(access, app) is not None)
            and (app != "osint" or (access.provider is True and type(access.workspace_owner) is str
                                    and access.workspace_owner == access.owner and type(access.workspace) is str
                                    and access.workspace == _WORKSPACES[access.owner])))


def _visible(stored, access):
    return (stored is not None and stored.installation == access.installation and stored.owner == access.owner
            and (not stored.workspace or stored.workspace == access.workspace)
            and all(_allowed(access, c.source) for c in stored.case.citations))


def _dependencies(stored):
    return {c.source for c in stored.case.citations}


def _unchanged(before, after, dependencies):
    # A sibling publication or grant change cannot invalidate an unrelated
    # selection. Check effective permissions against the full grant set first.
    needed = {CONSOLE, *dependencies}
    if not needed.isdisjoint(SOURCES):
        # Preserve the original panel rehearsal's full panel snapshot.
        needed.update(SOURCES)

    def scoped(a):
        return (a.installation, a.owner, a.login,
                tuple(g for g in a.grants if g.app in needed),
                tuple(p for p in a.publications if p.app in needed),
                (a.workspace_owner, a.workspace, a.provider) if "osint" in needed else None)

    return (all(_allowed(after, app) == _allowed(before, app) for app in needed)
            and scoped(before) == scoped(after))


class Rehearsal:
    """One example per source and one replacement. Each output is buffered in memory."""

    def __init__(self, recheck: Callable[[], Access | None], *, clock=monotonic):
        self._recheck = recheck
        self._clock = clock
        self._lock = Lock()
        self._cases = {}
        self._pending = {}
        self._revised = set()

    def _access(self):
        try:
            a = self._recheck()
            _require(type(a) is Access and type(a.installation) is str and a.installation.strip()
                     and type(a.owner) is str and a.owner in _OWNERS.values()
                     and type(a.login) is int and a.login > 0
                     and type(a.grants) is tuple and len(a.grants) <= 16
                     and all(type(g) is Grant and type(g.app) is str for g in a.grants)
                     and type(a.publications) is tuple and len(a.publications) <= 16
                     and all(type(p) is Publication and type(p.app) is str for p in a.publications)
                     and _allowed(a, CONSOLE))
            return a
        except Exception:
            raise Unavailable() from None

    def _finish(self, access, value, dependencies=_ALL_SOURCES):
        fresh = self._access()
        # Equality alone would accept a malformed check such as 1 in place of
        # true for provider access. Verify the effective permissions again.
        _require(_unchanged(access, fresh, dependencies))
        return value

    def sources(self) -> tuple[str, ...]:
        a = self._access()
        return self._finish(a, tuple(s for s in _ALL_SOURCES if _allowed(a, s)))

    @staticmethod
    def _scope(a, app):
        _require(type(app) is str and app in SOURCES and _allowed(a, app))
        return a.installation, app, (a.owner, a.workspace) if app == "osint" else ()

    def _current(self, a, app):
        if type(app) is str and app in DOCUMENTS:
            _require(_allowed(a, app))
            return _document(_publication(a, app))
        n = 2 if self._scope(a, app) in self._revised else 1
        if app == "legiview":
            return _legislature(n)
        if app == "edscanner":
            return _board(n)
        return _post(n, a.owner)

    def current(self, app) -> Citation:
        with self._lock:
            a = self._access()
            return self._finish(a, self._current(a, app), (app,))

    def advance(self, app):
        """Replace a panel example. Only the trusted fixture can replace a search publication."""
        with self._lock:
            a = self._access()
            self._revised.add(self._finish(a, self._scope(a, app)))

    def create(self, title) -> Case:
        with self._lock:
            a = self._access()
            _require(type(title) is str and 0 < len(title) <= 100 and title.isprintable() and title.strip())
            case = Case(token_urlsafe(24), title.strip())
            self._cases[case.id] = self._finish(a, _Stored(a.installation, a.owner, case))
            return case

    def list_cases(self) -> tuple[Summary, ...]:
        with self._lock:
            a = self._access()
            return self._finish(a, tuple(
                Summary(s.case.id, s.case.title, len(s.case.citations))
                for s in self._cases.values() if _visible(s, a)
            ))

    def _case(self, a, case_id):
        _require(type(case_id) is str)
        stored = self._cases.get(case_id)
        _require(_visible(stored, a))
        return stored

    def open(self, case_id) -> Case:
        with self._lock:
            a = self._access()
            stored = self._case(a, case_id)
            return self._finish(a, stored.case, _dependencies(stored))

    def export(self, case_id) -> Case:
        """An explicit in-memory snapshot only. No file, download link or reusable authorization."""
        return self.open(case_id)

    def select(self, case_id, app, expected_version) -> str:
        with self._lock:
            a = self._access()
            case = self._case(a, case_id)
            record = self._current(a, app)
            _require(type(expected_version) is str and expected_version == record.version)
            now = self._clock()
            self._pending = {k: v for k, v in self._pending.items() if 0 <= now - v.issued < LIFETIME}
            _require(sum(v.access.owner == a.owner and v.access.installation == a.installation
                         for v in self._pending.values()) < 32)
            receipt = token_urlsafe(24)
            self._pending[receipt] = self._finish(a, _Pending(now, a, case, record),
                                                  _dependencies(case) | {app})
            return receipt

    def consume(self, case_id, receipt) -> Case:
        with self._lock:
            # Burn before checking the destination, identity, expiry or source.
            _require(type(receipt) is str)
            pending = self._pending.pop(receipt, None)
            _require(pending is not None)
            a = self._access()
            stored = self._case(a, case_id)
            _require(stored is pending.stored and
                     _unchanged(pending.access, a, _dependencies(stored) | {pending.selection.source}) and
                     0 <= self._clock() - pending.issued < LIFETIME)
            record = self._current(a, pending.selection.source)
            _require(record == pending.selection)
            case = stored.case
            if record not in case.citations:
                case = replace(case, citations=(*case.citations, record))
                workspace = a.workspace if record.source == "osint" else stored.workspace
                stored = replace(stored, case=case, workspace=workspace)
            self._finish(a, stored, _dependencies(stored))
            _require(0 <= self._clock() - pending.issued < LIFETIME)
            self._cases[case_id] = stored
            return case
