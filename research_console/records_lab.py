"""RC-29. An in-memory rehearsal with a closed set of invented, single-page responses.

No uploads, real grants, readers from other collections, OCR workers or files.
The caller simulates a trusted grant check for the exact fictional login and
advances its generation on every change, including withdrawal and restoration.
"""

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from hashlib import sha256
import json
import re
from types import MappingProxyType


APP_ID = "public-records-lab"
CONSOLE = "research-console"
RESTRICTED = "restricted-response"
UNREDACTED = "unredacted-response"
_READERS = "collection-readers"
_DIRECT = "Text extracted from fictional intake"
_TRANSCRIPT = "Simulated OCR transcription"
_FAILED = "Simulated OCR failed"
_TOKEN = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_UNAVAILABLE = "Record unavailable"


@dataclass(frozen=True)
class Grant:
    user: str
    login: str = field(repr=False)
    generation: int
    apps: frozenset[str]
    scopes: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Reference:
    document: str
    version: int
    edition: str
    digest: str


@dataclass(frozen=True)
class Citation:
    ref: Reference
    title: str
    agency: str
    request_id: str
    requested_on: str
    responded_on: str
    received_on: str
    intake_at: str
    filename: str
    locator: str
    scope: str
    extraction: str
    text_digest: str | None


@dataclass(frozen=True)
class TextLayer:
    derived_from: Reference
    method: str
    digest: str
    text: str = field(repr=False)


@dataclass(frozen=True)
class Document:
    citation: Citation
    # Only the exact authorized edition, never a redaction overlay on raw bytes.
    artifact: bytes = field(repr=False)
    text: str | None = field(repr=False)
    derived_from: Reference | None
    replaces: Reference | None
    replaced_by: Reference | None

    @property
    def layer(self) -> TextLayer | None:
        c = self.citation
        if self.text is None or c.text_digest is None:
            return None
        return TextLayer(c.ref, c.extraction, c.text_digest, self.text)


@dataclass(frozen=True)
class Hit:
    citation: Citation
    excerpt: str


@dataclass(frozen=True)
class Results:
    hits: tuple[Hit, ...]
    missing_text: int
    truncated: bool

    @property
    def complete(self):
        return not self.missing_text and not self.truncated


@dataclass(frozen=True)
class _Intake:
    citation: Citation
    artifact: bytes = field(repr=False)
    text: str | None = field(repr=False)
    approved: bool
    derived_from: Reference | None
    replaces: Reference | None


def _fictional_intake():
    """Immutable originals, separately supplied redactions and simulated text.

    A scan is a stand-in byte string. Its transcription is a separate hand-written
    fixture. Dates and approvals are fictional.
    """
    records = {}

    def add(document, title, request, filename, content, *, scope=_READERS, approved=True,
            replaces=None, derived_from=None, scan=None, response_day=9):
        version = replaces.version + 1 if replaces else 1
        edition = "original"
        if derived_from:
            edition, version = "redaction", derived_from.version
        if scan is None:
            artifact = content.encode("utf-8")
            text, method = artifact.decode("utf-8"), _DIRECT
        else:
            artifact = b"FICTIONAL SCAN STAND-IN / " + scan
            text, method = content, _TRANSCRIPT if content else _FAILED
        ref = Reference(document, version, edition, sha256(artifact).hexdigest())
        if any((r.document, r.version, r.edition) == (document, version, edition) for r in records):
            raise ValueError("Duplicate fixture version")
        if replaces:
            prior = records[replaces].citation
            if (replaces.document != document or replaces.edition != edition or prior.request_id != request
                    or prior.scope != scope or prior.ref.version + 1 != version):
                raise ValueError("Mismatched fixture replacement")
        if derived_from:
            parent = records[derived_from].citation
            if (derived_from.document != document or derived_from.edition != "original"
                    or parent.request_id != request or ref.digest == derived_from.digest):
                raise ValueError("Mismatched fixture redaction")
        citation = Citation(
            ref, title, "Fictional Pine Crossing District", request, "2025-03-03",
            date(2025, 3, response_day).isoformat(), date(2025, 3, response_day + 1).isoformat(),
            datetime(2025, 3, response_day + 1, 16, 30, tzinfo=timezone.utc).isoformat(),
            filename, "Page 1", scope, method, sha256(text.encode("utf-8")).hexdigest() if text else None,
        )
        records[ref] = _Intake(citation, artifact, text, approved, derived_from, replaces)
        return ref

    original = add("footbridge", "Footbridge notice", "DEMO-42", "notice-first.txt",
                   "The footbridge inspection will begin on Tuesday. The east path will remain open.")
    add("footbridge", "Revised footbridge notice", "DEMO-42", "notice-revised.txt",
        "The footbridge inspection will begin on Thursday. The east path will remain open.",
        replaces=original, response_day=16)
    add("minutes", "Trail meeting minutes", "DEMO-18", "minutes-scan.fixture",
        "The trail committee discussed the footbridge and a new bicycle rack.", scan=b"minutes")
    add("map", "Folded trail map", "DEMO-32", "map-scan.fixture", None, scan=b"folded map")
    add("routing", "Cobalt notebook", "DEMO-63", "cobalt-internal.txt",
        "A cobalt divider marks the private routing schedule.", scope=RESTRICTED)
    # No automatic content filtering. This is an independently reviewed copy
    # with its own safe label, file, text layer, digest and audience.
    raw = add("comments", "Juniper contact sheet", "DEMO-29", "juniper-contacts.txt",
              "Please add a handrail to the footbridge. The contact code is JUNIPER-571.", scope=UNREDACTED)
    add("comments", "Trail feedback · redacted", "DEMO-29", "feedback-redacted.txt",
        "Please add a handrail to the footbridge. The contact code is [redacted].", derived_from=raw)
    add("draft", "Unapproved response", "DEMO-05", "unreviewed.txt",
        "Unpublished marigold attachment.", approved=False)
    return MappingProxyType(records)


class Library:
    """Each instance owns its fixtures. Each audience has a separate text index."""

    def __init__(self, recheck: Callable[[str], Grant | None]):
        if not callable(recheck):
            raise ValueError("A simulator is required")
        self._recheck = recheck
        self._records = _fictional_intake()
        self._next = MappingProxyType({row.replaces: ref for ref, row in self._records.items()
                                       if row.approved and row.replaces})
        catalogs, indexes = {}, {}
        for scope in (_READERS, RESTRICTED, UNREDACTED):
            approved = tuple(row for ref, row in self._records.items()
                             if row.approved and row.citation.scope == scope and ref not in self._next)
            catalogs[scope] = tuple(row.citation for row in approved)
            indexes[scope] = tuple((row.citation, row.text, row.text.lower()) for row in approved if row.text)
        self._catalogs = MappingProxyType(catalogs)
        self._indexes = MappingProxyType(indexes)

    def _active(self, login):
        grant = None
        if type(login) is str and _TOKEN.fullmatch(login):
            try:
                grant = self._recheck(login)
            except Exception:
                # Never forward a simulator diagnostic or fall back to an older grant.
                pass
        if (type(grant) is not Grant or type(grant.login) is not str or grant.login != login
                or type(grant.user) is not str or not _TOKEN.fullmatch(grant.user)
                or type(grant.generation) is not int or grant.generation < 1
                or type(grant.apps) is not frozenset or not {CONSOLE, APP_ID} <= grant.apps
                or type(grant.scopes) is not frozenset or not grant.scopes <= {RESTRICTED, UNREDACTED}
                or not all(type(name) is str for name in grant.apps | grant.scopes)):
            raise PermissionError(_UNAVAILABLE)
        return grant

    def reader(self, login: str) -> "Reader":
        return Reader(self, self._active(login))


@dataclass(frozen=True)
class Reader:
    """One checked login. Reauthorize every operation and its buffered result."""

    _library: Library = field(repr=False)
    _grant: Grant = field(repr=False)

    @property
    def _scopes(self):
        return (_READERS, *sorted(self._grant.scopes))

    def _check(self):
        if self._library._active(self._grant.login) != self._grant:
            raise PermissionError(_UNAVAILABLE)

    def _deliver(self, value):
        self._check()
        return value

    def _visible(self, ref):
        if (type(ref) is not Reference or type(ref.version) is not int
                or any(type(s) is not str for s in (ref.document, ref.edition, ref.digest))):
            return None
        row = self._library._records.get(ref)
        return row if row and row.approved and row.citation.scope in self._scopes else None

    def _require(self, ref):
        row = self._visible(ref)
        if row is None:
            raise LookupError(_UNAVAILABLE)
        return row

    def _current(self):
        return tuple(c for scope in self._scopes for c in self._library._catalogs[scope])

    def catalog(self) -> tuple[Citation, ...]:
        self._check()
        return self._deliver(self._current())

    def open(self, ref: Reference) -> Document:
        self._check()
        row = self._require(ref)
        prior, parent, newer = row.replaces, row.derived_from, self._library._next.get(ref)
        return self._deliver(Document(
            row.citation, row.artifact, row.text, parent if self._visible(parent) else None,
            prior if self._visible(prior) else None, newer if self._visible(newer) else None,
        ))

    def cite(self, ref: Reference) -> Citation:
        self._check()
        return self._deliver(self._require(ref).citation)

    def export(self, refs: tuple[Reference, ...]) -> bytes:
        """An explicit citation manifest. A single unavailable version withholds the entire file."""
        self._check()
        if type(refs) is not tuple or not 1 <= len(refs) <= 25:
            raise ValueError("Select 1 to 25 citations")
        citations = [asdict(self._require(ref).citation) for ref in refs]
        manifest = {"format": "Research Console fictional records v1", "citations": citations}
        return self._deliver(json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8"))

    def search(self, term: str, *, limit: int = 10) -> Results:
        """Literal, case-insensitive text search over current approved editions only."""
        self._check()
        if (type(term) is not str or len(term) > 120 or len(term.strip()) < 2 or not term.isprintable()
                or type(limit) is not int or not 1 <= limit <= 25):
            raise ValueError("Use 2 to 120 characters and a limit of 1 to 25")
        # All fixture text is ASCII. Keep literal query terms out of shared
        # regular expression caches and preserve offsets into the filed text.
        needle = term.strip().lower()
        missing = sum(c.text_digest is None for c in self._current())
        hits = []
        for scope in self._scopes:
            for citation, text, folded in self._library._indexes[scope]:
                match = folded.find(needle)
                if match < 0:
                    continue
                if len(hits) == limit:
                    return self._deliver(Results(tuple(hits), missing, True))
                start, end = max(0, match - 48), min(len(text), match + len(needle) + 48)
                excerpt = ("…" if start else "") + text[start:end] + ("…" if end < len(text) else "")
                hits.append(Hit(citation, excerpt))
        return self._deliver(Results(tuple(hits), missing, False))
