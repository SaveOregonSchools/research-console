"""Offline A1/A2 sources. The caller owns authorization and continuation state."""

import sqlite3
from dataclasses import dataclass

from . import cfor, irs
from .cfor_matching import person as _person, text as _text
from .records import Record


NAME = "Casey R Vale Jr"
_SUFFIXES = {"jr", "sr", "ii", "iii", "iv", "v"}


@dataclass(frozen=True)
class Source:
    id: str
    title: str
    roles: tuple[str, ...]
    fields: tuple[str, ...]
    date_kinds: tuple[str, ...]
    coverage: str
    grants: tuple[str, ...]
    version: int = 1
    kinds: tuple[str, ...] = ("person", "business")
    modes: tuple[str, ...] = ("exact", "contains")
    releases: tuple[str, ...] = ("A", "B")
    max_page_size: int = 100
    offline: bool = True
    cost: int = 0


SOURCES = {
    "irs": Source(
        "irs", "IRS990", ("contractor", "officer"), ("Contractor label", "Officer name"), ("Tax year",),
        "Fictional 2024 US Form 990 excerpts only. Search covers reported contractors and "
        "affirmatively marked officers across filings. No live refresh.",
        ("console", "irs"),
    ),
    "cfor": Source(
        "cfor", "CFOR", cfor.TRANSACTION_ROLES + cfor.STATEMENT_ROLES,
        ("Contributor/payee", "Employer", "Statement name"), ("Transaction date", "Statement effective date"),
        "Fictional Oregon records for 2024. Current complete transactions and statement history "
        "by default. No live refresh.",
        ("console", "cfor"), modes=("exact", "contains", "starts_with", "ends_with"),
    ),
}


@dataclass(frozen=True)
class Query:
    text: str
    kind: str = "person"
    year: int = 2024
    mode: str = "exact"
    role: str = ""
    limit: int = 25
    variants: tuple[str, ...] = ()
    name_mode: str = "auto"
    scope: str = "default"
    current_statements: bool = False


@dataclass(frozen=True)
class Hit:
    record: Record
    reason: str
    conflicts: tuple[str, ...] = ()


@dataclass(frozen=True)
class Page:
    hits: tuple[Hit, ...]
    status: str
    message: str
    next_offset: int | None = None
    total: int | None = None


@dataclass(frozen=True)
class _Batch:
    records: tuple[Record, ...]
    incomplete: bool = False
    origins: tuple[irs.Occurrence | cfor.Occurrence, ...] = ()


def _location(*parts):
    return ", ".join(part for part in parts if part) or "Unreported"


def _filed_fields(row):
    party = row.party
    if isinstance(party, irs.Contractor):
        return (("Person name", party.person or "Unreported"),
                ("Business name line 1", party.business_line1 or "Unreported"),
                ("Business name line 2", party.business_line2 or "Unreported"))
    return tuple((label, "Yes" if flag else "Not marked") for label, flag in (
        ("Officer", party.is_officer), ("Director or trustee", party.is_director),
        ("Key employee", party.is_key_employee), ("Former", party.is_former),
    ))


def _original_fields(row):
    return (("Filing ID", row.filing.filing_id), ("Source file", row.filing.source_file),
            ("Artifact SHA-256", row.locator.digest), ("XML group", row.locator.path))


def _project(row: irs.Occurrence) -> Record:
    filing, party, key = row.filing, row.party, row.key
    filer = filing.filer
    details = [("Filer EIN", f"{filer.ein[:2]}-{filer.ein[2:]}")]
    if filer.city or filer.state:
        details.append(("Filer location", _location(filer.city, filer.state)))
    details.append(("Filing", "Canonical" if filing.canonical else "Noncanonical"))
    # Keep the two pinned P1 citations byte-compatible. Their additional fields
    # are available on the authorized record view, outside the saved snapshot.
    if key != "F2":
        period = (f"Ends {filing.period_end}" if filing.period_end
                  else f"Only the {filing.tax_year} tax year is known")
        details.append(("Reporting period", period))
    if isinstance(party, irs.Contractor):
        role, section = "contractor", "B"
        name = party.business or party.person.strip()
        kind = "business" if party.business else "person"
        location = _location(party.address1, party.address2, party.city, party.region,
                             party.postal_code, party.country if party.country != "US" else "")
        cents = party.cents
        details.extend((("Services", party.services or "Unreported"),
                        ("Amount type", "Contractor compensation, USD"),
                        ("Compensation period", filing.compensation_period or "Unknown")))
    else:
        role, section = "officer", "A"
        name, kind, location, cents = party.person, "person", "Unreported", None
        details.append(("Position", party.title or "Unreported"))
    if key not in ("F1", "F2"):
        details.extend(_filed_fields(row) + _original_fields(row))
        if kind == "business" and party.person:
            details.append(("Name interpretation", "Both names appear. Confirm which party to research."))
        if filing.return_ts:
            details.append(("Return timestamp", filing.return_ts))
        if filing.amended:
            details.append(("Amended indicator", filing.amended))
    where = f"{filing.filing_id} / Part VII, Section {section} / {role} row {row.locator.ordinal}"
    return Record("irs", row.release, key, role, kind, name, location, filer.name,
                  str(filing.tax_year), "Tax year", cents, key, where, tuple(details), filing.canonical)


def _irs(release, role):
    snapshot = irs.read(release, role=role)
    return _Batch(tuple(map(_project, snapshot.rows)), snapshot.incomplete, snapshot.rows)


def _cfor(release, role):
    snapshot = cfor.read(release, role=role)
    return _Batch(tuple(item.record for item in snapshot.rows), snapshot.incomplete, snapshot.rows)


_READERS = {"irs": _irs, "cfor": _cfor}


def _available(source: str, release: str) -> bool:
    spec = SOURCES.get(source)
    return bool(spec and spec.id == source and spec.version == 1
                and release in spec.releases and source in _READERS)


def _read(source, release, role=""):
    if not _available(source, release):
        return None
    try:
        batch = _READERS[source](release, role)
    except sqlite3.Error:
        return None
    if len({r.key for r in batch.records}) != len(batch.records):
        return None
    return batch


def get_record(source: str, key: str, release: str = "A") -> Record | None:
    batch = _read(source, release)
    if batch:
        return next((r for r in batch.records if r.key == key), None)
    return None


def original_details(record: Record) -> tuple[tuple[str, str], ...]:
    """Extra context for a currently authorized original, never a saved case."""
    batch = _read(record.source, record.release, record.role)
    if batch:
        for current, row in zip(batch.records, batch.origins, strict=True):
            if current == record:
                if isinstance(row, cfor.Occurrence):
                    extra = row.fields
                else:
                    extra = _original_fields(row) + _filed_fields(row) + (
                        ("Import row ID (this build only)", str(row.import_id)),)
                return tuple(item for item in extra if item not in record.details)
    return ()


def history(record: Record) -> tuple[Record, ...]:
    """Original through last known amendment, always within the requested snapshot."""
    batch = _read(record.source, record.release)
    if not batch:
        return ()
    return tuple(r for r in batch.records if r.event == record.event)


def _differences(term: str, name: str) -> tuple[str, ...]:
    """Only flag explicit contradictions in the two fictional names."""
    if _person(term) != _person(name):
        return ()
    left, right = _text(term).split(), _text(name).split()
    differences = []
    if len(left) >= 3 and len(right) >= 3 and len(left[1]) == len(right[1]) == 1 and left[1] != right[1]:
        differences.append(f"Middle initial differs ({left[1].upper()} vs {right[1].upper()})")
    if left[-1] in _SUFFIXES and right[-1] in _SUFFIXES and left[-1] != right[-1]:
        differences.append(f"Suffix differs ({left[-1].title()} vs {right[-1].title()})")
    return tuple(differences)


def _match(record: Record, origin, query: Query) -> Hit | None:
    if record.kind != query.kind or (query.role and query.role != record.role):
        return None
    if record.date[:4] != str(query.year):
        return None
    for index, term in enumerate((query.text, *query.variants)):
        text = term.strip().casefold()
        name = record.name.casefold()
        reason = ""
        if record.source == "irs":
            field = "contractor label" if record.role == "contractor" else "officer name"
            if text == name:
                reason = f"Exact filed name ({field})"
            elif query.mode == "contains" and text in name:
                reason = f"Filed name contains the search text ({field})"
            if reason and not record.active:
                reason += " · Noncanonical filing, excluded from ordinary totals"
        else:
            reason = origin.match(term, query)
        if reason:
            if index:
                reason += f" using requested variant “{term}”"
            conflicts = _differences(query.text, record.name) if record.kind == "person" else ()
            return Hit(record, reason, conflicts)
    return None


def search(source: str, query: Query, release: str = "A", offset: int = 0) -> Page:
    """The offset is internal only. A caller must validate its private continuation."""
    if not _available(source, release):
        return Page((), "unavailable", "Source or release unavailable. Select a compatible fixture.")
    spec = SOURCES[source]
    if type(query.year) is not int or query.year != 2024:
        return Page((), "unsupported", "Only the 2024 fixture is available. Select 2024.")
    if query.kind not in spec.kinds or query.mode not in spec.modes:
        return Page((), "unsupported", "Select a supported subject type and match mode.")
    if query.role != "" and query.role not in spec.roles:
        return Page((), "unsupported", "Select a recorded role supported by this source.")
    if source == "cfor" and (query.scope not in ("default", "non_deleted", "all")
                             or query.name_mode not in ("auto", "text", "name", "loose_person")
                             or type(query.current_statements) is not bool):
        return Page((), "unsupported", "Check the CFOR interpretation and record scope.")
    if type(query.limit) is not int or not 1 <= query.limit <= spec.max_page_size:
        return Page((), "unsupported", f"Select 1 to {spec.max_page_size} results per page.")
    if not isinstance(query.variants, tuple) or len(query.variants) > 8:
        return Page((), "unsupported", "Supply at most eight explicit variants.")
    if any(not isinstance(t, str) or len(t) > 200 or not _text(t) for t in (query.text, *query.variants)):
        return Page((), "unsupported", "Enter a searchable name of up to 200 characters.")

    batch = _read(source, release, query.role)
    if batch is None:
        return Page((), "unavailable", "Source unavailable. Check the fixture and retry.")
    matches = [hit for record, origin in zip(batch.records, batch.origins, strict=True)
               if (hit := _match(record, origin, query))]
    matches.sort(key=lambda hit: (hit.record.event, hit.record.key))
    if type(offset) is not int or offset < 0 or (offset and offset >= len(matches)):
        return Page((), "unsupported", "Invalid page. Restart the search.")
    end = offset + query.limit
    rows = tuple(matches[offset:end])
    if batch.incomplete:
        message = ("Some CFOR records or amendment chains could not be verified. Check the source history."
                   if source == "cfor" else
                   "Some roles or original positions could not be verified. Check the filing before citing.")
        return Page(rows, "partial" if rows else "unavailable",
                    message, end if end < len(matches) else None)
    if end < len(matches):
        return Page(rows, "partial", "More candidates are available. Continue to the next page.",
                    end, len(matches))
    return Page(rows, "complete", "Search complete within the selected fixture.", total=len(matches))
