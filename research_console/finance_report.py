"""Render an already authorized Cases.get() result as a private offline report.

The caller is responsible for checking access before reading and again before
sending the buffered attachment. No source, workspace or session lookup here.
"""

from base64 import b64encode
from dataclasses import fields
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from jinja2 import DictLoader, Environment, StrictUndefined

from .finance_cases import MAX_ITEMS, MAX_REFERENCES, MAX_REVIEWS
from .finance_compare import case_view
from .finance_irs import filing_citation
from .records import Record
from .reference_links import links
from .version_index import version_index


_TEMPLATES = Path(__file__).with_name("templates") / "reports"
_CSS = (_TEMPLATES / "case.css").read_text(encoding="utf-8")
_STYLE_HASH = b64encode(sha256(_CSS.encode("utf-8")).digest()).decode("ascii")
_INDEX = (_TEMPLATES.parent / "version_index.html").read_text(encoding="utf-8")
_COMPARISON = (_TEMPLATES.parent / "reference_comparison.html").read_text(encoding="utf-8")
_PAGE = Environment(autoescape=True, undefined=StrictUndefined,
                    loader=DictLoader({"version_index.html": _INDEX, "reference_comparison.html": _COMPARISON})).from_string(
    (_TEMPLATES / "case.html").read_text(encoding="utf-8")
)
_SOURCES = {"irs": "IRS Form 990", "cfor": "Oregon campaign finance", "olms": "Union reports · DOL OLMS"}
_DECISIONS = ("unresolved", "supported", "excluded")
_RELATIONS = {"corroborates": "Corroboration", "contradicts": "Contradiction",
              "context": "Context", "possible_match": "Possible match"}
_DEFAULT = object()


def _time(value):
    instant = value if isinstance(value, datetime) else datetime.fromisoformat(value)
    if instant.utcoffset() is None:
        raise ValueError("Expected a timezone-aware timestamp")
    utc = instant.astimezone(timezone.utc)
    return {"iso": utc.isoformat(), "label": utc.strftime("%Y-%m-%d %H:%M:%S UTC")}


def _review(row, version, *, include_notes):
    if (type(row["version"]) is not int or row["version"] != version
            or row["decision"] not in _DECISIONS or type(row["note"]) is not str
            or not row["note"].strip() or len(row["note"]) > 1000):
        raise ValueError("Invalid review")
    # Validate each revision even when its prose must stay out of the template.
    entry = dict(version=version, decision=row["decision"], when=_time(row["reviewed_at"]))
    if include_notes:
        entry["note"] = row["note"]
    return entry


def _amount(record):
    if record.role == "employer" or record.date_kind == "Statement effective date":
        return None
    cents = record.amount_cents
    if cents is None:
        return None
    if type(cents) is not int:
        raise ValueError("Invalid amount")
    return ("-$" if cents < 0 else "$") + f"{abs(cents) // 100:,}.{abs(cents) % 100:02}"


def _citation(row, *, include_notes):
    # Project the record and reviews explicitly. Never serialize the case
    # dictionary, internal references, account metadata or additional keys.
    record = Record(**{field.name: row[field.name] for field in fields(Record)})
    if (record.source not in _SOURCES or record.digest != row["digest"]
            or type(record.active) is not bool or len(row["review_history"]) >= MAX_REVIEWS):
        raise ValueError("Invalid saved citation")
    reviews = [_review(earlier, index, include_notes=include_notes)
               for index, earlier in enumerate(row["review_history"], 2)]
    if row["reviewed_at"] is not None:
        current = _review(row, len(reviews) + 2, include_notes=include_notes)
    else:
        if (reviews or type(row["version"]) is not int or row["version"] != 1
                or row["decision"] != "unresolved" or row["note"] != ""):
            raise ValueError("Missing review")
        current = None

    statement = record.date_kind == "Statement effective date"
    visibility = "Statement snapshot" if statement else record.visibility
    if visibility == "Current":
        visibility = "Current in saved release"
    details = list(record.details)
    filing = filing_citation(record)
    if filing:
        details.extend([("Filing reference", filing.locator), *filing.details])
    scope = next((pair for pair in details if pair[0] == "Scope" and pair[1]), None)
    if scope:
        # Promote the source's own attribution warning without repeating it.
        details.remove(scope)
        caution = scope[1]
    elif record.role == "employer":
        caution = "Employer mention only. No payment is attributed to this employer."
    elif statement:
        caution = "A statement records a role at one point in time. It cannot establish tenure."
    elif record.source == "irs":
        caution = "The tax year identifies the return. It does not establish a payment date."
    elif record.source == "olms":
        caution = ("The reporting period is not a payment date. Annual reported amounts may include "
                   "multiple payments. A payee listing does not establish a contract or identity.")
    elif not record.active:
        caution = "Historical transaction. Exclude this version from current amounts."
    elif record.amount_cents is None:
        caution = "Check the original filing before relying on the amount."
    else:
        caution = ""
    return dict(record=record, source=_SOURCES[record.source], decision=row["decision"],
                saved=_time(row["saved_at"]), current=current, reviews=reviews,
                statement=statement, visibility=visibility, amount=_amount(record),
                details=details, scope=bool(scope), caution=caution, digest=row["digest"])


def _references(case):
    """Project only historical source metadata, never a scope, selection code or case ID."""
    if "references" not in case and "reference_count" not in case:
        return []
    from .case_reference import LABELS, SPECIALISTS, Reference, encode
    entries, count = case.get("references"), case.get("reference_count")
    if (type(entries) is not list or type(count) is not int
            or not 0 < count == len(entries) <= MAX_REFERENCES):
        raise ValueError("Invalid reference count")
    printed = []
    for entry in entries:
        try:
            ref = Reference(**{f.name: entry[f.name] for f in fields(Reference)})
            encode(ref)  # Validate the complete source-specific shape before selecting printable fields.
            printed.append(dict(source=LABELS[ref.source], specialist=ref.source in SPECIALISTS,
                                title=ref.title, locator=ref.locator,
                                version=ref.version, digest=ref.digest, observed=ref.observed,
                                detail=ref.detail, saved=_time(entry["saved_at"])))
        except (KeyError, TypeError, ValueError):
            raise ValueError("Invalid saved reference") from None
    return printed


def _relationships(case, citations, references, *, include_notes):
    """Translate private keys to stable report numbers. Preserve all reviews in a separate log."""
    if "links" not in case:
        return []
    from .finance_cases import validate_links
    checked = validate_links(case)
    # A stored pair is unordered. Display endpoints in report order, not in
    # random key order, and never pass the keys or raw rows to the template.
    endpoints = {}
    for category, (rows, printed) in enumerate(((case["items"], citations),
                                                (case.get("references", []), references))):
        for number, (row, item) in enumerate(zip(rows, printed, strict=True), 1):
            endpoints[row["ref"]] = category, number, item

    def revision(row, number):
        entry = _review(row, number, include_notes=include_notes)
        entry["kind"] = _RELATIONS[row["kind"]]
        return entry

    result = []
    for pair in checked:
        parties = sorted((endpoints[pair["left"]], endpoints[pair["right"]]))
        history = [revision(old, i) for i, old in enumerate(pair["history"], 1)]
        result.append(dict(
            parties=parties, current=revision(pair, len(history) + 1), history=history,
            excluded_item=any(not category and item["decision"] == "excluded"
                              for category, _, item in parties)))
    return result


def render_report(case: dict, *, generated_at: datetime | None = None,
                  include_notes=_DEFAULT) -> bytes:
    """Render a private copy. Cases with relationship reviews require explicit opt-in for prose.

    The web caller always passes a boolean. Preserve the earlier direct-call
    default only for legacy snapshots with no relationship history.
    """
    if include_notes is _DEFAULT:
        include_notes = "links" not in case
    if type(include_notes) is not bool:
        raise ValueError("Invalid review notes option")
    if (type(case["title"]) is not str or not case["title"].strip()
            or len(case["title"]) > 100 or case["count"] != len(case["items"])
            or case["count"] > MAX_ITEMS):
        raise ValueError("Invalid case")
    citations = [_citation(row, include_notes=include_notes) for row in case["items"]]
    references = _references(case)
    relationships = _relationships(case, citations, references, include_notes=include_notes)
    counts = {key: sum(item["decision"] == key for item in citations) for key in _DECISIONS}
    sections = []
    if len(citations) > 1:
        view = case_view(case)
        for title, items in (("Dated events", view.timeline), ("Year only", view.years),
                             ("Missing or uncertain dates", view.undated)):
            if items:
                # Event notes describe source dates and their limitations.
                # The appendix needs no review text or internal references.
                sections.append((title, [
                    dict(number=e.citation.number, when=e.when, kind=e.kind,
                         caution=e.note, status=e.citation.status)
                    for e in items
                ]))
    return _PAGE.render(title=case["title"], citations=citations, references=references,
                        relationships=relationships,
                        reference_groups=links(case.get("references", [])),
                        counts=counts, include_notes=include_notes,
                        chronology=sections,
                        version_groups=version_index(case, view) if len(citations) > 1 and view.campaign_references else (),
                        generated=_time(generated_at or datetime.now(timezone.utc)),
                        style_hash=_STYLE_HASH, stylesheet=_CSS).encode("utf-8")
