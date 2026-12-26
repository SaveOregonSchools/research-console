"""Serialize one already-authorized saved revision, without resolving live records."""

import csv
import io
import json
import unicodedata
from dataclasses import asdict

from . import review


_CATEGORIES = {
    "contractor": "Contractor compensation",
    "contributor": "Contributions made",
    "payee": "Committee payments received",
    "treasurer": "Committee role",
    "officer": "Nonprofit role",
}
_LIMITS = (
    "These are fictional records. Only evidence saved in this revision is included.",
    "Only verified, eligible committee transactions count, once per event. "
    "Contractor compensation is separate. An unattributed amount is unknown.",
    "A name match alone cannot establish identity. A statement date cannot establish tenure.",
)


def _brief(role, cents, citations):
    label = _CATEGORIES[role]
    if cents is None:
        return f"{label} remain unattributed."
    dollars, fraction = divmod(abs(cents), 100)
    amount = f"{'-' if cents < 0 else ''}${dollars:,}.{fraction:02}"
    refs = ", ".join(f"[{index}]" for index in citations)
    return f"{label} total {amount} USD {refs}."


def _report(case, unavailable, include_notes):
    anchor = case.citations[0].record
    support = review.supporting_indices(case)
    totals = review.totals(case)
    counted = {i for indices in support.values() for i in indices}
    decisions = [dict(decision=i, **asdict(item)) for i, item in enumerate(case.decisions, 1)]
    latest = {item["citation"]: item["decision"] for item in decisions}
    evidence = []
    # The entire register needs one stable set of headers, including mixed revisions.
    has_provenance = any(citation.provenance for citation in case.citations)
    for i, citation in enumerate(case.citations, 1):
        record = citation.record
        link = review.decision(case, i)
        row = {
            "citation": i, "is_anchor": i == 1, "citation_saved_at": citation.saved_at,
            "scope": citation.scope, "dependencies": citation.dependencies,
            **asdict(record), "digest": record.digest,
            "category": _CATEGORIES.get(record.role, "Other role"),
            "currency": "USD" if record.amount_cents is not None else None,
            "eligible": review.eligible(case, i), "counted": i in counted,
            "status": link.status if link else "unresolved",
            "latest_decision": latest.get(i),
            "original_available": i not in unavailable,
            "warning": (f"Original unavailable for [{i}] {record.source}/{record.release}/{record.key}. "
                        "Only the saved fields and reference are shown.") if i in unavailable else "",
        }
        if has_provenance:
            row["provenance"] = citation.provenance
        if include_notes:
            row["note"] = citation.note
        evidence.append(row)
    return {
        "schema_version": 2 if has_provenance else 1,
        "view": "Full saved revision", "case_id": case.case_id,
        "title": case.title, "revision": case.revision, "created_at": case.created_at,
        "saved_at": case.saved_at, "notes_included": include_notes,
        "brief": [f"{anchor.name} appears as {anchor.role} in {anchor.source.upper()} "
                  f"{anchor.key}, release {anchor.release} [1]."]
                 + [_brief(role, cents, support[role]) for role, cents in totals.items()]
                 + [row["warning"] for row in evidence if row["warning"]],
        "attributed": {role: {"currency": "USD", "amount_cents": cents, "citations": support[role]}
                       for role, cents in totals.items()},
        "evidence": evidence, "decisions": decisions, "limitations": _LIMITS,
    }


def register_json(case, unavailable, include_notes=False) -> bytes:
    """Retain exact strings, integer cents and one-based links to the evidence."""
    data = _report(case, unavailable, include_notes)
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    # Encode markup delimiters losslessly even if a later viewer embeds the JSON.
    return text.translate(str.maketrans({"<": r"\u003c", ">": r"\u003e", "&": r"\u0026"})).encode("utf-8")


def _cell(value):
    if isinstance(value, (tuple, list, dict)):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, str):
        # CSV quoting protects column boundaries. A spreadsheet can still
        # evaluate a quoted cell, including after it trims leading characters.
        for ch in value:
            if unicodedata.category(ch) in {"Cc", "Cf"}:
                return "'" + value
            if not ch.isspace():
                if unicodedata.normalize("NFKC", ch) in ("=", "+", "-", "@"):
                    return "'" + value
                break
    return value


def register_csv(case, unavailable, include_notes=False) -> bytes:
    """One row per citation, even when the reviewer changed a decision."""
    report = _report(case, unavailable, include_notes)
    rows = report.pop("evidence")
    histories = {}
    for item in report.pop("decisions"):
        histories.setdefault(item["citation"], []).append(item)
    # The counted flag assigns each attributed event to exactly one row.
    # Repeating a subtotal on every row would invite accidental double counts.
    del report["brief"], report["attributed"]
    report["limitations"] = " ".join(report["limitations"])
    output = io.StringIO(newline="")
    writer = csv.writer(output, quoting=csv.QUOTE_ALL)
    for i, row in enumerate(rows):
        history = histories.get(row["citation"], [])
        current = history[-1] if history else {}
        values = {**report, **row, "reason": current.get("reason"),
                  "evidence": current.get("evidence"), "decision_history": history}
        if i == 0:
            writer.writerow(values.keys())
        writer.writerow(_cell(value) for value in values.values())
    return output.getvalue().encode("utf-8")
