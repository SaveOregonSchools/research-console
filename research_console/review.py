"""Case-local identity review for A1/A2. All supporting material is fictional."""

from dataclasses import replace
from datetime import datetime, timezone

from . import access, sources
from .reader import reader
from .store import Case, Citation, Decision


STATES = ("unresolved", "possible", "probable", "verified", "rejected")
EVIDENCE = {
    "V1": (
        "Fictional confirmation V1. Casey R Vale Jr, contractor on F1 row 1, is the contributor "
        "in transaction 102 and the consulting payee in transaction 103."
    ),
    "V2": (
        "Fictional conflicting identity record V2. Casey T Vale Sr, contributor in transaction "
        "104, is a different person from Casey R Vale Jr on F1 row 1."
    ),
    "V3": (
        "Fictional updated confirmation V3. Casey R Vale Jr on F1 row 1 is the contributor "
        "on the corrected $140 transaction 106 in release B, replacing 102 under original ID 101."
    ),
}
# The fictional documents apply to specific versions of the records.
_ANCHOR = "bcaeab14d3dad571251ebfb82217aec4097a50761f0b3ce91365c37a40a68d34"
_SUPPORT = {
    "102": ("verified", "V1", "0eebb602113f2e6c7fb8d8e33f8770ba473abca29212aa79a833247967a7e8b6"),
    "103": ("verified", "V1", "6ebb2aab25e06f795b4b97eca4d658666ea82ef26ea998507f45f4c604d89a67"),
    "104": ("rejected", "V2", "8131ec6c70842a37b7240eccce997aef7e218b616477d59ccf4672c6fc9b9124"),
    "106": ("verified", "V3", "8a0fce93ee374fb81e685eaf07e09c3f3eb26fb4b74d14389200000af4566fc6"),
}


def document(anchor, record):
    support = _SUPPORT.get(record.key)
    if (anchor.digest == _ANCHOR and anchor.active and record.active and support
            and record.digest == support[2]):
        return support[1]
    return None


class ReviewError(ValueError):
    """A proposed link or change has insufficient evidence or an invalid scope."""


def decision(case: Case, index: int) -> Decision | None:
    """Return the last recorded decision for a one-based citation number."""
    return next((item for item in reversed(case.decisions) if item.citation == index), None)


def eligible(case: Case, index: int) -> bool:
    """Evaluate the saved versions only, without consulting any later source."""
    if type(index) is not int or not 1 <= index <= len(case.citations):
        return False
    record = case.citations[index - 1].record
    if not record.active:
        return False
    # After adoption A/102 remains in the evidence register with its original
    # decision. B/106 is now the sole eligible version of the same event.
    return not any(
        newer.active and newer.source == record.source and newer.event == record.event
        and newer.release == "B" and record.release == "A" and newer.key != record.key
        for newer in (item.record for item in case.citations)
    )


def replacement(case: Case, index: int) -> sources.Record | None:
    if not eligible(case, index):
        return None
    record = case.citations[index - 1].record
    if record.source != "cfor" or record.release != "A" or record.date_kind != "Transaction date":
        return None
    prior = reader().get_record("cfor", record.key, "B")
    if not prior or prior.active or prior.digest != record.digest:
        return None
    # Require the same original event, intact history and one effective row.
    chain = reader().history(prior)
    current = [item for item in chain if item.active]
    if (prior in chain and len(current) == 1 and current[0].event == record.event
            and dict(current[0].details)["Filer ID"] == dict(record.details)["Filer ID"]):
        return current[0]
    return None


def validate_decision(case: Case, item: Decision):
    """Apply the same rules to a preview and to a decision entering the store."""
    if not isinstance(item, Decision) or item.citation == 1 or not eligible(case, item.citation):
        raise ReviewError("Choose an active candidate other than the case anchor.")
    if item.status not in STATES or not access.canonical_id(item.actor):
        raise ReviewError("A valid review status and account are required.")
    try:
        if datetime.fromisoformat(item.decided_at).tzinfo is None:
            raise ValueError
    except (TypeError, ValueError) as exc:
        raise ReviewError("A dated decision is required.") from exc
    if not isinstance(item.reason, str) or not 1 <= len(item.reason.strip()) <= 1000:
        raise ReviewError("Explain this decision in 1 to 1000 characters.")
    if not isinstance(item.evidence, str) or item.evidence_text != EVIDENCE.get(item.evidence, ""):
        raise ReviewError("Use the original fictional evidence text.")
    if not item.evidence:
        if item.status in ("verified", "rejected"):
            raise ReviewError("Select a supporting document for this decision.")
        return

    anchor = case.citations[0].record
    record = case.citations[item.citation - 1].record
    if (anchor.source, anchor.key, anchor.role) != ("irs", "F1", "contractor"):
        raise ReviewError("These fictional documents apply only to cases anchored on F1.")
    target = _SUPPORT.get(record.key)
    if (record.source != "cfor" or record.kind != "person" or not target
            or target[1] != item.evidence
            or (item.status in ("verified", "rejected") and target[0] != item.status)):
        raise ReviewError("The selected document does not support that link and decision.")
    native = reader().get_record(record.source, record.key, record.release)
    # T03 includes a second role on the same underlying transaction.
    if (not native or document(anchor, native) != item.evidence or replace(record, role=native.role) != native
            or anchor != reader().get_record("irs", "F1", anchor.release)):
        raise ReviewError("Confirm the exact cited versions before reviewing this link.")


def decide(case: Case, index: int, status: str, reason: str, evidence: str, actor: str) -> Case:
    """Return a proposed revision. Only Store.save commits it."""
    prior = next((n for n in range(len(case.decisions), 0, -1)
                  if case.decisions[n - 1].citation == index), None)
    if not isinstance(evidence, str) or not isinstance(reason, str):
        raise ReviewError("Check the reason and evidence.")
    item = Decision(index, status, reason.strip(), evidence, EVIDENCE.get(evidence, ""), actor,
                    datetime.now(timezone.utc).isoformat(), prior)
    validate_decision(case, item)
    return replace(case, decisions=case.decisions + (item,))


def adopt(case: Case, index: int, reason: str, evidence: str, actor: str) -> Case:
    revised = replacement(case, index)
    if not revised or evidence != "V3" or document(case.citations[0].record, revised) != evidence:
        raise ReviewError("Adopting the release B correction requires document V3.")
    previous = case.citations[index - 1]
    scope = f"Release B comparison with citation {index} (release A, transaction {previous.record.key})."
    original = reader().original_details(revised)
    if not original:
        raise ReviewError("The corrected source details could not be verified.")
    added = Citation(revised, "", scope, datetime.now(timezone.utc).isoformat(), previous.dependencies, original)
    proposed = replace(case, citations=case.citations + (added,))
    return decide(proposed, len(proposed.citations), "verified", reason, evidence, actor)


def supporting_indices(case: Case, *, current=False) -> dict[str, tuple[int, ...]]:
    """Trace every included cent to one eligible occurrence of a financial event."""
    included = {"contributor": [], "payee": []}
    types = {"contributor": ("Cash contribution", "Money in"), "payee": ("Cash expenditure", "Money out")}
    events = set()
    for index, citation in enumerate(case.citations, 1):
        record = citation.record
        fields = dict(record.details)
        if (record.source != "cfor" or record.role not in included or record.amount_cents is None
                or (fields.get("Subtype"), fields.get("Committee direction")) != types[record.role]
                or fields.get("Processing") != "Complete" or fields.get("Currency") != "USD"
                or fields.get("Transaction ID") != record.key or fields.get("Original ID") != record.event
                or not eligible(case, index) or record.event in events):
            continue
        link = decision(case, index)
        if not link or link.status != "verified":
            continue
        if current:
            # If a record is unavailable, superseded or changed, keep the saved
            # amount in the historical view only. Never carry verification over.
            latest = reader().get_record("cfor", record.key, "B")
            if not latest or not latest.active or latest.digest != record.digest:
                continue
        included[record.role].append(index)
        events.add(record.event)
    return {role: tuple(indices) for role, indices in included.items()}


def totals(case: Case, *, current=False) -> dict[str, int | None]:
    """An empty category is unattributed, distinct from a verified zero amount."""
    return {
        role: sum(case.citations[i - 1].record.amount_cents for i in indices) if indices else None
        for role, indices in supporting_indices(case, current=current).items()
    }
