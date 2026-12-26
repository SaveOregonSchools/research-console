"""Compare saved CFOR references without opening a source or inferring a chain.

The caller supplies a fully authorized case and its unfiltered financial view.
Do not use this index for a filtered connections view or as an access check.
"""

from dataclasses import dataclass

from .finance_compare import CaseView, _case_snapshot


@dataclass(frozen=True)
class VersionEntry:
    number: int
    transaction: str
    effective: str
    release: str
    status: str
    name: str
    role: str
    when: str
    corrected: bool
    decision: str
    conflict: bool


@dataclass(frozen=True)
class VersionGroup:
    filer: str
    original: str
    numbers: tuple[int, ...]
    rows: tuple[VersionEntry, ...]


def _conflicts(records):
    """Flag incompatible claims only within one filer, original ID and release.

    Different transaction IDs, dates or payees can be legitimate amendments.
    Saved copies need not contain intervening versions or even the current one.
    """
    claims, versions, conflicts = {}, {}, set()
    for _, record, info in records:
        claim = info["Effective transaction ID"], info["Version count"]
        identity = record.release, record.key
        previous = versions.setdefault(identity, record)
        if claims.setdefault(record.release, claim) != claim or previous != record:
            conflicts.add(record.release)
    return conflicts


def version_index(case: dict, view: CaseView) -> tuple[VersionGroup, ...]:
    """Index only exact repeated pairs already eligible for the case warning.

    Use the same can_revisit checks as the chronology. A citation stays visible
    here even when its identity review excludes the party from connections.
    Only printable values leave this projection, including for the web view.
    """
    checked, records = _case_snapshot(case)
    if (type(view) is not CaseView or checked.choices != view.choices
            or checked.campaign_references != view.campaign_references):
        raise ValueError("Mismatched case view")
    groups = []
    for group in checked.campaign_references:
        saved = [records[n - 1] for n in group.numbers]
        conflicts = _conflicts(saved)
        rows = tuple(VersionEntry(
            choice.number, record.key, info["Effective transaction ID"],
            record.release, choice.status, record.name, record.role, record.date,
            bool(info.get("Correction method")), choice.decision, record.release in conflicts,
        ) for choice, record, info in saved)
        groups.append(VersionGroup(group.filer, group.original, group.numbers, rows))
    return tuple(groups)
