"""Exact comparisons within one already authorized case, in saved order.

The caller verifies every dependency before providing the complete snapshot
and again before delivery. Nothing here resolves an identifier or opens a file.
"""

from dataclasses import dataclass, fields, replace
import re

from .case_reference import DOCUMENTS, SPECIALISTS, Reference, encode
from .finance_cases import MAX_REFERENCES


@dataclass(frozen=True, slots=True)
class Group:
    kind: str
    numbers: tuple[int, ...]
    changed: bool = False
    digest: str = ""


# Compare the exact issuer formats in panel_reference and document_reference.
# A digest field by itself does not identify what was hashed.
_ID = r"([1-9][0-9]{0,18})"
_BOARD = rf"District {_ID} · Board source {_ID} · Meeting {_ID}"
_TESTIMONY = re.compile(
    r"OLIS · (20[0-9]{2}[A-Z][A-Z0-9]{0,4} [HS](?:B|JR|CR|R|JM|M)[1-9][0-9]{0,5})"
    rf" · CommitteePublicTestimony ([0-9]{{1,20}}) · LegiView document {_ID}")
_DOC = re.compile(
    r"(filestore|legiview-search) · Document (([0-9a-f]{8})[.][0-9a-f]{8})"
    r" · Bytes 0–(0|[1-9][0-9]{0,7}) inclusive")
_GENERATION = re.compile(r"Generation (?:auto-[a-f0-9]{32}|[0-9]{8}-[0-9]{6}) · Scan ([a-f0-9]{8})")


def _version(kind, value):
    match = re.fullmatch(rf"{kind} version {_ID} \(ID {_ID}\)", value)
    return bool(match and all(int(n) < 2**63 for n in match.groups()))


def _panel_kind(item, *, current_file=False):
    if item.source == "osint":
        return "capture"
    if item.source == "legiview":
        match = _TESTIMONY.fullmatch(item.locator)
        if (match and int(match[3]) < 2**63
                and item.title == f"{match[1]} · Written testimony {match[2]}"):
            if _version("Archive", item.version):
                return "file"
            if item.version == "No archived file version recorded" and not item.digest:
                return "file"  # Same testimony locator, no hash to compare.
    if item.source == "edscanner":
        match = re.fullmatch(_BOARD + rf"(?: · Document {_ID})?", item.locator)
        if match and all(int(n) < 2**63 for n in match.groups() if n):
            title = f"School board meeting {match[3]}"
            if match[4]:
                if (item.title == f"{title} · Document {match[4]}"
                        and (_version("File", item.version)
                             or current_file and item.version == "Current document record")):
                    return "file"
            elif item.title == title and (item.version == "Current meeting record"
                                         or _version("Meeting", item.version)):
                return "meeting"
    return "unknown"


def _panel_identity(item):
    # The module report ID identifies a way to find a record. Remove it only
    # for known reports with exactly the same canonical source identifiers.
    key, _, locator = item.locator.partition(" · ")
    if item.source == "osint" and key in ("captures", "capture_detail") and locator:
        return locator, "capture"
    if ((item.source == "legiview" and key in ("documents", "document_versions"))
            or (item.source == "edscanner" and key in ("board_meetings", "meeting_versions",
                                                       "board_documents", "document_versions"))):
        kind = _panel_kind(replace(item, locator=locator), current_file=key == "board_documents")
        if kind != "unknown":
            return locator, kind
    return item.locator, _panel_kind(item)


def _document(item):
    # The byte count describes the observation, not the document identity.
    # A rescan or new generation can reuse both halves of the public ID.
    where = _DOC.fullmatch(item.locator)
    version = _GENERATION.fullmatch(item.version)
    if (where and version and where[1] == item.source and where[3] == version[1]
            and item.title == f"Document {where[2]}" and int(where[4]) < 16 * 1024 * 1024):
        return item.version, where[2]
    return None


def links(references: list[dict]) -> tuple[Group, ...]:
    """Return repeated locators, then file hashes observed in distinct sources.

    Numbers always refer to the original case list. A changed hash describes
    a difference among observations of one type, with no chronology implied.
    """
    if type(references) is not list or len(references) > MAX_REFERENCES:
        raise ValueError("Invalid case references")
    locators, files = {}, {}
    for number, entry in enumerate(references, 1):
        if type(entry) is not dict:
            raise ValueError("Invalid case reference")
        try:
            item = Reference(**{field.name: entry[field.name] for field in fields(Reference)})
            encode(item)
        except (KeyError, TypeError, ValueError):
            raise ValueError("Invalid case reference") from None
        # Report locators can identify a filing shared by several distinct
        # rows. Their hashes describe projections, never original documents.
        if item.source in SPECIALISTS:
            continue
        if item.source in DOCUMENTS:
            identity = _document(item)
            if not identity:
                continue
            kind = "file"
        else:
            identity, kind = _panel_identity(item)
        key = item.source, item.scope, identity, kind
        group = locators.setdefault(key, {})
        group[number] = item.digest
        if kind == "file" and item.digest:
            files.setdefault(item.digest, {})[number] = item.source

    matches = [Group("locator", tuple(rows), changed=key[-1] != "unknown"
                     and len(set(rows.values()) - {""}) > 1)
               for key, rows in locators.items() if len(rows) > 1]
    matches.extend(Group("digest", tuple(rows), digest=digest)
                   for digest, rows in files.items() if len(set(rows.values())) > 1)
    return tuple(matches)
