"""Compare saved EdScanner identifiers against a freshly authorized report."""

import re


_SOURCE = ("district_id", "board_source_id")
_MEETING = (*_SOURCE, "meeting_id")
_DOCUMENT = (*_MEETING, "document_id")
_VERSION = ("version_number", "version_id", "digest")
REVIEW_FIELDS = {
    "districts": ("district_id", "state", "agency_id_nces"),
    "board_sources": _SOURCE,
    "board_meetings": (*_MEETING, "digest"),
    "board_agenda": (*_MEETING, "agenda_item_id"),
    "board_documents": (*_DOCUMENT, "digest"),
    "meeting_versions": (*_MEETING, *_VERSION),
    "document_versions": (*_DOCUMENT, *_VERSION),
    "labor_agreements": ("district_id", "package_id", "document_id", "digest"),
}
_LABELS = {"district_id": "District", "state": "State", "agency_id_nces": "NCES ID",
           "board_source_id": "Board source", "meeting_id": "Meeting", "agenda_item_id": "Agenda item",
           "document_id": "Document", "package_id": "Package"}
_SPECIAL = {"state": r"[A-Z]{2}", "agency_id_nces": r"[0-9]{7}", "digest": r"(?:[a-f0-9]{64})?"}


def revisit(tool, fields):
    """Return only public report filters and the exact columns to compare."""
    if (type(tool) is not str or tool not in REVIEW_FIELDS or type(fields) is not dict
            or fields.keys() != set(REVIEW_FIELDS[tool])):
        raise ValueError("Invalid Education review")
    for name, value in fields.items():
        if (type(value) is not str or not re.fullmatch(_SPECIAL.get(name, r"[1-9][0-9]{0,18}"), value)
                or name not in _SPECIAL and int(value) >= 2**63):
            raise ValueError("Invalid Education identifiers")

    if tool == "districts":
        filters = ("state", "agency_id_nces")
    elif tool == "document_versions":
        filters = ("document_id",)
    elif tool in ("meeting_versions", "board_agenda", "board_documents"):
        filters = ("meeting_id",)
    else:
        filters = ("district_id",)

    keys = [(key, fields[key]) for key in REVIEW_FIELDS[tool] if key != "digest"]
    descriptions = [f"{_LABELS[key]} {value}" for key, value in keys if key in _LABELS]
    meeting = tool in ("board_meetings", "meeting_versions")
    if "version_number" in fields:
        kind = "Meeting" if meeting else "File"
        descriptions.append(f"{kind} version {fields['version_number']} (ID {fields['version_id']})")
    if fields.get("digest"):
        keys.append(("normalized_sha256" if meeting else "file_sha256", fields["digest"]))
        descriptions.append("Compare normalized meeting SHA-256" if meeting else "Compare file SHA-256")
    else:
        descriptions.append("IDs only")
    return {key: fields[key] for key in filters}, " · ".join(descriptions), tuple(keys)


def review_rows(keys, batch):
    """A newer file or meeting cannot replace the saved version."""
    checks = tuple((batch.columns.index(key), value) for key, value in keys)
    return tuple(i for i, row in enumerate(batch.rows, 1)
                 if all(row[column] == value for column, value in checks))
