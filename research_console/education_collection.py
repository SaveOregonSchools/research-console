"""Review one public district or board source before opening its native form."""

from dataclasses import dataclass
import re
from urllib.parse import urlencode

from .module_catalog import education_collection_urls
from .module_edscanner import _cell


_HEADERS = {
    "districts": ("district_id", "agency_id_nces", "agency_name", "state", "agency_type",
                  "total_enrollment_excludes_ae", "has_searchable_website", "updated_at"),
    "board_sources": ("district_id", "agency_name", "board_source_id", "platform", "source_status",
                      "is_active", "last_successful_sync_at", "last_checked_at"),
}


@dataclass(frozen=True, slots=True)
class Selection:
    tool: str
    district_id: str
    agency_name: str
    state: str = ""
    agency_id_nces: str = ""
    board_source_id: str = ""
    platform: str = ""
    source_status: str = ""
    is_active: str = ""


def _identifier(value):
    return bool(re.fullmatch("[1-9][0-9]{0,18}", value) and int(value) < 2**63)


def _valid(selection):
    if type(selection) is not Selection:
        return False
    fields = (selection.tool, selection.district_id, selection.agency_name, selection.state,
              selection.agency_id_nces, selection.board_source_id, selection.platform,
              selection.source_status, selection.is_active)
    if any(type(value) is not str or len(value) > 400 or not value.isprintable() for value in fields):
        return False
    name = selection.agency_name
    if (not _identifier(selection.district_id) or not name or name == "Omitted" or name.endswith("…")
            or _cell("agency_name", name) != name):
        return False
    if selection.tool == "districts":
        return bool(re.fullmatch("[A-Z]{2}", selection.state)
                    and re.fullmatch("[0-9]{7}", selection.agency_id_nces)
                    and not any((selection.board_source_id, selection.platform,
                                 selection.source_status, selection.is_active)))
    # Existing schedules are absent from the public projection. The destination
    # verifies that this source is still working, active and unscheduled.
    return bool(selection.tool == "board_sources" and not selection.state and not selection.agency_id_nces
                and _identifier(selection.board_source_id)
                and re.fullmatch("[a-z][a-z0-9_]{0,63}", selection.platform)
                and selection.source_status == "working" and selection.is_active == "1")


def prepare(tool, columns, row):
    """Accept only the two exact report shapes. Keep public identity fields only."""
    if (type(tool) is not str or tool not in _HEADERS or type(columns) is not tuple
            or columns != _HEADERS[tool] or type(row) is not tuple or len(row) != len(columns)
            or any(type(value) is not str or len(value) > 400 or not value.isprintable() for value in row)):
        return None
    fields = dict(zip(columns, row, strict=True))
    if tool == "districts":
        selection = Selection(tool, fields["district_id"], fields["agency_name"],
                              state=fields["state"], agency_id_nces=fields["agency_id_nces"])
    else:
        selection = Selection(tool, fields["district_id"], fields["agency_name"],
                              board_source_id=fields["board_source_id"], platform=fields["platform"],
                              source_status=fields["source_status"], is_active=fields["is_active"])
    return selection if _valid(selection) else None


def links(selection, manager, grants, role):
    """The host checks the current workspace and publication before calling."""
    if type(role) is not str or role != "Admin" or not _valid(selection):
        raise ValueError("Education collection unavailable")
    # Keep the catalog's exact source grant and canonical HTTPS origin checks.
    pages = education_collection_urls(manager, grants, role)
    if selection.tool == "districts":
        target = pages["sources"] + "/manual?" + urlencode({"district_id": selection.district_id})
    else:
        target = pages["schedules"] + "/new?" + urlencode({"board_source_id": selection.board_source_id})
    return {"collect": target, "runs": pages["runs"], "schedules": pages["schedules"]}
