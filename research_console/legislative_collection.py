"""Prepare a reviewed LegiView collection form from one authorized public row."""

from dataclasses import dataclass
import re
from urllib.parse import urlencode

from .module_catalog import tool_url
from .module_legiview import BILLS, SESSIONS, _HEADERS


_COVERAGE = {
    SESSIONS: ("Inventory", "Inventory completed", "Download completed", "Display reconciliation",
               "Testimony reconciled", "Source anomalies", "Material anomalies"),
    BILLS: ("Version", "Source presence", "Last sync"),
}


@dataclass(frozen=True, slots=True)
class Selection:
    tool: str
    session: str
    measure: str
    coverage: tuple[tuple[str, str], ...]


def _valid(selection):
    # The archive reader checks the actual session date against 2014R1.
    # The native direct-collection forms also enforce a year floor.
    if (type(selection) is not Selection or type(selection.tool) is not str or selection.tool not in _COVERAGE
            or type(selection.session) is not str or type(selection.measure) is not str
            or not re.fullmatch(r"20[0-9]{2}[A-Z][A-Z0-9]{0,4}", selection.session)
            or int(selection.session[:4]) < 2014):
        return False
    if selection.tool == SESSIONS:
        return selection.measure == ""
    return bool(re.fullmatch(r"[HS](?:B|JR|CR|R|JM|M)[1-9][0-9]{0,5}", selection.measure))


def prepare(tool, columns, row):
    """Retain only the public scope and coverage shown in the selected report."""
    if (type(tool) is not str or tool not in _COVERAGE or type(columns) is not tuple
            or columns != _HEADERS[tool] or type(row) is not tuple or len(row) != len(columns)
            or any(type(v) is not str or not 1 <= len(v) <= 400 or not v.isprintable() for v in row)):
        return None
    fields = dict(zip(columns, row, strict=True))
    selection = Selection(tool, fields["Session"], fields.get("Measure", ""),
                          tuple((key, fields[key]) for key in _COVERAGE[tool]))
    return selection if _valid(selection) else None


def links(selection, manager, grants, role):
    """Only the native form's own protected POST may queue work."""
    if (type(grants) is not frozenset or "legiview" not in grants
            or type(role) is not str or role != "Admin" or not _valid(selection)):
        raise ValueError("Legislative collection unavailable")
    # Reuse the registered origin, HTTPS port and mount. No caller-supplied path.
    base = tool_url("legiview", BILLS, manager).rsplit("/", 1)[0]
    issues = {"session": selection.session}
    form = {"session_key": selection.session}
    if selection.tool == BILLS:
        kind = "bill"
        form["bill_id"] = issues["bill"] = selection.measure
    else:
        kind = "session"
        form["max_bills"] = "10"  # An empty maximum requests the entire session.
    # Native history performs a substring match on one scope, unlike Operations.
    history = {"run_type": "collect_" + kind, "scope": selection.measure or selection.session}
    return {
        "collect": base + "/collect/" + kind + "?" + urlencode(form),
        "errors": base + "/operations?" + urlencode(dict(view="errors", **issues)),
        "anomalies": base + "/operations?" + urlencode(dict(view="anomalies", **issues)),
        "runs": base + "/runs?" + urlencode(history),
    }
