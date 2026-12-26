"""Small, typed contract for reviewed in-process read-only report adapters."""

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Protocol

from .case_reference import Reference, _observation_digest, encode
from .module_bundles import EDSCANNER, IRS_REPORTS, LEGIVIEW, OSINT
from .module_registry import Module

ARCHIVES = {m.module_id: m.tools for m in (LEGIVIEW, EDSCANNER, OSINT)}


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    hint: str
    required: bool = True
    maximum: int = 120
    choices: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Report:
    key: str
    title: str
    summary: str
    fields: tuple[Field, ...]


@dataclass(frozen=True)
class Batch:
    """CSV covers exactly the displayed rows. Partial results must be marked."""
    columns: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]
    evidence: tuple[Reference | None, ...]
    partial: bool = False


class Adapter(Protocol):
    module: Module
    description: str
    reports: tuple[Report, ...]

    def release(self) -> str:
        """Opaque immutable generation, checked before and after report access."""
        ...

    def run(self, tool: str, values: dict[str, str]) -> Batch:
        ...


def observation(source, fields):
    """Construct an observation inside the host from the adapter's own projection."""
    observed = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    item = Reference(source=source, scope="public", observed=observed,
                     digest=_observation_digest(source, **fields), **fields)
    encode(item)
    return item


def check_archive(item):
    """Only accept dated observations of reviewed archive reports."""
    encode(item)
    key, _, locator = item.locator.partition(" · ")
    if item.source == "osint":
        from .retained import _stamp
        if (key not in OSINT.tools or not locator.strip() or not item.detail or not item.digest
                or not _stamp(item.observed)):
            raise ValueError("Invalid retained capture")
        return
    if (key not in ARCHIVES.get(item.source, ())
            or not locator.strip() or not item.detail
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", item.observed)):
        raise ValueError("Invalid archive observation")
    datetime.strptime(item.observed, "%Y-%m-%dT%H:%M:%SZ")


def archive_observation(source, tool, *, title, locator, version, detail, digest=""):
    """Retain only the reported checksum. An absent hash stays unknown."""
    observed = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if tool not in ARCHIVES.get(source, ()) or not isinstance(locator, str):
        return None
    item = Reference(source, "public", title, tool + " · " + locator, version, digest, observed, detail)
    try:
        check_archive(item)
    except ValueError:
        return None
    return item


def validate(adapter):
    # Personal stores bind a new reader to the verified actor for this request.
    personal = callable(getattr(adapter, "bind", None))
    if (not isinstance(adapter.module, Module) or adapter.module.grant != adapter.module.module_id
            or (personal and not callable(getattr(adapter, "access", None)))
            or (not personal and (not callable(adapter.release) or not callable(adapter.run)))
            or tuple(r.key for r in adapter.reports) != adapter.module.tools):
        raise ValueError("Inconsistent module definition")
    for spec in adapter.reports:
        names = {f.name for f in spec.fields}
        maximum = 13 if adapter.module == IRS_REPORTS and spec.key == "olms_grants_paid" else 12
        if (not 0 < len(names) == len(spec.fields) <= maximum or names & {"action", "ticket"}
                or not all(re.fullmatch("[a-z][a-z_0-9]{0,39}", f.name) and 1 <= f.maximum <= 512
                           for f in spec.fields)):
            raise ValueError("Invalid module fields")


def column_limit(tool):
    return {"ngo_core_data_lookup": 50, "lobbying_political_activity": 56}.get(tool, 48)


def checked_batch(batch, module, tool):
    if (type(batch) is not Batch or type(batch.partial) is not bool
            or not 0 < len(batch.columns) <= column_limit(tool)
            or len(set(batch.columns)) != len(batch.columns)
            or len(batch.rows) != len(batch.evidence) or len(batch.rows) > 100
            or any(len(row) != len(batch.columns) for row in batch.rows)
            or any(type(v) is not str or len(v) > 4096 or "\0" in v
                   for row in (batch.columns, *batch.rows) for v in row)
            or sum(len(v.encode()) for row in batch.rows for v in row) > 256 * 1024):
        raise RuntimeError("Invalid report response")
    for entry in batch.evidence:
        if entry is not None:
            if module.grant in ARCHIVES:
                check_archive(entry)
            else:
                encode(entry)
            if entry.source != module.grant or entry.locator.partition(" · ")[0] != tool:
                raise RuntimeError("Unexpected evidence source")
    return batch
