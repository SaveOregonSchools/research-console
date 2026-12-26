"""Shared execution of reviewed, static read-only reports.

A builder belongs to the installed release. It supplies one parameterized
statement with a deterministic order. A registry, form, or database never
supplies executable code or SQL. Keep this interface separate from Ask.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import math
import re

from .module_api import Batch, Report
from .module_snapshot import Snapshot


@dataclass(frozen=True)
class Query:
    report: Report
    build: Callable[[dict[str, str]], tuple[str, tuple, tuple[str, ...]]]
    columns: Mapping[str, tuple[str, ...] | frozenset[str]]
    functions: tuple[str, ...] = ()


def _validated(report, values):
    if type(values) is not dict or values.keys() - {f.name for f in report.fields}:
        raise ValueError("Unexpected filters")
    result = {}
    for field in report.fields:
        value = values.get(field.name, "")
        if (type(value) is not str or not value.isprintable() or len(value) > field.maximum
                or field.required and not value.strip()
                or field.choices and value not in dict(field.choices)):
            raise ValueError("Invalid report filter")
        result[field.name] = value
    return result


def _cell(value):
    if value is None:
        return ""
    if type(value) not in (str, int, float) or type(value) is float and not math.isfinite(value):
        raise RuntimeError("Invalid source value")
    text = str(value)
    if len(text) > 4096 or "\0" in text:
        raise RuntimeError("Invalid source value")
    return text


class QueryGroup:
    """One source per group. Each tool grants access only to its own columns."""

    queries: tuple[Query, ...] = ()

    def __init_subclass__(cls):
        cls.reports = tuple(q.report for q in cls.queries)
        if not cls.reports or len({r.key for r in cls.reports}) != len(cls.reports):
            raise ValueError("Expected unique report keys")

    def __init__(self, database, release_id):
        self._snapshot = Snapshot(database, release_id)

    def release(self):
        return self._snapshot.release()

    def run(self, tool, values, *, limit=25):
        query = next((q for q in self.queries if q.report.key == tool), None)
        if query is None or type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("Invalid report or limit")
        sql, params, headers = query.build(_validated(query.report, values))
        if (not re.match(r"\s*SELECT\b", sql, re.I) or ";" in sql or not query.columns
                or not isinstance(params, tuple) or not isinstance(headers, tuple)
                or not 0 < len(headers) <= 56 or len(set(headers)) != len(headers)
                or any(type(h) is not str or not h.isprintable() or not h.strip() for h in headers)):
            raise RuntimeError("Invalid report definition")
        rows = []
        # Check while reading, before buffering or materializing an oversized export.
        budget = (256 * 1024 if limit <= 25 else 16 * 1024**2)
        partial = False
        with self._snapshot.open(query.columns, columns=query.columns, functions=query.functions) as db:
            cursor = db.execute(sql + "\nLIMIT ?", (*params, limit + 1))
            if tuple(d[0] for d in cursor.description) != headers:
                raise RuntimeError("Unexpected report columns")
            for row in cursor:
                if len(rows) == limit:
                    partial = True
                    break
                cells = tuple(_cell(v) for v in row)
                budget -= sum(len(v.encode("utf-8")) for v in cells)
                if budget < 0:
                    raise RuntimeError("Report too large")
                rows.append(cells)
        # Summary citations require separate, reviewed source-specific issuers.
        return Batch(headers, tuple(rows), (None,) * len(rows), partial)
