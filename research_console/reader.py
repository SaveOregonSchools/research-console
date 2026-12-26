"""Source operations shared by investigation, case review and citation views."""

from typing import Protocol

from flask import abort, current_app, has_app_context

from . import sources
from .records import Record


class Reader(Protocol):
    def get_record(self, source: str, key: str, release: str) -> Record | None: ...
    def history(self, record: Record) -> tuple[Record, ...]: ...
    def original_details(self, record: Record) -> tuple[tuple[str, str], ...]: ...
    def search(self, source: str, query: sources.Query, release: str, offset: int) -> sources.Page: ...


def reader() -> Reader:
    if not has_app_context():
        # Independent domain tests have no login, app instance or external reader.
        return sources
    selected = current_app.extensions.get("source_reader")
    if selected is None:
        abort(503)
    return selected
