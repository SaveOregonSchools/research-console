"""Shared immutable citation snapshot, independent of the current source view."""

import hashlib
import json
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Record:
    source: str
    release: str
    key: str
    role: str
    kind: str
    name: str
    location: str
    counterparty: str
    date: str
    date_kind: str
    amount_cents: int | None
    event: str
    locator: str
    details: tuple[tuple[str, str], ...]
    active: bool = True

    @property
    def digest(self) -> str:
        # A new release can supersede an occurrence without changing its content.
        content = asdict(self)
        del content["release"], content["active"]
        encoded = json.dumps(content, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(encoded).hexdigest()

    @property
    def visibility(self):
        if self.date_kind == "Statement effective date":
            end = dict(self.details).get("Expiration")
            return "Expired statement" if end and end != "No recorded expiration" else "Statement snapshot"
        if self.active:
            return "Current"
        if self.source == "irs":
            return "Noncanonical"
        fields = dict(self.details)
        if fields.get("Transaction status") == "Deleted":
            return "Deleted"
        if fields.get("Processing", "Complete") != "Complete":
            return "Incomplete"
        return "Superseded"
