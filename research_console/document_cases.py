"""Optional, request-local handoff from document search to the private case service.

The caller supplies only trusted grants, a session binding and resolved result
metadata. The index has no access to case files. No document text is stored.
"""

import hmac
import json
import re
from typing import NamedTuple

from .case_reference import DIGEST, DOCUMENTS, SOURCES, TOKEN
from .document_case_service import checked_actors, eligible
from .finance_cases import Cases
from .finance_web import _display_cases
from .finance_wire import APPS, CONSOLE, require, _scope


class _Scope(NamedTuple):
    workspace: str
    readers: tuple


def _stamp(binding, purpose, value):
    body = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    return hmac.digest(binding, purpose + body, "sha256")


def scoped_factory(root, installation, evidence, console_check, readers, source_check):
    """Use the same current readings as finance_web, including its CFOR vault binding.

    Neither a browser-supplied owner nor a caller-supplied workspace is accepted.
    A version change in either financial reader invalidates an outstanding review.
    The existing Evidence broker still checks every cited collection and panel.
    """
    def authority(actors):
        scopes = {}
        for source, app in APPS.items():
            scope, rows = readers(source, actors[app])
            require(_scope(scope) and not rows)
            scopes[source] = tuple(scope)
        for source in SOURCES:
            if source in actors:
                source_check(source, actors[source])
        console_check(actors[CONSOLE])
        return _Scope(scopes["cfor"][1], tuple(sorted(scopes.items())))

    return _factory(root, installation, evidence, authority)


def case_factory(root, installation, evidence, authorize):
    """Build a per-request factory using a shared case_session.Evidence broker.

    authorize(actors) must revalidate the Console and both financial grants,
    including current source scopes, and return the CFOR workspace digest.
    Missing case grants disable only the case picker. Never infer a grant from
    an administrator role or from access to a collection.
    """
    return _factory(root, installation, evidence, lambda actors: _Scope(authorize(actors), ()))


def _factory(root, installation, evidence, authorize):
    def open_cases(actors, binding):
        if not eligible(actors):
            return None
        return DocumentCases(root, installation, evidence, authorize, actors, binding)

    return open_cases


class DocumentCases:
    def __init__(self, root, installation, evidence, authorize, actors, binding):
        require(type(binding) is bytes and len(binding) == 32)
        self._actors = checked_actors(actors)
        self._authorize = authorize
        self._scope = authorize(self._actors)
        workspace = self._scope.workspace
        require(type(workspace) is str and DIGEST.fullmatch(workspace))
        self._binding = _stamp(binding, b"document-case-v1:", [installation, self._scope, self._actors])
        self._broker = evidence
        self._access = evidence.session(self._actors, self._binding)
        self._vault = Cases(root, installation, self._actors[CONSOLE][0], workspace,
                            permits=self._access.permits, recheck=self._recheck)

    def _recheck(self):
        require(self._authorize(self._actors) == self._scope)
        self._access.recheck()

    def choices(self):
        # The picker reads only authorized library metadata. No review notes
        # or reference bodies are needed to disambiguate lookalike case titles.
        rows = self._vault.list_cases(include_activity=True)
        result = [dict(id=row["id"], title=row["title"],
                       revision=_stamp(self._binding, b"choice:", row).hex())
                  for row in _display_cases(rows)]
        self._recheck()
        return result

    def _selected(self, case_id, revision):
        require(type(case_id) is str and re.fullmatch("[0-9a-f]{32}", case_id)
                and type(revision) is str and DIGEST.fullmatch(revision))
        case = self._vault.get(case_id)
        require(any(row["id"] == case_id and hmac.compare_digest(row["revision"], revision)
                    for row in self.choices()))
        # The review itself is bound to the entire authorized snapshot.
        stamp = _stamp(self._binding, b"review:", [revision, case]).hex()
        return case, stamp

    def _check_result(self, source, digest):
        require(source in DOCUMENTS and source in self._actors
                and type(digest) is str and DIGEST.fullmatch(digest))

    def review(self, case_id, revision, source, document_id, expected_digest):
        self._check_result(source, expected_digest)
        require(type(document_id) is str and re.fullmatch(r"[0-9a-f]{8}\.[0-9a-f]{8}", document_id))
        _, stamp = self._selected(case_id, revision)
        preview = self._access.preview(stamp, "", {"collection": source, "document": document_id})
        receipt, item = preview["receipt"], preview["item"]
        try:
            require(item.title == f"Document {document_id}"
                    and item.locator.startswith(f"{source} · Document {document_id} · Bytes 0–")
                    and hmac.compare_digest(item.digest, expected_digest))
            self._recheck()
        except Exception:
            self._broker.consume(receipt, self._binding, stamp)
            raise
        return receipt, item

    def confirm(self, case_id, revision, receipt, source, expected_digest):
        self._check_result(source, expected_digest)
        require(type(receipt) is str and TOKEN.fullmatch(receipt))
        case, stamp = self._selected(case_id, revision)
        item = self._access.confirm(stamp, receipt)
        require(item.source == source and hmac.compare_digest(item.digest, expected_digest))
        return self._vault.attach(case_id, item, expected_case=case)

    def cancel(self, case_id, revision, receipt):
        require(type(receipt) is str and TOKEN.fullmatch(receipt))
        _, stamp = self._selected(case_id, revision)
        self._broker.consume(receipt, self._binding, stamp)
