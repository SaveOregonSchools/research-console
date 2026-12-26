"""Installation and owner bound cases independent of the installed finance tools.

ModuleVault accepts verified report observations only. The trusted host confirms
the selected observation, binds the current owner and supplies live permission
checks. Existing finance stores retain their original workspace and grant gate.
Nothing scans for old files, reassigns their owner or changes their schema.
"""

from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path

from . import finance_cases as storage, finance_wire as wire
from .case_reference import DIGEST, SPECIALISTS
from .module_api import ARCHIVES, check_archive


_DIRECTORY = "module-cases-v1"


def _binding(root, installation, owner):
    if (not isinstance(root, Path) or not root.is_absolute() or not root.name
            or root.anchor.startswith(("//", "\\\\")) or ".." in root.parts
            or root.name.casefold() == _DIRECTORY):
        raise ValueError("Invalid workspace root")
    return storage._uuid(installation), storage._uuid(owner)


def _checked(result):
    # Existing live revalidators succeed silently or raise PermissionError.
    wire.require(result is None or result is True)


class _References(storage.Cases):
    """Enforce the restricted format inside the same transaction as the read or edit."""

    def _reference(self, reference):
        if getattr(reference, "source", None) in ARCHIVES:
            check_archive(reference)
        return super()._reference(reference)

    @contextmanager
    def _open(self, *, write=False, create=False, searches=False):
        if searches or os.path.lexists(self._search_path):
            raise RuntimeError("Unexpected module search store")
        with super()._open(write=write, create=create) as db:
            # Older citations and their annotations have no reference guard.
            # They can only be read through the original finance policy.
            if db is not None and db.execute(
                    "SELECT EXISTS(SELECT 1 FROM citations) OR EXISTS(SELECT 1 FROM reviews)"
            ).fetchone()[0]:
                raise RuntimeError("Unexpected financial records in module workspace")
            yield db


class ModuleVault:
    """Only the host constructs this facade, with a fresh verified identity.

    permits(source, scope) must check both the module and the owner's grant.
    recheck() must reject any changed login or permission snapshot. Checks run
    before access, before a write commits and before handing results to the host.
    """

    def __init__(self, root: Path, installation: str, owner: str, *, permits, recheck):
        self._identity = _binding(root, installation, owner)
        wire.require(callable(permits) and callable(recheck))
        self._root, self._permits, self._recheck = root, permits, recheck
        tag = "\0".join((_DIRECTORY, *self._identity))
        self._workspace = sha256(tag.encode("ascii")).hexdigest()

    @contextmanager
    def _operation(self, *, create=False):
        _checked(self._recheck())
        root = storage._private(self._root, directory=True)
        path = self._root / _DIRECTORY
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
        try:
            prior = storage._private(path, directory=True)
        except FileNotFoundError:
            if create:
                raise
            yield None
            _checked(self._recheck())
            return

        # Per-operation state also covers a newly added source before commit.
        checked = set()

        def permits(source, scope):
            if ((source in SPECIALISTS or source in ARCHIVES)
                    and ((scope == "public" and source != "osint")
                         or source in ("cfor", "edscanner", "osint") and DIGEST.fullmatch(scope))
                    and self._permits(source, scope) is True):
                checked.add((source, scope))
                return True
            return False

        def check():
            wire.require(os.path.samestat(root, storage._private(self._root, directory=True))
                         and os.path.samestat(prior, storage._private(path, directory=True)))
            wire.require(all(self._permits(*pair) is True for pair in checked))
            _checked(self._recheck())

        yield _References(path, *self._identity, self._workspace, permits=permits, recheck=check)
        check()

    def list_cases(self, *, include_activity=False):
        with self._operation() as store:
            return [] if store is None else store.list_cases(include_activity=include_activity)

    def get(self, case_id):
        with self._operation() as store:
            if store is None:
                raise LookupError("Not found")
            return store.get(case_id)

    def create(self, title):
        with self._operation(create=True) as store:
            return store.create(title)

    def create_with_reference(self, title, reference):
        with self._operation(create=True) as store:
            return store.create_with_reference(title, reference)

    def add_reference(self, case_id, reference, *, expected_case=None):
        with self._operation() as store:
            if store is None:
                raise LookupError("Not found")
            if expected_case is None:
                expected_case = store.get(case_id)
            return store.attach(case_id, reference, expected_case=expected_case)

    def relate(self, case_id, left, right, kind, decision, note, version, *, expected_case):
        with self._operation() as store:
            if store is None:
                raise LookupError("Not found")
            return store.relate(case_id, left, right, kind, decision, note, version,
                                expected_case=expected_case)


class _ReadOnlyCases(storage.Cases):
    @contextmanager
    def _open(self, *, write=False, create=False, searches=False):
        wire.require(not write and not create)
        with super()._open(searches=searches) as db:
            yield db


class LegacyLibrary:
    """Read one explicitly bound workspace under the full finance policy.

    grants_header comes from the trusted finance ingress. Both existing finance
    readers and the Console must revalidate the same owner. A current CFOR
    workspace match is compulsory even for a saved IRS-only search. Optional
    evidence uses the existing case_session.Access permits and recheck pair.
    """

    def __init__(self, root, installation, owner, workspace, *, grants_header, console_check,
                 readers, permits, recheck):
        identity = _binding(root, installation, owner)
        actors = wire.grants(grants_header, references=True)
        wire.require(actors[wire.CONSOLE][0] == owner
                     and all(map(callable, (console_check, readers, permits, recheck))))

        def validate():
            _checked(console_check(actors[wire.CONSOLE]))
            scopes = {}
            for source, app in wire.APPS.items():
                values, records = readers(source, actors[app])
                wire.require(wire._scope(values) and records == [])
                scopes[source] = tuple(values)
            wire.require(scopes["cfor"][1] == workspace)
            _checked(recheck())
            return scopes

        self._binding = root, *identity, workspace
        self._validate = validate
        self._permits = lambda source, scope: source in actors and permits(source, scope) is True

    @contextmanager
    def _read(self):
        before = self._validate()
        yield _ReadOnlyCases(*self._binding, permits=self._permits)
        wire.require(self._validate() == before)

    def list_cases(self, *, include_activity=False):
        with self._read() as store:
            return store.list_cases(include_activity=include_activity)

    def get(self, case_id):
        with self._read() as store:
            return store.get(case_id)

    def list_searches(self):
        with self._read() as store:
            return store.list_searches()

    def get_search(self, search_id):
        with self._read() as store:
            return store.get_search(search_id)
