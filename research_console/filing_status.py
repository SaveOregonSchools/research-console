"""Private aggregate checks for the exact selected IRS990 and OLMS pair.

The detached auditor is not in the web runtime. Re-derive the meaning of
every warning here, and expose only the display fields of a fresh receipt.
"""

from datetime import date, datetime, timedelta, timezone
import json
from pathlib import Path
import re
import time


NAME = "filing.json"
LIMIT = 4096
COUNTS = {
    "tax": ("filings", "filer_eins", "first_tax_year", "last_tax_year", "tax_years", "missing_tax_year",
            "form_990", "other_forms", "missing_form"),
    "labor": ("organizations", "reports", "source_years", "first_import_year", "last_import_year",
              "import_years", "attempted", "loaded", "repaired", "quarantined", "duplicates", "conflicts", "orphans"),
}
DATES = {"tax": ("cache_refreshed",), "labor": ("compliance_as_of", "built", "started", "completed")}
ISSUES = {"tax": frozenset(("filings", "tax_years", "forms", "cache")),
          "labor": frozenset(("coverage", "reference", "import", "import_years", "warnings"))}
_MAX_TIME = 253402300799
_ENVELOPE = {"schema", "checked", "identity", "tax_release", "labor_release", "previous", "tax", "labor"}


def _require(ok):
    if not ok:
        raise ValueError("Unverified filing summary")


def _unique(pairs):
    item = dict(pairs)
    _require(len(item) == len(pairs))
    return item


def _load(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    try:
        return json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise ValueError("Invalid filing summary") from None


def _day(text):
    _require(type(text) is str and len(text) == 10)
    try:
        day = date.fromisoformat(text)
    except ValueError:
        raise ValueError("Invalid filing date") from None
    _require(day.isoformat() == text and 1900 <= day.year <= 2099)


def _present(issues, name, *values):
    # Missing groups never become zeros or a partially trusted summary.
    if all(v is None for v in values):
        issues.add(name)
        return False
    _require(all(v is not None for v in values))
    return True


def _span(first, last, count):
    _require(1900 <= first <= last <= 2099 and 1 <= count <= last - first + 1
             and (count == 1) == (first == last))


def _tax(counts, dates):
    issues = set()
    total = counts["filings"]
    if _present(issues, "filings", total, counts["filer_eins"]):
        _require(0 < counts["filer_eins"] <= total)
    first, last = counts["first_tax_year"], counts["last_tax_year"]
    years, missing = counts["tax_years"], counts["missing_tax_year"]
    if _present(issues, "tax_years", first, last, years, missing):
        _span(first, last, years)
        _require(total is not None and years + missing <= total)
        if missing or years < last - first + 1:
            issues.add("tax_years")
    forms = counts["form_990"], counts["other_forms"], counts["missing_form"]
    if _present(issues, "forms", *forms):
        _require(sum(forms) == total)
        if counts["missing_form"]:
            issues.add("forms")
    _present(issues, "cache", dates["cache_refreshed"])
    return issues


def _labor(counts, dates, mode, build):
    issues = set()
    if _present(issues, "coverage", counts["organizations"], counts["reports"], counts["source_years"]):
        _require(0 < counts["organizations"] <= counts["reports"]
                 and 0 < counts["source_years"] <= min(200, counts["reports"]))
    _present(issues, "reference", dates["compliance_as_of"], dates["built"])
    # The producer may override the compliance reference. Only the actual
    # UTC build and import dates establish the ordering of those operations.
    totals = (counts["attempted"], counts["loaded"], counts["repaired"], counts["quarantined"],
              counts["duplicates"], counts["conflicts"], counts["orphans"])
    if _present(issues, "import", mode, build, dates["started"], dates["completed"], *totals):
        _require(mode in ("REFRESH", "REBUILD") and dates["started"] <= dates["completed"]
                 and (dates["built"] is None or dates["completed"] <= dates["built"])
                 and counts["attempted"] == counts["loaded"] + counts["quarantined"]
                 and counts["repaired"] <= counts["loaded"])
        if counts["quarantined"] or counts["conflicts"] or counts["orphans"]:
            issues.add("warnings")
        _require(build == ("COMPLETED_WITH_WARNINGS" if "warnings" in issues else "COMPLETED"))
    years = counts["first_import_year"], counts["last_import_year"], counts["import_years"]
    if _present(issues, "import_years", *years):
        _require(build is not None)
        _span(*years)
    return issues


def _review(kind, data):
    _require(type(data) is dict)
    if data == {"status": "unavailable"}:
        return
    fields = {"kind", "status", "counts", "dates", "issues"}
    if kind == "labor":
        fields.update(("mode", "build"))
    _require(data.keys() == fields and data["kind"] == kind)
    counts, dates, issues = data["counts"], data["dates"], data["issues"]
    _require(type(counts) is dict and counts.keys() == set(COUNTS[kind])
             and all(n is None or type(n) is int and 0 <= n < 10**13 for n in counts.values()))
    _require(type(dates) is dict and dates.keys() == set(DATES[kind]))
    for day in dates.values():
        if day is not None:
            _day(day)
    _require(type(issues) is list and len(issues) <= len(ISSUES[kind])
             and all(type(k) is str and k in ISSUES[kind] for k in issues))
    derived = _tax(counts, dates) if kind == "tax" else _labor(counts, dates, data["mode"], data["build"])
    _require(issues == sorted(derived) and data["status"] == ("review" if derived else "checked"))


def _pair(tax, labor):
    for label, prefix in ((tax, "IRS990-"), (labor, "OLMS-")):
        _require(type(label) is str and re.fullmatch(prefix + "[0-9]{8}", label))
        try:
            date.fromisoformat(label[-8:])
        except ValueError:
            raise ValueError("Invalid filing release") from None
    return tax, labor


def _binding(identity, tax_release, labor_release):
    _require(type(identity) is str and re.fullmatch("[0-9a-f]{64}", identity))
    return _pair(tax_release, labor_release)


def _validate(data, identity, tax_release, labor_release, now):
    current = _binding(identity, tax_release, labor_release)
    _require(type(data) is dict and data.keys() == _ENVELOPE and type(data["schema"]) is int
             and data["schema"] == 1 and data["identity"] == identity
             and (data["tax_release"], data["labor_release"]) == current
             and type(data["checked"]) is int and type(now) is int and 0 < data["checked"] <= now <= _MAX_TIME)
    previous = data["previous"]
    _require(type(previous) is list and len(previous) <= 5)
    seen = {current}
    for entry in previous:
        _require(type(entry) is dict and entry.keys() == {"tax_release", "labor_release"})
        pair = _pair(entry["tax_release"], entry["labor_release"])
        _require(pair not in seen)
        seen.add(pair)
    for kind in COUNTS:
        _review(kind, data[kind])


def encode(tax, labor, identity, tax_release, labor_release, now, *, previous=()):
    """Accept only the two bounded diagnostic results and approved release history."""
    _require(type(previous) in (list, tuple) and len(previous) <= 5)
    data = dict(schema=1, checked=now, identity=identity, tax_release=tax_release,
                labor_release=labor_release, previous=list(previous),
                tax=_load(tax) if type(tax) is bytes else tax, labor=_load(labor) if type(labor) is bytes else labor)
    _validate(data, identity, tax_release, labor_release, now)
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("ascii")
    _require(len(raw) <= LIMIT)
    return raw


def decode(raw, identity, tax_release, labor_release, now):
    """Return only the verified display data. Do not send the operator pin to the browser."""
    data = _load(raw)
    _validate(data, identity, tax_release, labor_release, now)
    checked = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=data["checked"])
    return dict(checked=checked.strftime("%Y-%m-%d %H:%M UTC"), tax_release=tax_release, labor_release=labor_release,
                previous=data["previous"], tax=data["tax"], labor=data["labor"])


def file_reader(root, identity, tax_release, labor_release):
    """Reopen the operator-owned file for each authorized request. Never cache a prior result."""
    from .legislative_status import _read

    _binding(identity, tax_release, labor_release)
    _require(isinstance(root, Path) and root.is_absolute() and ".." not in root.parts
             and root.name == "operations" and not root.anchor.startswith(("//", "\\\\")))

    def read():
        try:
            return decode(_read(root, name=NAME, limit=LIMIT), identity, tax_release, labor_release, int(time.time()))
        except (ValueError, OSError, OverflowError, RecursionError, RuntimeError):
            raise RuntimeError("Filing status unavailable") from None
    return read
