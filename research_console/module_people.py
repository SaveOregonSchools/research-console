"""Restricted Form 990 name and EIN lookup for the module host."""

import re

from . import finance_irs
from .module_api import Batch, Field, Report, observation
from .module_snapshot import Snapshot


TOOL = "people_lookup_v2"
REPORT = Report(
    TOOL, "Contractors and officers",
    "Search Form 990 Part VII by name or filer EIN. Names can include earlier returns. "
    "An EIN selects canonical filings. Matching names alone cannot establish identity.",
    (Field("name", "Name or filer EIN", "At least two characters, or a nine-digit EIN.", maximum=120),
     Field("year", "Tax year", "Optional · 1900–2099", False, 4),
     Field("match", "Name matching", "Use a prefix for EIN lookups.", False, 10,
           (("", "Name prefix or EIN"), ("exact", "Exact filed name"))),
     Field("part_role", "Reported role", "Officers must have an affirmative officer indicator.", False, 10,
           (("", "Both roles"), ("contractor", "Contractors"), ("officer", "Officers")))),
)
_TABLES = {"canonical_by_ein_year", "returns", "officers", "irs990_contractor_compensation_grp"}
_COLUMNS = ("Filed name", "Role", "Filer", "EIN", "Tax year", "Period end", "Compensation",
            "Position or service", "Filing status", "Filing ID", "Part VII", "Import row")


def _amount(cents):
    if cents is None:
        return "Unreported"
    sign = "-$" if cents < 0 else "$"
    return f"{sign}{abs(cents) // 100:,}.{abs(cents) % 100:02}"


def _row(record):
    fields = dict(record.details)
    contractor = record.role == "contractor"
    section = "B" if contractor else "A"
    amount = _amount(record.amount_cents) if contractor else "Outside this lookup"
    position = fields["Services" if contractor else "Position"]
    number, filing = fields["Import row in this release"], fields["Filing ID"]
    ein = fields["Filer EIN"]
    end = fields["Reporting period end"]
    row = (record.name, record.role, record.counterparty, ein, record.date, end, amount, position,
           fields["Filing"], filing, section, number)
    if (filing == "Unreported" or not re.fullmatch("[0-9]{9}", ein)
            or not re.fullmatch("[1-9][0-9]{0,18}", number)):
        return row, None
    role = (f"Contractor compensation {amount}. Payment date unknown." if contractor
            else f"Officer · Position {position}. Check tenure in the return.")
    detail = (f"{record.counterparty} · {role} Import row applies only to this release. "
              "Original XML position unverified.")
    if "Name interpretation" in fields:
        detail += " " + fields["Name interpretation"]
    try:
        item = observation("irs990", dict(
            title=record.name,
            locator=(f"{TOOL} · Filer EIN {ein} · Filing ID {filing} · Part VII {section} "
                     f"· Import row {number}"),
            version=f"Report observation · {fields['Filing']} · Tax year {record.date} · Period end {end}",
            detail=detail))
    except ValueError:
        item = None  # Never shorten an identifier or silently drop a qualification.
    return row, item


class People:
    reports = (REPORT,)

    def __init__(self, database, release_id):
        self.snapshot = Snapshot(database, release_id)

    def release(self):
        return self.snapshot.release()

    def run(self, tool, values, *, limit=25):
        if (type(limit) is not int or not 1 <= limit <= 10000
                or tool != TOOL or type(values) is not dict or set(values) - {"part_role"} != {"name", "year", "match"}
                or values.get("part_role", "") not in ("", "contractor", "officer")
                or any(type(v) is not str or not v.isprintable() for v in values.values())
                or values["match"] not in ("", "exact")
                or values["year"] and not re.fullmatch(r"(19|20)[0-9]{2}", values["year"])):
            raise ValueError("Invalid lookup")
        name = values["name"].strip()
        exact = values["match"] == "exact"
        if not 2 <= len(name) <= 120 or exact and not finance_irs.valid_filed_name(name):
            raise ValueError("Invalid name")
        release = self.release()
        year = int(values["year"]) if values["year"] else None
        role = values.get("part_role")
        selected, seen, size = [], set(), 0
        # Reuse the same indexed predicates and projection as the financial
        # screen. Select roles before LIMIT, deduplicating overlapping probes.
        with self.snapshot.open(_TABLES, functions=("trim", "upper")) as db:
            for table, sql, params in finance_irs._queries(name, year=year, filed_name=exact):
                if role and (table == "officers") != (role == "officer"):
                    continue
                for row in db.execute(sql, (*params, limit + 1)):
                    key = table, row["id"]
                    if key in seen:
                        continue
                    if len(selected) == limit:
                        break
                    seen.add(key)
                    record = finance_irs._record(row, table, release)
                    if exact and record.name != name:
                        raise ValueError("Inconsistent filed name")
                    result = _row(record)
                    size += sum(len(v.encode()) for v in result[0])
                    if size > 16 * 1024 * 1024:
                        raise RuntimeError("Report too large")
                    selected.append(result)
                else:
                    continue
                return Batch(_COLUMNS, tuple(r for r, _ in selected), tuple(i for _, i in selected), True)
        return Batch(_COLUMNS, tuple(r for r, _ in selected), tuple(i for _, i in selected))
