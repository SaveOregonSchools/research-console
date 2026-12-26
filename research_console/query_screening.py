"""Filing-specific triage from the immutable IRS release, without XML or outside services.

The fifteen comparisons follow build_discovery_index._filing_flags, _change and
_rolling. Historical checks attach to the selected return only. No separate
discovery or network index, audit findings, score or automatic case actions.
"""

from datetime import date
import json
import math
import re
import zlib

from .module_api import Batch, Field, Report
from .module_irs import _source, _STATES
from .module_query import _cell, _validated
from .module_snapshot import Snapshot


_DISCOVERY = "investigative_discovery"
_REVIEW = "fraud_risk_dashboard"
_DEFAULT = ("diversion", "excess", "loan_default", "audit_incomplete")
_RULES = {
    "diversion": "Diversion reported",
    "excess": "Excess benefit disclosed",
    "loan_default": "Loan in default",
    "audit_incomplete": "Required audit incomplete",
    "no_independent": "Zero independent voting members",
    "loan_approval": "Loan approval marked No",
    "loan_written": "Written loan agreement marked No",
    "grant_records": "Grant records marked No",
    "fees": "Professional fees exceed fundraising costs",
    "fundraising_total": "Fundraising totals disagree",
    "public_funding": "Government grants of $1M or more and at least half of revenue",
    "lobbying_fees": "Lobbying fees with a No answer",
    "political": "Campaign activity reported by a 501(c)(3)",
    "diversion_change": "Amendment changed the diversion answer",
    "program_share": "Program spending below 30% over three years",
}
_FIND = Report(
    _DISCOVERY, "Find filing disclosures",
    "Screen up to 2,000 canonical 990 and 990-EZ filings by filer address and tax year. "
    "Narrow larger searches by EIN prefix. Unavailable rows are unverified. "
    "These are research leads. A filer reporting diversion may be the victim.",
    (Field("state", "Filer state", "Two-letter US code. The address need not be a service location.", maximum=2),
     Field("tax_year", "Tax year", "One IRS tax year, e.g. 2023.", maximum=4),
     Field("ein_prefix", "EIN starts with", "Optional digits, including leading zeros.", False, 9),
     Field("rule_match", "Match", "Apply these checks to the same filing.", True, 3,
           (("any", "Any selected check"), ("all", "All selected checks"))),
     Field("criterion", "Filing checks", "Choose at least one. Historical checks need a prior version for the "
           "same period or three consecutive 501(c)(3) returns ending in the selected year. Incomplete histories "
           "cannot establish a match. Federal audit records are excluded.", maximum=len(",".join(_RULES)))))
_PROFILE = Report(
    _REVIEW, "Review filing indicators",
    "Review selected disclosures and financial context on canonical 990 and 990-EZ filings. "
    "Check amendments and three-year program spending through each selected year. Missing values stay unknown. "
    "This local review excludes outside sources and cannot establish wrongdoing.",
    (Field("ein", "Filer EIN", "One nine-digit EIN, with or without its hyphen.", maximum=10),
     Field("tax_year", "Tax year", "Leave blank for all available tax years.", False, 4)))

_COLUMNS = {
    "canonical_by_ein_year": ("ein", "tax_year", "filing_id", "return_type"),
    "returns": ("ein", "tax_year", "filing_id", "return_type", "state", "period_end", "return_ts", "org_name",
                "amended_return_ind"),
    "risk_filing_evidence": ("filing_id", "version", "payload"),
    "grant_filer_identity_evidence": ("filing_id", "ein", "xml_sha256"),
    "grant_filer_name_source": ("filing_id", "ein", "legal_name"),
    "irs990_root": ("filing_id", "political_campaign_acty_ind", "cytotal_prof_fndrsng_expns_amt",
                    "cytotal_fundraising_expense_amt"),
}
_HEADERS = ("ein", "org_name", "state", "tax_year", "return_type", "filing_id", "period_end",
            "evidence_status", "criteria", "source_lines")
_FINANCES = ("total_revenue", "total_expenses", "net_assets", "review_context")
_MAX = 2000
_MAX_VERSIONS = 25
_MAX_PAYLOAD = 1024 * 1024
_EVIDENCE = """
    SELECT e.payload, g.ein, g.xml_sha256, n.legal_name, i.political_campaign_acty_ind,
           i.cytotal_prof_fndrsng_expns_amt, i.cytotal_fundraising_expense_amt
    FROM risk_filing_evidence e
    LEFT JOIN grant_filer_identity_evidence g ON g.filing_id=e.filing_id
    LEFT JOIN grant_filer_name_source n ON n.filing_id=e.filing_id AND n.ein=?
    LEFT JOIN irs990_root i ON i.filing_id=e.filing_id
    WHERE e.filing_id=? AND e.version=1 LIMIT 2"""
_YEARS = f"""
    SELECT r.filing_id, r.ein, r.tax_year, r.return_type, r.period_end, r.return_ts
    {_source('ein')}
    WHERE c.ein=? AND c.tax_year IN (?,?) AND r.tax_year=c.tax_year
      AND c.return_type='990' AND r.return_type='990'
    ORDER BY c.tax_year LIMIT 3"""
# Match the original index's stable order even on a timestamp tie. Read
# metadata first, then decompress only candidates before the selected filing.
_VERSIONS = """
    SELECT filing_id, ein, tax_year, return_type, period_end, return_ts
    FROM returns INDEXED BY idx_returns_ein_year
    WHERE ein=? AND tax_year=? AND return_type='990' AND period_end=?
    ORDER BY return_ts, CASE WHEN amended_return_ind IS NULL THEN '0' ELSE amended_return_ind END,
             filing_id LIMIT ?"""


def discovery_defaults(values):
    """Translate the original dropdown for saved forms and direct adapter callers."""
    if "rule_match" in values:
        return values
    key = values.get("criterion", "")
    if type(key) is not str or key not in ("", "any", *_RULES):
        raise ValueError("Invalid filing check")
    selected = _DEFAULT if not key else _RULES if key == "any" else (key,)
    return dict(values, rule_match="any", criterion=",".join(selected))


def discovery_choices():
    """Names and captions come from this reviewed catalog, never the client."""
    return tuple(_RULES.items())


def _selection(values):
    chosen = values["criterion"].split(",")
    if len(set(chosen)) != len(chosen) or not set(chosen) <= _RULES.keys():
        raise ValueError("Choose distinct filing checks")
    return tuple(key for key in _RULES if key in chosen)


def _query(discovery, values):
    year = values["tax_year"]
    if year and not re.fullmatch("(?:19|20)[0-9]{2}", year):
        raise ValueError("Invalid tax year")
    if discovery:
        state, prefix = values["state"], values["ein_prefix"]
        if (not state.isascii() or state.upper() not in _STATES
                or not re.fullmatch("[0-9]{0,9}", prefix)):
            raise ValueError("Expected state and optional EIN prefix")
        args = [state.upper(), int(year)]
        where = "r.state=? AND r.tax_year=?"
        if prefix:
            where += " AND r.ein BETWEEN ? AND ?"
            args.extend((prefix.ljust(9, "0"), prefix.ljust(9, "9")))
    else:
        if not re.fullmatch("[0-9]{2}-?[0-9]{7}", values["ein"]):
            raise ValueError("Invalid filer EIN")
        args = [values["ein"].replace("-", "")]
        if not int(args[0]):
            raise ValueError("Invalid filer EIN")
        where = "c.ein=?"
        if year:
            where += " AND c.tax_year=?"
            args.append(int(year))
    # Limit the candidate set before looking up or decompressing any evidence.
    sql = f"""SELECT r.ein,r.org_name,r.state,r.tax_year,r.return_type,r.filing_id,r.period_end,r.return_ts
              {_source('state' if discovery else 'ein')}
              WHERE {where} AND c.return_type IN ('990','990EZ') AND c.return_type=r.return_type
              AND c.tax_year=r.tax_year ORDER BY c.tax_year DESC, c.ein, c.filing_id LIMIT ?"""
    return sql, (*args, _MAX + 1)


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Ambiguous evidence")
    return obj


def _decode(blob, filing, digest):
    # Never follow a missing record into an XML path. Reject trailing or
    # incomplete streams, oversized output and mismatched return versions.
    if type(blob) is not bytes or len(blob) > _MAX_PAYLOAD:
        return None, 0
    decoder = zlib.decompressobj()
    size = 0
    try:
        raw = decoder.decompress(blob, _MAX_PAYLOAD + 1)
        size = len(raw)
        if size > _MAX_PAYLOAD or not decoder.eof or decoder.unused_data:
            return None, size
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        fields = {k: filing[k] for k in ("filing_id", "ein", "tax_year", "return_type", "period_end", "return_ts")}
        fields["xml_sha256"] = digest
        if type(record) is dict and all(record.get(k) == v for k, v in fields.items() if v is not None):
            return record, size
    except (zlib.error, ValueError, RecursionError):
        pass
    return None, size


def _number(value):
    return type(value) in (int, float) and abs(value) <= 10**18 and math.isfinite(value)


class _Evidence:
    """One read and decompression budget shared by current and historical filings."""
    def __init__(self, db):
        self.db = db
        self.remaining = 32 * 1024**2
        self.lookups = 3 * _MAX

    def read(self, filing):
        if not self.lookups:
            raise ValueError("Narrow the filing selection")
        self.lookups -= 1
        ein = filing["ein"]
        found = self.db.execute(_EVIDENCE, (ein, filing["filing_id"])).fetchall()
        if len(found) > 1:
            raise RuntimeError("Ambiguous filing evidence")
        if found:
            blob, identity, digest, name, political, fees, total = found[0]
            if identity is None or identity == ein:
                record, size = _decode(blob, filing, digest)
                self.remaining -= size
                if self.remaining < 0:
                    raise ValueError("Narrow the filing selection")
                return record, name, political, fees, total
        return None, None, None, None, None


def _period(record):
    if not record or not isinstance(record.get("filing_id"), str) or not re.fullmatch(
            "[A-Za-z0-9_-]{1,128}", record["filing_id"]):
        return None
    try:
        start, end = (date.fromisoformat(record[key]) for key in ("period_start", "period_end"))
    except (KeyError, ValueError, TypeError):
        return None
    if start <= end:
        return start, end


def _answer(record):
    governance = record.get("governance")
    answer = governance.get("material_diversion") if type(governance) is dict else None
    return answer if type(answer) is bool else None


def _diversion_change(evidence, current):
    unavailable = "Amendment comparison unavailable. Check the earlier return and Schedule O."
    answer, period = _answer(current), _period(current)
    if answer is None or not period or not current.get("return_ts"):
        return False, unavailable
    versions = evidence.db.execute(_VERSIONS, (current["ein"], current["tax_year"],
                                                current["period_end"], _MAX_VERSIONS + 1)).fetchall()
    if len(versions) > _MAX_VERSIONS:
        return False, unavailable
    positions = [i for i, row in enumerate(versions) if row["filing_id"] == current["filing_id"]]
    if len(positions) != 1:
        return False, unavailable
    compared = False
    for filing in reversed(versions[:positions[0]]):
        if not filing["return_ts"]:
            continue
        prior = evidence.read(filing)[0]
        if _period(prior) != period or (before := _answer(prior)) is None:
            continue
        compared = True
        if before != answer:
            return True, (f"VI 5 on {prior['filing_id']} {'Yes' if before else 'No'} → "
                          f"{current['filing_id']} {'Yes' if answer else 'No'}. "
                          "Read both filings and Schedule O. A correction may explain the change.")
    return False, "No change in comparable VI 5 answers." if compared else unavailable


def _costs(record):
    period = _period(record)
    if not period or record.get("is_501c3") is not True or not 350 <= (period[1] - period[0]).days + 1 <= 380:
        return None
    amounts = [record.get(k) for k in ("program_expenses", "management_expenses", "fundraising_expenses")]
    total = record.get("expenses")
    if (_number(total) and total > 0 and all(_number(v) and v >= 0 for v in amounts)
            and sum(amounts) == total):
        return (*period, amounts[0], total)


def _program_share(evidence, current):
    unavailable = "Three-year program share unavailable. Check consecutive periods and Part IX totals."
    year = current["tax_year"]
    last = _costs(current)
    if not last or type(year) is not int:
        return False, unavailable
    prior = evidence.db.execute(_YEARS, (current["ein"], year - 2, year - 1)).fetchall()
    if [row["tax_year"] for row in prior] != [year - 2, year - 1] or not all(row["period_end"] for row in prior):
        return False, unavailable
    costs = [_costs(evidence.read(row)[0]) for row in prior] + [last]
    if not all(costs) or any((b[0] - a[1]).days != 1 for a, b in zip(costs, costs[1:])):
        return False, unavailable
    program = sum(c[2] for c in costs)
    total = sum(c[3] for c in costs)
    under = 10 * program < 3 * total
    ratio = f"{program / total:.2%}"
    if ratio == "30.00%" and under:
        ratio = "just under 30%"
    ids = ", ".join(r["filing_id"] for r in (*prior, current))
    return under, (f"{year - 2}–{year} · IX 25(B) ${program:,} of I 18 ${total:,} ({ratio}) · {ids}. "
                   "Check cost allocations. The share alone cannot establish effectiveness.")


def _flags(record, political, fees, total):
    flags = {}
    full = record["return_type"] == "990"
    current, prior = record.get("excess_current") is True, record.get("excess_prior") is True
    if current or (full and prior):
        lines = " and ".join(line for line, marked in (("25a", current), ("25b", prior)) if marked)
        flags["excess"] = (f"IV {lines}" if full else "990-EZ 40b") + " Yes. Check corrections."
    loans = record.get("loans") or []
    if type(loans) is not list or any(type(loan) is not dict for loan in loans):
        raise ValueError("Invalid loan evidence")
    parties = [loan for loan in loans if not loan.get("placeholder") and (loan.get("person") or loan.get("business"))]
    for key, attr, value, wording in (("loan_default", "default", True, "default Yes"),
                                      ("loan_approval", "approved", False, "approval No"),
                                      ("loan_written", "written", False, "written agreement No")):
        count = sum(loan.get(attr) is value for loan in parties)
        if count:
            flags[key] = f"Schedule L II, {wording} on {count} named loan row(s)."
    if not full:
        return flags
    gov = record.get("governance") or {}
    if type(gov) is not dict:
        raise ValueError("Invalid governance evidence")
    if gov.get("material_diversion") is True:
        flags["diversion"] = "VI 5 Yes. The filer may be the victim. Check Schedule O."
    if gov.get("federal_grant_audit_required") is True and gov.get("federal_grant_audit_performed") is False:
        flags["audit_incomplete"] = "XII 3a Yes and 3b No. Check later submissions."
    voting, independent = gov.get("voting_members"), gov.get("independent_members")
    if _number(voting) and voting > 0 and _number(independent) and independent == 0:
        flags["no_independent"] = f"VI 1a {voting:,} voting members and 1b zero independent."
    paid = record.get("grants_paid")
    if record.get("grant_records") is False and _number(paid) and paid > 0:
        flags["grant_records"] = f"Schedule I, Part I 1 No and I 13 grants of ${paid:,}."
    grants, revenue = record.get("government_grants"), record.get("revenue")
    if _number(grants) and _number(revenue) and grants >= 1000000 and revenue > 0 and grants * 2 >= revenue:
        flags["public_funding"] = f"VIII 1e ${grants:,} and I 12 revenue ${revenue:,}. May include nonfederal funds."
    if record.get("is_501c3") is True:
        lobbying = record.get("lobbying_fees")
        if record.get("lobbying") is False and _number(lobbying) and lobbying > 0:
            flags["lobbying_fees"] = f"IV 4 No and IX 11d ${lobbying:,}. Check Schedule C."
        if str(political).strip().lower() in ("1", "true", "x", "y", "yes", "t"):
            flags["political"] = "IV 3 Yes. Verify classification and Schedule C."
        allocated = record.get("fundraising_expenses")
        if _number(total) and _number(allocated) and min(total, allocated) >= 0:
            if total != allocated:
                flags["fundraising_total"] = f"I 16b ${total:,} differs from IX 25(D) ${allocated:,}. Reconcile first."
            elif _number(fees) and fees > allocated:
                flags["fees"] = f"I 16a ${fees:,} exceeds I 16b and IX 25(D), both ${total:,}. Check allocations."
    return flags


def _finances(record):
    revenue, expenses, net = (record.get(k) for k in ("revenue", "expenses", "net_assets"))
    notes = []
    if _number(expenses) and _number(revenue) and expenses > revenue:
        notes.append("Expenses exceed revenue. Check timing and later years.")
    if _number(net) and net < 0:
        notes.append("Negative net assets. Review debt schedules and later filings.")
    return (*(v if _number(v) else None for v in (revenue, expenses, net)), " ".join(notes))


class ScreeningQueries:
    reports = (_FIND, _PROFILE)

    def __init__(self, database, release_id):
        self._snapshot = Snapshot(database, release_id)

    def release(self):
        return self._snapshot.release()

    def run(self, tool, values, *, limit=25):
        if tool not in (_DISCOVERY, _REVIEW) or type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("Invalid screening request")
        discovery = tool == _DISCOVERY
        if discovery and type(values) is dict:
            values = discovery_defaults(values)
        values = _validated(_FIND if discovery else _PROFILE, values)
        chosen = _selection(values) if discovery else tuple(_RULES)
        match_all = discovery and values["rule_match"] == "all"
        sql, params = _query(discovery, values)
        rows = []
        budget = 256 * 1024 if limit <= 25 else 16 * 1024**2
        with self._snapshot.open(_COLUMNS, columns=_COLUMNS) as db:
            filings = db.execute(sql, params).fetchall()
            if len(filings) > _MAX:
                raise ValueError("Narrow the filing selection")
            evidence = _Evidence(db)
            for filing in filings:
                record, name, political, fees, total = evidence.read(filing)
                notes = []
                fields = list(filing[:7])
                if record is None:
                    fields.extend(("Unavailable", "", "No verified stored evidence. Check the original filing."))
                else:
                    flags = _flags(record, political, fees, total)
                    if record["return_type"] == "990":
                        for key, eligible, compare in (
                                ("diversion_change", record.get("amended"), _diversion_change),
                                ("program_share", record.get("is_501c3"), _program_share)):
                            if key not in chosen or eligible is not True:
                                continue
                            if not filing["period_end"] or (key == "diversion_change" and not filing["return_ts"]):
                                notes.append(_RULES[key] + " · missing filing dates.")
                                continue
                            hit, detail = compare(evidence, record)
                            if hit:
                                flags[key] = detail
                            else:
                                notes.append(detail)
                    hits = [key for key in chosen if key in flags]
                    if discovery and (not hits or match_all and len(hits) != len(chosen)):
                        continue
                    fields[1] = name or fields[1]
                    fields.extend(("Stored v1", " | ".join(_RULES[key] for key in hits) or "No matching indicator",
                                   " | ".join(flags[key] for key in hits)))
                if len(rows) == limit:
                    break
                if not discovery:
                    fields.extend(_finances(record or {}))
                    fields[-1] = " ".join(filter(None, (fields[-1], *notes)))
                row = tuple(map(_cell, fields))
                budget -= sum(len(cell.encode()) for cell in row)
                if budget < 0:
                    raise RuntimeError("Report too large")
                rows.append(row)
            else:
                return Batch(_HEADERS if discovery else _HEADERS + _FINANCES,
                             tuple(rows), (None,) * len(rows), False)
        return Batch(_HEADERS if discovery else _HEADERS + _FINANCES, tuple(rows), (None,) * len(rows), True)
