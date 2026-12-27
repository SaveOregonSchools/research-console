"""Public Oregon cash and dated registrations for statewide Outside money.

Read one pinned release, in disjoint indexed date ranges. No native cache,
personal exclusion lists or workspace tables participate. A rejected range
or exceeded budget invalidates the whole comparison, including its totals.
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from functools import lru_cache
import re
from time import monotonic
from unicodedata import combining, normalize

from .cfor_matching import text
from .module_committees import _columns, _day, _id, _VISIBLE
from .module_snapshot import Snapshot


_MAX_ROWS = 250_000
_MAX_HISTORY = 50_000
_MAX_DIRECTORY = 50_000
_MAX_BYTES = 96 * 1024 * 1024
_MAX_SECONDS = 18
_DAYS_PER_READ = 32
_STATEMENTS = _columns("""statement_id committee_id committee_name committee_type status statement_type
                         effective_at expiration_at election office_district_position""")
_VISIBLE_FIELDS = _columns("""tran_date_iso is_default_visible is_active_current version_rank
                            is_complete is_deleted source_nondisclosure_rsn""")
_TX = _VISIBLE_FIELDS | _columns("""tran_id original_id filed_date_iso filer_id filer
    contributor_payee_committee_id contributor_payee city state source_country amount amount_num
    has_amount_issue subtype transaction_direction purpose_codes purp_desc tran_status
    source_line_number is_misc_transaction source_filename book_type chain_integrity_flags
    source_process_status""")
_FIELDS = """t.tran_id, t.original_id, t.tran_date_iso, t.filed_date_iso, t.filer_id, t.filer,
    t.contributor_payee_committee_id, t.contributor_payee, t.city, t.state, t.source_country,
    t.amount, t.amount_num, t.has_amount_issue, t.subtype, t.transaction_direction, t.purpose_codes,
    t.purp_desc, t.tran_status, t.source_line_number, t.is_misc_transaction, t.source_filename,
    t.book_type, t.chain_integrity_flags, t.source_process_status"""
_RECEIPT = "Cash Contribution"
_PAYMENT = "Cash Expenditure"
_REGIONS = {"Oregon": "oregon", "Other US": "domestic", "International": "international", "Unknown": "unknown"}
_INVALID = "Incomplete statewide comparison. Check the public release or narrow the dates."
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _().-]{0,194}\.(?:csv|tsv|xlsx?|txt)", re.ASCII | re.I)
_AMOUNT = re.compile(r"\$?(?:[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+)(?:\.[0-9]+)?")


@dataclass(frozen=True, slots=True)
class Tx:
    id: str
    original_id: str
    date: str
    filed: str
    filer_id: str
    filer: str
    party_id: str
    party: str
    city: str
    state: str
    country: str
    place: str
    region: str
    cents: int
    outgoing: bool
    purpose: str
    status: str
    line: str
    statement_id: str
    committee_type: str
    committee_name: str
    election: str
    office: str
    misc: bool
    source_filename: str = ""
    book_type: str = ""
    flags: str = ""

    @property
    def pac(self):
        return self.committee_type == "PAC"

    @property
    def outside(self):
        return self.region in ("domestic", "international")


@dataclass(frozen=True, slots=True)
class Data:
    rows: tuple[Tx, ...]
    first: str
    last: str
    release: str
    start: str
    end: str
    history_start: str
    registration_start: str = ""


@dataclass(frozen=True, slots=True)
class Choice:
    id: str
    name: str
    aliases: str
    committee_type: str
    start: str
    end: str
    statement_id: str


def _require(ok):
    if not ok:
        raise RuntimeError(_INVALID)


def _date(value):
    try:
        return _day(value)
    except (ValueError, TypeError):
        raise RuntimeError(_INVALID) from None


def _iso(day):
    return date.fromordinal(max(1, min(day, date.max.toordinal()))).isoformat()


def coverage(snapshot: Snapshot) -> tuple[str, str]:
    """Two index endpoint reads. These are observations, not a claim of completeness."""
    columns = {"transactions_all": _VISIBLE_FIELDS}
    ends = []
    with snapshot.open(columns, columns=columns) as db:
        for order in ("ASC", "DESC"):
            row = db.execute(f"""SELECT t.tran_date_iso FROM main.transactions_all t INDEXED BY idx_tran_date
                WHERE t.tran_date_iso > '' AND {_VISIBLE} ORDER BY t.tran_date_iso {order} LIMIT 1""").fetchone()
            _require(row)
            _date(row[0])
            ends.append(row[0])
    return tuple(ends)


def _registrations(snapshot):
    columns = {"committee_statements": _STATEMENTS}
    groups = defaultdict(list)
    remaining = 12 * 1024 * 1024
    with snapshot.open(columns, columns=columns) as db:
        rows = db.execute("""SELECT committee_id, statement_id, effective_at, expiration_at,
                   committee_type, committee_name, election, office_district_position
            FROM main.committee_statements
            WHERE status='Approved' AND statement_type IN ('Original','Amendment')
            LIMIT ?""", (_MAX_DIRECTORY + 1,))
        for index, (key, sid, start, end, kind, name, election, office) in enumerate(rows):
            sid = str(sid)
            _require(index < _MAX_DIRECTORY and _id(key) and _id(sid) and kind and name)
            _require(all(type(v) is str and len(v) <= 512 and "\0" not in v
                         for v in (start, end or "", kind, name, election or "", office or "")))
            remaining -= sum(len(v.encode()) for v in (key, sid, kind, name, election or "", office or ""))
            _require(remaining >= 0)
            try:
                issued = datetime.fromisoformat(start)
                expires = datetime.fromisoformat(end) if end else None
                _require(issued.tzinfo is None and (expires is None or expires.tzinfo is None and expires >= issued))
            except (ValueError, TypeError):
                raise RuntimeError(_INVALID) from None
            groups[key].append((issued.isoformat(), expires.date().isoformat() if expires else "",
                                (sid, kind, name, election or "", office or "")))
    _require(groups)
    # Sort timestamps after parsing. ISO 'T' and space delimiters can be
    # mixed in one file. Break identical timestamp ties by statement ID.
    for entries in groups.values():
        entries.sort(key=lambda entry: (entry[0], int(entry[2][0])), reverse=True)
        entries[:] = [(stamp[:10], expiry, info) for stamp, expiry, info in entries]
    return groups


def _applicable(groups):
    # At the end of each transaction day, the old statement must still
    # extend through next midnight. A newer applicable statement wins.
    @lru_cache(maxsize=4096)
    def get(key, day):
        _date(day)
        for issued, expires, info in groups.get(key, ()):
            if issued <= day and (not expires or expires > day):
                return info
        return ("", "", "", "", "")
    return get


def _normalized(name):
    return text("".join(c for c in normalize("NFKD", name.casefold()) if not combining(c)))


def lookup(snapshot: Snapshot, term: str) -> tuple[Choice, ...]:
    """Never infer a committee from a name. Retain historical aliases by exact ID."""
    if type(term) is not str or not term.isprintable() or len(term) > 120:
        raise ValueError("Enter a committee name or numeric ID")
    query = term.strip()
    number = query.removeprefix("#")
    exact = bool(re.fullmatch("[0-9]{1,32}", number))
    needle = _normalized(query)
    if not exact and (len(needle) < 2 or query.startswith("#") or query.isdecimal()):
        raise ValueError("Enter at least two letters or an exact committee ID")
    statements = _registrations(snapshot)
    names = defaultdict(dict)
    for key, entries in statements.items():
        for _, _, (_, _, name, _, _) in entries:
            names[key].setdefault(_normalized(name), name.strip())
    columns = {"filers": _columns("filer_id filer last_tran_date")}
    remaining = 8 * 1024 * 1024
    with snapshot.open(columns, columns=columns) as db:
        rows = db.execute("""SELECT filer_id,filer FROM main.filers
            ORDER BY last_tran_date DESC, filer_id, filer LIMIT ?""", (_MAX_DIRECTORY + 1,))
        for index, (key, name) in enumerate(rows):
            _require(index < _MAX_DIRECTORY and _id(key) and type(name) is str and 0 < len(name) <= 512)
            remaining -= len(name.encode())
            _require(remaining >= 0)
            names[key].setdefault(_normalized(name), name.strip())
    results = []
    words = needle.split()
    for key, variants in names.items():
        if exact:
            if key != number:
                continue
            score = 0
        else:
            score = min((0 if item == needle else 1 if item.startswith(needle) else 2
                         for item in variants if all(w in item for w in words)), default=None)
            if score is None:
                continue
        current, *older = variants.values()
        start, end, (sid, kind, _, _, _) = statements[key][0] if key in statements else ("", "", ("",) * 5)
        results.append((score, current.casefold(), key, Choice(key, current, " · ".join(older), kind, start, end, sid)))
    snapshot.release()
    return tuple(r[-1] for r in sorted(results)[:20])


def _cents(raw, amount):
    # Use the filed amount to verify integer cents before arithmetic. A
    # visible record with an uncertain amount invalidates the comparison.
    _require(type(raw) is str and len(raw) < 48 and type(amount) in (int, float) and _AMOUNT.fullmatch(raw.strip()))
    try:
        value = Decimal(raw.strip().replace(",", "").replace("$", ""))
        _require(value.is_finite() and value == Decimal(str(amount)) and 0 < value < 10**15)
        cents = value * 100
        _require(cents == int(cents))
        return int(cents)
    except InvalidOperation:
        raise RuntimeError(_INVALID) from None


def _cash(snapshot, groups, left, right, deadline, ids=()):
    from .query_patterns import _location, _place

    limit = _MAX_HISTORY if ids else _MAX_ROWS
    index = "idx_filer_date_subtype_amount" if ids else "idx_tran_date"
    where = ("t.filer_id IN (" + ",".join("?" for _ in ids) + ") AND t.subtype='Cash Expenditure'"
             if ids else "t.subtype IN ('Cash Contribution','Cash Expenditure')")
    sql = f"""SELECT {_FIELDS} FROM main.transactions_all t INDEXED BY {index}
        WHERE t.tran_date_iso BETWEEN ? AND ? AND {where} AND t.amount_num>0 AND {_VISIBLE} LIMIT ?"""
    columns = {"transactions_all": _TX}
    applicable = _applicable(groups)
    records, seen, originals = [], set(), set()
    remaining = _MAX_BYTES

    # The host can retain the public slice for brief exploration. Reuse
    # repeated labels and codes within this one request, never globally.
    @lru_cache(maxsize=8192)
    def label(value):
        return value

    @lru_cache(maxsize=256)
    def location(state, country, misc):
        place = _place(state, country, misc)
        return place, _REGIONS[_location(place)]

    # Daily transaction dates are inclusive and disjoint. Every read uses
    # Snapshot's progress limit and pins the same closed file. The outer
    # deadline and caps span the entire request, including Python work.
    width = 366 if ids else _DAYS_PER_READ
    for start in range(left, right + 1, width):
        _require(monotonic() < deadline)
        args = (_iso(start), _iso(min(right, start + width - 1)), *ids, limit - len(records) + 1)
        with snapshot.open(columns, columns=columns) as db:
            for row in db.execute(sql, args):
                (key, original, day, filed, filer_id, filer, party_id, party, city, state, country,
                 raw, amount, issue, subtype, direction, codes, purpose, status, line, misc,
                 filename, book, flags, process) = row
                _require(len(records) < limit and _id(key) and key not in seen and _id(filer_id)
                         and (not party_id or _id(party_id)) and (not original or _id(original) and original not in originals)
                         and status in ("Original", "Amended") and type(process) is str and process.casefold() == "complete"
                         and issue == 0 and misc in (0, 1) and type(line) is int and line > 0
                         and ((subtype, direction) in ((_RECEIPT, "money_in"), (_PAYMENT, "money_out"))))
                if filed:
                    _require(type(filed) is str and len(filed) <= 32 and filed.isprintable())
                    try:
                        datetime.fromisoformat(filed)
                    except (ValueError, TypeError):
                        raise RuntimeError(_INVALID) from None
                seen.add(key)
                if original:
                    originals.add(key if original == key else original)
                fields = (filer, party or "", city or "", state or "", country or "", codes or "",
                          purpose or "", filename or "", book or "", flags or "")
                _require(filer and all(type(v) is str and len(v) <= 2048 and "\0" not in v for v in fields))
                remaining -= sum(len(v.encode()) for v in fields)
                _require(remaining >= 0)
                place, region = location(state or "", country or "", misc)
                source = label(filename) if filename and _FILE.fullmatch(filename) else ""
                description = " · ".join(v for v in (codes, purpose) if v)
                records.append(Tx(key, key if original == key else original or "", label(day), label(filed or ""),
                                  label(filer_id), label(filer), label(party_id or ""), party or "", label(city or ""),
                                  label(state or ""), label(country or ""), place, region, _cents(raw, amount),
                                  subtype == _PAYMENT, label(description), label(status), str(line),
                                  *applicable(filer_id, day), bool(misc), source, label(book or ""), flags or ""))
    records.sort(key=lambda t: (t.date, t.id))
    snapshot.release()
    _require(monotonic() < deadline)
    return tuple(records)


def _history_start(start, years):
    return date(max(1, date.fromisoformat(start).year - years), 1, 1).isoformat()


def load(snapshot: Snapshot, start_date: str, end_date: str, *, window=7, follow=30) -> Data:
    """Return all cash around the window. Apply recipient filters only downstream."""
    deadline = monotonic() + _MAX_SECONDS
    start, end = _day(start_date), _day(end_date)
    if (not 0 <= end - start < 366 or type(window) is not int or not 0 <= window <= 30
            or type(follow) is not int or not 0 <= follow <= 90):
        raise ValueError("Choose up to 366 days, 0–30 matching days and 0–90 follow-up days")
    first, last = coverage(snapshot)
    groups = _registrations(snapshot)
    earliest = min(issued for entries in groups.values() for issued, _, _ in entries)
    if end_date < first or start_date > last or end_date < earliest:
        raise ValueError("Choose a period with both public transactions and registration history")
    margin = follow + 2 * window
    rows = _cash(snapshot, groups, max(_day(first), start - margin), min(_day(last), end + margin), deadline)
    return Data(rows, first, last, snapshot.release(), start_date, end_date,
                max(first, _history_start(start_date, 2)), earliest)


def history(snapshot: Snapshot, committee_ids: tuple[str, ...], start_date: str, *, years=2) -> tuple[Tx, ...]:
    """One bounded set of prior cash payments, separate from every ranking."""
    deadline = monotonic() + min(_MAX_SECONDS, 4)
    if (type(committee_ids) is not tuple or not 1 <= len(committee_ids) <= 128
            or not all(_id(item) for item in committee_ids) or type(years) is not int or not 1 <= years <= 2):
        raise ValueError("Choose up to 128 committee IDs and one or two prior years")
    end = _day(start_date) - 1
    start = _day(_history_start(start_date, years))
    return _cash(snapshot, _registrations(snapshot), start, end, deadline, tuple(sorted(set(committee_ids))))
