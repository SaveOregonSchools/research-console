"""Itemized OLMS payments for exactly one reviewed annual vendor row.

Call only with one-use, server-held report criteria, preview hashes and a
one-based selection bound to the current user, grants and release. The host
rechecks those bindings on admission and again before delivery. This module
opens only the selected OLMS snapshot. It never issues a case observation.
"""

import csv
from datetime import date
from hashlib import sha256
from io import StringIO
import re

from . import module_union, specialist
from .module_api import Batch
from .module_irs_compat import _cell as _spreadsheet_cell
from .module_query import _cell as _source_cell
from .query_union import _ACCEPTED, _CATEGORY, _MATCH_KEYS, _PAYEES


_TOOL = "olms_vendors_paid"
_LIMIT = 25
_MAX_ROWS = 10000
_MAX_BYTES = 16 * 1024**2
_PARENT = specialist.VENDOR_HEADERS[:-3]  # omit all three annual amounts
_TRANSACTION = ("transaction_date", "transaction_amount", "purpose")
_KEYS = ("payer_payee_id", "transaction_row_id", "source_release")
_COLUMNS = _PARENT + _TRANSACTION + _KEYS
_ALLOWED = module_union._columns(
    organizations="f_num display_name affiliation state",
    filing_periods="f_num period_start period_end latest_rpt_id latest_form_type",
    filings="f_num rpt_id pd_covered_from pd_covered_to",
    payer_payee="""row_id rpt_id payer_payee_id payer_payee_type rcpt_disb_type name city state zip
                   type_or_class total""",
    irs_matches=_MATCH_KEYS,
    erds_codes="code_type code code_name code_description",
    counterparty_assignments="payer_payee_row_id counterparty_id",
    counterparties="counterparty_id matched_ein",
    disbursements_general="row_id rpt_id payer_payee_id date amount purpose",
)

# The annual view doesn't expose payer_payee_id. Match the complete visible
# parent across its report, including duplicates beyond the preview boundary.
# Never choose the first of two indistinguishable payees.
_PARENT_SQL = f"""
    SELECT p.f_num,o.display_name AS union_name,um.candidate_ein AS matched_union_ein,
           o.affiliation,o.state AS union_state,p.period_start,p.period_end,p.latest_form_type AS form_type,
           pp.rpt_id,ca.counterparty_id,pp.name AS payee_name,cp.matched_ein AS matched_recipient_ein,
           trim(coalesce(pp.city,'') || CASE WHEN pp.city IS NOT NULL AND pp.state IS NOT NULL
                THEN ', ' ELSE '' END || coalesce(pp.state,'') || ' ' || coalesce(pp.zip,'')) AS recipient_location,
           pp.type_or_class,pp.rcpt_disb_type AS disbursement_code,{_CATEGORY} AS disbursement_category,
           pp.total AS total_amount,pp.payer_payee_id,pp.row_id
    FROM {_PAYEES}
    CROSS JOIN organizations o ON o.f_num=p.f_num {_ACCEPTED}
    LEFT JOIN counterparty_assignments ca ON ca.payer_payee_row_id=pp.row_id
    LEFT JOIN counterparties cp ON cp.counterparty_id=ca.counterparty_id
    LEFT JOIN erds_codes ec INDEXED BY uq_olms_erds_codes_key
      ON ec.code_type='DISBURSEMENT_CODE' AND ec.code=pp.rcpt_disb_type
    WHERE p.f_num=? AND p.period_end=? AND p.period_start=? AND p.latest_rpt_id=?
      AND pp.rcpt_disb_type IN (501,502,504,505,506) AND pp.rcpt_disb_type=?
      AND pp.total IS ? AND pp.name COLLATE BINARY=? AND coalesce(pp.type_or_class,'') COLLATE BINARY=?
    LIMIT 2
"""
_KEY_SQL = """
    SELECT row_id FROM main.payer_payee INDEXED BY uq_olms_payer_payee_key
    WHERE rpt_id=? AND payer_payee_id=? LIMIT 2
"""
_ITEMS_SQL = """
    SELECT date AS transaction_date,amount AS transaction_amount,purpose,row_id,rpt_id,payer_payee_id
    FROM main.disbursements_general INDEXED BY idx_olms_disb_general_payee
    WHERE rpt_id=? AND payer_payee_id=?
    ORDER BY amount DESC,row_id LIMIT ?
"""


def _require(ok):
    if not ok:
        raise RuntimeError("Vendor selection unavailable")


def _receipt(value):
    if type(value) is not bytes or len(value) != 32:
        raise ValueError("Invalid vendor preview receipt")


def _stamp(columns, rows):
    return sha256(repr((columns, rows)).encode()).digest()


def _date(value):
    try:
        _require(type(value) is str and date.fromisoformat(value).isoformat() == value)
    except ValueError:
        raise RuntimeError("Invalid reporting date") from None


def _parent(db, selected):
    start, end = selected["period_start"], selected["period_end"]
    _date(start)
    _date(end)
    _require(start <= end and selected["payee_name"].strip()
             and re.fullmatch("[1-9][0-9]{0,5}", selected["f_num"])
             and re.fullmatch("[1-9][0-9]{0,9}", selected["rpt_id"])
             and re.fullmatch("50[12456]", selected["disbursement_code"]))
    total = selected["total_amount"]
    params = (int(selected["f_num"]), end, start, int(selected["rpt_id"]), int(selected["disbursement_code"]),
              int(total) if total else None, selected["payee_name"], selected["type_or_class"])
    matches = db.execute(_PARENT_SQL, params).fetchall()
    _require(len(matches) == 1)
    parent = matches[0]
    _require(all(module_union._display(parent[k]) == v for k, v in selected.items()))
    _require(all(type(parent[k]) is int and parent[k] > 0 for k in ("f_num", "rpt_id", "payer_payee_id", "row_id")))
    keys = parent["rpt_id"], parent["payer_payee_id"]
    _require([r[0] for r in db.execute(_KEY_SQL, keys)] == [parent["row_id"]])
    # Source line IDs are valid only in this release. Match the two OLMS
    # parent keys, never just a name, candidate EIN or counterparty ID.
    return keys, tuple(module_union._display(parent[k]) for k in _PARENT)


def _read(adapter, values, prefix, position, limit):
    _receipt(prefix)
    if type(position) is not int or not 1 <= position <= _LIMIT:
        raise ValueError("Invalid annual vendor row")
    module_union._query(_TOOL, values)  # validate before opening any source
    release = adapter.release_for(_TOOL)
    label = adapter.labels[_TOOL]
    _require(type(label) is str and re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,47}", label))
    annual = adapter.run(_TOOL, values)
    _require(annual.columns == module_union._VENDOR_OUTPUT and position <= len(annual.rows) <= _LIMIT
             and _stamp(annual.columns, annual.rows) == prefix)
    selected = dict(zip(annual.columns, annual.rows[position - 1], strict=True))
    snapshot = adapter._reader(_TOOL).snapshot
    rows, seen, partial = [], set(), False
    budget = 256 * 1024 if limit == _LIMIT else _MAX_BYTES
    with snapshot.open(_ALLOWED, columns=_ALLOWED, functions=("coalesce", "trim")) as db:
        keys, parent = _parent(db, selected)
        for item in db.execute(_ITEMS_SQL, (*keys, limit + 1)):
            if len(rows) == limit:
                partial = True
                break
            token = item["row_id"]
            _require(type(token) is int and token > 0 and token not in seen
                     and all(type(item[k]) is int for k in ("rpt_id", "payer_payee_id"))
                     and (item["rpt_id"], item["payer_payee_id"]) == keys
                     and (item["transaction_amount"] is None or type(item["transaction_amount"]) is int)
                     and (item["purpose"] is None or type(item["purpose"]) is str))
            seen.add(token)
            if item["transaction_date"] is not None:
                _date(item["transaction_date"])
            # OLMS permits embedded newlines in a purpose. Preserve them in
            # the quoted CSV field and keep the same text for display.
            detail = tuple(_source_cell(item[k]) for k in _TRANSACTION)
            row = parent + detail + (str(keys[1]), str(token), label)
            budget -= sum(len(v.encode("utf-8")) for v in row)
            if budget < 0:
                raise ValueError("Itemized report too large")
            rows.append(row)
    _require(adapter.release_for(_TOOL) == release and adapter.labels[_TOOL] == label)
    return Batch(_COLUMNS, tuple(rows), (None,) * len(rows), partial), release


def preview(adapter, values, prefix, position) -> Batch:
    """Show the first 25 itemized payments, greatest amount first, with no annual totals."""
    batch, _ = _read(adapter, values, prefix, position, _LIMIT)
    return batch


def export(adapter, values, prefix, position, detail_prefix) -> bytes:
    """Return the complete CSV or fail without releasing a partial file."""
    _receipt(detail_prefix)
    batch, release = _read(adapter, values, prefix, position, _MAX_ROWS)
    _require(_stamp(batch.columns, batch.rows[:_LIMIT]) == detail_prefix)
    if batch.partial:
        raise ValueError("Too many itemized payments")
    output = bytearray()
    line = StringIO(newline="")
    writer = csv.writer(line, lineterminator="\r\n")
    for row in (batch.columns, *batch.rows):
        # A negative amount comes from a checked SQLite integer. Other
        # formula-like text must never be handed to a spreadsheet unchanged.
        writer.writerow([v if name == "transaction_amount" else _spreadsheet_cell(v)
                         for name, v in zip(batch.columns, row, strict=True)])
        output.extend(line.getvalue().encode("utf-8"))
        if len(output) > _MAX_BYTES:
            raise ValueError("Itemized CSV too large")
        line.seek(0)
        line.truncate()
    _require(adapter.release_for(_TOOL) == release)
    return bytes(output)
