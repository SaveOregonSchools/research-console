"""Public, single-committee adaptation of CFOR's spending_review.

Use the complete disclosed period for the denominator, including days with
ambiguous statement coverage. Nothing here opens a personal findings store.
"""

from collections import defaultdict
from datetime import datetime
from decimal import Decimal
from itertools import groupby
import math
import re

from .module_api import Batch, Field, Report
from .module_committees import _columns, _day, _id, _VISIBLE
from .module_query import Query, QueryGroup, _cell, _validated


_REVIEW = Report(
    "spending_review", "Payee and committee role matches",
    "Compare individual payee names with one approved statement covering the whole payment day. "
    "A shared name cannot establish identity or improper spending. Scores prioritize review. "
    "Personal exclusions are not applied.",
    (Field("committee_id", "Committee ID", "One numeric ID. Keep leading zeros.", maximum=32),
     Field("start_date", "Start date", "YYYY-MM-DD, inclusive.", maximum=10),
     Field("end_date", "End date", "Up to 1,830 days. Narrow the period for large committees.", maximum=10),
     Field("payment_type", "Cash payments", "Includes wording in codes, descriptions or notes.", False, 13,
           (("", "Without reimbursement wording"), ("reimbursement", "With reimbursement wording"),
            ("all", "Both, grouped separately"))),
     Field("min_amount", "Minimum group total", "USD, default 1,000.", False, 15),
     Field("min_days", "Minimum payment days", "1–1,830 distinct days, default 2.", False, 4),
     Field("min_share", "Minimum share (%)",
           "Share of all positive, valid, disclosed cash expenditures in this period. Default 0.", False, 6)),
)
_ROLES = {"Treasurer", "Campaign Account Signer", "Committee Director", "Candidate",
          "Controlling Candidate", "Chief Petitioner"}
_REIMBURSEMENT = re.compile(r"\b(?:reimb\w*|re-imb\w*|refund\w*|repay\w*|repaid)\b", re.I)
_FILING = re.compile(r"\b(?:c\s*&\s*e reporting|treasurer services|compliance services|bookkeeping)\b", re.I)
_HEADERS = tuple("""interest_score review_queue first_date last_date committee_id committee_name payee roles
    cash_total transaction_count payment_days committee_cash_spending share_percent attester_name_matches
    transaction_ids statement_ids statement_history payment_details ranking_reason next_check start_date end_date""".split())
_COLUMNS = {
    "transactions_all": _columns("""tran_id filer_id filer tran_date_iso subtype contributor_payee book_type
        amount_num source_record_id has_amount_issue is_committee_transaction purpose_codes purp_desc
        source_note attest_by_name is_default_visible is_active_current version_rank is_complete
        is_deleted source_nondisclosure_rsn"""),
    "committee_statements": _columns("statement_id committee_id status statement_type effective_at expiration_at"),
    "committee_statement_people": _columns("statement_id person_name role"),
}


def _thresholds(v):
    amount, days, share = v["min_amount"] or "1000", v["min_days"] or "2", v["min_share"] or "0"
    if (not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,2})?", amount) or Decimal(amount) > 999_999_999_999
            or not re.fullmatch("[0-9]{1,4}", days) or not 1 <= int(days) <= 1830
            or not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,2})?", share) or Decimal(share) > 100):
        raise ValueError("Invalid spending threshold")
    return int(Decimal(amount) * 100), int(days), int(Decimal(share) * 100)


def _records(v):
    committee, start, end = v["committee_id"], v["start_date"], v["end_date"]
    if not _id(committee) or not 0 <= _day(end) - _day(start) < 1830:
        raise ValueError("Invalid committee or date interval")
    _thresholds(v)
    # Read both sets in one statement. Joining payments to people would
    # multiply amounts and drop statements with no usable role. Order only
    # after verifying the complete input fits the reader budget.
    sql = f"""SELECT s.statement_id AS sid,s.statement_type AS kind,s.effective_at AS start,
            s.expiration_at AS expiry,p.person_name AS person,p.role AS role,
            NULL AS source_id,NULL AS tx,NULL AS filer,NULL AS day,NULL AS payee,NULL AS book,
            NULL AS committee,NULL AS cents,NULL AS codes,NULL AS purpose,NULL AS note,NULL AS attester
        FROM main.committee_statements s INDEXED BY idx_committee_statements_committee_effective
        LEFT JOIN main.committee_statement_people p INDEXED BY idx_statement_people_statement
          ON p.statement_id=s.statement_id
        WHERE s.committee_id=? AND s.status='Approved' AND s.effective_at<=?
          AND (s.expiration_at IS NULL OR s.expiration_at>?)
        UNION ALL
        SELECT NULL,NULL,NULL,NULL,NULL,NULL,t.source_record_id,t.tran_id,t.filer,t.tran_date_iso,
            t.contributor_payee,t.book_type,t.is_committee_transaction,cast(round(t.amount_num*100) AS INTEGER),
            t.purpose_codes,t.purp_desc,t.source_note,t.attest_by_name
        FROM main.transactions_all t INDEXED BY idx_filer_date_subtype_amount
        WHERE t.filer_id=? AND t.tran_date_iso BETWEEN ? AND ? AND t.subtype='Cash Expenditure'
          AND t.amount_num>0 AND t.has_amount_issue=0 AND {_VISIBLE}"""
    columns = tuple("sid kind start expiry person role source_id tx filer day payee book committee cents "
                    "codes purpose note attester".split())
    return sql, (committee, end + " 23:59", start + " 00:00", committee, start, end), columns


def _name(value):
    words = value.casefold().split()
    if sum(sum(c.isalpha() for c in word) >= 2 for word in words) < 2:
        return ""
    return " ".join(words)


def _prepare(data):
    statements, payments = {}, []
    for raw in data.rows:
        row = dict(zip(data.columns, raw, strict=True))
        if row["source_id"]:
            _day(row["day"])
            if not re.fullmatch("[0-9]{1,18}", row["cents"]) or row["committee"] not in ("0", "1"):
                raise RuntimeError("Invalid cash expenditure")
            row["cents"] = int(row["cents"])
            payments.append(row)
            continue
        sid = int(row["sid"])
        start, expiry = row["start"], row["expiry"]
        if sid not in statements:
            for stamp in (start, expiry or start):
                if datetime.fromisoformat(stamp).isoformat(" ", "minutes") != stamp:
                    raise RuntimeError("Invalid statement timestamp")
            if expiry and start >= expiry:
                raise RuntimeError("Invalid statement interval")
            statements[sid] = start, expiry, defaultdict(set)
        if (row["kind"] in ("Original", "Amendment") and row["role"] in _ROLES
                and (name := _name(row["person"]))):
            statements[sid][2][name].add(row["role"])
    payments.sort(key=lambda r: (r["day"], r["tx"], r["source_id"]))
    return statements, payments


def _matches(statements, payments, selected):
    # Track active intervals on payment dates. Even an overlapping statement
    # without names makes a day ambiguous. Midnight expiration is exclusive.
    boundaries = sorted((stamp, sid, active) for sid, (start, expiry, _) in statements.items()
                        for stamp, active in ((start, True), (expiry, False)) if stamp)
    current = set()
    pos = 0
    groups = defaultdict(list)
    for day, daily in groupby(payments, lambda r: r["day"]):
        while pos < len(boundaries) and boundaries[pos][0] <= day + " 00:00":
            _, sid, active = boundaries[pos]
            (current.add if active else current.discard)(sid)
            pos += 1
        if len(current) != 1 or pos < len(boundaries) and boundaries[pos][0][:10] == day:
            continue
        sid, = current
        people = statements[sid][2]
        for tx in daily:
            if (tx["book"] != "Individual" or tx["committee"] != "0" or not tx["cents"]
                    or not tx["tx"] or (name := _name(tx["payee"])) not in people):
                continue
            wording = any(_REIMBURSEMENT.search(tx[k]) for k in ("codes", "purpose", "note"))
            kind = "reimbursement" if wording else ""
            if selected in ("all", kind):
                groups[name, kind].append((tx, sid))
    return groups


def _detail(tx, sid):
    purpose = " / ".join(tx[k].strip() for k in ("codes", "purpose") if tx[k].strip()) or "No code or description"
    if _REIMBURSEMENT.search(tx["note"]):
        purpose += " (reimbursement or repayment wording in note)"
    return f"#{tx['tx']} on {tx['day']} ${tx['cents']/100:,.2f} under statement #{sid} · {purpose}"


def _ranked(data, values):
    minimum, dates, bps = _thresholds(values)
    statements, payments = _prepare(data)
    gross = sum(tx["cents"] for tx in payments)
    groups = _matches(statements, payments, values["payment_type"])
    findings = []
    for (name, kind), records in groups.items():
        days = len({tx["day"] for tx, _ in records})
        total = sum(tx["cents"] for tx, _ in records)
        if days < dates or total < minimum or total * 10000 < gross * bps:
            continue
        share = total / gross
        score = round(40 * share + min(days * 5, 25) + min(35, 7 * math.log10(1 + total / 100)))
        roles, history = set(), []
        ids = sorted({sid for _, sid in records})
        for sid in ids:
            start, expiry, people = statements[sid]
            roles.update(people[name])
            history.append(f"#{sid} ({start} to {expiry or 'open in extract'}) " + ", ".join(sorted(people[name])))
        reason = "Review priority reflects payment days, group total and share of cash spending."
        if kind:
            queue = "Reimbursement wording"
            check = "Verify identity, role dates and receipts. Avoid counting a purchase and repayment twice."
        else:
            queue = "Payee name match"
            check = "Verify identity, role dates, invoices and approval. Routine paid work can explain a match."
            if all("Treasurer" in statements[sid][2][name] and _FILING.search(tx["purpose"])
                   for tx, sid in records):
                queue, score = "Filing services wording", round(score * .25)
                reason += " Reduced by 75% for treasurer matches with filing or bookkeeping work on every payment."
        last = records[-1][0]
        txids = ", ".join(tx["tx"] for tx, _ in records)
        details = " | ".join(_detail(tx, sid) for tx, sid in records)
        row = (score, queue, records[0][0]["day"], last["day"], values["committee_id"], last["filer"] or "Committee",
               last["payee"].strip(), ", ".join(sorted(roles)), f"{total/100:,.2f}", len(records), days,
               f"{gross/100:,.2f}", f"{100*share:.2f}", sum(_name(tx["attester"]) == name for tx, _ in records),
               txids, ", ".join(map(str, ids)), " | ".join(history), details, reason, check,
               values["start_date"], values["end_date"])
        if any(isinstance(v, str) and len(v) > 4096 for v in row):
            raise ValueError("Narrow the interval for complete payment and statement details")
        findings.append((-score, txids, row))
    return [row for _, _, row in sorted(findings)]


class SpendingQueries(QueryGroup):
    queries = (Query(_REVIEW, _records, _COLUMNS, ("round",)),)

    def run(self, tool, values, *, limit=25):
        if type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("Invalid limit")
        data = super().run(tool, values, limit=10000)
        if data.partial:
            raise ValueError("Narrow the period to 10,000 combined payment and statement rows")
        ranked = _ranked(data, _validated(_REVIEW, values))
        rows = tuple(tuple(map(_cell, row)) for row in ranked[:limit])
        budget = 256 * 1024 if limit <= 25 else 16 * 1024**2
        if sum(len(cell.encode("utf-8")) for row in rows for cell in row) > budget:
            raise RuntimeError("Report too large")
        self.release()
        return Batch(_HEADERS, rows, (None,) * len(rows), len(ranked) > limit)
