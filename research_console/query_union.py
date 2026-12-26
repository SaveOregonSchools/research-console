"""Read-only projections of the OLMS reports on one published labor database.

The native views contain CTEs. Use the same underlying keys and ranking here
without granting the SQLite authorizer permission to read through a view.
"""

import re

from . import finance_olms
from .module_api import Field, Report
from .module_query import Query, QueryGroup
from .module_union import _columns


TOOLS = ("olms_grants_paid", "olms_counterparty_explorer", "olms_union_deep_dive",
         "olms_irs_match_audit", "olms_import_audit")


def _option(name, label, hint, *options):
    return Field(name, label, hint, False, 32, options)


_SCOPE = _option("scope", "Union scope", "Select all organizations to include other unions.",
                 ("", "Education-related"), ("nea_aft", "NEA and AFT"), ("all", "All organizations"))
_STATE = Field("state", "State", "Two letters, e.g. OR.", False, 2)
_AFF = Field("affiliation", "Affiliation", "Exact abbreviation, e.g. AFT.", False, 20)
_NUM = Field("f_num", "Union file number", "One OLMS number, e.g. 123-456.", False, 7)
_FIRST = Field("min_year", "Period end year", "One year or the start of a range.", False, 4)
_LAST = Field("max_year", "Through year", "Optional last period end year, inclusive.", False, 4)


def _ein(field, label):
    return Field(field, label, "Nine digits, e.g. 01-2345678.", False, 10)


def _id(value):
    if not re.fullmatch("[0-9]{2}-?[0-9]{7}", value) or not int(value.replace("-", "")):
        raise ValueError("Invalid EIN")
    return value.replace("-", "")


def _number(value):
    finance_olms.validate(value, "union")
    return int(value.replace("-", ""))


def _where(clauses):
    return " WHERE " + " AND ".join(clauses) if clauses else ""


def _union_scope(values, clauses, params):
    if not values["scope"]:
        clauses.append("o.education_scope IN ('likely_education','education_or_mixed','manual_include')")
    elif values["scope"] == "nea_aft":
        clauses.append("upper(o.affiliation) IN ('NEA','AFT')")
    if values["affiliation"]:
        clauses.append("upper(o.affiliation)=?")
        params.append(values["affiliation"].upper())


def _state(value, column, clauses, params):
    if value:
        if not re.fullmatch("[a-zA-Z]{2}", value):
            raise ValueError("Invalid state")
        clauses.append(f"upper({column})=?")
        params.append(value.upper())


def _like(value, column, clauses, params):
    if value:
        clauses.append(f"{column} LIKE ? ESCAPE '!'")
        params.append("%" + value.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%")


# Match the row chosen by v_accepted_irs_matches, including manual overrides.
_BEST_ID = """SELECT m.match_id FROM irs_matches m INDEXED BY idx_olms_irs_matches_fnum
    WHERE m.f_num=o.f_num AND m.match_status IN ('MATCHED_MANUAL','MATCHED_HIGH_CONFIDENCE')
    ORDER BY CASE m.match_status WHEN 'MATCHED_MANUAL' THEN 0 ELSE 1 END,
             m.confidence DESC, CASE WHEN m.irs_name_source IN ('ORG_NAME','DBA_NAME') THEN 0 ELSE 1 END,
             m.match_id DESC LIMIT 1"""
_ACCEPTED = f" LEFT JOIN irs_matches um ON um.match_id=({_BEST_ID})"
_MATCH_KEYS = "match_id f_num candidate_ein match_status confidence irs_name_source"
_ORG = "f_num display_name affiliation state education_scope"
_FILE = "f_num period_start period_end latest_rpt_id latest_form_type"
_PERIODS = """filing_periods p INDEXED BY idx_olms_period_fnum_end
    CROSS JOIN filings f INDEXED BY uq_olms_filings_key ON f.rpt_id=p.latest_rpt_id
       AND f.f_num=p.f_num AND f.pd_covered_from IS p.period_start AND f.pd_covered_to IS p.period_end"""
_PAYEES = _PERIODS + """
    CROSS JOIN payer_payee pp INDEXED BY uq_olms_payer_payee_key
       ON pp.rpt_id=f.rpt_id AND pp.payer_payee_type=1002"""
_ITEMIZED = """ CROSS JOIN disbursements_general d INDEXED BY idx_olms_disb_general_payee
                 ON d.rpt_id=pp.rpt_id AND d.payer_payee_id=pp.payer_payee_id"""
_CODE = """ LEFT JOIN erds_codes ec ON ec.code_type='DISBURSEMENT_CODE' AND ec.code=pp.rcpt_disb_type"""
_CATEGORY = """coalesce(ec.code_description,ec.code_name,
    CASE pp.rcpt_disb_type WHEN 501 THEN 'REPRESENTATIONAL' WHEN 502 THEN 'POLITICAL'
      WHEN 503 THEN 'CONTRIBUTIONS, GIFTS AND GRANTS' WHEN 504 THEN 'GENERAL OVERHEAD'
      WHEN 505 THEN 'UNION ADMINISTRATION' WHEN 506 THEN 'GENERAL DISBURSEMENTS' END)"""
_PAYMENT_COLUMNS = _columns(
    filings="rpt_id f_num pd_covered_from pd_covered_to",
    filing_periods=_FILE,
    organizations=_ORG,
    payer_payee="""row_id rpt_id payer_payee_id payer_payee_type rcpt_disb_type name
                   city state zip type_or_class itemized non_itemized total""",
    erds_codes="code_description code_name code_type code",
    counterparty_assignments="payer_payee_row_id counterparty_id",
    disbursements_general="row_id rpt_id payer_payee_id date amount purpose",
)
_GRANT_FIELDS = (
    Field("f_nums", "Union file numbers", "Up to 20, separated by spaces or commas. Or supply a union EIN.",
          False, 180),
    _ein("union_ein", "Matched union EIN"),
    _SCOPE,
    _option("mode", "Payment view", "The minimum amount applies to the selected view.",
            ("", "Annual totals"), ("transactions", "Itemized transactions")),
    _FIRST, _LAST,
    Field("union_name", "Union name", "Contains this literal text.", False),
    _AFF,
    Field("union_state", "Union state", _STATE.hint, False, 2),
    Field("payee_name", "Grantee or payee", "Contains this literal text.", False),
    _ein("recipient_ein", "Matched recipient EIN"),
    Field("recipient_state", "Recipient state", _STATE.hint, False, 2),
    Field("min_amount", "Minimum amount", "USD, e.g. 2500 or 2500.50. Zero includes missing amounts.", False, 16),
)
_GRANT_HEADERS = tuple("""f_num union_name matched_union_ein affiliation union_state period_start period_end
    form_type rpt_id counterparty_id payee_name matched_recipient_ein recipient_location type_or_class
    disbursement_code disbursement_category itemized_amount non_itemized_amount total_amount""".split())


def _grants(v):
    clauses, args = ["pp.rcpt_disb_type=503"], []
    if v["f_nums"]:
        tokens = re.split(r" *, *| +", v["f_nums"])
        if len(tokens) > 20:
            raise ValueError("Too many file numbers")
        args.extend(dict.fromkeys(_number(num) for num in tokens))
        clauses.append("o.f_num IN (" + ",".join("?" for _ in args) + ")")
    elif not v["union_ein"]:
        raise ValueError("Choose union file numbers or a matched union EIN")
    if v["union_ein"]:
        # Seek the candidate index first, then check the accepted match.
        clauses.append("o.f_num IN (SELECT f_num FROM irs_matches WHERE candidate_ein=?) AND um.candidate_ein=?")
        args.extend([_id(v["union_ein"])] * 2)
    _union_scope(v, clauses, args)
    _state(v["union_state"], "o.state", clauses, args)
    _state(v["recipient_state"], "pp.state", clauses, args)
    _like(v["union_name"], "o.display_name", clauses, args)
    _like(v["payee_name"], "pp.name", clauses, args)
    if v["recipient_ein"]:
        clauses.append("cp.matched_ein=?")
        args.append(_id(v["recipient_ein"]))
    years = [v[k] for k in ("min_year", "max_year") if v[k]]
    if years:
        if any(not re.fullmatch("(19|20)[0-9]{2}", y) for y in years) or years[0] > years[-1]:
            raise ValueError("Invalid years")
        clauses.append("p.period_end>=? AND p.period_end<?")
        args.extend((years[0] + "-01-01", str(int(years[-1]) + 1) + "-01-01"))
    itemized = v["mode"] == "transactions"
    amount = "d.amount" if itemized else "pp.total"
    if minimum := v["min_amount"]:
        if not re.fullmatch(r"-?[0-9]{1,12}(?:\.[0-9]{1,2})?", minimum):
            raise ValueError("Invalid minimum")
        clauses.append(f"coalesce({amount},0)>=?")
        args.append(float(minimum))
    extra = ", d.date AS transaction_date,d.amount AS transaction_amount,d.purpose" if itemized else ""
    headers = _GRANT_HEADERS + (("transaction_date", "transaction_amount", "purpose") if itemized else ())
    sql = f"""SELECT o.f_num,o.display_name AS union_name,um.candidate_ein AS matched_union_ein,
        o.affiliation,o.state AS union_state,p.period_start,p.period_end,p.latest_form_type AS form_type,
        pp.rpt_id,ca.counterparty_id,pp.name AS payee_name,cp.matched_ein AS matched_recipient_ein,
        trim(coalesce(pp.city,'') || CASE WHEN pp.city IS NOT NULL AND pp.state IS NOT NULL
             THEN ', ' ELSE '' END || coalesce(pp.state,'') || ' ' || coalesce(pp.zip,'')) AS recipient_location,
        pp.type_or_class,pp.rcpt_disb_type AS disbursement_code,{_CATEGORY} AS disbursement_category,
        pp.itemized AS itemized_amount,pp.non_itemized AS non_itemized_amount,pp.total AS total_amount{extra}
        FROM organizations o {_ACCEPTED}
        CROSS JOIN {_PAYEES}
        {(_ITEMIZED if itemized else '')}
        LEFT JOIN counterparty_assignments ca ON ca.payer_payee_row_id=pp.row_id
        LEFT JOIN counterparties cp ON cp.counterparty_id=ca.counterparty_id {_CODE}
        WHERE p.f_num=o.f_num AND {" AND ".join(clauses)}
        ORDER BY p.period_end DESC,{amount} DESC,o.display_name,pp.name,pp.row_id{',d.row_id' if itemized else ''}"""
    return sql, tuple(args), headers

_PARTY_FIELDS = (
    Field("counterparty_id", "Counterparty ID", "Copy a cp_ identifier from a candidate or grant row.", False, 27),
    _option("mode", "Detail for a selected ID", "Leave at annual totals to search for candidates.",
            ("", "Annual totals"), ("transactions", "Itemized transactions"),
            ("aliases", "Reported aliases"), ("summary", "Category totals")),
    Field("name", "Name or alias starts with", "At least three normalized characters, e.g. Example.", False),
    Field("city", "City", "Optional city contains filter for candidates.", False), _STATE,
    _ein("ein", "Matched recipient EIN"),
)
_PARTY_PAYMENTS = """FROM counterparty_assignments ca INDEXED BY idx_olms_counterparty_assignment
    CROSS JOIN payer_payee pp ON pp.row_id=ca.payer_payee_row_id AND pp.payer_payee_type=1002
    CROSS JOIN filing_periods p INDEXED BY idx_olms_period_latest_rpt ON p.latest_rpt_id=+pp.rpt_id
    CROSS JOIN filings f INDEXED BY uq_olms_filings_key ON f.rpt_id=pp.rpt_id AND f.f_num=p.f_num
       AND f.pd_covered_from IS p.period_start AND f.pd_covered_to IS p.period_end
    CROSS JOIN main.organizations o ON o.f_num=f.f_num"""


def _prefix(text):
    # Match olms.normalize_name on the two persistent indexes. A normalized
    # prefix can find multiple counterparties and never merges candidates.
    text = re.sub(r"\s+", " ", text).upper().replace("&", " AND ")
    text = re.sub(r"\bLOCAL\s+(?:NO\.?|NUMBER|#)\s*(\d+)\b", r"LOCAL \1", text)
    text = re.sub("[^A-Z0-9]+", " ", text).strip()
    if len(text) < 3:
        raise ValueError("Enter a longer name")
    return text


def _candidates(v):
    if not (v["name"] or v["ein"]) or v["mode"]:
        raise ValueError("Choose a name or EIN for a candidate search")
    clauses, args = [], []
    if v["name"]:
        term = _prefix(v["name"])
        clauses.append("""cp.counterparty_id IN (
            SELECT counterparty_id FROM counterparties WHERE canonical_name_norm>=? AND canonical_name_norm<?
            UNION SELECT counterparty_id FROM counterparty_aliases WHERE alias_norm>=? AND alias_norm<?)""")
        args.extend([term, term + "\U0010ffff"] * 2)
    if v["ein"]:
        clauses.append("cp.matched_ein=?")
        args.append(_id(v["ein"]))
    _like(v["city"], "cp.city", clauses, args)
    _state(v["state"], "cp.state", clauses, args)
    # Keep candidates seen only on superseded reports. Include only current
    # payee rows in the annual aggregates, just as in the selected-ID query.
    sql = f"""SELECT cp.counterparty_id,cp.canonical_name,cp.city,cp.state,cp.zip5,cp.matched_ein,
        cp.identity_strength,cp.occurrence_count,coalesce(sum(CASE WHEN o.f_num IS NOT NULL THEN pp.total END),0) AS total,
        count(DISTINCT o.f_num) AS unions,min(CASE WHEN o.f_num IS NOT NULL THEN p.period_end END) AS first_period,
        max(CASE WHEN o.f_num IS NOT NULL THEN p.period_end END) AS last_period
        FROM counterparties cp
        LEFT JOIN counterparty_assignments ca ON ca.counterparty_id=cp.counterparty_id
        LEFT JOIN payer_payee pp ON pp.row_id=ca.payer_payee_row_id AND pp.payer_payee_type=1002
        LEFT JOIN filing_periods p INDEXED BY idx_olms_period_latest_rpt ON p.latest_rpt_id=+pp.rpt_id
        LEFT JOIN filings f ON f.rpt_id=pp.rpt_id AND f.f_num=p.f_num
            AND f.pd_covered_from IS p.period_start AND f.pd_covered_to IS p.period_end
        LEFT JOIN main.organizations o ON o.f_num=f.f_num
        {_where(clauses)} GROUP BY cp.counterparty_id
        ORDER BY CASE WHEN upper(cp.canonical_name)=? THEN 0 ELSE 1 END,total DESC,cp.canonical_name,cp.counterparty_id"""
    args.append(v["name"].upper())
    return sql, tuple(args), tuple("""counterparty_id canonical_name city state zip5 matched_ein identity_strength
        occurrence_count total unions first_period last_period""".split())


def _party(v):
    if not v["counterparty_id"]:
        return _candidates(v)
    if any(v[k] for k in ("name", "city", "state", "ein")):
        raise ValueError("Choose candidates or an exact ID")
    finance_olms.validate(v["counterparty_id"], "counterparty")
    if v["mode"] == "transactions":
        headers = "transaction_date union_name purpose transaction_amount category f_num rpt_id"
        sql = f"""SELECT d.date AS transaction_date,o.display_name AS union_name,d.purpose,
            d.amount AS transaction_amount,{_CATEGORY} AS category,o.f_num,pp.rpt_id
            {_PARTY_PAYMENTS} {_ITEMIZED} {_CODE} WHERE ca.counterparty_id=?
            ORDER BY d.date DESC,d.amount DESC,d.row_id"""
    elif v["mode"] == "aliases":
        headers = "alias city state zip5 occurrence_count"
        sql = """SELECT alias,city,state,zip5,occurrence_count FROM counterparty_aliases
              WHERE counterparty_id=? ORDER BY occurrence_count DESC,alias,city,state,zip5"""
    elif v["mode"] == "summary":
        headers = "counterparty_id total unions first_period last_period grants political representational overhead"
        sql = f"""SELECT ca.counterparty_id,coalesce(sum(pp.total),0) AS total,count(DISTINCT o.f_num) AS unions,
            min(p.period_end) AS first_period,max(p.period_end) AS last_period,
            coalesce(sum(CASE WHEN pp.rcpt_disb_type=503 THEN pp.total END),0) AS grants,
            coalesce(sum(CASE WHEN pp.rcpt_disb_type=502 THEN pp.total END),0) AS political,
            coalesce(sum(CASE WHEN pp.rcpt_disb_type=501 THEN pp.total END),0) AS representational,
            coalesce(sum(CASE WHEN pp.rcpt_disb_type IN (504,505,506) THEN pp.total END),0) AS overhead
            {_PARTY_PAYMENTS} WHERE ca.counterparty_id=? GROUP BY ca.counterparty_id"""
    else:
        headers = """counterparty_id union_name f_num affiliation period_end category total_amount
                     itemized_amount non_itemized_amount type_or_class rpt_id"""
        sql = f"""SELECT ca.counterparty_id,o.display_name AS union_name,o.f_num,o.affiliation,p.period_end,
            {_CATEGORY} AS category,pp.total AS total_amount,pp.itemized AS itemized_amount,
            pp.non_itemized AS non_itemized_amount,pp.type_or_class,pp.rpt_id
            {_PARTY_PAYMENTS} {_CODE} WHERE ca.counterparty_id=?
            ORDER BY p.period_end DESC,pp.total DESC,o.display_name,pp.row_id"""
    return sql, (v["counterparty_id"],), tuple(headers.split())


_DIVE_FIELDS = (
    _NUM,
    Field("org_search", "Union name", "Enter a name or EIN alone to list candidates. Copy one file number for detail.",
          False),
    _ein("ein", "Matched union EIN"),
    _option("mode", "Report for a file number", "Trends and payee rankings use the latest report for each period.",
            ("", "Financial and membership trends"), ("profile", "Union profile"), ("history", "Filing history"),
            ("gaps", "Expected periods and gaps"), ("grants", "Top five grants per period"),
            ("vendors", "Top five vendors per period"), ("officers", "Top five officers and employees per period")),
)


def _dive(v):
    if sum(bool(v[k]) for k in ("f_num", "org_search", "ein")) != 1:
        raise ValueError("Enter one selector")
    mode = v["mode"]
    if not v["f_num"] or mode == "profile":
        if mode not in ("", "profile"):
            raise ValueError("Choose one file number for detail")
        if v["org_search"]:
            if len(v["org_search"]) < 3:
                raise ValueError("Enter a longer union name")
            clauses, params = [], []
            for field in ("o.display_name", "o.union_name", "o.unit_name"):
                _like(v["org_search"], field, clauses, params)
            where = " OR ".join(clauses)
        elif v["ein"]:
            where = "o.f_num IN (SELECT f_num FROM irs_matches WHERE candidate_ein=?) AND um.candidate_ein=?"
            params = [_id(v["ein"])] * 2
        else:
            where, params = "o.f_num=?", [_number(v["f_num"])]
        sql = f"""SELECT o.f_num,o.display_name,o.affiliation,o.city,o.state,o.latest_period_end,
            um.candidate_ein,um.match_status,um.match_method,um.confidence,o.terminated,o.education_scope,
            o.education_scope_reason,o.first_period_end,o.latest_report_received
            FROM organizations o {_ACCEPTED} WHERE {where}
            ORDER BY CASE WHEN upper(o.display_name)=? THEN 0 ELSE 1 END,
                     o.latest_period_end DESC,o.display_name,o.f_num"""
        return sql, (*params, v["org_search"].upper()), tuple("""f_num display_name affiliation city state
            latest_period_end candidate_ein match_status match_method confidence terminated education_scope
            education_scope_reason first_period_end latest_report_received""".split())
    if mode == "history":
        headers = """period_start period_end latest_form_type initial_receive_date due_date filing_status
                     days_late amendment_count latest_receive_date hardship terminal latest_rpt_id"""
        sql = f"""SELECT {','.join(headers.split())} FROM filing_periods
                  WHERE f_num=? ORDER BY period_end DESC,period_key"""
    elif mode == "gaps":
        headers = "period_end due_date status days_late_or_overdue reason data_as_of"
        sql = """SELECT period_end,due_date,status,days_late_or_overdue,reason,data_as_of FROM compliance_results
              WHERE f_num=? AND result_kind<>'OBSERVED' ORDER BY period_end DESC,compliance_id"""
    elif mode in ("officers", "grants", "vendors"):
        if mode == "officers":
            headers = "period_end name title total rpt_id"
            projection = """trim(coalesce(d.first_name,'') || ' ' || coalesce(d.last_name,'')) AS name,
                            d.title,d.total,f.rpt_id"""
            source = _PERIODS + " CROSS JOIN disbursements_employee_officer d ON d.rpt_id=f.rpt_id"
            rank = "d.total DESC,d.row_id"
        else:
            headers = "period_end payee_name total_amount category type_or_class rpt_id"
            projection = f"pp.name AS payee_name,pp.total AS total_amount,{_CATEGORY} AS category,pp.type_or_class,f.rpt_id"
            category = "=503" if mode == "grants" else "<>503"
            source = _PAYEES + f" AND pp.rcpt_disb_type{category}" + _CODE
            rank = "pp.total DESC,pp.name,pp.row_id"
        sql = f"""SELECT {','.join(headers.split())} FROM (
            SELECT p.period_end,{projection},row_number() OVER (PARTITION BY p.period_end ORDER BY {rank}) AS position
            FROM {source} WHERE p.f_num=?
            ) WHERE position<=5 ORDER BY period_end DESC,position"""
    else:
        headers = "f_num period_end form_type members total_receipts total_disbursements assets liabilities regular_dues"
        sql = f"""SELECT p.f_num,p.period_end,p.latest_form_type AS form_type,f.members,
            f.ttl_receipts AS total_receipts,f.ttl_disbursements AS total_disbursements,
            f.ttl_assets AS assets,f.ttl_liabilities AS liabilities,
            max(CASE WHEN r.rate_type=1101 THEN r.amount END) AS regular_dues
            FROM {_PERIODS} LEFT JOIN rates_dues_fees r ON r.rpt_id=f.rpt_id
            WHERE p.f_num=? GROUP BY p.period_key ORDER BY p.period_end DESC,p.period_key"""
    return sql, (_number(v["f_num"]),), tuple(headers.split())

_MATCH_FIELDS = (_NUM, _ein("ein", "Candidate EIN"), _SCOPE, _AFF, _STATE,
                 _option("status", "Match status", "Review candidates separately from accepted matches.",
                         ("", "All statuses"), ("MATCHED_HIGH_CONFIDENCE", "High confidence"),
                         ("MATCHED_MANUAL", "Manual acceptance"), ("CANDIDATE_REVIEW", "Candidate"),
                         ("UNMATCHED", "Unmatched"), ("REJECTED_MANUAL", "Manual rejection")),
                 Field("min_confidence", "Minimum confidence", "0 to 1, e.g. 0.90.", False, 6))
_MATCH_HEADERS = tuple("""f_num olms_name olms_city olms_state olms_zip candidate_ein irs_name irs_city
    irs_state irs_zip method name_score address_score confidence status manual_override_status affiliation
    education_scope irs_name_source irs_legal_name irs_filing_id match_version comparable_periods
    corroborated_periods evidence_report_id evidence_filing_id shared_names equal_amounts""".split())


def _matches(v):
    clauses, args = [], []
    _union_scope(v, clauses, args)
    _state(v["state"], "o.state", clauses, args)
    if v["f_num"]:
        clauses.append("m.f_num=?")
        args.append(_number(v["f_num"]))
    if v["ein"]:
        clauses.append("m.candidate_ein=?")
        args.append(_id(v["ein"]))
    if v["status"]:
        clauses.append("m.match_status=?")
        args.append(v["status"])
    if v["min_confidence"]:
        if not re.fullmatch(r"(?:0(?:\.[0-9]{1,4})?|1(?:\.0{1,4})?)", v["min_confidence"]):
            raise ValueError("Invalid confidence")
        clauses.append("coalesce(m.confidence,0)>=?")
        args.append(float(v["min_confidence"]))
    # A native match reason can contain a reviewer's free-text override note.
    sql = f"""SELECT m.f_num,m.olms_name,m.olms_city,m.olms_state,m.olms_zip,m.candidate_ein,m.irs_name,
        m.irs_city,m.irs_state,m.irs_zip,m.match_method AS method,m.name_score,m.address_score,m.confidence,
        m.match_status AS status,m.manual_override_status,o.affiliation,o.education_scope,m.irs_name_source,
        m.irs_legal_name,m.irs_filing_id,m.match_version,m.comparable_periods,m.corroborated_periods,
        m.evidence_report_id,m.evidence_filing_id,m.shared_names,m.equal_amounts
        FROM irs_matches m JOIN organizations o ON o.f_num=m.f_num {_where(clauses)}
        ORDER BY CASE m.match_status WHEN 'CANDIDATE_REVIEW' THEN 0 WHEN 'UNMATCHED' THEN 1 ELSE 2 END,
                 m.confidence DESC,o.display_name,m.candidate_ein,m.match_id"""
    return sql, tuple(args), _MATCH_HEADERS


_IMPORT_FIELDS = (
    _option("mode", "Audit view", "Source filters apply only to the source list.",
            ("", "Latest import sources"), ("summary", "Latest build totals")),
    Field("year", "Source year", "Optional year, e.g. 2025.", False, 4),
    Field("table", "Logical table", "Optional literal text within the table name.", False, 80),
)


def _imports(v):
    if v["mode"] == "summary":
        if v["year"] or v["table"]:
            raise ValueError("Build totals cannot be filtered")
        headers = """import_run_id status started_at completed_at rows_attempted rows_loaded rows_repaired
                     rows_quarantined duplicate_rows conflicting_duplicates orphan_rows"""
        sql = f"""SELECT {','.join(headers.split())} FROM import_runs
            WHERE import_run_id=(SELECT max(import_run_id) FROM main.import_runs) ORDER BY import_run_id"""
        return sql, (), tuple(headers.split())
    clauses, args = ["r.import_run_id=(SELECT max(import_run_id) FROM main.import_runs)"], []
    if v["year"]:
        if not re.fullmatch("(19|20)[0-9]{2}", v["year"]):
            raise ValueError("Invalid source year")
        clauses.append("s.source_year=?")
        args.append(int(v["year"]))
    _like(v["table"], "s.logical_table", clauses, args)
    headers = """import_run_id build_status started_at completed_at source_year logical_table data_sha256
                 schema_hash rows_attempted rows_loaded rows_repaired rows_quarantined source_status"""
    sql = f"""SELECT r.import_run_id,r.status AS build_status,r.started_at,r.completed_at,s.source_year,
        s.logical_table,s.data_sha256,s.schema_hash,s.rows_attempted,s.rows_loaded,s.rows_repaired,
        s.rows_quarantined,s.status AS source_status
        FROM import_runs r JOIN import_sources s ON r.import_run_id=s.import_run_id {_where(clauses)}
        ORDER BY s.source_year DESC,s.logical_table,s.import_source_id"""
    return sql, tuple(args), tuple(headers.split())


def _rowid_reads(columns, table):
    # SQLite requests an empty column for an INTEGER PRIMARY KEY-only read.
    # Always qualify these tables as main so the authorizer can check the schema.
    return columns | {table: columns[table] | {""}}


class UnionQueries(QueryGroup):
    queries = (
        Query(Report(TOOLS[0], "Union grants and contributions",
                     "Code 503 on the latest report for each period. Annual amounts repeat on itemized rows. "
                     "Sum only the selected measure. Matched EINs are research leads.", _GRANT_FIELDS),
              _grants, _PAYMENT_COLUMNS | _columns(irs_matches=_MATCH_KEYS, counterparties="counterparty_id matched_ein"),
              ("coalesce", "like", "upper", "trim")),
        Query(Report(TOOLS[1], "Union grantees and vendors",
                     "Search by name prefix or matched EIN, then use a counterparty ID alone for payment detail. "
                     "Check identity strength before attributing payments. Keep annual and itemized amounts separate.",
                     _PARTY_FIELDS), _party,
              _rowid_reads(_PAYMENT_COLUMNS, "organizations") | _columns(
                  counterparties="""counterparty_id canonical_name canonical_name_norm city state zip5 matched_ein
                                    identity_strength occurrence_count""",
                  counterparty_aliases="counterparty_id alias alias_norm city state zip5 occurrence_count"),
              ("coalesce", "like", "upper", "count", "sum", "min", "max")),
        Query(Report(TOOLS[2], "Union profile and trends",
                     "Review membership, finances, filing periods and compensation for one union. "
                     "Check the data date before drawing conclusions from a possible gap.", _DIVE_FIELDS),
              _dive, _columns(
                  filings="rpt_id f_num pd_covered_from pd_covered_to members ttl_receipts ttl_disbursements ttl_assets ttl_liabilities",
                  filing_periods=_FILE + """ period_key initial_receive_date due_date filing_status days_late
                      amendment_count latest_receive_date hardship terminal""",
                  organizations=_ORG + """ city union_name unit_name latest_period_end terminated
                      education_scope_reason first_period_end latest_report_received""",
                  irs_matches=_MATCH_KEYS + " match_method",
                  compliance_results="compliance_id f_num period_end due_date status days_late_or_overdue reason data_as_of result_kind",
                  payer_payee="row_id rpt_id payer_payee_type rcpt_disb_type name total type_or_class",
                  erds_codes="code_description code_name code_type code",
                  rates_dues_fees="rpt_id rate_type amount",
                  disbursements_employee_officer="rpt_id row_id first_name last_name title total"),
              ("upper", "like", "max", "row_number", "trim", "coalesce")),
        Query(Report(TOOLS[3], "Union and IRS match audit",
                     "Inspect the published crosswalk, including rejected and unresolved matches. "
                     "Manual notes stay private. An example period cannot establish identity.", _MATCH_FIELDS),
              _matches, _columns(
                  organizations=_ORG,
                  irs_matches=_MATCH_KEYS + """ olms_name olms_city olms_state olms_zip irs_name irs_city irs_state
                      irs_zip match_method name_score address_score manual_override_status irs_legal_name irs_filing_id
                      match_version comparable_periods corroborated_periods evidence_report_id evidence_filing_id
                      shared_names equal_amounts"""), ("upper", "coalesce")),
        Query(Report(TOOLS[4], "Union data quality",
                     "Review the latest build, source checksums, repairs and quarantine counts. "
                     "No files or raw records are returned.", _IMPORT_FIELDS),
              _imports, _rowid_reads(_columns(
                  import_runs="""import_run_id status started_at completed_at rows_attempted rows_loaded rows_repaired
                      rows_quarantined duplicate_rows conflicting_duplicates orphan_rows""",
                  import_sources="""import_run_id import_source_id source_year logical_table data_sha256 schema_hash
                      rows_attempted rows_loaded rows_repaired rows_quarantined status"""), "import_runs"), ("max", "like")),
    )
