"""Read-only filing index, core projection and single-EIN financial profiles.

The projection follows queries/ngo_core_data.py at e73d658. No web application,
XML resolver, external alias index or native process cache is loaded here.
"""

import re

from .module_api import Field, Report
from .module_irs import _FACTS, _NAMES, _STATES, _filers, _filters, _mode
from .module_query import Query, QueryGroup
from .query_grants import _GRANTS, _NAME, _PAYMENT, _RECIPIENT, _branch


_STATE = Field("state", "Filer state", "Optional two-letter US state code.", False, 2)
_YEARS = (
    Field("min_year", "First tax year", "One year alone selects that year.", False, 4),
    Field("max_year", "Last tax year", "Includes both endpoints.", False, 4),
)
_NAME_REPORT = Report(
    "ngo_ein_by_name", "Find EINs by organization name",
    "Search historical filings, including earlier versions. Matches are leads. "
    "Uses indexed names and stored corrections. No fuzzy, DBA or XML lookup.",
    (
        Field("q", "Organization name", "Use the filed spelling and punctuation. ASCII letter case is ignored."),
        _STATE, *_YEARS,
        Field("match", "Match", "A prefix must contain at least three characters.", False, 6,
              (("", "Exact name"), ("prefix", "Starts with"))),
        Field("distinct_ein", "Filing selection", "Most recent matching filing may differ from the current name.",
              False, 3, (("", "Newest match per EIN"), ("all", "All matching filings"))),
    ),
)
_CORE_REPORT = Report(
    "ngo_core_data_lookup", "Core financial and filing data",
    "Canonical returns. Unverified 990-EZ balance sheet totals stay blank. "
    "Some foundation calculations treat missing components as zero.",
    (Field("ein_list", "Filer EINs", "Up to 20 EINs. Or leave blank and supply a state and one tax year.", False, 240),
     _STATE, *_YEARS,
     Field("return_type", "Return type", "Filter canonical filings by form.", False, 5,
           (("", "All forms"), ("990", "990"), ("990EZ", "990-EZ"), ("990PF", "990-PF"), ("990T", "990-T"))),
     *(Field(f"{bound}_{measure}", f"{label} {measure}",
             "Whole dollars, inclusive. Missing amounts are excluded when filtered.", False, 15)
       for measure in ("revenue", "expenses") for bound, label in (("min", "Minimum"), ("max", "Maximum")))),
)
_ANNUAL_REPORT = Report(
    "nonprofit_deep_dive", "Annual financial profile",
    "Compare canonical filings, officer pay and grants. Rankings use grantor tax years, reported recipient EINs "
    "and nonzero payments. No reviewed matches. The annual percentage treats missing lobbying as zero.",
    (Field("ein", "Filer EIN", "One nine-digit EIN, with or without the hyphen.", True, 10),
     Field("view", "Profile section", "Grant rankings group by name and EIN. Identical officer rows appear once.",
           False, 12, (("", "Annual overview"), ("balance", "Income, expenses and balances"),
                       ("compensation", "Officer compensation"), ("grantors", "Top five grantors per year"),
                       ("grantees", "Top five grantees per year"))),
     *_YEARS),
)

_NAME_HEADERS = ("search_name", "org_name", "ein", "state", "website", "tax_year",
                 "filing_id", "match_score", "source")
_NAME_COLUMNS = {
    "returns": ("ein", "filing_id", "org_name", "dba_name", "state", "website", "tax_year"),
    _NAMES: ("filing_id", "ein", "legal_name"),
}


def _find(values):
    q, state = values["q"], values["state"]
    prefix = values["match"] == "prefix"
    if not q.strip() or q != q.strip() or not any(c.isalnum() for c in q) or prefix and len(q) < 3:
        raise ValueError("Invalid organization name")
    if state and (not state.isascii() or state.upper() not in _STATES):
        raise ValueError("Invalid filer state")
    years = [values[k] for k in ("min_year", "max_year") if values[k]]
    if not all(re.fullmatch(r"(?:19|20)[0-9]{2}", y) for y in years):
        raise ValueError("Invalid tax year")

    # The native name index includes superseded filings. Also seek possible
    # first lines for a split name and verify the corrected label before ranking.
    _, name, _ = _filers({_NAMES}, "ein")
    parts = {q[:m.start()].rstrip() for m in re.finditer("[ -]", q)}
    parts.discard("")
    params = [q]
    if prefix:
        seek = "r.org_name COLLATE NOCASE >= ? AND r.org_name COLLATE NOCASE < ?"
        params.extend([q, q + "\U0010ffff"])
        verify = f"substr(({name}),1,?) = ? COLLATE NOCASE"
        score, source = "NULL", "'PREFIX'"
    else:
        seek = "r.org_name COLLATE NOCASE = ?"
        params.append(q)
        verify = f"({name}) = ? COLLATE NOCASE"
        score, source = "1.0", "'SIMPLE'"
    if parts:
        seek = f"({seek}) OR r.org_name COLLATE NOCASE IN ({','.join('?' for _ in parts)})"
        params.extend(sorted(parts))
    if prefix:
        params.append(len(q))
    params.append(q)
    clauses = [f"({seek})", verify]
    if state:
        clauses.append("r.state = ?")
        params.append(state.upper())
    if years:
        clauses.append("r.tax_year BETWEEN ? AND ?")
        params.extend([int(min(years)), int(max(years))])

    latest = values["distinct_ein"] != "all"
    rank = (", row_number() OVER (PARTITION BY r.ein ORDER BY r.tax_year DESC, r.filing_id DESC) AS position"
            if latest else "")
    sql = f"""SELECT ? AS search_name, {name} AS org_name, r.ein, r.state, r.website, r.tax_year,
                     r.filing_id, {score} AS match_score, {source} AS source {rank}
              FROM returns r INDEXED BY idx_returns_org_name_nocase
              LEFT JOIN {_NAMES} n ON n.filing_id=r.filing_id AND n.ein=r.ein
              WHERE {' AND '.join(clauses)}"""
    if latest:
        sql = f"SELECT {', '.join(_NAME_HEADERS)} FROM ({sql}) WHERE position=1"
    return sql + " ORDER BY 6 DESC, 7 DESC", tuple(params), _NAME_HEADERS


# Column names and fragments in the matrix below are release constants. The
# request supplies only filter parameters. Authority never includes raw payloads.
_COMMON = """address_change_ind name_change_ind initial_return_ind final_return_ind
             amended_return_ind application_pending_ind website_address_txt"""
_EXEMPT = """organization501c3_ind organization501c_ind attr_organization501c_type_txt
             organization4947a1_not_pfind type_of_organization_corp_ind type_of_organization_trust_ind
             type_of_organization_assoc_ind type_of_organization_other_ind political_campaign_acty_ind
             lobbying_activities_ind net_assets_or_fund_balances_boyamt net_assets_or_fund_balances_eoyamt
             membership_dues_amt"""
_CORE_COLUMNS = {
    "canonical_by_ein_year": "ein filing_id tax_year return_type period_end",
    "returns": "ein filing_id tax_year org_name dba_name us_address_line1 city state zip",
    _NAMES: "filing_id ein legal_name dba_name",
    _FACTS: "filing_id ein",
    "return_header_all": "filing_id tax_period_begin_dt",
    "core_hot": "filing_id contributions total_revenue total_expenses government_grants",
    "irs990_root": f"""filing_id {_COMMON} {_EXEMPT} total_program_service_revenue_amt
        cyprogram_service_revenue_amt cyinvestment_income_amt cygrants_and_similar_paid_amt total_employee_cnt
        employee_cnt total_volunteers_cnt mission_desc activity_or_mission_desc formation_yr legal_domicile_state_cd
        other_organization_dsc cyother_revenue_amt cysalaries_comp_emp_bnft_paid_amt cytotal_prof_fndrsng_expns_amt
        cytotal_fundraising_expense_amt cyother_expenses_amt cyrevenues_less_expenses_amt total_assets_boyamt
        total_assets_eoyamt total_liabilities_boyamt total_liabilities_eoyamt""",
    "irs990_ez_root": f"""filing_id {_COMMON} {_EXEMPT} program_service_revenue_amt investment_income_amt
        grants_and_similar_amounts_paid_amt primary_exempt_purpose_txt type_of_organization_other_desc
        other_revenue_total_amt salaries_other_comp_empl_bnft_amt other_expenses_total_amt excess_or_deficit_for_year_amt""",
    "irs990_pf_root": f"""filing_id {_COMMON} total_grant_or_contri_pd_dur_yr_amt mission_desc_txt
        organization501c3_exempt_pfind organization4947a1_trtd_pfind legislative_political_acty_ind""",
    "irs990_schedule_c_root": """filing_id total_lobbying_expenditures_amt total_lobbying_expend_grp_amt
        total_direct_lobbying_amt total_grassroots_lobbying_amt media_advertisements_amt mailings_members_amt
        publications_or_broadcast_amt grants_other_organizations_amt direct_contact_legislators_amt
        rallies_demonstrations_amt other_activities_amt substantially_all_dues_nonded_ind""",
    "risk_filing_evidence": "filing_id version",
    "irs990_ez_form990_total_assets_grp": "filing_id boyamt eoyamt",
    "irs990_ez_sum_of_total_liabilities_grp": "filing_id boyamt eoyamt",
    "irs990_pf_analysis_of_revenue_and_expenses": """filing_id net_investment_income_amt contri_paid_rev_and_expnss_amt
        other_income_rev_and_expnss_amt oth_empl_slrs_wgs_rev_and_expnss_amt pension_empl_bnft_rev_and_expnss_amt
        other_expenses_rev_and_expnss_amt excess_revenue_over_expenses_amt""",
    "irs990_pf_form990_pfbalance_sheets_grp": """filing_id total_assets_boyamt total_assets_eoyamt
        total_liabilities_boyamt total_liabilities_eoyamt""",
}
_CORE_COLUMNS = {table: tuple(allowed.split()) for table, allowed in _CORE_COLUMNS.items()}
_PROFILE_COLUMNS = {
    **_CORE_COLUMNS,
    "officers": ("filing_id", "id", "person_name", "title_txt", "comp_from_org", "comp_from_related",
                 "other_compensation"),
    "grants": _GRANTS["grants"],
}
_JOIN = """
    LEFT JOIN core_hot h ON h.filing_id=c.filing_id
    LEFT JOIN irs990_root f ON f.filing_id=c.filing_id
    LEFT JOIN irs990_ez_root ez ON ez.filing_id=c.filing_id
    LEFT JOIN irs990_pf_root pf ON pf.filing_id=c.filing_id
    LEFT JOIN irs990_schedule_c_root sc ON sc.filing_id=c.filing_id
    LEFT JOIN irs990_pf_analysis_of_revenue_and_expenses pfa ON pfa.filing_id=c.filing_id
    LEFT JOIN irs990_pf_form990_pfbalance_sheets_grp bs ON bs.filing_id=c.filing_id"""
# The native importer writes v1 evidence atomically with scoped EZ totals.
# An older release can contain incorrect totals from a different XML path.
_MORE = """
    LEFT JOIN return_header_all rha ON rha.filing_id=c.filing_id
    LEFT JOIN risk_filing_evidence ev ON c.return_type='990EZ' AND ev.filing_id=c.filing_id AND ev.version=1
    LEFT JOIN irs990_ez_form990_total_assets_grp ta ON ta.filing_id=ev.filing_id
    LEFT JOIN irs990_ez_sum_of_total_liabilities_grp tl ON tl.filing_id=ev.filing_id"""
_FUNCTIONS = ("like", "upper", "trim", "coalesce", "nullif")


def _form(normal, ez=None, pf=None, t=None):
    variants = (("990EZ", ez), ("990PF", pf), ("990T", t))
    cases = " ".join(f"WHEN c.return_type LIKE '{key}%' THEN {value}"
                     for key, value in variants if value is not None)
    return f"CASE {cases} ELSE {normal} END"


def _flag(col, positive=True):
    choices = "('1','TRUE','T','YES','Y','X')" if positive else "('0','FALSE','F','NO','N')"
    return f"upper(trim(cast({col} AS TEXT))) IN {choices}"


def _yes_no(col):
    return f"CASE WHEN {_flag(col)} THEN 'Yes' WHEN {_flag(col, False)} THEN 'No' ELSE '' END"


def _exempt(alias):
    number = f"trim(cast({alias}.attr_organization501c_type_txt AS TEXT))"
    return f"""CASE WHEN {_flag(alias + '.organization501c3_ind')} THEN '501(c)(3)'
                    WHEN {_flag(alias + '.organization501c_ind')} AND coalesce({number},'')<>''
                      THEN '501(c)(' || {number} || ')'
                    WHEN {_flag(alias + '.organization4947a1_not_pfind')} THEN '4947(a)(1)' ELSE '' END"""


def _organization(alias, other):
    return f"""CASE WHEN {_flag(alias + '.type_of_organization_corp_ind')} THEN 'Corporation'
                    WHEN {_flag(alias + '.type_of_organization_trust_ind')} THEN 'Trust'
                    WHEN {_flag(alias + '.type_of_organization_assoc_ind')} THEN 'Association'
                    WHEN {_flag(alias + '.type_of_organization_other_ind')}
                      THEN coalesce(trim(cast({alias}.{other} AS TEXT)), '') ELSE '' END"""


_PF_EXEMPT = f"""CASE WHEN {_flag('pf.organization501c3_exempt_pfind')} THEN '501(c)(3)'
                      WHEN {_flag('pf.organization4947a1_trtd_pfind')} THEN '4947(a)(1)'
                      WHEN {_flag('pf.organization501c3_exempt_pfind', False)}
                       AND {_flag('pf.organization4947a1_trtd_pfind', False)}
                        THEN 'other taxable private foundation' ELSE '' END"""
_LOBBY = _form("""coalesce(sc.total_lobbying_expenditures_amt, sc.total_lobbying_expend_grp_amt,
    nullif(coalesce(sc.total_direct_lobbying_amt,0)+coalesce(sc.total_grassroots_lobbying_amt,0),0),
    nullif(coalesce(sc.media_advertisements_amt,0)+coalesce(sc.mailings_members_amt,0)
         + coalesce(sc.publications_or_broadcast_amt,0)+coalesce(sc.grants_other_organizations_amt,0)
         + coalesce(sc.direct_contact_legislators_amt,0)+coalesce(sc.rallies_demonstrations_amt,0)
         + coalesce(sc.other_activities_amt,0),0))""", pf="NULL", t="NULL")


def _projection(name, alias):
    result = {
        "ein": "c.ein", "org_name": name, "dba_name": alias, "tax_year": "c.tax_year", "return_type": "c.return_type",
        "tax_exempt_status": _form(_exempt("f"), _exempt("ez"), _PF_EXEMPT),
        "period_start": "rha.tax_period_begin_dt", "period_end": "c.period_end",
        "us_address_line1": "r.us_address_line1", "city": "r.city", "state": "r.state", "zip": "r.zip",
        "website_address_txt": _form("f.website_address_txt", "ez.website_address_txt", "pf.website_address_txt"),
        "formation_year": _form("f.formation_yr", "NULL", "NULL"),
        "legal_domicile_state_cd": _form("f.legal_domicile_state_cd", "NULL", "NULL"),
        "organization_form": _form(_organization("f", "other_organization_dsc"),
                                   _organization("ez", "type_of_organization_other_desc"), "''"),
        "mission_desc": _form("coalesce(f.mission_desc,f.activity_or_mission_desc)",
                              "ez.primary_exempt_purpose_txt", "pf.mission_desc_txt", "NULL"),
        "employees_count": _form("coalesce(f.total_employee_cnt,f.employee_cnt)", "NULL", "NULL", "NULL"),
        "volunteers_count": _form("f.total_volunteers_cnt", "NULL", "NULL", "NULL"),
        "contributions_and_grants": _form("h.contributions", pf="pfa.contri_paid_rev_and_expnss_amt"),
        "program_service_revenue": _form("coalesce(f.total_program_service_revenue_amt,f.cyprogram_service_revenue_amt)",
                                         "ez.program_service_revenue_amt", "NULL", "NULL"),
        "investment_income": _form("f.cyinvestment_income_amt", "ez.investment_income_amt",
                                   "pfa.net_investment_income_amt", "NULL"),
        "other_revenue": _form("f.cyother_revenue_amt", "ez.other_revenue_total_amt", "pfa.other_income_rev_and_expnss_amt"),
        "total_revenue": "h.total_revenue",
        "grants_paid": _form("f.cygrants_and_similar_paid_amt", "ez.grants_and_similar_amounts_paid_amt",
                             "pf.total_grant_or_contri_pd_dur_yr_amt", "NULL"),
        "salaries_comp_emp_benefits": _form("f.cysalaries_comp_emp_bnft_paid_amt", "ez.salaries_other_comp_empl_bnft_amt",
                                           "coalesce(pfa.oth_empl_slrs_wgs_rev_and_expnss_amt,0)"
                                           "+coalesce(pfa.pension_empl_bnft_rev_and_expnss_amt,0)"),
        "professional_fundraising_fees": _form("f.cytotal_prof_fndrsng_expns_amt", "NULL", "NULL"),
        "total_fundraising_expenses": _form("f.cytotal_fundraising_expense_amt", "NULL", "NULL"),
        "other_expenses": _form("f.cyother_expenses_amt", "ez.other_expenses_total_amt", "pfa.other_expenses_rev_and_expnss_amt"),
        "total_expenses": "h.total_expenses",
        "revenue_less_expenses": _form("f.cyrevenues_less_expenses_amt", "ez.excess_or_deficit_for_year_amt",
                                       "pfa.excess_revenue_over_expenses_amt"),
    }
    for base, ez in (("total_assets", "ta"), ("total_liabilities", "tl"), ("net_assets", None)):
        for when in ("boy", "eoy"):
            key = f"{base}_{when}"
            if ez:
                result[key] = _form(f"f.{key}amt", f"{ez}.{when}amt", f"bs.{key}amt")
            else:
                result[key] = _form(f"f.net_assets_or_fund_balances_{when}amt", f"ez.net_assets_or_fund_balances_{when}amt",
                                    f"coalesce(bs.total_assets_{when}amt,0)-coalesce(bs.total_liabilities_{when}amt,0)",
                                    "NULL")
    result.update(
        political_campaign_activity_ind=_form(_yes_no("f.political_campaign_acty_ind"),
                                              _yes_no("ez.political_campaign_acty_ind"), "''"),
        lobbying_activities_ind=_form(_yes_no("f.lobbying_activities_ind"), _yes_no("ez.lobbying_activities_ind"),
                                      _yes_no("pf.legislative_political_acty_ind")),
        dues_assessments_ind=_form(_yes_no("sc.substantially_all_dues_nonded_ind"), pf="''"),
        membership_dues=_form("f.membership_dues_amt", "ez.membership_dues_amt", "NULL", "NULL"),
        government_grants="h.government_grants",
        lobbying_expense=_LOBBY,
    )
    for flag in _COMMON.split()[:-1]:
        result[flag] = _form(f"f.{flag}", f"ez.{flag}", f"pf.{flag}")
    result["filing_id"] = "c.filing_id"
    return result


def _financial(values, *, section="core"):
    scope = {key: values[key] for key in ("ein_list", "min_year", "max_year", "state") if key in values}
    where, params = _filters(scope)
    if section == "core":
        if values["return_type"]:
            where += " AND c.return_type=?"
            params.append(values["return_type"])
        for measure in ("revenue", "expenses"):
            low, high = values["min_" + measure], values["max_" + measure]
            if (any(v and not re.fullmatch("[0-9]{1,15}", v) for v in (low, high))
                    or low and high and int(low) > int(high)):
                raise ValueError("Invalid financial range")
            if low or high:
                where += f" AND typeof(h.total_{measure}) IN ('integer','real')"
            for amount, op in ((low, ">="), (high, "<=")):
                if amount:
                    where += f" AND h.total_{measure}{op}?"
                    params.append(int(amount))
    source, name, alias = _filers({_NAMES, _FACTS}, _mode(scope), optional=True)
    projection = _projection(name, alias)
    if section == "overview":
        columns = ("ein org_name tax_year return_type period_end total_revenue total_expenses "
                   "revenue_less_expenses net_assets_eoy grants_paid government_grants lobbying_expense")
        projection = {key: projection[key] for key in columns.split()}
        projection["lobbying_pct_expenses"] = f"100.0 * coalesce({_LOBBY},0) / nullif(h.total_expenses,0)"
        projection["filing_id"] = "c.filing_id"
    elif section == "balance":
        columns = """ein org_name tax_year return_type period_start period_end employees_count volunteers_count
            contributions_and_grants government_grants membership_dues program_service_revenue investment_income
            other_revenue total_revenue grants_paid salaries_comp_emp_benefits professional_fundraising_fees
            total_fundraising_expenses other_expenses total_expenses revenue_less_expenses total_assets_boy
            total_assets_eoy total_liabilities_boy total_liabilities_eoy net_assets_boy net_assets_eoy filing_id"""
        projection = {key: projection[key] for key in columns.split()}
        # Derive a change only from two reported balances. Some 990-PF net
        # assets in the core projection use a zero for missing components.
        projection["net_assets_change"] = f"""CASE WHEN c.return_type NOT LIKE '990PF%'
            OR (bs.total_assets_eoyamt IS NOT NULL AND bs.total_assets_boyamt IS NOT NULL
            AND bs.total_liabilities_eoyamt IS NOT NULL AND bs.total_liabilities_boyamt IS NOT NULL)
            THEN ({projection['net_assets_eoy']})-({projection['net_assets_boy']}) END"""
    fields = ", ".join(f"{expression} AS {key}" for key, expression in projection.items())
    sql = f"""SELECT {fields} {source} {_JOIN} {'' if section == "overview" else _MORE}
              WHERE {where} ORDER BY c.ein, c.tax_year DESC, c.filing_id"""
    return sql, tuple(params), tuple(projection)


def _compensation(scope):
    where, params = _filters(scope)
    headers = tuple("""ein tax_year filing_id person_name title_txt comp_from_org comp_from_related
        other_compensation total_reported_compensation source_rows first_officer_id""".split())
    sql = f"""SELECT c.ein,c.tax_year,c.filing_id,o.person_name,o.title_txt,o.comp_from_org,
        o.comp_from_related,o.other_compensation,
        CASE WHEN coalesce(o.comp_from_org,o.comp_from_related,o.other_compensation) IS NOT NULL THEN
            coalesce(o.comp_from_org,0)+coalesce(o.comp_from_related,0)+coalesce(o.other_compensation,0)
        END AS total_reported_compensation,count(o.id) AS source_rows,min(o.id) AS first_officer_id
        FROM canonical_by_ein_year c CROSS JOIN officers o INDEXED BY idx_officers_filing
          ON o.filing_id=c.filing_id
        WHERE {where} AND o.person_name<>''
        GROUP BY c.ein,c.tax_year,c.filing_id,o.person_name,o.title_txt,o.comp_from_org,
                 o.comp_from_related,o.other_compensation
        ORDER BY c.tax_year DESC,total_reported_compensation DESC,o.person_name,first_officer_id"""
    return sql, tuple(params), headers


def _rankings(scope, incoming):
    # Group actual payment rows, never the combined report's display-level
    # duplicates. A recipient need not have filed a return in the grantor's year.
    columns = {"ein": "g.recipient_ein" if incoming else "c.ein", "tax_year": "c.tax_year",
               "counterparty_ein": "c.ein" if incoming else "g.recipient_ein",
               "counterparty_name": _NAME if incoming else _RECIPIENT["recipient_name"],
               "filing_id": "c.filing_id", **{k: _PAYMENT[k] for k in ("cash_amount", "noncash_amount", "total_amount")}}
    raw, params = _branch(scope, incoming, columns, "")
    headers = tuple("""ein tax_year direction position counterparty_ein counterparty_name total_amount
        cash_amount noncash_amount grant_count filing_id first_grant_id""".split())
    sql = f"""SELECT {', '.join(headers)} FROM (
        SELECT ein,tax_year,'{"received" if incoming else "paid"}' AS direction,
               row_number() OVER (PARTITION BY tax_year ORDER BY sum(total_amount) DESC,
                    counterparty_name,counterparty_ein,min(grant_id)) AS position,
               counterparty_ein,counterparty_name,sum(total_amount) AS total_amount,
               sum(cash_amount) AS cash_amount,sum(noncash_amount) AS noncash_amount,
               count(grant_id) AS grant_count,filing_id,min(grant_id) AS first_grant_id
        FROM ({raw}) WHERE total_amount<>0 AND tax_year IS NOT NULL
        GROUP BY ein,tax_year,counterparty_ein,counterparty_name,filing_id)
        WHERE position<=5 ORDER BY tax_year DESC,position"""
    return sql, tuple(params), headers


def _annual(values):
    if not re.fullmatch(r"[0-9]{2}-?[0-9]{7}", values["ein"]):
        raise ValueError("Supply one EIN")
    scope = dict(ein_list=values["ein"], min_year=values["min_year"], max_year=values["max_year"])
    view = values["view"]
    if view == "compensation":
        return _compensation(scope)
    if view in ("grantors", "grantees"):
        return _rankings(scope, view == "grantors")
    return _financial(scope, section=view or "overview")


class FilerQueries(QueryGroup):
    queries = (
        Query(_NAME_REPORT, _find, _NAME_COLUMNS, ("coalesce", "nullif", "substr", "row_number")),
        Query(_CORE_REPORT, _financial, _CORE_COLUMNS, (*_FUNCTIONS, "typeof")),
        Query(_ANNUAL_REPORT, _annual, _PROFILE_COLUMNS, (*_FUNCTIONS, "row_number", "sum", "min", "count")),
    )
