"""EIN-scoped grant payments and Schedule C on the closed IRS snapshot.

These are the reported-recipient branches of ngo_grants_out/in/io. Read the
compatibility projection directly from the approved tables. Do not open a
review store or treat a proposed recipient correction as a reported match.
"""

import re

from .module_api import Field, Report
from .module_irs import _FACTS, _NAMES, _filers, _filters
from .module_query import Query, QueryGroup


_EIN = "Up to 20 nine-digit EINs separated by spaces or commas."
_YEARS = (
    Field("min_year", "First tax year", "One year by itself selects only that year.", False, 4),
    Field("max_year", "Last tax year", "Both endpoints are included.", False, 4),
)
_BASE = {
    "canonical_by_ein_year": ("ein", "filing_id", "tax_year", "return_type"),
    "returns": ("ein", "filing_id", "org_name", "dba_name", "state"),
    _NAMES: ("ein", "filing_id", "legal_name", "dba_name"),
    _FACTS: ("ein", "filing_id"),
}
_GRANTS = {
    **_BASE,
    "canonical_by_ein_year": (*_BASE["canonical_by_ein_year"], "period_end", "return_ts"),
    "returns": (*_BASE["returns"], "city", "zip"),
    "grants": tuple("""id filing_id recipient_ein business_name_line1_txt business_name_line2_txt
        us_city_nm foreign_city_nm us_state_abbreviation_cd foreign_province_or_state_nm
        foreign_country_cd cash_grant_amt non_cash_assistance_amt purpose_of_grant_txt""".split()),
}
_SOURCE, _NAME, _DBA = _filers({_NAMES, _FACTS}, "ein")


def _where(values, state=""):
    # Shared EIN syntax, inclusive tax years, state validation and binding.
    return _filters(dict(ein_list=values["ein_list"], min_year=values["min_year"],
                         max_year=values["max_year"], state=state))


def _select(columns):
    return ", ".join(f"{expr} AS {key}" for key, expr in columns.items())


_FILER = {"ein": "r.ein", "org_name": _NAME, "dba_name": _DBA,
          "city": "r.city", "state": "r.state", "zip": "r.zip"}
_FILING = {"tax_year": "c.tax_year", "return_type": "c.return_type",
           "period_end": "c.period_end", "filing_id": "c.filing_id"}
# Same semantics as grants_compat_v1, including blank vs NULL address fields.
_RECIPIENT = {
    "recipient_ein": "g.recipient_ein",
    "recipient_name": """trim(coalesce(g.business_name_line1_txt,'') ||
        CASE WHEN g.business_name_line2_txt IS NOT NULL AND g.business_name_line2_txt<>''
        THEN ' '||g.business_name_line2_txt ELSE '' END)""",
    "recipient_city": "coalesce(g.us_city_nm,g.foreign_city_nm)",
    "recipient_state": "coalesce(g.us_state_abbreviation_cd,g.foreign_province_or_state_nm)",
    "recipient_country": """CASE WHEN g.us_state_abbreviation_cd IS NOT NULL
        AND g.us_state_abbreviation_cd<>'' THEN 'US' ELSE g.foreign_country_cd END""",
}
_PAYMENT = {
    "cash_amount": "g.cash_grant_amt", "noncash_amount": "g.non_cash_assistance_amt",
    "total_amount": "coalesce(g.cash_grant_amt,0) + coalesce(g.non_cash_assistance_amt,0)",
    "purpose": "g.purpose_of_grant_txt",
}
_PAID = {**{"filer_" + key: val for key, val in _FILER.items()}, **_FILING, **_RECIPIENT, **_PAYMENT}
_RECEIVED = {**_RECIPIENT, **{"grantor_" + key: val for key, val in _FILER.items()}, **_FILING, **_PAYMENT}
_LATEST = f"""(SELECT {_NAME} {_SOURCE} WHERE c.ein=matched.filer_ein
               ORDER BY c.tax_year DESC, c.return_ts DESC LIMIT 1)"""
_COMBINED = {"filer_ein": "filer_ein", "filer_org_name": "filer_org_name", "latest_filer_org_name": _LATEST,
             **{key: key for key in _PAID}}
_PAID_ORDER = "filer_ein, tax_year DESC, total_amount DESC, recipient_name, recipient_ein"
_RECEIVED_ORDER = "recipient_ein, tax_year DESC, total_amount DESC, grantor_org_name, grantor_ein"


def _branch(values, received, columns, state):
    where, params = _where(values, state)
    if received:
        # Force the recipient index first. A canonical-first scan is prohibitive
        # on the full database. Reject any change to the shared predicate shape
        # that could accidentally leave a filer filter on an incoming payment.
        prefix = "FROM canonical_by_ein_year c "
        if (not _SOURCE.startswith(prefix) or not where.startswith("c.ein IN (")
                or state and "r.state = ?" not in where):
            raise RuntimeError("Unexpected recipient lookup")
        source = """FROM grants g INDEXED BY idx_grants_recipient_ein
                    CROSS JOIN canonical_by_ein_year c INDEXED BY idx_cby_filing_id
                    ON c.filing_id=g.filing_id """ + _SOURCE.removeprefix(prefix)
        where = where.replace("c.ein IN", "g.recipient_ein IN")
        where = where.replace("r.state =", _RECIPIENT["recipient_state"] + " =")
    else:
        source = _SOURCE + " CROSS JOIN grants g INDEXED BY idx_grants_filing_id ON g.filing_id=c.filing_id"
    return f"SELECT {_select(columns)}, g.id AS grant_id, {int(received)} AS side {source} WHERE {where}", params


def _payment(values, received):
    columns, order = (_RECEIVED, _RECEIVED_ORDER) if received else (_PAID, _PAID_ORDER)
    sql, params = _branch(values, received, columns, values["state"])
    keys = (*columns, "grant_id")
    return f"SELECT {', '.join(keys)} FROM ({sql}) ORDER BY {order}, grant_id", tuple(params), keys


def _combined(values):
    mode = values["mode"] or "both"
    parts, params = [], []
    for received, state in ((False, "filer_state"), (True, "recipient_state")):
        if mode == ("paid" if received else "received"):
            if values[state]:
                raise ValueError("Choose a state for the selected direction")
            continue
        sql, bound = _branch(values, received, _PAID, values[state])
        parts.append(sql)
        params.extend(bound)
    # Match the native combined report's row equality, including amount,
    # purpose and filing. Keep the distinct source count and both directions.
    # Raw mode preserves every payment ID even when the display rows coincide.
    # Latest name depends only on the grouped filer EIN. Resolve it after
    # grouping so that repeated payments need only one additional lookup.
    columns = _select(_COMBINED)
    if values["dedupe"] == "off":
        details = "grant_id, CASE side WHEN 0 THEN 'Paid' ELSE 'Received' END AS direction"
        tail, extra = "ORDER BY side, " + _PAID_ORDER + ", grant_id", ("grant_id", "direction")
    else:
        details = """min(grant_id) AS first_grant_id,
            CASE WHEN min(side)<>max(side) THEN 'Both' WHEN min(side)=0 THEN 'Paid' ELSE 'Received' END AS direction,
            count(DISTINCT grant_id) AS payment_count"""
        tail = f"GROUP BY {', '.join(_PAID)} ORDER BY min(side), {_PAID_ORDER}, first_grant_id"
        extra = ("first_grant_id", "direction", "payment_count")
    sql = f"SELECT {columns}, {details} FROM ({' UNION ALL '.join(parts)}) matched {tail}"
    return sql, tuple(params), (*_COMBINED, *extra)


# The native Schedule C report uses several overlapping activity flags. The
# amount threshold checks 14 reported fields independently of the mode.
_ROOT = ("filing_id", "political_campaign_acty_ind", "lobbying_activities_ind",
         "organization501c3_ind", "organization501c_ind", "attr_organization501c_type_txt")
_PF = ("legislative_political_acty_ind", "more_than100_spent_ind", "form1120_pol_filed_ind",
       "influence_legislation_ind", "influence_election_ind")
_POLITICAL = ("political_expenditures_amt", "expended527_activities_amt", "total_exempt_function_expend_amt")
_LOBBY = ("total_lobbying_expenditures_amt", "total_lobbying_expend_grp_amt", "total_direct_lobbying_amt",
          "total_grassroots_lobbying_amt", "lobbying_nontaxable_amt", "grassroots_nontaxable_amt")
_LIMITS = ("lobbying_ceiling_amt", "grassroots_ceiling_amt", "lobbying_excess_amt", "lobbying_grassroots_excess_amt")
_CHANNELS = ("media_advertisements", "mailings_members", "publications_or_broadcast",
             "grants_other_organizations", "direct_contact_legislators", "rallies_demonstrations", "other_activities")
_DUES = ("dues_assessments_amt", "non_deductible_lbbyng_pltcl_cy_amt", "non_deductible_lbbyng_pltcl_tot_amt",
         "aggregate_reported_dues_ntc_amt", "carried_over_amt")
_BREAKDOWN = (*_LOBBY, *_LIMITS, "volunteers_ind", "paid_staff_or_management_ind",
              *(name + suffix for name in _CHANNELS for suffix in ("_ind", "_amt")),
              "not_described_section501c3_ind", "substantially_all_dues_nonded_ind", *_DUES)
_ACTIVITY = {
    **_BASE,
    "irs990_root": _ROOT,
    "irs990_ez_root": _ROOT,
    "irs990_pf_root": ("filing_id", "organization501c3_exempt_pfind", "organization4947a1_trtd_pfind", *_PF),
    "irs990_schedule_c_root": ("filing_id", *_POLITICAL, "form1120_pol_filed_ind", *_BREAKDOWN),
    "irs990_schedule_c_supplemental_info": ("filing_id", "id", "form_and_line_reference_desc", "explanation_txt"),
}


def _truth(column):
    return f"upper(trim(coalesce({column},''))) IN ('X','1','TRUE','T','YES','Y')"


def _flag(column):
    value = f"coalesce(f990.{column},ez.{column})"
    return f"CASE WHEN {_truth(value)} THEN 'Yes' WHEN {value} IS NOT NULL THEN 'No' ELSE '' END"


def _section(root):
    subtype = f"trim({root}.attr_organization501c_type_txt)"
    return f"""CASE WHEN {_truth(root + '.organization501c3_ind')} THEN '501(c)(3)'
        WHEN {_truth(root + '.organization501c_ind')} AND {subtype}<>''
        THEN '501(c)('||{subtype}||')' ELSE '' END"""


def _conditions(flags, amounts=()):
    return "(" + " OR ".join([*map(_truth, flags), *(f"coalesce(sc.{k},0)<>0" for k in amounts)]) + ")"


_MODES = {
    "political": _conditions(("f990.political_campaign_acty_ind,ez.political_campaign_acty_ind",
                              "sc.form1120_pol_filed_ind,pf.form1120_pol_filed_ind",
                              "pf.more_than100_spent_ind", "pf.influence_election_ind"), _POLITICAL),
    "lobbying": _conditions(("f990.lobbying_activities_ind,ez.lobbying_activities_ind,pf.legislative_political_acty_ind",
                             "pf.influence_legislation_ind", "sc.volunteers_ind", "sc.paid_staff_or_management_ind",
                             *(f"sc.{name}_ind" for name in _CHANNELS)), (*_LOBBY, "direct_contact_legislators_amt")),
    "proxy_dues": _conditions(("sc.substantially_all_dues_nonded_ind",), _DUES),
    "pf_flags": "c.return_type LIKE '990PF%' AND " + _conditions(tuple("pf." + col for col in _PF)),
}
_SUMMARY = "trim(" + " || ".join(
    f"CASE WHEN {expr} THEN '{label}' || char(59) || ' ' ELSE '' END"
    for expr, label in zip(_MODES.values(), ("political", "lobbying", "dues/proxy-tax", "990-PF flags"), strict=True)
) + ")"
_EXPENSE = """coalesce(sc.total_lobbying_expenditures_amt,sc.total_lobbying_expend_grp_amt,
    nullif(coalesce(sc.total_direct_lobbying_amt,0)+coalesce(sc.total_grassroots_lobbying_amt,0),0),
    nullif(""" + "+".join(f"coalesce(sc.{k}_amt,0)" for k in _CHANNELS) + ",0))"
_SUPP = """FROM irs990_schedule_c_supplemental_info s INDEXED BY idx_schedule_c_supp_filing
           WHERE s.filing_id=c.filing_id"""
_COLUMNS = {
    "ein": "c.ein", "org_name": _NAME, "dba_name": _DBA, "tax_year": "c.tax_year",
    "return_type": "c.return_type", "state": "r.state",
    "tax_exempt_status": f"""CASE WHEN c.return_type LIKE '990PF%' THEN
        CASE WHEN {_truth('pf.organization501c3_exempt_pfind')} THEN '501(c)(3)'
             WHEN {_truth('pf.organization4947a1_trtd_pfind')} THEN '4947(a)(1)' ELSE '' END
        WHEN c.return_type LIKE '990EZ%' THEN {_section('ez')} ELSE {_section('f990')} END""",
    "filing_id": "c.filing_id", "activity_summary": _SUMMARY,
    "political_campaign_activity_ind": _flag("political_campaign_acty_ind"),
    "lobbying_activities_ind": _flag("lobbying_activities_ind"),
    **{"pf_" + col: "pf." + col for col in _PF},
    **{col: "sc." + col for col in _POLITICAL},
    "form1120_pol_filed_ind": "sc.form1120_pol_filed_ind",
    "calculated_lobbying_expense": _EXPENSE,
    **{col: "sc." + col for col in _BREAKDOWN},
    "schedule_c_supplemental_count": f"(SELECT count(s.id) {_SUPP})",
    "schedule_c_explanations": f"""coalesce((SELECT substr(group_concat(line,' || '),1,2000) FROM (
        SELECT trim(coalesce(s.form_and_line_reference_desc,'') ||
          CASE WHEN coalesce(s.form_and_line_reference_desc,'')<>'' AND coalesce(s.explanation_txt,'')<>''
          THEN ': ' ELSE '' END || coalesce(s.explanation_txt,'')) AS line
        {_SUPP} ORDER BY s.id)), '')""",
}


def _activity(values):
    where, params = _where(values)
    mode = values["activity_mode"] or "any"
    if mode != "all_rows":
        condition = " OR ".join(_MODES.values()) if mode == "any" else _MODES[mode]
        where += f" AND ({condition})"
    amount = values["min_amount"]
    if amount:
        if not re.fullmatch(r"[0-9]{1,13}(?:\.[0-9]{1,2})?", amount):
            raise ValueError("Invalid minimum amount")
        columns = (*_POLITICAL, *_LOBBY, "direct_contact_legislators_amt", *_DUES[:-1])
        where += " AND (" + " OR ".join(f"coalesce(sc.{key},0)>=?" for key in columns) + ")"
        params.extend([float(amount)] * len(columns))
    sql = f"""SELECT {_select(_COLUMNS)} {_SOURCE}
        LEFT JOIN irs990_root f990 ON f990.filing_id=c.filing_id
        LEFT JOIN irs990_ez_root ez ON ez.filing_id=c.filing_id
        LEFT JOIN irs990_pf_root pf ON pf.filing_id=c.filing_id
        LEFT JOIN irs990_schedule_c_root sc ON sc.filing_id=c.filing_id
        WHERE {where} ORDER BY c.tax_year DESC, c.ein, r.org_name, c.filing_id"""
    return sql, tuple(params), tuple(_COLUMNS)


_NAMES_SQL = ("coalesce", "nullif", "trim")
_GRANT_MODES = (("", "Both"), ("paid", "Paid"), ("received", "Received"))
_ACTIVITY_MODES = (("", "Any activity"), ("lobbying", "Lobbying"), ("political", "Campaign or 527"),
                   ("proxy_dues", "Dues or proxy tax"), ("pf_flags", "990-PF flags"),
                   ("all_rows", "Include filings without activity"))


class GrantQueries(QueryGroup):
    queries = (
        Query(Report("ngo_grants_out", "Grants paid",
                     "Payments from canonical filings by tax year. Recipient details are reported values.",
                     (Field("ein_list", "Filer EINs", _EIN, True, 240), *_YEARS,
                      Field("state", "Filer state", "Optional two-letter US code.", False, 2))),
              lambda values: _payment(values, False), _GRANTS, _NAMES_SQL),
        Query(Report("ngo_grants_in", "Grants received",
                     "Match the recipient EIN reported by the grantmaker. Missing or incorrect EINs can omit payments.",
                     (Field("ein_list", "Recipient EINs", _EIN, True, 240), *_YEARS,
                      Field("state", "Recipient state", "Optional two-letter US code.", False, 2))),
              lambda values: _payment(values, True), _GRANTS, _NAMES_SQL),
        Query(Report("ngo_grants_io", "Grants paid and received",
                     "Compare both directions by reported EIN. Identical rows may represent distinct payments. "
                     "Check payment counts before adding amounts.",
                     (Field("ein_list", "EINs", _EIN, True, 240), *_YEARS,
                      Field("mode", "Direction", "Paid rows appear first.", False, 8, _GRANT_MODES),
                      Field("filer_state", "Filer state", "Only on paid rows. Two-letter US code.", False, 2),
                      Field("recipient_state", "Recipient state", "Only on received rows. Two-letter US code.", False, 2),
                      Field("dedupe", "Duplicates", "Raw rows can repeat one ID in both directions.", False, 3,
                            (("", "Group identical rows"), ("off", "Show each match"))))),
              _combined, _GRANTS, (*_NAMES_SQL, "min", "max", "count")),
        Query(Report("lobbying_political_activity", "Lobbying and political activity",
                     "Schedule C and 990, EZ and PF indicators. Blank fields differ from zero. "
                     "Explanation text is limited to 2,000 characters per filing.",
                     (Field("ein_list", "Filer EINs", _EIN, True, 240), *_YEARS,
                      Field("activity_mode", "Activity", "One filing can meet several criteria.",
                            False, 10, _ACTIVITY_MODES),
                      Field("min_amount", "Minimum amount", "USD in any of 14 selected fields. Zero includes missing amounts.",
                            False, 16))),
              _activity, _ACTIVITY, (*_NAMES_SQL, "upper", "char", "like", "substr", "count", "group_concat")),
    )
