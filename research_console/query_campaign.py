"""CFOR filer and address reports. Only public default-scope transaction rows."""

from dataclasses import replace
import re

from . import cfor_matching
from .module_api import Field, Report
from .module_committees import _VISIBLE, _columns, _day, _id
from .module_query import Query, QueryGroup


_FILER_IDS = Field("filer_ids", "Filer IDs", "Up to 20 IDs. Separate with spaces or commas. Keep leading zeros.",
                   maximum=300)
_DATES = (
    Field("start_date", "First transaction date", "YYYY-MM-DD", False, 10),
    Field("end_date", "Last transaction date", "YYYY-MM-DD", False, 10),
)
_MINIMUM = Field("min_amount", "Minimum transaction amount", "Dollars before grouping.", False, 16)
_LOCATION = (
    Field("zip5", "ZIP code", "Five digits, including leading zeros.", False, 5),
    Field("house_number", "House number", "Exact normalized house number.", False, 32),
    Field("street_name", "Street name contains", "Use the parsed street name.", False),
    Field("city", "City contains", "Use a recorded spelling.", False),
    Field("state", "State", "Two-letter abbreviation.", False, 2),
)
_LOOKUP = Report("filer_lookup", "Find filer IDs", "A committee may have several historical names. "
                 "Counts and totals come from the published filer directory.", (
                     Field("filer_name", "Filer name", "At least two normalized characters."),
                     Field("search_type", "Match", "Ignores case and most punctuation.", False, 11,
                           (("", "Starts with"), ("exact", "Exact normalized name"))),
                 ))
_YEAR = Report("filer_year_summary", "Annual totals by transaction type",
               "Current disclosed transactions by filer and transaction year. "
               "The name comes from the latest matching transaction in that year.", (
                   _FILER_IDS,
                   Field("filer_name", "Filer name contains", "Limits the transactions included in the totals.", False),
                   Field("min_year", "First year", "One year alone selects that year.", False, 4),
                   Field("max_year", "Last year", "Includes both endpoints.", False, 4),
               ))
_FLOW = Report("filer_money_flow_summary", "Money in and out by reported name",
               "Current disclosed transactions grouped by filer ID, filer name, contributor or payee, and direction. "
               "A shared spelling does not establish identity.", (
                   _FILER_IDS,
                   Field("direction", "Direction", "Each recorded direction stays separate.", False, 9,
                         (("", "All directions"), ("money_in", "Money in"), ("money_out", "Money out"))),
                   *_DATES, _MINIMUM,
               ))
_ADDRESS = Report("address_search", "Transactions by address",
                  "Supply a filer ID, ZIP code or house number. Current disclosed transactions only. "
                  "Parsed addresses can be incomplete and shared by unrelated parties.", (
                      replace(_FILER_IDS, required=False), *_LOCATION,
                      Field("full_address", "Full address contains", "Normalized address text.", False),
                      Field("street_type", "Street type", "Parsed abbreviation such as st, ave or rd.", False, 16),
                      Field("subtype", "Transaction subtype", "Exact recorded label, e.g. Cash Contribution.", False),
                      *_DATES, _MINIMUM,
                  ))
_ENTITY = Report("entity_summary", "Repeated names and addresses",
                 "Supply a name, house number or ZIP code. Group current disclosed non-miscellaneous transactions "
                 "by the reported name, employer, occupation and address. Each group is a lead.", (
                     Field("entity", "Contributor or payee", "Exact normalized name. May omit initials and suffixes.",
                           False),
                     *_LOCATION,
                     Field("book_type", "Book type contains", "For example, Individual.", False),
                     Field("employer", "Employer contains", "The employer is a reported affiliation.", False),
                     Field("occupation", "Occupation contains", "Use the reported spelling.", False),
                     Field("min_count", "Minimum transactions", "Whole number.", False, 9),
                     Field("min_total", "Minimum total", "Combined amount in dollars.", False, 16),
                 ))

# SQL fragments, table columns and subtype names come from reviewed native
# reports. Search values never become identifiers, format strings or SQL.
_BASE = """is_default_visible is_active_current version_rank is_complete is_deleted
           source_nondisclosure_rsn tran_date_iso amount_num"""
_DIRECTORY = "filer_id filer transaction_count first_tran_date last_tran_date total_money_in total_money_out"
_YEAR_FIELDS = "filer_id filer tran_year total_transactions"
_FLOW_FIELDS = "filer_id filer contributor_payee transaction_direction transaction_count total_amount"
_SUBTYPES = (
    "Cash Contribution", "Cash Expenditure", "In-Kind Contribution", "Personal Expenditure for Reimbursement",
    "Miscellaneous Other Receipt", "Miscellaneous Other Disbursement", "Items Sold at Fair Market Value",
    "Account Payable", "Return or Refund of Contribution", "Refunds and Rebates", "Lost or Returned Check",
    "Loan Received (Non-Exempt)", "Loan Payment (Non-Exempt)", "In-Kind/Forgiven Personal Expenditures",
    "Cash Balance Adjustment", "Loan Forgiven (Non-Exempt)", "In-Kind/Forgiven Account Payable",
    "Account Payable Rescinded", "Personal Expenditure Balance Adjustment", "Miscellaneous Account Receivable",
    "Loan Received (Exempt)", "Loan Payment (Exempt)", "Nonpartisan Activity", "Unexpended Agent Balance",
)
_YEAR_TOTALS = tuple(re.sub("[^a-z]+", "_", v.lower().replace(" at ", " ")).rstrip("_") for v in _SUBTYPES)
_ADDRESS_FIELDS = """tran_id original_id tran_status tran_date_iso filer_id filer contributor_payee book_type
                     subtype amount aggregate_amount transaction_direction contributor_payee_committee_id emp_name
                     occupation city state zip5 addr_line1 addr_line2 purpose_codes purpose_desc filed_date_iso
                     source_line_number source_process_status is_deleted is_complete addr_house_number addr_predir
                     addr_street_name addr_street_type addr_postdir addr_unit_type addr_unit_number addr_parse_confidence"""
_RAW = {"amount": "amount_num", "aggregate_amount": "aggregate_amount_num",
        "occupation": "occptn_txt", "purpose_desc": "purp_desc"}
_ADDRESS_COLUMNS = " ".join(_RAW.get(k, k) for k in _ADDRESS_FIELDS.split())
_ENTITY_FIELDS = """entity_name_norm contributor_payee book_type transaction_count first_tran_date last_tran_date
                    total_amount emp_name occupation city_norm state_norm zip5 address_full_norm addr_house_number
                    addr_street_name addr_street_type"""
# Same grouping as CFOR scripts/build_database.py:create_helper_tables. The
# helper omits the disclosure marker, so group the eligible records directly.
_GROUP = """contributor_payee_name_norm contributor_payee_norm contributor_payee book_type
            emp_name emp_name_norm occptn_txt occupation_norm address_full_norm addr_house_number
            addr_predir addr_street_name addr_street_type addr_postdir addr_unit_type addr_unit_number
            city_norm state_norm zip5""".split()


def _allowed(names):
    return {"transactions_all": _columns(_BASE + " " + names)}


def _normalized(value):
    result = cfor_matching.text(value)
    if not result:
        raise ValueError("Expected searchable text")
    return result


def _amount(value):
    if not re.fullmatch(r"-?[0-9]{1,12}(?:\.[0-9]{1,2})?", value):
        raise ValueError("Invalid amount")
    return float(value)


def _lookup(values):
    name = _normalized(values["filer_name"])
    if len(name) < 2:
        raise ValueError("Enter a longer filer name")
    if values["search_type"] == "exact":
        where, params = "filer_norm=?", (name,)
    else:
        where, params = "filer_norm>=? AND filer_norm<?", (name, name + "\U0010ffff")
    sql = f"""SELECT filer_id AS filer_id, filer AS filer, transaction_count AS transaction_count,
                     first_tran_date AS first_tran_date, last_tran_date AS last_tran_date,
                     round(total_money_in,2) AS total_money_in, round(total_money_out,2) AS total_money_out
              FROM filers INDEXED BY idx_filers_norm WHERE {where}
              ORDER BY CASE WHEN filer_norm=? THEN 0 ELSE 1 END, transaction_count DESC, filer, filer_id, rowid"""
    return sql, (*params, name), tuple(_DIRECTORY.split())


def _filters(values):
    clauses, params = [_VISIBLE], []
    if values.get("filer_ids"):
        ids = re.split("[ ,;]+", values["filer_ids"].strip())
        if len(ids) > 20 or not all(_id(number) for number in ids):
            raise ValueError("Invalid filer IDs")
        clauses.append("t.filer_id IN (" + ",".join("?" for _ in ids) + ")")
        params.extend(ids)
    for field, op in (("start_date", ">="), ("end_date", "<=")):
        if value := values.get(field):
            _day(value)
            clauses.append(f"t.tran_date_iso {op} ?")
            params.append(value)
    if values.get("start_date") and values.get("end_date") and values["start_date"] > values["end_date"]:
        raise ValueError("Invalid date range")
    if value := values.get("min_amount"):
        clauses.append("t.amount_num>=?")
        params.append(_amount(value))
    return clauses, params


def _year(values):
    clauses, params = _filters(values)
    clauses.append("t.tran_date_iso IS NOT NULL")
    if values["filer_name"]:
        clauses.append("t.filer_norm LIKE ?")
        params.append("%" + _normalized(values["filer_name"]) + "%")
    years = [values[k] for k in ("min_year", "max_year") if values[k]]
    if years:
        if not all(re.fullmatch("(?:19|20)[0-9]{2}", y) for y in years):
            raise ValueError("Invalid transaction year")
        clauses.extend(("t.tran_date_iso>=?", "t.tran_date_iso<?"))
        params.extend([min(years), str(int(max(years)) + 1)])
    totals = ", ".join(f"sum(CASE WHEN t.subtype=? THEN t.amount_num ELSE 0 END) AS {name}"
                       for name in _YEAR_TOTALS)
    headers = (*_YEAR_FIELDS.split(), *_YEAR_TOTALS)
    # As in filer_year_summary._SQL_TEMPLATE, SQLite takes the bare name
    # from the row supplying the single MAX. Break exact ties by source ID.
    sql = f"""SELECT {', '.join(headers)} FROM (
        SELECT t.filer_id AS filer_id, t.filer AS filer, substr(t.tran_date_iso,1,4) AS tran_year,
               count(*) AS total_transactions, {totals},
               max(t.tran_date_iso || char(1) || coalesce('+' || t.filed_date_iso,'')
                   || char(1) || coalesce('+' || t.tran_id,'') || char(1) || t.source_record_id) AS latest_key
        FROM transactions_all t INDEXED BY idx_filer_id WHERE {' AND '.join(clauses)}
        GROUP BY t.filer_id, tran_year) ORDER BY filer_id, tran_year"""
    return sql, (*_SUBTYPES, *params), headers


def _flow(values):
    clauses, params = _filters(values)
    if values["direction"]:
        clauses.append("t.transaction_direction=?")
        params.append(values["direction"])
    sql = f"""SELECT t.filer_id AS filer_id, t.filer AS filer, t.contributor_payee AS contributor_payee,
                     t.transaction_direction AS transaction_direction, count(*) AS transaction_count,
                     sum(t.amount_num) AS total_amount
              FROM transactions_all t INDEXED BY idx_filer_id WHERE {' AND '.join(clauses)}
              GROUP BY t.filer_id, t.filer, t.contributor_payee, t.transaction_direction
              ORDER BY total_amount DESC, 1, 2, 3, 4"""
    return sql, tuple(params), tuple(_FLOW_FIELDS.split())


def _location(values):
    clauses, params = _filters(values)
    if values["zip5"]:
        if not re.fullmatch("[0-9]{5}", values["zip5"]):
            raise ValueError("Expected a five-digit ZIP code")
        clauses.append("t.zip5=?")
        params.append(values["zip5"])
    if values["state"]:
        if not re.fullmatch("[a-zA-Z]{2}", values["state"]):
            raise ValueError("Expected two letters")
        clauses.append("t.state_norm=?")
        params.append(values["state"].upper())
    for attr, column in (("house_number", "addr_house_number"), ("street_type", "addr_street_type")):
        if value := values.get(attr):
            clauses.append(f"t.{column}=?")
            params.append(_normalized(value))
    for attr, column in (("city", "t.city_norm"), ("street_name", "t.addr_street_name"),
                         ("full_address", "t.address_full_norm"), ("book_type", "lower(t.book_type)"),
                         ("employer", "t.emp_name_norm"), ("occupation", "t.occupation_norm")):
        if value := values.get(attr):
            clauses.append(f"{column} LIKE ?")
            params.append("%" + _normalized(value) + "%")
    for field, index in (("filer_ids", "idx_filer_id"), ("entity", "idx_contributor_name_norm"),
                         ("house_number", "idx_address_parts"), ("zip5", "idx_zip5")):
        if values.get(field):
            return index, clauses, params
    raise ValueError("A selective address or identity filter is required")


def _address(values):
    index, clauses, params = _location(values)
    if values["subtype"]:
        clauses.append("t.subtype=?")
        params.append(values["subtype"])
    headers = tuple(_ADDRESS_FIELDS.split())
    fields = ", ".join(f"t.{_RAW.get(k, k)} AS {k}" for k in headers)
    sql = f"""SELECT {fields} FROM transactions_all t INDEXED BY {index}
              WHERE {' AND '.join(clauses)}
              ORDER BY t.tran_date_iso DESC, t.amount_num DESC, t.tran_id DESC, t.source_record_id"""
    return sql, tuple(params), headers


def _entities(values):
    index, clauses, params = _location(values)
    clauses.extend(("t.contributor_payee_norm IS NOT NULL", "t.is_misc_transaction=0"))
    if values["entity"]:
        name = cfor_matching.person(values["entity"])
        if not name:
            raise ValueError("Enter a valid normalized name")
        clauses.append("t.contributor_payee_name_norm=?")
        params.append(name)
    having = []
    if values["min_count"]:
        if not re.fullmatch("[0-9]+", values["min_count"]):
            raise ValueError("Invalid count")
        having.append("count(*)>=?")
        params.append(int(values["min_count"]))
    if values["min_total"]:
        having.append("sum(t.amount_num)>=?")
        params.append(_amount(values["min_total"]))
    groups = ", ".join("t." + k for k in _GROUP)
    sql = f"""SELECT t.contributor_payee_name_norm AS entity_name_norm, t.contributor_payee AS contributor_payee,
                  t.book_type AS book_type, count(*) AS transaction_count,
                  min(t.tran_date_iso) AS first_tran_date, max(t.tran_date_iso) AS last_tran_date,
                  round(sum(t.amount_num),2) AS total_amount, t.emp_name AS emp_name, t.occptn_txt AS occupation,
                  t.city_norm AS city_norm, t.state_norm AS state_norm, t.zip5 AS zip5,
                  t.address_full_norm AS address_full_norm, t.addr_house_number AS addr_house_number,
                  t.addr_street_name AS addr_street_name, t.addr_street_type AS addr_street_type
              FROM transactions_all t INDEXED BY {index} WHERE {' AND '.join(clauses)}
              GROUP BY {groups} {'HAVING ' + ' AND '.join(having) if having else ''}
              ORDER BY total_amount DESC, transaction_count DESC, contributor_payee, {groups}"""
    return sql, tuple(params), tuple(_ENTITY_FIELDS.split())


class CampaignQueries(QueryGroup):
    queries = (
        Query(_LOOKUP, _lookup, {"filers": _columns(_DIRECTORY + " filer_norm rowid")}, ("round",)),
        Query(_YEAR, _year, _allowed("filer_id filer filer_norm subtype filed_date_iso tran_id source_record_id"),
              ("like", "sum", "count", "max", "char", "substr", "coalesce")),
        Query(_FLOW, _flow, _allowed("filer_id filer contributor_payee transaction_direction"), ("sum", "count")),
        Query(_ADDRESS, _address, _allowed(_ADDRESS_COLUMNS + " source_record_id city_norm state_norm address_full_norm"),
              ("like",)),
        Query(_ENTITY, _entities, _allowed(" ".join(_GROUP) + " is_misc_transaction"),
              ("like", "sum", "count", "min", "max", "round", "lower")),
    )

    def run(self, tool, values, *, limit=25):
        batch = super().run(tool, values, limit=limit)
        # Keep native display and CSV formatting without exposing a formatter
        # to SQLite or parsing the already-normalized text identifiers.
        money = {"total_money_in", "total_money_out", "total_amount", "amount", "aggregate_amount", *_YEAR_TOTALS}
        counts = {"transaction_count", "total_transactions"}

        def cell(column, value):
            if value and column in money:
                return f"{float(value):,.2f}"
            if value and column in counts:
                return f"{int(value):,}"
            return value

        return replace(batch, rows=tuple(tuple(cell(k, v) for k, v in zip(batch.columns, row, strict=True))
                                         for row in batch.rows))
