"""Manual, bounded SQL on public snapshot columns. No provider or saved queries."""

import re
import sqlite3
from time import monotonic

from .module_api import Batch, Field, Report
from .module_snapshot import Snapshot


_SCHEMAS = {
    "irs990": {
        "returns": "filing_id ein tax_year org_name dba_name return_type period_end city state zip",
        "canonical_by_ein_year": "filing_id ein tax_year return_type period_end",
        "core_hot": "filing_id total_revenue total_expenses contributions government_grants",
    },
    "cfor": {
        "transactions": ("tran_id original_id tran_status tran_date_iso filed_date_iso filer_id filer "
                         "contributor_payee book_type subtype transaction_direction amount_num city state"),
        "committee_statements": ("statement_id committee_id committee_name status statement_type "
                                 "effective_at expiration_at"),
        "committee_statement_people": "statement_person_id statement_id person_name role source_occurrences",
    },
}


def guide(source):
    """The guide is static. Never enumerate data or reflect a database schema."""
    return {name: tuple(fields.split()) for name, fields in _SCHEMAS[source].items()}


_FIELDS = (
    Field("mode", "Action", "Validation checks the query without returning source rows.", True, 8,
          (("validate", "Validate only"), ("preview", "Preview rows"))),
    Field("sql", "SQLite query", "Use the listed fields and end with LIMIT 1 to 25.", maximum=512),
)
_FUNCTIONS = frozenset("abs avg coalesce count length like lower max min nullif round substr sum total trim upper".split())
_BLOCKED = frozenset("""
    insert update delete drop alter create attach detach pragma vacuum replace truncate reindex begin commit
    rollback savepoint release analyze recursive union intersect except values offset window over filter
    cross natural right full using indexed returning explain exists main temp rowid _rowid_ oid
    load_extension readfile writefile fts3_tokenizer randomblob zeroblob shell edit transactions_all
""".split())
_TOKEN = re.compile(r"[ \t\r\n]+|'(?:[^']|'')*'|[a-zA-Z_][a-zA-Z_0-9]*|[0-9]+(?:\.[0-9]+)?|"
                    r"<>|!=|<=|>=|[-(),.=<>+*/]")
_NAME = r"[a-z][a-z_0-9]{0,47}"
_TABLE = rf"({_NAME})(?: (?:as )?((?!(?:left|inner|join|on)\b){_NAME}))?"
_JOIN = re.compile(rf" (?:left |inner )?join {_TABLE} on ({_NAME}) \. ({_NAME}) = ({_NAME}) \. ({_NAME})")
_FLAGS = "is_default_visible is_active_current is_complete is_deleted version_rank source_nondisclosure_rsn"
_VISIBLE = """is_default_visible=1 AND is_active_current=1 AND is_complete=1
    AND is_deleted=0 AND version_rank=1 AND (source_nondisclosure_rsn IS NULL OR source_nondisclosure_rsn='')"""
_VM_INTERVAL = 1000
_MAX_STEPS = 200_000
_SECONDS = 1.8


def _require(ok):
    if not ok:
        raise ValueError("Use one bounded query on the listed tables and columns.")


def _tokenize(text):
    _require(type(text) is str and 0 < len(text) <= 512
             and all(c.isprintable() or c in "\t\r\n" for c in text))
    text = text.strip(" \t\r\n").removesuffix(";")
    parts, args = [], []
    pos = 0
    while pos < len(text):
        match = _TOKEN.match(text, pos)
        _require(match and not text.startswith(("--", "/*"), pos))
        token, pos = match[0], match.end()
        if token.isspace():
            continue
        if parts and parts[-1] == "like":
            # Do not allow a computed pattern, or expensive backtracking
            # inside a single VM step. Permit familiar prefix/infix searches.
            _require(token.startswith("'") and len(token.encode()) <= 82
                     and token.count("%") + token.count("_") <= 2)
        if token.startswith("'"):
            args.append(token[1:-1].replace("''", "'"))
            parts.append("?")
        else:
            if token[0].isdigit():
                # Re-spacing unsupported hex, exponential or separator syntax
                # must not reinterpret part of a number as a column alias.
                _require(pos == len(text) or not (text[pos].isalnum() or text[pos] in "_."))
            word = token.lower()
            _require(len(word) <= 48 and word not in _BLOCKED and not word.startswith(("sqlite_", "pragma_")))
            parts.append(word)
    _require(1 <= len(parts) <= 160 and len(args) <= 24)
    return parts, args


def _tables(clause, allowed):
    # Explicit joins only, each on the shared key of two different relations.
    match = re.match(_TABLE, clause)
    _require(match and match[1] in allowed)
    names, aliases = {match[1]}, {match[2] or match[1]}
    while match.end() < len(clause):
        match = _JOIN.match(clause, match.end())
        _require(match and len(names) < 3)
        table, alias, left, key, right, other = match.groups()
        alias = alias or table
        _require(table in allowed and table not in names and alias not in aliases
                 and key == other and key in ("filing_id", "statement_id")
                 and ((left == alias and right in aliases) or (right == alias and left in aliases)))
        names.add(table)
        aliases.add(alias)
    return names


def _select(parts, allowed, *, outer):
    _require(parts[:1] == ["select"] and parts.count("select") == 1 and "with" not in parts
             and parts.count("from") == 1)
    depth, flat = 0, []
    for i, token in enumerate(parts):
        if token == "*":
            _require(i >= 2 and parts[i-2:i+2] == ["count", "(", "*", ")"])
        if token == "count":
            _require(parts[i+1:i+3] != ["(", ")"])
        if token == "in":
            _require(parts[i+1:i+2] == ["("])
        if token == ")":
            depth -= 1
        if not depth:
            flat.append(token)
        if token == "(":
            depth += 1
        _require(0 <= depth <= 6)
    _require(not depth and "from" in flat)
    if outer or "limit" in parts:
        _require(parts.count("limit") == 1 and flat[-2] == "limit"
                 and re.fullmatch(r"[1-9]|1[0-9]|2[0-5]", flat[-1]))
    start = flat.index("from")
    end = next((i for i in range(start + 1, len(flat))
                if flat[i] in ("where", "group", "having", "order", "limit")), len(flat))
    _require(1 < start and flat[:start].count(",") < 16)
    # Keep reported names alongside an actual filer ID, even inside a CTE.
    if "filer" in parts[1:parts.index("from")]:
        items = " ".join(flat[1:start]).removeprefix("distinct ").split(" , ")
        _require(any(re.fullmatch(rf"(?:{_NAME} \. )?filer_id(?: (?:as )?{_NAME})?", item)
                     for item in items))
        if not outer:
            # Keep the name and ID visible to the outer statement's pairing
            # check. Even an expression could otherwise rename the filer.
            _require(all(re.fullmatch(rf"(?:{_NAME} \. )?{_NAME}", item) for item in items))
    return _tables(" ".join(flat[start+1:end]), allowed)


def _prepare(source, text):
    parts, args = _tokenize(text)
    schema = guide(source)
    cte = None
    if parts[0] == "with":
        _require(parts[2:5] == ["as", "(", "select"] and parts.count("select") == 2)
        cte = parts[1]
        _require(re.fullmatch(_NAME, cte) and cte not in schema and cte != "select")
        second = parts.index("select", 5)
        _require(parts[second - 1] == ")")
        tables = _select(parts[4:second-1], schema, outer=False)
        _select(parts[second:], {cte}, outer=True)
    else:
        tables = _select(parts, schema, outer=True)
    columns = {table: schema[table] for table in tables}
    if "transactions" in columns:
        # A fixed projection supplies the public scope, independent of the
        # user's predicates. Only this internal CTE can read the backing table.
        fields = columns.pop("transactions")
        columns["transactions_all"] = (*fields, *_FLAGS.split())
        prefix = f"WITH transactions AS (SELECT {', '.join(fields)} FROM transactions_all WHERE {_VISIBLE})"
        parts = [prefix, ",", *parts[1:]] if cte else [prefix, *parts]
    return parts, args, columns, cte


def _authorizer(columns, cte):
    origins = {None, cte}
    if "transactions_all" in columns:
        origins.add("transactions")

    def permit(action, name, column, schema, origin):
        if origin in origins:
            if action == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_FUNCTION and column in _FUNCTIONS:
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_READ:
                # SQLite reports a table-only count as ('', None), including
                # counts over a CTE. No row identifier is authorized here.
                if column == "" and schema in (None, "main") and name and name == cte:
                    return sqlite3.SQLITE_OK
                if name in columns and (name != "transactions_all" or origin == "transactions"):
                    if ((column == "" and schema in (None, "main"))
                            or (schema == "main" and column and column.lower() in columns[name])):
                        return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    return permit


def _configure(db, columns, cte):
    # No dependency discovery, implicit views, virtual tables or temp objects.
    for table in columns:
        row = db.execute("SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?", (table,)).fetchone()
        _require(row and row[0] and row[0].startswith("CREATE TABLE "))
    db.set_authorizer(_authorizer(columns, cte))
    for category, value in (
        (sqlite3.SQLITE_LIMIT_LENGTH, 32768), (sqlite3.SQLITE_LIMIT_SQL_LENGTH, 4096),
        (sqlite3.SQLITE_LIMIT_COLUMN, 16), (sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 24),
        (sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 1), (sqlite3.SQLITE_LIMIT_FUNCTION_ARG, 8),
        (sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 80), (sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 24),
        (sqlite3.SQLITE_LIMIT_ATTACHED, 0), (sqlite3.SQLITE_LIMIT_VDBE_OP, 5000),
    ):
        db.setlimit(category, value)


def _cell(value):
    _require(not isinstance(value, bytes))
    text = "NULL" if value is None else str(value)
    _require(len(text) <= 4096 and "\x00" not in text)
    return text


def _read(db, parts, args, validate):
    # A zero outer limit resolves the projection without stepping through
    # source rows. Preserve the requested limit verbatim for a preview.
    cursor = db.execute(" ".join([*parts[:-1], "0"]), args)
    headers = tuple(d[0] for d in cursor.description)
    _require(len(set(h.lower() for h in headers)) == len(headers)
             and all(h.isprintable() and len(h) <= 120 for h in headers))
    if validate:
        return Batch(("Status",), (("Valid query. No source rows returned.",),), (None,))
    # Only COUNT(*) accepts a star. COUNT(1) counts the same rows, but
    # SQLite cannot use its single, uninterruptible whole-tree count opcode.
    cursor = db.execute(" ".join("1" if p == "*" else p for p in parts), args)
    rows, size = [], 0
    for record in cursor:
        row = tuple(map(_cell, record))
        size += sum(len(cell.encode()) for cell in row)
        _require(size <= 256 * 1024 and len(rows) < int(parts[-1]))
        rows.append(row)
    return Batch(headers, tuple(rows), (None,) * len(rows))


class _Queries:
    def __init__(self, database, release_id):
        self._snapshot = Snapshot(database, release_id)

    def release(self):
        return self._snapshot.release()

    def run(self, tool, values, *, authorize=None):
        _require(type(tool) is str and tool == "ask_database" and type(values) is dict
                 and set(values) == {"mode", "sql"} and type(values["mode"]) is str
                 and values["mode"] in ("validate", "preview"))
        if authorize is not None:
            authorize()
        parts, args, columns, cte = _prepare(self.source, values["sql"])
        steps, last, denied = 0, monotonic(), None
        deadline = last + _SECONDS

        def progress():
            nonlocal steps, last, denied
            steps += _VM_INTERVAL
            if authorize is not None and monotonic() - last >= 0.6:
                try:
                    authorize()
                except Exception as exc:
                    denied = exc
                    return 1
                last = monotonic()
            return int(steps >= _MAX_STEPS or monotonic() >= deadline)

        with self._snapshot.open({"sqlite_master"}, columns={"sqlite_master": {"name", "type", "sql"}}) as db:
            db.set_progress_handler(progress, _VM_INTERVAL)
            try:
                _configure(db, columns, cte)
                batch = _read(db, parts, args, values["mode"] == "validate")
            except (sqlite3.Error, UnicodeError, MemoryError):
                if denied is not None:
                    raise denied from None
                raise ValueError("Check the listed fields and simplify the query.") from None
            _require(monotonic() < deadline)
        if authorize is not None:
            authorize()
        return batch


class IRSQueries(_Queries):
    source = "irs990"
    reports = (Report("ask_database", "Ask Database",
                      "Check or preview read-only Form 990 SQL. Returns can include multiple filing versions. "
                      "Join canonical_by_ein_year on filing_id for one filing per EIN and year.", _FIELDS),)


class CampaignQueries(_Queries):
    source = "cfor"
    reports = (Report("ask_database", "Ask Database",
                      "Check or preview campaign SQL. Transactions include only current, complete, disclosed "
                      "records. Select filer_id with filer. Statements can include expired roles.", _FIELDS),)
