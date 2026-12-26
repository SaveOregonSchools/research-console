"""Independent fictional CFOR releases, built and discarded entirely in memory."""

from contextlib import closing, contextmanager
from datetime import date
import sqlite3


_SCHEMA = """
CREATE TABLE transactions_all (
    source_record_id INTEGER PRIMARY KEY, source_filename TEXT NOT NULL,
    source_line_number INTEGER NOT NULL, tran_id TEXT, original_id TEXT,
    source_transaction_history_id TEXT, tran_status TEXT, source_process_status TEXT,
    source_status_code TEXT, source_process_status_code TEXT,
    version_count INTEGER, version_rank INTEGER, is_current_version INTEGER,
    is_superseded INTEGER, is_deleted INTEGER, is_complete INTEGER,
    is_active_current INTEGER, is_default_visible INTEGER, chain_integrity_flags TEXT,
    tran_date TEXT, tran_date_source_iso TEXT, tran_date_iso TEXT, filed_date_iso TEXT,
    tran_date_was_corrected INTEGER, tran_date_quality TEXT, tran_date_correction_method TEXT,
    tran_date_correction_confidence TEXT, tran_date_correction_note TEXT,
    filer_id TEXT, filer TEXT, filer_norm TEXT, contributor_payee TEXT,
    contributor_payee_norm TEXT, contributor_payee_name_norm TEXT,
    contributor_payee_committee_id TEXT, book_type TEXT, subtype TEXT,
    transaction_direction TEXT, amount_num REAL, aggregate_amount_num REAL,
    has_amount_issue INTEGER, emp_name TEXT, emp_name_norm TEXT,
    occptn_txt TEXT, occupation_norm TEXT, addr_line1 TEXT, addr_line2 TEXT,
    city TEXT, city_norm TEXT, state TEXT, state_norm TEXT, zip5 TEXT,
    purpose_codes TEXT, purp_desc TEXT, purpose_desc_norm TEXT
);
CREATE INDEX idx_tran_date ON transactions_all(tran_date_iso);
CREATE INDEX idx_original_id ON transactions_all(original_id);
CREATE VIEW transactions AS SELECT * FROM transactions_all WHERE is_default_visible = 1;
CREATE VIEW transactions_non_deleted AS SELECT * FROM transactions_all WHERE is_active_current = 1;
CREATE TABLE transactions_raw (source_record_id INTEGER PRIMARY KEY, tran_amt TEXT);
CREATE TABLE transaction_date_corrections (
    source_record_id INTEGER PRIMARY KEY, tran_id TEXT NOT NULL, original_id TEXT,
    source_filename TEXT NOT NULL, source_line_number INTEGER NOT NULL, original_value TEXT,
    original_iso TEXT, effective_iso TEXT, correction_applied INTEGER NOT NULL,
    method TEXT NOT NULL, confidence TEXT NOT NULL, evidence_tran_id TEXT, note TEXT NOT NULL
);
CREATE TABLE committee_statements (
    statement_id INTEGER PRIMARY KEY, committee_id TEXT NOT NULL, committee_name TEXT NOT NULL,
    committee_type TEXT NOT NULL, status TEXT NOT NULL, statement_type TEXT NOT NULL,
    effective_at TEXT NOT NULL, expiration_at TEXT, election TEXT, office_district_position TEXT,
    candidate_party TEXT, source_filename TEXT NOT NULL, source_first_row_number INTEGER NOT NULL
);
CREATE TABLE committee_statement_people (
    statement_person_id INTEGER PRIMARY KEY,
    statement_id INTEGER NOT NULL REFERENCES committee_statements(statement_id) ON DELETE CASCADE,
    person_name TEXT NOT NULL, person_name_norm TEXT NOT NULL, role TEXT NOT NULL,
    source_first_row_number INTEGER NOT NULL, source_occurrences INTEGER NOT NULL,
    UNIQUE (statement_id, person_name, role)
);
CREATE VIEW v_committee_statement_history AS
    SELECT s.statement_id, s.committee_id, s.committee_name, s.committee_type,
           s.status, s.statement_type, s.effective_at, s.expiration_at, s.election,
           s.office_district_position, s.candidate_party, p.person_name, p.person_name_norm,
           p.role, p.source_occurrences, s.source_filename
    FROM committee_statements s JOIN committee_statement_people p USING (statement_id);
"""


def _transaction(db, key, day, filed, amount, *, original=None, previous=None, versions=1,
                 rank=1, name="Casey R Vale Jr", business=False, payee=False,
                 street="Address P", city="Portland", employer=None, purpose=None):
    """Insert paired raw and projected rows for one of the six known reports."""
    row = int(key) - 100
    state = "OR" if city else None
    # Independent expected indexes for these specific fictional names.
    name_norm = "casey vale llc" if business else "casey vale"
    db.execute("INSERT INTO transactions_raw VALUES (?, ?)", (row, amount))
    db.execute("""
        INSERT INTO transactions_all (
            source_record_id, source_filename, source_line_number, tran_id, original_id,
            source_transaction_history_id, tran_status, source_process_status,
            version_count, version_rank, is_current_version, is_superseded,
            is_deleted, is_complete, is_active_current, is_default_visible,
            tran_date, tran_date_source_iso, tran_date_iso, filed_date_iso,
            tran_date_was_corrected, tran_date_quality, filer_id, filer, filer_norm,
            contributor_payee, contributor_payee_norm, contributor_payee_name_norm,
            book_type, subtype, transaction_direction, amount_num, has_amount_issue,
            emp_name, emp_name_norm, addr_line1, city, city_norm, state, state_norm,
            purp_desc, purpose_desc_norm
        ) VALUES (
            ?, 'transactions.csv', ?, ?, ?, ?, ?, 'Complete',
            ?, ?, ?, ?, 0, 1, ?, ?, ?, ?, ?, ?, 0, 'source', '77', 'Committee 77', 'committee 77',
            ?, lower(?), ?, ?, ?, ?, ?, 0, ?, lower(?), ?, ?, lower(?), ?, ?, ?, lower(?)
        )
    """, (
        row, row + 1, key, original or key, previous, "Amended" if previous else "Original",
        versions, rank, rank == 1, rank > 1, rank == 1, rank == 1,
        date.fromisoformat(day).strftime("%m/%d/%Y"), day, day, filed,
        name, name, name_norm, "Business Entity" if business else "Individual",
        "Cash Expenditure" if payee else "Cash Contribution",
        "money_out" if payee else "money_in", amount,
        employer, employer, street, city, city, state, state, purpose, purpose,
    ))


def _populate(db, release):
    db.executescript(_SCHEMA)
    versions = 2 if release == "A" else 3
    _transaction(db, "101", "2024-03-18", "2024-03-19", "100.00", versions=versions, rank=versions)
    _transaction(db, "102", "2024-03-18", "2024-03-22", "125.00", original="101",
                 previous="101", versions=versions, rank=versions - 1)
    _transaction(db, "103", "2024-05-23", "2024-05-24", "600.00", payee=True,
                 employer="Juniper Example Works", purpose="Consulting")
    _transaction(db, "104", "2024-08-14", "2024-08-16", "75.00",
                 name="Casey T Vale Sr", street="Address B", city="Bend")
    _transaction(db, "105", "2024-09-12", "2024-09-13", "900.00", payee=True,
                 name="Casey Vale LLC", business=True, street=None, city=None)
    if release == "B":
        _transaction(db, "106", "2024-03-18", "2024-10-02", "140.00",
                     original="101", previous="102", versions=versions)

    db.executemany("""
        INSERT INTO committee_statements (
            statement_id, committee_id, committee_name, committee_type, status, statement_type,
            effective_at, expiration_at, source_filename, source_first_row_number
        ) VALUES (?, ?, ?, 'Political Action Committee', 'Approved', ?, ?, ?, 'statements.csv', ?)
    """, [
        (1, "77", "Committee 77", "Original", "2024-06-01 00:00", None, 2),
        (2, "88", "Committee 88", "Original", "2024-02-01 00:00", "2024-07-01 00:00", 3),
        (3, "88", "Committee 88", "Amendment", "2024-07-01 00:00", None, 4),
    ])
    db.executemany("INSERT INTO committee_statement_people VALUES (?, ?, ?, ?, ?, ?, 1)", [
        (1, 1, "Casey R Vale Jr", "casey r vale jr", "Treasurer", 2),
        (2, 2, "Morgan Example", "morgan example", "Committee Director", 3),
        (3, 3, "Morgan Example", "morgan example", "Committee Director", 4),
    ])


def _authorize(action, arg1, arg2, database, origin):
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ and database == "main" and arg1 in {
        "transactions", "transactions_all", "transactions_non_deleted", "transactions_raw",
        "transaction_date_corrections", "committee_statements", "committee_statement_people",
        "v_committee_statement_history",
    }:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and arg2 in {
        "lower", "like", "date", "count", "trim", "coalesce", "nullif",
    }:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


@contextmanager
def open_fixture(release):
    """Accept a fixed release only. Never open a source path or reuse a connection."""
    if release not in ("A", "B"):
        raise ValueError("Unknown synthetic release")
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        _populate(db, release)
        db.commit()
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.set_authorizer(_authorize)
        yield db
