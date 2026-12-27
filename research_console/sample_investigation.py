"""Build the optional fictional publications for a separate two-module installation.

Run this operator tool with Python -IBS from a trusted source checkout. No
listener, accounts, secrets, active configuration, case storage or real inputs.
"""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
from uuid import UUID, uuid4

if __name__ == "__main__":
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise SystemExit("Use python -IBS research_console/sample_investigation.py")
    sys.path.insert(0, str(Path(__file__).resolve(strict=True).parents[1]))

from deploy.console_install import prepare
from deploy.single_host import profile


# Small native table and index subsets for the guided reports only. No views,
# attachments, import jobs, personal review rules or runtime schema changes.
_IRS = """
CREATE TABLE returns (
    filing_id TEXT PRIMARY KEY, source_file TEXT, ein TEXT, return_type TEXT, tax_year INTEGER,
    period_end TEXT, return_ts TEXT, amended_return_ind TEXT, org_name TEXT, dba_name TEXT,
    city TEXT, state TEXT, zip TEXT
);
CREATE INDEX idx_returns_ein_year ON returns(ein,tax_year);
CREATE INDEX idx_returns_org_name_nocase ON returns(org_name COLLATE NOCASE);
CREATE INDEX idx_returns_state_year ON returns(state,tax_year);
CREATE TABLE canonical_by_ein_year (
    ein TEXT, tax_year INTEGER, filing_id TEXT, return_type TEXT, return_ts TEXT,
    amended_return_ind TEXT, period_end TEXT, PRIMARY KEY (ein,tax_year)
) WITHOUT ROWID;
CREATE TABLE irs990_contractor_compensation_grp (
    id INTEGER PRIMARY KEY, filing_id TEXT, person_nm TEXT, business_name_line1_txt TEXT,
    business_name_line2_txt TEXT, services_desc TEXT, compensation_amt NUMERIC,
    usaddress_address_line1_txt TEXT, usaddress_address_line2_txt TEXT, usaddress_city_nm TEXT,
    state_abbreviation_cd TEXT, zipcd TEXT, address_line1_txt TEXT, address_line2_txt TEXT,
    city_nm TEXT, province_or_state_nm TEXT, foreign_postal_cd TEXT, country_cd TEXT
);
CREATE INDEX idx_contractor_filing_id ON irs990_contractor_compensation_grp(filing_id);
CREATE INDEX idx_contractor_orgname ON irs990_contractor_compensation_grp(business_name_line1_txt);
CREATE INDEX idx_contractor_person ON irs990_contractor_compensation_grp(person_nm);
CREATE TABLE officers (
    id INTEGER PRIMARY KEY, filing_id TEXT, person_name TEXT, title_txt TEXT,
    is_officer TEXT, is_director TEXT, is_key_employee TEXT, is_former TEXT
);
CREATE INDEX idx_officers_filing ON officers(filing_id);
CREATE INDEX idx_officers_person_upper ON officers(upper(person_name));
INSERT INTO returns VALUES
    ('F1','F1.xml','000000001','990',2024,'2024-12-31','2025-05-01',NULL,
     'North Example Fund',NULL,'Salem','OR','97301'),
    ('F2','F2.xml','000000002','990',2024,'2024-12-31','2025-05-02',NULL,
     'West Example Fund',NULL,'Salem','OR','97301');
INSERT INTO canonical_by_ein_year SELECT ein,tax_year,filing_id,return_type,return_ts,
    amended_return_ind,period_end FROM returns;
INSERT INTO irs990_contractor_compensation_grp
    (id,filing_id,person_nm,services_desc,compensation_amt,usaddress_address_line1_txt,
     usaddress_city_nm,state_abbreviation_cd,zipcd)
    VALUES (1,'F1','Casey R Vale Jr','Consulting',125000,'1 Fictional Road','Portland','OR','97201');
INSERT INTO officers VALUES (1,'F2','Casey R Vale Jr','President','X',NULL,NULL,NULL);
"""

_UNION = """
CREATE TABLE organizations(f_num INTEGER PRIMARY KEY,display_name TEXT);
CREATE TABLE filings(
    rpt_id INTEGER, f_num INTEGER, pd_covered_from TEXT, pd_covered_to TEXT, form_type TEXT
);
CREATE UNIQUE INDEX uq_olms_filings_key ON filings(rpt_id);
CREATE TABLE filing_periods(f_num INTEGER,period_start TEXT,period_end TEXT,latest_rpt_id INTEGER);
CREATE INDEX idx_olms_period_fnum_end ON filing_periods(f_num,period_end);
CREATE INDEX idx_olms_period_latest_rpt ON filing_periods(latest_rpt_id);
CREATE TABLE payer_payee(
    rpt_id INTEGER, payer_payee_id INTEGER, payer_payee_type INTEGER, rcpt_disb_type INTEGER,
    name TEXT, type_or_class TEXT, total INTEGER
);
CREATE UNIQUE INDEX uq_olms_payer_payee_key ON payer_payee(rpt_id,payer_payee_id);
CREATE TABLE erds_codes(code_type TEXT,code INTEGER,code_description TEXT,code_name TEXT);
CREATE UNIQUE INDEX uq_olms_erds_codes_key ON erds_codes(code_type,code);
INSERT INTO organizations VALUES (123456,'Example Union Local');
INSERT INTO filings VALUES (81,123456,'2023-07-01','2024-06-30','LM-2');
INSERT INTO filing_periods VALUES (123456,'2023-07-01','2024-06-30',81);
INSERT INTO payer_payee VALUES (81,7,1002,504,'Casey Vale LLC','Consulting',4200);
INSERT INTO erds_codes VALUES ('DISBURSEMENT_CODE',504,'General overhead','Overhead');
"""

_CAMPAIGN = """
CREATE TABLE transactions_all (
    source_record_id INTEGER PRIMARY KEY, source_filename TEXT DEFAULT 'fictional.tsv',
    source_line_number INTEGER, source_line_end_number INTEGER, tran_id TEXT, original_id TEXT,
    tran_status TEXT, filer_id TEXT, filer TEXT, contributor_payee TEXT, contributor_payee_norm TEXT,
    contributor_payee_name_norm TEXT, contributor_payee_committee_id TEXT, book_type TEXT,
    subtype TEXT, transaction_direction TEXT, emp_name TEXT, emp_name_norm TEXT,
    city TEXT, state TEXT, zip5 TEXT, source_country TEXT DEFAULT 'US', amount TEXT, amount_num REAL,
    has_amount_issue INTEGER DEFAULT 0, tran_date TEXT, tran_date_iso TEXT, tran_date_source_iso TEXT,
    tran_date_quality TEXT DEFAULT 'source', tran_date_correction_method TEXT,
    tran_date_correction_confidence TEXT, filed_date_iso TEXT, source_process_status TEXT DEFAULT 'Complete',
    source_transaction_history_id TEXT, version_count INTEGER, version_rank INTEGER,
    chain_integrity_flags TEXT, is_default_visible INTEGER, is_active_current INTEGER,
    is_complete INTEGER DEFAULT 1, is_deleted INTEGER DEFAULT 0, source_nondisclosure_rsn TEXT DEFAULT '',
    is_misc_transaction INTEGER DEFAULT 0, is_committee_transaction INTEGER,
    purpose_codes TEXT, purp_desc TEXT
);
CREATE INDEX idx_contributor_norm ON transactions_all(contributor_payee_norm);
CREATE INDEX idx_contributor_name_norm ON transactions_all(contributor_payee_name_norm);
CREATE INDEX idx_emp_name_norm ON transactions_all(emp_name_norm);
CREATE INDEX idx_record_visibility ON transactions_all(is_default_visible,is_deleted,is_complete);
CREATE INDEX idx_tran_id ON transactions_all(tran_id);
CREATE INDEX idx_original_id ON transactions_all(original_id);
CREATE INDEX idx_filer_id ON transactions_all(filer_id);
CREATE INDEX idx_tran_date ON transactions_all(tran_date_iso);
CREATE INDEX idx_filer_date_subtype_amount ON transactions_all(filer_id,tran_date_iso,subtype,amount_num);
CREATE TABLE committee_statements (
    statement_id INTEGER PRIMARY KEY, committee_id TEXT, committee_name TEXT, committee_type TEXT,
    effective_at TEXT, expiration_at TEXT, status TEXT DEFAULT 'Approved', statement_type TEXT DEFAULT 'Original',
    election TEXT, office_district_position TEXT, source_filename TEXT DEFAULT 'fictional.csv',
    source_first_row_number INTEGER
);
CREATE TABLE committee_statement_people (
    statement_person_id INTEGER PRIMARY KEY, statement_id INTEGER, person_name TEXT, person_name_norm TEXT,
    role TEXT, source_first_row_number INTEGER, source_occurrences INTEGER
);
CREATE INDEX idx_statement_people_person ON committee_statement_people(person_name_norm,role,statement_id);
INSERT INTO committee_statements
    (statement_id,committee_id,committee_name,committee_type,effective_at,source_first_row_number)
    VALUES (1,'77','North Example Action','PAC','2024-06-01 09:00',2),
           (2,'88','Example District Campaign','CC','2024-01-01 09:00',3);
INSERT INTO committee_statement_people VALUES (1,1,'Casey R Vale Jr','casey r vale jr','Treasurer',2,1);
CREATE TABLE filers (
    filer_id TEXT, filer TEXT, filer_norm TEXT, transaction_count INTEGER,
    first_tran_date TEXT, last_tran_date TEXT, total_money_in REAL, total_money_out REAL
);
CREATE INDEX idx_filers_filer_id ON filers(filer_id);
CREATE TABLE committee_money_edges (
    edge_id INTEGER PRIMARY KEY, transaction_id TEXT, original_id TEXT, transaction_status TEXT,
    transaction_date TEXT, source_committee_id TEXT, source_committee_name TEXT, target_committee_id TEXT,
    target_committee_name TEXT, amount REAL, subtype TEXT, reporter_committee_id TEXT, reporter_role TEXT,
    source_line_number INTEGER
);
CREATE INDEX idx_money_edges_source_date ON committee_money_edges(source_committee_id,transaction_date);
CREATE INDEX idx_money_edges_target_date ON committee_money_edges(target_committee_id,transaction_date);
"""


def _campaign_rows(db):
    committees = {"77": "North Example Action", "88": "Example District Campaign"}

    def entry(key, day, name, amount, *, filer="77", other=None, outgoing=False,
              place=("Portland", "OR", "97201"), purpose=None):
        original = 101 if key == 102 else key
        current = int(key != 101)
        person = name in ("Casey R Vale Jr", "Casey T Vale Sr")
        db.execute("""
            INSERT INTO transactions_all (
                source_record_id,source_line_number,source_line_end_number,tran_id,original_id,tran_status,
                filer_id,filer,contributor_payee,contributor_payee_norm,contributor_payee_name_norm,
                contributor_payee_committee_id,book_type,subtype,transaction_direction,city,state,zip5,
                amount,amount_num,tran_date,tran_date_iso,tran_date_source_iso,filed_date_iso,
                source_transaction_history_id,version_count,version_rank,is_default_visible,
                is_active_current,is_committee_transaction,purp_desc
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (key + 4000, key + 1, key + 1, str(key), str(original), "Amended" if key == 102 else "Original",
              filer, committees[filer], name, name.lower(), "casey vale" if person else name.lower(), other,
              "Political Committee" if other else "Individual" if person else "Business Entity",
              "Cash Expenditure" if outgoing else "Cash Contribution", "money_out" if outgoing else "money_in",
              *place, f"${amount:,.2f}", amount, day, day, day, "2024-06-10" if key == 102 else day,
              "101" if key == 102 else None, 2 if original == 101 else 1, 2 - current, current, current,
              int(bool(other)), purpose))

    entry(101, "2024-06-04", "Casey R Vale Jr", 100)
    entry(102, "2024-06-04", "Casey R Vale Jr", 125)
    entry(104, "2024-06-08", "Casey T Vale Sr", 75, place=("Bend", "OR", "97701"))
    entry(201, "2024-06-11", "Fictional Sound Studio", 18000, filer="88", place=("Olympia", "WA", "98501"))
    entry(202, "2024-06-13", committees["77"], 15000, filer="88", other="77", outgoing=True)
    entry(203, "2024-06-13", committees["88"], 15000, other="88")
    entry(103, "2024-06-17", "Casey R Vale Jr", 600, outgoing=True, purpose="Consulting")
    entry(105, "2024-06-19", "Casey Vale LLC", 900, outgoing=True, purpose="Printing")
    db.executescript("""
        INSERT INTO filers SELECT filer_id,filer,lower(filer),count(*),min(tran_date_iso),max(tran_date_iso),
            sum(CASE WHEN transaction_direction='money_in' THEN amount_num ELSE 0 END),
            sum(CASE WHEN transaction_direction='money_out' THEN amount_num ELSE 0 END)
            FROM transactions_all WHERE is_default_visible=1 GROUP BY filer_id,filer;
        INSERT INTO committee_money_edges SELECT source_record_id,tran_id,original_id,tran_status,tran_date_iso,
            '88','Example District Campaign','77','North Example Action',amount_num,subtype,filer_id,
            CASE WHEN filer_id='88' THEN 'source' ELSE 'target' END,source_line_number
            FROM transactions_all WHERE is_committee_transaction=1;
    """)


_SCHEMAS = {"irs": _IRS, "union": _UNION, "cfor": _CAMPAIGN}
_MANIFEST = "fictional.json"
_FILES = tuple(f"{key}.db" for key in _SCHEMAS)


def _root(path):
    profile.local(path)
    prepare.local(path)
    profile.require(path.name == "rc-fictional", "choose a new directory named rc-fictional")
    profile.plain(path.parent, folder=True, private=True)


def _settings(root, installation):
    ident = UUID(installation)
    profile.require(str(ident) == installation and ident.version == 4, "unexpected sample identifier")
    return dict(installation=installation, sources={
        key: dict(path=str(root / f"{key}.db"), label=f"fictional-{key}-{ident.hex[:12]}")
        for key in _SCHEMAS
    })


def _write(file, data):
    with file.open("xb") as handle:
        handle.write(data)
    file.chmod(0o400)
    return sha256(data).hexdigest()


def create(root: Path) -> str:
    """Exclusive creation. Never try to remove an incomplete or existing tree."""
    _root(root)
    root.mkdir(mode=0o700)
    profile.plain(root, folder=True, private=True)
    hashes = {}
    for key, schema in _SCHEMAS.items():
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript(schema)
            if key == "cfor":
                _campaign_rows(db)
            db.commit()
            profile.require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "SQLite integrity")
            hashes[key] = _write(root / f"{key}.db", db.serialize())
    manifest = dict(kind="fictional-finance-v1", settings=_settings(root, str(uuid4())), sha256=hashes)
    pin = _write(root / _MANIFEST, profile.encode(manifest))
    verify(root, pin)
    return pin


def _read(file, limit):
    raw = profile.read(file, limit, private=True)
    profile.require(not file.lstat().st_mode & stat.S_IWUSR, "writable sample file")
    return raw


def verify(root: Path, pin: str) -> dict:
    """Check external pin, exact location, closed, unshared files and private parent."""
    _root(root)
    profile.plain(root, folder=True, private=True)
    profile.require({p.name for p in root.iterdir()} == {*_FILES, _MANIFEST}, "unexpected sample contents")
    raw = _read(root / _MANIFEST, 16384)
    profile.require(sha256(raw).hexdigest() == pin, "sample manifest digest")
    manifest = json.loads(raw, object_pairs_hook=profile.unique)
    settings = _settings(root, manifest["settings"]["installation"])
    hashes = {key: sha256(_read(root / f"{key}.db", 1048576)).hexdigest() for key in _SCHEMAS}
    profile.require(raw == profile.encode(dict(kind="fictional-finance-v1", settings=settings, sha256=hashes)),
                    "changed or relocated sample")
    return settings


def remove(root: Path, pin: str, *, stopped: bool):
    """Require explicit shutdown confirmation. Delete fixed names only, manifest last."""
    profile.require(stopped is True, "stop the sample host and withdraw sample access first")
    verify(root, pin)
    for name in (*_FILES, _MANIFEST):
        file = root / name
        profile.plain(file, private=True)
        if os.name == "nt":
            file.chmod(0o600)
        file.unlink()
    root.rmdir()


def main(args=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("create", "verify", "remove"):
        command = commands.add_parser(action, allow_abbrev=False)
        command.add_argument("directory", type=Path, help="absolute new rc-fictional directory under a private parent")
        if action != "create":
            command.add_argument("--sha256", required=True, help="digest recorded at creation")
        if action == "remove":
            command.add_argument("--stopped", action="store_true", required=True,
                                 help="confirm the sample is stopped, unshared and access withdrawn")
    options = parser.parse_args(args)
    try:
        root = options.directory
        if options.action == "remove":
            remove(root, options.sha256, stopped=options.stopped)
            print("Removed only the three fictional databases and their manifest.")
        else:
            pin = create(root) if options.action == "create" else options.sha256
            print("Fictional publications only. Record this manifest SHA-256 separately.", pin)
            print(json.dumps(verify(root, pin), indent=2))
    except (prepare.Refused, OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError, sqlite3.Error) as exc:
        print("Sample operation failed. Keep this directory offline and inspect it.", type(exc).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
