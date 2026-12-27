"""Check one closed publication offline. No record queries, imports or repairs."""
import argparse
from contextlib import closing
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import time

if __name__ == "__main__":
    if not (__debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise SystemExit("Use CPython 3.14 with -IBS.")
    sys.path.insert(0, str(Path(__file__).resolve(strict=True).parents[2]))

from deploy.console_install import prepare as op
from deploy.single_host import profile


# The bootstrap has no dependency on (and does not import) report code.
# Each table and index identifier interpolated below is a constant from this
# file. Never interpolate a name, expression or query returned by SQLite.
_CONTRACTORS = "irs990_contractor_compensation_grp"
_PROVENANCE = "_source_year _source_file _source_row _import_run_id _raw_hash"
COLUMNS = {
    "irs": {
        "returns": """filing_id source_file ein return_type tax_year period_end return_ts amended_return_ind
                      org_name dba_name city state zip""",
        "canonical_by_ein_year": "ein tax_year filing_id return_type period_end",
        _CONTRACTORS: """id filing_id person_nm business_name_line1_txt business_name_line2_txt services_desc
                         compensation_amt usaddress_address_line1_txt usaddress_address_line2_txt usaddress_city_nm
                         state_abbreviation_cd zipcd address_line1_txt address_line2_txt city_nm province_or_state_nm
                         foreign_postal_cd country_cd""",
        "officers": "id filing_id person_name title_txt is_officer is_director is_key_employee is_former",
    },
    "union": {
        "organizations": "f_num display_name",
        "filing_periods": """f_num period_start period_end original_rpt_id latest_rpt_id initial_receive_date
                             latest_receive_date original_observed amendment_count""",
        "filings": """rpt_id f_num pd_covered_from pd_covered_to form_type amendment receive_date
                      union_name unit_name aff_abbr city state """ + _PROVENANCE,
        "payer_payee": """row_id rpt_id payer_payee_id payer_payee_type rcpt_disb_type name city state zip
                          type_or_class itemized non_itemized total """ + _PROVENANCE,
        "erds_codes": "code_type code code_description code_name",
        "counterparty_assignments": "payer_payee_row_id counterparty_id",
        "counterparties": "counterparty_id identity_strength",
        "compliance_results": """compliance_id f_num period_end form_type due_date initial_receive_date
                                 status days_late_or_overdue amendment_count hardship terminated latest_rpt_id
                                 result_kind reason data_as_of""",
    },
    "cfor": {
        "transactions_all": """source_record_id source_filename source_line_number source_line_end_number
            tran_id original_id tran_status filer_id filer contributor_payee contributor_payee_norm
            contributor_payee_name_norm book_type subtype transaction_direction emp_name emp_name_norm
            city state zip5 amount amount_num has_amount_issue tran_date tran_date_iso tran_date_source_iso
            tran_date_quality tran_date_correction_method tran_date_correction_confidence filed_date_iso
            source_process_status source_transaction_history_id version_count version_rank chain_integrity_flags
            is_default_visible is_active_current is_complete is_deleted source_nondisclosure_rsn""",
        "committee_statements": """statement_id committee_id committee_name status statement_type effective_at
                                   expiration_at source_filename source_first_row_number""",
        "committee_statement_people": """statement_person_id statement_id person_name person_name_norm role
                                         source_first_row_number source_occurrences""",
    },
    "legiview": {
        "sessions": "session_key session_name session_year begin_date end_date",
        "session_archive_state": """session_key inventory_status last_inventory_completed_at last_download_completed_at
            display_reconciliation_status last_testimony_reconciled_at source_anomaly_count material_anomaly_count""",
        "bills": """id session_key measure_id measure_prefix measure_number bill_id_compact
            measure_type bill_chamber bill_title chapter_number effective_date vetoed enacted current_version
            last_synced_at source_presence""",
        "bill_sponsors": """id bill_id source_measure_sponsor_id normalized_category legislator_code committee_code
            resolved_display_name sponsor_kind print_order pre_session_filed_message source_modified_at last_seen_at""",
        "committee_meetings": "id session_key source_meeting_id committee_code committee_name meeting_date meeting_type",
        "committee_agenda_items": """id session_key source_agenda_item_id committee_meeting_id bill_id bill_id_compact
            agenda_order agenda_item_type""",
        "documents": """id bill_id session_key bill_id_compact document_kind source_entity_type source_id title submitter
            on_behalf_of testimony_position city_organization meeting_date letter_date committee_name download_status
            source_presence displayed_in_olis current_version_id""",
        "document_versions": "id document_id version_number observed_at downloaded_bytes sha256 status validation_status",
    },
    "edscanner": {
        "districts": """id agency_id_nces agency_name state agency_type total_enrollment_excludes_ae
                        has_searchable_website updated_at""",
        "board_sources": "id district_id platform source_status is_active last_successful_sync_at last_checked_at",
        "board_meetings": """id district_id board_source_id platform title meeting_type meeting_date status
                             revision_detected first_seen_at last_checked_at content_hash""",
        "board_agenda_items": """id board_meeting_id parent_item_id sequence_number display_number depth
                                 item_type title action_requested motion_text vote_text result_text""",
        "board_documents": """id district_id board_meeting_id agenda_item_id document_type title size_bytes
                              sha256 text_extraction_status first_seen_at retrieved_at""",
        "board_meeting_versions": "id board_meeting_id version_number content_hash retrieved_at first_seen_at last_seen_at",
        "board_document_versions": "id board_document_id version_number sha256 size_bytes text_extraction_status first_seen_at",
        "district_contract_packages": """id district_id discovery_run_id district_name bargaining_unit_type
            bargaining_unit_name union_name effective_date expiration_date agreement_status review_status current_as_of""",
        "district_contract_documents": """id package_id district_id discovery_run_id document_type title effective_date
                                           expiration_date agreement_status content_sha256 archived_at""",
    },
    "osint": {"owners": "user_id stamp", "enrollments": "user_id stamp"},
}

# Explicit INDEXED BY clauses in the core readers must not fall back to scans.
# Check leading key columns and reject partial or misdirected indexes.
INDEXES = {
    "irs": {
        "idx_contractor_filing_id": (_CONTRACTORS, "filing_id"),
        "idx_contractor_person": (_CONTRACTORS, "person_nm"),
        "idx_contractor_orgname": (_CONTRACTORS, "business_name_line1_txt"),
        "idx_officers_filing": ("officers", "filing_id"),
        "idx_officers_person_upper": ("officers", "upper(person_name)"),
    },
    "union": {
        "idx_olms_period_fnum_end": ("filing_periods", "f_num period_end"),
        "idx_olms_period_latest_rpt": ("filing_periods", "latest_rpt_id"),
        "uq_olms_filings_key": ("filings", "rpt_id"),
        "uq_olms_payer_payee_key": ("payer_payee", "rpt_id payer_payee_id"),
        "idx_olms_payer_payee_name": ("payer_payee", "name"),
        "idx_olms_counterparty_assignment": ("counterparty_assignments", "counterparty_id"),
        "uq_olms_erds_codes_key": ("erds_codes", "code_type code"),
        "idx_olms_compliance_fnum_end": ("compliance_results", "f_num period_end"),
    },
    "cfor": {
        "idx_contributor_norm": ("transactions_all", "contributor_payee_norm"),
        "idx_contributor_name_norm": ("transactions_all", "contributor_payee_name_norm"),
        "idx_emp_name_norm": ("transactions_all", "emp_name_norm"),
        "idx_tran_id": ("transactions_all", "tran_id"),
        "idx_original_id": ("transactions_all", "original_id"),
        "idx_statement_people_person": ("committee_statement_people", "person_name_norm role statement_id"),
    },
    "legiview": {
        "idx_bills_session_compact": ("bills", "session_key bill_id_compact"),
        "idx_bill_sponsors_bill_category_order": ("bill_sponsors", "bill_id normalized_category print_order"),
        "idx_committee_agenda_items_bill": ("committee_agenda_items", "bill_id"),
        "idx_documents_bill_kind": ("documents", "bill_id document_kind"),
        "idx_document_versions_document_observed": ("document_versions", "document_id observed_at"),
    },
}

# A minimum publication need not include every specialist report. These are
# indicators only. A successful result never claims complete report coverage.
EXTRA = {
    "irs": (
        ("state, name and historical filing searches", {},
         "idx_returns_state_year idx_returns_org_name_nocase idx_returns_ein_year"),
        ("grant detail", {"grants": "filing_id"}, "idx_grants_recipient_ein idx_grants_filing_id idx_cby_filing_id"),
        ("Schedule R", {"irs990_schedule_r_" + suffix + "_grp": "filing_id" for suffix in (
            "id_related_tax_exempt_org", "id_related_org_txbl_corp_tr", "id_related_org_txbl_partnership",
            "id_disregarded_entities", "transactions_related_org")}, ""),
    ),
    "union": (
        ("itemized payments and dues", {"disbursements_general": "rpt_id payer_payee_id amount",
                                         "rates_dues_fees": "rpt_id rate_type amount"}, "idx_olms_disb_general_payee"),
        ("match review", {"irs_matches": "match_id f_num candidate_ein match_status"}, "idx_olms_irs_matches_fnum"),
    ),
    "cfor": (
        ("committee transfers", {"committee_money_edges": "source_committee_id target_committee_id transaction_date",
                                  "filers": "filer_id filer"}, "idx_money_edges_source_date idx_money_edges_target_date"),
        ("Outside money", {"transactions_all": """source_country purpose_codes purp_desc is_misc_transaction
                            contributor_payee_committee_id""", "filers": "filer_id filer last_tran_date",
                           "committee_statements": "committee_type election office_district_position"},
         "idx_tran_date idx_filer_date_subtype_amount"),
        ("penalties", {"campaign_finance_penalties": "filer_id"}, "idx_penalties_filer_date"),
    ),
    "edscanner": (
        ("large district and meeting searches", {}, "idx_districts_state idx_board_meetings_district_date"),
    ),
}


def _catalog(db, key):
    # Permit metadata only. No views, virtual tables, extension loading,
    # record reads, user-supplied queries or writes, even in temporary storage.
    tables = COLUMNS[key].keys() | {name for _, fields, _ in EXTRA.get(key, ()) for name in fields}
    indexes = INDEXES.get(key, {})

    def field_name(name):
        # CFOR retains uppercase source headers alongside normalized fields.
        # Match the campaign reader's exact upper/lower allowlist for both
        # table and index columns, without admitting mixed-case or Unicode aliases.
        if key == "cfor" and isinstance(name, str) and name.isascii() and name.isupper():
            return name.lower()
        return name

    def authorize(action, name, column, schema, origin):
        if not origin:
            if action == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if schema == "main":
                if (action == sqlite3.SQLITE_READ and name == "sqlite_master"
                        and column in {"type", "name", "sql", "rootpage", "tbl_name"}):
                    return sqlite3.SQLITE_OK
                if (action == sqlite3.SQLITE_PRAGMA
                        and ((name == "table_info" and column in tables)
                             or (name == "index_list" and column in COLUMNS[key])
                             or (name == "index_info" and column in indexes))):
                    return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    db.set_authorizer(authorize)
    # Keep only the small set of names this release understands. All SQL
    # identifiers come from checked-in constants rather than the input file.
    expected_indexes = indexes.keys() | {
        name for _, _, fields in EXTRA.get(key, ()) for name in fields.split()}
    objects = tables | expected_indexes
    marks = ",".join("?" for _ in objects)
    statement = f"""SELECT type,name,tbl_name,rootpage,sql FROM main.sqlite_schema
                    WHERE type IN ('table','index') AND name IN ({marks})"""
    physical, named = set(), {}
    for kind, name, table, root, sql in db.execute(statement, tuple(objects)):
        if kind == "table" and root > 0 and sql and sql.startswith("CREATE TABLE "):
            physical.add(name)
        elif kind == "index" and name in expected_indexes and root > 0:
            named[name] = (table, sql)
    schema = {table: {field_name(row[1]) for row in db.execute(f"PRAGMA main.table_info({table})")}
              for table in sorted(tables) if table in physical}
    for table, fields in COLUMNS[key].items():
        op.require(table in schema, f"{key} needs the {table} table. Check the source and rebuild the publication.")
        for column in fields.split():
            op.require(column in schema[table], f"{key} needs {table}.{column}. Use a compatible export.")
    for table in sorted({owner for owner, _ in indexes.values()}):
        complete = {row[1]: row[2] for row in db.execute(f"PRAGMA main.index_list({table})")
                    if row[1] in indexes and not row[4]}
        for name, (owner, fields) in indexes.items():
            if owner != table:
                continue
            reason = f"{key} needs the complete {name} index on {table}. Rebuild with the source publisher."
            op.require(name in complete and name in named and named[name][0] == table, reason)
            columns = [field_name(row[2]) for row in db.execute(f"PRAGMA main.index_info({name})")]
            if fields == "upper(person_name)":
                op.require(columns == [None] and re.fullmatch(
                    r'CREATE\s+INDEX\s+"?idx_officers_person_upper"?\s+ON\s+"?officers"?\s*'
                    r'\(\s*upper\s*\(\s*"?person_name"?\s*\)\s*\)',
                    named[name][1] or "", re.IGNORECASE), reason)
            else:
                expected = fields.split()
                if name.startswith("uq_"):
                    op.require(complete[name] and columns == expected, reason)
                else:
                    op.require(columns[:len(expected)] == expected, reason)

    return tuple(f"Limited coverage for {feature}. Check the source export."
                 for feature, fields, required in EXTRA.get(key, ())
                 if not set(required.split()) <= named.keys() or any(
                     not set(columns.split()) <= schema.get(name, set()) for name, columns in fields.items()))


def _stamp(path, registry):
    info = profile.plain(path, private=registry)
    with path.open("rb") as stream:
        header = stream.read(100)
        op.require(os.path.samestat(info, os.fstat(stream.fileno())) and len(header) == 100
                   and header[:16] == b"SQLite format 3\x00" and (not registry or header[18:20] == b"\x01\x01"),
                   "Select a closed SQLite publication.")
    changed = info.st_ctime_ns if os.name == "posix" else info.st_birthtime_ns
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, changed, header


def _registry(path, label):
    marker, users, index = path / ".osint-release", path / "users", path / "owners.sqlite"
    op.require(not any(os.path.lexists(path / name) for name in (".osint-offline", "osint_cache.db")),
               "Choose the published OSINT directory, separate from the offline or live collection.")
    profile.plain(users, folder=True, private=True)
    profile.publication("registry", index, label)
    for file in (index, marker):
        info = profile.plain(file, private=True)
        if os.name == "posix":
            op.require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
                       "Keep the OSINT registry and release marker private with mode 0600.")
    profile.private_acl([path, users, index, marker])
    return index


def check(key, path: Path, label: str) -> tuple[str, ...]:
    """Check the minimum schema. Return warnings without opening record tables."""
    op.require(type(key) is str and key in COLUMNS and isinstance(path, Path), "Choose a known source and local path.")
    op.require(type(label) is str and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,47}", label),
               "Use a label of 1-48 letters, digits, underscores, dots or hyphens. Start with a letter, digit or _.")
    op.local(path)
    registry = key == "osint"
    try:
        profile.publication(key, path, label)
        if registry:
            database = _registry(path, label)
        else:
            database = path
            op.require(path.parent.name.lower() != "rc-fictional" and not os.path.lexists(path.parent / "fictional.json"),
                       "Keep training records in their own site. Choose a separate publication.")
        before = _stamp(database, registry)
        deadline = time.monotonic() + 2.5
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro&immutable=1&cache=private",
                                     uri=True, timeout=0.3)) as db:
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1_000_000)
            db.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 1_000_000)
            db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
            db.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 1024)
            db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("PRAGMA cache_size=-4096")
            notices = _catalog(db, key)
        op.require(time.monotonic() < deadline, "Publication check timed out. Review the export offline.")
        profile.publication(key, path, label)
        if registry:
            profile.publication("registry", database, label)
            notices += ("Publish verified owner mappings separately. No private capture databases were inspected.",)
        op.require(before == _stamp(database, registry), "The publication changed. Use a stable closed copy.")
        return notices
    except (ValueError, OSError, sqlite3.Error, KeyError, subprocess.SubprocessError):
        if registry:
            raise op.Refused("Check the private published OSINT folder, label, users directory and closed owners.sqlite.") from None
        raise op.Refused("Select a closed local SQLite publication with a valid label and no links or sidecars.") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("source", choices=COLUMNS)
    parser.add_argument("path", nargs="?", type=Path, help="absolute local path to a closed database or published OSINT folder")
    parser.add_argument("label", nargs="?", help="publication release label")
    parser.add_argument("--requirements", action="store_true", help="list required columns and index keys without opening data")
    args = parser.parse_args(argv)
    if args.requirements:
        if args.path is not None or args.label is not None:
            parser.error("Use --requirements with a source name only.")
        print("Required tables and columns")
        for table, fields in COLUMNS[args.source].items():
            print(f"  {table} ({', '.join(fields.split())})")
        if args.source in INDEXES:
            print("Required indexes and leading keys")
            for name, (table, fields) in INDEXES[args.source].items():
                unique = "unique " if name.startswith("uq_") else ""
                print(f"  {unique}{name} on {table} ({', '.join(fields.split())})")
        return 0
    if args.path is None or args.label is None:
        parser.error("Supply an absolute publication path and release label or use --requirements.")
    try:
        notices = check(args.source, args.path, args.label)
    except op.Refused as error:
        print("HOLD", error, file=sys.stderr)
        return 1
    print("Core schema checked. Verify actual reports, coverage and source access separately.")
    for note in notices:
        print(note)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
