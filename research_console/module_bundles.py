"""Reviewed release catalog. Installing an entry never imports external code."""

from .module_registry import Module
from dataclasses import replace


IRS990 = Module("irs990", "Nonprofits & unions", "1.0.0", "irs990", (
    "filings_by_eins", "ngo_contractors_out", "ngo_related_orgs_sched_r",
    "people_lookup_v2", "olms_vendors_paid", "olms_filing_compliance",
))
CFOR = Module("cfor", "Oregon campaign finance", "1.0.0", "cfor", (
    "transactions_search", "contributor_payee_search", "amended_transaction_chains",
    "committee_statement_history", "filer_summary", "committee_transfers", "committee_reconciliation",
))
LEGIVIEW = Module("legiview", "Legislature", "1.0.0", "legiview", (
    "sessions", "bills", "sponsors", "hearings", "documents", "document_versions",
))
EDSCANNER = Module("edscanner", "Education", "1.0.0", "edscanner", (
    "districts", "board_sources", "board_meetings", "board_agenda", "board_documents",
    "meeting_versions", "document_versions", "labor_agreements",
))
OSINT = Module("osint", "Open source intelligence", "1.0.0", "osint", (
    "captures", "capture_detail",
))
BUNDLED = (IRS990, CFOR, LEGIVIEW, EDSCANNER, OSINT)

# New reports require an explicit registration with the full tool set.
# Existing v1.0.0 selections retain their original behavior and rollback path.
IRS_REPORTS = replace(IRS990, version="1.3.0", tools=IRS990.tools + (
    "ngo_ein_by_name", "ngo_core_data_lookup", "nonprofit_deep_dive",
    "ngo_grants_out", "ngo_grants_in", "ngo_grants_io", "lobbying_political_activity",
    "olms_grants_paid", "olms_counterparty_explorer", "olms_union_deep_dive",
    "olms_irs_match_audit", "olms_import_audit",
    "investigative_discovery", "fraud_risk_dashboard", "ask_database",
))
CFOR_REPORTS = replace(CFOR, version="1.5.0", tools=CFOR.tools + (
    "filer_lookup", "filer_year_summary", "filer_money_flow_summary", "address_search", "entity_summary",
    "penalty_notices", "reporting_review", "contribution_clusters", "outside_money",
    "spending_review",
    "rapid_transfers", "investigation_patterns", "committee_activity_patterns", "coordination_patterns",
    "oregon_law_review", "ask_database",
))
EXPANDED = (IRS_REPORTS, CFOR_REPORTS, LEGIVIEW, EDSCANNER, OSINT)
