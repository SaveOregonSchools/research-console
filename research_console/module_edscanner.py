"""Public EdScanner projections from a closed export, never a worker's database."""

from pathlib import Path
import re

from .module_api import Batch, Field, Report, archive_observation
from .module_snapshot import Snapshot


TOOLS = ("districts", "board_sources", "board_meetings", "board_agenda", "board_documents",
         "meeting_versions", "document_versions", "labor_agreements")
_DISTRICT = Field("district_id", "District ID", "Use the numeric ID from Districts.", maximum=19)
_MEETING = Field("meeting_id", "Meeting ID", "Use the numeric ID from Board meetings.", maximum=19)
_LIMIT = 25
_PATH = re.compile(r"(?i)(?:://|[a-z]:[/\\]|\\|(?:^|\s)/[\w.-]+/|\b(?:www\.|mailto:|file:|data:))")

# Permit named public fields only, even when the upstream table also holds
# raw downloads, operator notes, local paths, analysis or discovery details.
_COLUMNS = {table: frozenset(fields.split()) for table, fields in {
    "districts": """id agency_id_nces agency_name state agency_type total_enrollment_excludes_ae
        has_searchable_website updated_at""",
    "board_sources": """id district_id platform source_status is_active last_successful_sync_at last_checked_at""",
    "board_meetings": """id district_id board_source_id platform title meeting_type meeting_date status
        revision_detected first_seen_at last_checked_at content_hash""",
    "board_agenda_items": """id board_meeting_id parent_item_id sequence_number display_number depth
        item_type title action_requested motion_text vote_text result_text""",
    "board_documents": """id district_id board_meeting_id agenda_item_id document_type title size_bytes
        sha256 text_extraction_status first_seen_at retrieved_at""",
    "board_meeting_versions": """id board_meeting_id version_number content_hash retrieved_at
        first_seen_at last_seen_at""",
    "board_document_versions": """id board_document_id version_number sha256 size_bytes text_extraction_status
        first_seen_at""",
    "district_contract_packages": """id district_id discovery_run_id district_name bargaining_unit_type
        bargaining_unit_name union_name effective_date expiration_date agreement_status review_status current_as_of""",
    "district_contract_documents": """id package_id district_id discovery_run_id document_type title effective_date
        expiration_date agreement_status content_sha256 archived_at""",
}.items()}

_BOARDS = {"districts", "board_sources", "board_meetings"}
_DOCUMENTS = _BOARDS | {"board_documents", "board_agenda_items"}
_TABLES = {
    "districts": {"districts"},
    "board_sources": {"districts", "board_sources"},
    "board_meetings": _BOARDS,
    "board_agenda": _BOARDS | {"board_agenda_items"},
    "board_documents": _DOCUMENTS,
    "meeting_versions": _BOARDS | {"board_meeting_versions"},
    "document_versions": _DOCUMENTS | {"board_document_versions"},
    "labor_agreements": {"districts", "district_contract_packages", "district_contract_documents"},
}

_MEETINGS_FROM = """
    FROM board_meetings m
    JOIN districts d ON d.id = m.district_id
    JOIN board_sources s ON s.id = m.board_source_id AND s.district_id = m.district_id
"""
_DOCUMENTS_FROM = _MEETINGS_FROM + """
    JOIN board_documents b ON b.board_meeting_id = m.id AND b.district_id = m.district_id
    LEFT JOIN board_agenda_items a ON a.id = b.agenda_item_id AND a.board_meeting_id = m.id
"""
_AGREEMENTS_FROM = """
    FROM district_contract_packages p JOIN districts d ON d.id = p.district_id
    JOIN district_contract_documents c ON c.package_id = p.id AND c.district_id = p.district_id
         AND c.discovery_run_id = p.discovery_run_id
    WHERE p.district_id = :district_id AND p.review_status IN ('unreviewed','needs_review','verified')
"""
_SQL = {
    "districts": """
        SELECT id AS district_id, agency_id_nces, agency_name, state, agency_type,
               total_enrollment_excludes_ae, has_searchable_website, updated_at
        FROM districts WHERE state = :state AND (:name = '' OR instr(lower(agency_name), lower(:name)))
          AND (:agency_id_nces = '' OR agency_id_nces = :agency_id_nces)
          AND (:agency_type = '' OR agency_type = :agency_type COLLATE NOCASE)
          AND (:website IS NULL OR has_searchable_website = :website)
          AND (:min_enrollment IS NULL OR total_enrollment_excludes_ae BETWEEN :min_enrollment AND :max_enrollment)
        ORDER BY agency_name COLLATE NOCASE, id
    """,
    "board_sources": """
        SELECT s.district_id, d.agency_name, s.id AS board_source_id, s.platform, s.source_status,
               s.is_active, s.last_successful_sync_at, s.last_checked_at
        FROM board_sources s JOIN districts d ON d.id = s.district_id
        WHERE s.district_id = :district_id ORDER BY s.is_active DESC, s.id DESC
    """,
    "board_meetings": """
        SELECT m.district_id, d.agency_name, m.board_source_id, m.id AS meeting_id, m.title, m.meeting_date,
               m.meeting_type, m.platform, m.status, m.revision_detected, m.first_seen_at,
               m.last_checked_at, m.content_hash AS normalized_sha256
    """ + _MEETINGS_FROM + """
        WHERE m.district_id = :district_id
          AND (:year = '' OR m.meeting_date BETWEEN :year || '-01-01' AND :year || '-12-31')
        ORDER BY m.meeting_date DESC, m.id DESC
    """,
    "board_agenda": """
        SELECT m.district_id, d.agency_name, m.board_source_id, m.id AS meeting_id, a.id AS agenda_item_id,
               a.parent_item_id, a.sequence_number, a.display_number, a.depth, a.item_type, a.title,
               a.action_requested, a.motion_text, a.vote_text, a.result_text
    """ + _MEETINGS_FROM + """
        JOIN board_agenda_items a ON a.board_meeting_id = m.id
        WHERE m.id = :meeting_id
        ORDER BY a.sequence_number, a.id
    """,
    "board_documents": """
        SELECT m.district_id, d.agency_name, m.board_source_id, m.id AS meeting_id, b.id AS document_id,
               b.agenda_item_id, b.title, b.document_type, b.size_bytes, b.text_extraction_status,
               b.first_seen_at, b.retrieved_at, b.sha256 AS file_sha256
    """ + _DOCUMENTS_FROM + """
        WHERE m.id = :meeting_id AND (b.agenda_item_id IS NULL OR a.id IS NOT NULL)
        ORDER BY b.document_type, b.title, b.id
    """,
    "meeting_versions": """
        SELECT m.district_id, d.agency_name, m.board_source_id, m.id AS meeting_id, v.id AS version_id,
               v.version_number, v.first_seen_at, v.last_seen_at, v.retrieved_at,
               v.content_hash AS normalized_sha256
    """ + _MEETINGS_FROM + """
        JOIN board_meeting_versions v ON v.board_meeting_id = m.id
        WHERE m.id = :meeting_id ORDER BY v.version_number DESC, v.id DESC
    """,
    "document_versions": """
        SELECT m.district_id, d.agency_name, m.board_source_id, m.id AS meeting_id, b.id AS document_id,
               v.id AS version_id, v.version_number, v.first_seen_at, v.size_bytes,
               v.text_extraction_status, v.sha256 AS file_sha256
    """ + _DOCUMENTS_FROM + """
        JOIN board_document_versions v ON v.board_document_id = b.id
        WHERE b.id = :document_id AND (b.agenda_item_id IS NULL OR a.id IS NOT NULL)
        ORDER BY v.version_number DESC, v.id DESC
    """,
    "labor_agreements": """
        SELECT p.district_id, p.district_name, d.state, p.id AS package_id, c.id AS document_id,
               c.title, c.document_type, p.bargaining_unit_type, p.bargaining_unit_name, p.union_name,
               p.review_status, p.current_as_of, p.agreement_status AS package_status,
               p.effective_date AS package_effective, p.expiration_date AS package_expires,
               c.agreement_status AS document_status, c.effective_date AS document_effective,
               c.expiration_date AS document_expires, c.archived_at, c.content_sha256 AS file_sha256
    """ + _AGREEMENTS_FROM + """
          AND (:name = '' OR instr(lower(p.district_name), lower(:name))
                          OR instr(lower(c.title), lower(:name))
                          OR instr(lower(p.bargaining_unit_name), lower(:name))
                          OR instr(lower(p.bargaining_unit_type), lower(:name))
                          OR instr(lower(p.union_name), lower(:name)))
        ORDER BY c.id DESC
    """,
}

# Aggregate each level independently. Joining an agenda to every file version
# would multiply counts. Keep the same parent and review checks as the reports.
_DATED = """CASE WHEN m.meeting_date BETWEEN '0001-01-01' AND '9999-12-31'
            AND date(m.meeting_date, '+0 days') = m.meeting_date THEN m.meeting_date END"""
_DISTRICT_DOCUMENTS = " WHERE m.district_id = :district_id AND (b.agenda_item_id IS NULL OR a.id IS NOT NULL)"
_COVERAGE = (
    """SELECT count(s.id) AS sources, count(CASE WHEN s.is_active = 1 THEN 1 END) AS active
       FROM board_sources s JOIN districts d ON d.id = s.district_id WHERE s.district_id = :district_id""",
    f"""SELECT count(m.id) AS meetings, count({_DATED}) AS dated,
               min({_DATED}) AS first_date, max({_DATED}) AS last_date
        {_MEETINGS_FROM} WHERE m.district_id = :district_id""",
    "SELECT count(a.id) AS agenda " + _MEETINGS_FROM + """
        JOIN board_agenda_items a ON a.board_meeting_id = m.id WHERE m.district_id = :district_id""",
    "SELECT count(b.id) AS documents " + _DOCUMENTS_FROM + _DISTRICT_DOCUMENTS,
    """SELECT count(v.id) AS versions,
              count(CASE WHEN v.text_extraction_status IS NOT 'extracted' THEN 1 END) AS missing_text,
              count(CASE WHEN typeof(v.sha256) = 'text' AND length(v.sha256) = 64
                         AND length(CAST(v.sha256 AS BLOB)) = 64
                         AND v.sha256 NOT GLOB '*[^0-9A-Fa-f]*' THEN 1 END) AS recorded
    """ + _DOCUMENTS_FROM + """
        JOIN board_document_versions v ON v.board_document_id = b.id""" + _DISTRICT_DOCUMENTS,
    """SELECT count(c.id) AS agreements,
              count(CASE WHEN p.review_status != 'verified' THEN 1 END) AS needs_review
    """ + _AGREEMENTS_FROM,
)


def _parameters(fields, values):
    if (type(values) is not dict or not values.keys() <= {f.name for f in fields}
            or any(type(v) is not str or not v.isprintable() for v in values.values())):
        raise ValueError("Invalid selection")
    result = {}
    for field in fields:
        key = field.name
        value = values.get(key, "").strip()
        if (len(value) > field.maximum or (not value and field.required)
                or (key == "state" and not re.fullmatch("[a-zA-Z]{2}", value))
                or (key == "agency_id_nces" and value and not re.fullmatch("[0-9]{7}", value))
                or (key == "agency_type" and _PATH.search(value))
                or (field.choices and value not in dict(field.choices))
                or (key in ("min_enrollment", "max_enrollment") and value and not re.fullmatch("[0-9]+", value))
                or (key == "year" and value and not re.fullmatch("[1-9][0-9]{3}", value))
                or (key.endswith("_id") and (not re.fullmatch("[1-9][0-9]*", value) or int(value) >= 2**63))):
            raise ValueError("Invalid selection")
        result[key] = value.upper() if key == "state" else value
    if "website" in result:
        # The public projection preserves storage classes without declaring
        # integer affinity on these fields. Bind numbers, keeping NCES as text.
        result["website"] = int(result["website"]) if result["website"] else None
        low, high = result["min_enrollment"], result["max_enrollment"]
        if low or high:
            low, high = int(low or 0), int(high or (2**63 - 1))
            if not low <= high < 2**63:
                raise ValueError("Invalid enrollment range")
        else:
            low = high = None
        result["min_enrollment"], result["max_enrollment"] = low, high
    return result


def _excerpt(text, limit):
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _cell(key, value):
    if key.endswith("_id") or key == "version_number":
        if value is None and key in ("parent_item_id", "agenda_item_id"):
            return ""
        if type(value) is not int or value <= 0:
            raise RuntimeError("Invalid source identifier")
    if value is None:
        return ""
    if key.endswith("_sha256"):
        if type(value) is not str or (value and not re.fullmatch("[0-9A-Fa-f]{64}", value)):
            raise RuntimeError("Invalid source checksum")
        return value.lower()
    if type(value) not in (int, str) or "\0" in str(value):
        raise RuntimeError("Invalid source data")
    text = " ".join(str(value).split())
    if len(text) > 8192 or _PATH.search(text):
        return "Omitted"
    return _excerpt(text, 400)


def _check_parentage(db, row, parents):
    """A parent may be outside the first page. Check without fetching its text."""
    key = row["agenda_item_id"]
    parents[key] = row["parent_item_id"]
    seen = set()
    while key:
        if key in seen or len(seen) >= 16:
            raise RuntimeError("Invalid agenda hierarchy")
        seen.add(key)
        if key not in parents:
            parent = db.execute("""SELECT parent_item_id FROM board_agenda_items
                                   WHERE id = ? AND board_meeting_id = ?""",
                                (key, row["meeting_id"])).fetchone()
            if parent is None:
                raise RuntimeError("Missing agenda ancestor")
            parents[key] = _cell("parent_item_id", parent[0])
        key = parents[key]


def _reference(tool, row):
    def save(title, locator, version, detail, digest=""):
        return archive_observation("edscanner", tool, title=title, locator=locator, version=version,
                                   detail=_excerpt(" ".join(detail.split()), 540), digest=digest)

    locator = f"District {row['district_id']}"
    if tool == "districts":
        return save(f"School district {row['district_id']}", locator, "District directory",
                    f"{row['agency_name']} · {row['state']}. NCES ID {row['agency_id_nces'] or 'unknown'}. "
                    f"Updated {row['updated_at'] or 'unknown'}.")
    if tool == "labor_agreements":
        locator += f" · Package {row['package_id']} · Agreement document {row['document_id']}"
        return save(f"Labor agreement document {row['document_id']}", locator, "Agreement archive record",
                    f"Package {row['review_status']} · {row['package_status']} as of {row['current_as_of']}. "
                    f"{row['document_type']} · {row['document_status']}. {row['title']}", row["file_sha256"])
    locator += f" · Board source {row['board_source_id']}"
    if tool == "board_sources":
        return save(f"School board source {row['board_source_id']}", locator, "Board source record",
                    f"{row['platform']} · {row['source_status']}. Active flag {row['is_active']}. "
                    f"Last checked {row['last_checked_at'] or 'unknown'}.")

    # Keep the native meeting/file title and version vocabulary. A historical
    # entry must never borrow a current title, date or extraction result.
    title = f"School board meeting {row['meeting_id']}"
    locator += f" · Meeting {row['meeting_id']}"
    if tool == "board_meetings":
        return save(title, locator, "Current meeting record",
                    f"Reported meeting date · {row['meeting_date'] or 'Unknown'}. "
                    f"Normalized record last checked {row['last_checked_at'] or 'unknown'}. {row['title']}",
                    row["normalized_sha256"])
    if tool == "board_agenda":
        item = f" · Agenda item {row['agenda_item_id']}"
        return save(title + item, locator + item, "Current agenda item",
                    f"Sequence {row['sequence_number']}. {row['title']}. "
                    f"Reported result · {row['result_text'] or 'Unknown'}.")
    if tool == "meeting_versions":
        return save(title, locator, f"Meeting version {row['version_number']} (ID {row['version_id']})",
                    f"Normalized meeting record first seen {row['first_seen_at'] or 'unknown'}.",
                    row["normalized_sha256"])
    document = f" · Document {row['document_id']}"
    detail = (f"Text extraction · {row['text_extraction_status'] or 'Unknown'}. "
              f"First seen {row['first_seen_at'] or 'unknown'}.")
    if tool == "document_versions":
        version = f"File version {row['version_number']} (ID {row['version_id']})"
    else:
        version = "Current document record"
        detail += f" Retrieved {row['retrieved_at'] or 'unknown'}. {row['title']}"
    return save(title + document, locator + document, version, detail, row["file_sha256"])


class EdScannerReports:
    reports = (
        Report("districts", "Districts",
               "Find a district and its local ID. Website availability does not establish board coverage. "
               "Enrollment filters exclude unknown totals.",
               (Field("state", "State", "Two-letter code, such as OR.", maximum=2),
                Field("name", "District name", "Optional literal substring.", False),
                Field("agency_id_nces", "NCES district ID", "Enter all seven digits, including leading zeros.", False, 7),
                Field("agency_type", "Agency type", "Exact type as shown in the directory, ignoring case.", False),
                Field("website", "Searchable website", "Directory flag at the time of the export.", False, 1,
                      (("", "Any, including unknown"), ("1", "Yes"), ("0", "No"))),
                Field("min_enrollment", "Minimum enrollment", "At least this many students, excluding AE.", False, 19),
                Field("max_enrollment", "Maximum enrollment", "At most this many students, excluding AE.", False, 19))),
        Report("board_sources", "Board sources",
               "Check discovery status and last successful sync. Inactive sources appear after active ones.",
               (_DISTRICT,)),
        Report("board_meetings", "Board meetings",
               "Latest reported dates first. The checksum describes the normalized meeting record.",
               (_DISTRICT, Field("year", "Meeting year", "Optional four-digit year.", False, 4))),
        Report("board_agenda", "Board agenda",
               "Current items in sequence order with parent IDs, requested actions, motions, votes and results. "
               "Long fields end in an ellipsis.", (_MEETING,)),
        Report("board_documents", "Board documents",
               "Current metadata only. Failed or missing text extraction can leave gaps in search results.",
               (_MEETING,)),
        Report("meeting_versions", "Meeting versions",
               "Archived changes to the normalized meeting record. First seen is an archive date.", (_MEETING,)),
        Report("document_versions", "Document versions",
               "Compare recorded checksums and text extraction by version. "
               "Eligible board files can be downloaded after verification.",
               (Field("document_id", "Document ID", "Use the numeric ID from Board documents.", maximum=19),)),
        Report("labor_agreements", "Labor agreements",
               "Check the review status and as-of date. Unreviewed documents may be misclassified.",
               (_DISTRICT, Field("name", "Search", "Optional district, title, bargaining unit or union.", False))),
    )

    def __init__(self, database: Path, release_id: str):
        self.snapshot = Snapshot(database, release_id)

    def release(self):
        return self.snapshot.release()

    def coverage(self, batch):
        """Count visible district records in one bounded read of the selected publication."""
        if (type(batch) is not Batch or len(batch.rows) > _LIMIT or batch.columns != (
                "district_id", "agency_id_nces", "agency_name", "state", "agency_type",
                "total_enrollment_excludes_ae", "has_searchable_website", "updated_at")):
            raise ValueError("Expected a district preview")
        districts = {}
        for row in batch.rows:
            if (len(row) != len(batch.columns) or type(row[0]) is not str
                    or not re.fullmatch("[1-9][0-9]{0,18}", row[0]) or int(row[0]) >= 2**63
                    or type(row[3]) is not str or not re.fullmatch("[A-Z]{2}", row[3]) or row[0] in districts):
                raise ValueError("Invalid district")
            districts[row[0]] = _cell("agency_name", row[2]), row[3]
        if not districts:
            return ()
        results = []
        tables = _TABLES["document_versions"] | _TABLES["labor_agreements"]
        functions = ("count", "date", "min", "max", "typeof", "length", "glob")
        with self.snapshot.open(tables, columns=_COLUMNS, functions=functions) as db:
            for district_id, (name, state) in districts.items():
                counts = {}
                for query in _COVERAGE:
                    # Read the district's actual state field. An ID-only join
                    # can cause a table-wide SQLite permission request.
                    counts.update(db.execute(query + " AND d.state = :state",
                                             {"district_id": int(district_id), "state": state}).fetchone())
                for key, value in counts.items():
                    if key in ("first_date", "last_date"):
                        if value is None and not counts["dated"]:
                            continue
                        if type(value) is str and re.fullmatch("[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
                            continue
                    elif type(value) is int and value >= 0:
                        continue
                    raise RuntimeError("Invalid collection coverage")
                results.append(dict(counts, district_id=district_id, name=name))
        return tuple(results)

    def run(self, tool, values, *, limit=_LIMIT):
        if tool not in TOOLS:
            raise ValueError("Unknown report")
        if type(limit) is not int or limit not in (_LIMIT, 10000) or limit != _LIMIT and tool != "districts":
            raise ValueError("Invalid education result limit")
        preview = limit == _LIMIT
        params = _parameters(self.reports[TOOLS.index(tool)].fields, values)
        functions = ("instr", "lower") if "name" in params else ()
        with self.snapshot.open(_TABLES[tool], columns=_COLUMNS, functions=functions) as db:
            cursor = db.execute(_SQL[tool] + " LIMIT :limit", dict(params, limit=limit + 1))
            columns = tuple(field[0] for field in cursor.description)
            rows, evidence, parents = [], [], {}
            budget = 256 * 1024 if preview else 16 * 1024**2
            for raw in cursor:
                if len(rows) == limit:
                    return Batch(columns, tuple(rows), tuple(evidence), partial=True)
                row = tuple(_cell(key, value) for key, value in zip(columns, raw))
                budget -= sum(len(value.encode()) for value in row)
                if budget < 0:
                    if not preview:
                        raise RuntimeError("Education export too large")
                    return Batch(columns, tuple(rows), tuple(evidence), partial=True)
                if preview:
                    record = dict(zip(columns, row))
                    if tool == "board_agenda":
                        _check_parentage(db, record, parents)
                    evidence.append(_reference(tool, record))
                else:
                    evidence.append(None)
                rows.append(row)
            return Batch(columns, tuple(rows), tuple(evidence))
