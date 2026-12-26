"""Public legislative metadata from a closed LegiView release. Never resolve a file."""

import re

from .legislative import LegislativeQuery, _pattern
from .module_api import Batch, Field, Report, archive_observation
from .module_bundles import LEGIVIEW
from .module_snapshot import Snapshot


TOOLS = LEGIVIEW.tools
SESSIONS, BILLS, SPONSORS, HEARINGS, DOCUMENTS, VERSIONS = TOOLS
_LIMIT = 25
_SESSION = Field("session", "Session", "Enter a session code such as 2025R.", maximum=20)
_MEASURE = Field("measure", "Measure", "Enter the exact number, such as HB 1234 or SJR 9.", maximum=20)
_REPORTS = (
    Report(SESSIONS, "Session coverage",
           "Review recorded inventory and reconciliation status since the 2014R1 archive boundary. "
           "A completed inventory does not establish file availability.",
           (Field("session", "Session", "Leave blank to see the most recent sessions.", False, 20),)),
    Report(BILLS, "Bills and measures",
           "Check the exact session and measure. Earlier sessions may use the same number.",
           (_SESSION, Field("measure", "Measure", "Enter HB 1234 or leave blank for the first measures.", False, 20))),
    Report(SPONSORS, "Measure sponsors",
           "See chief and regular sponsors, filing notices and unclassified entries. "
           "Sponsorship alone cannot establish a vote.", (_SESSION, _MEASURE)),
    Report(HEARINGS, "Hearings and agendas",
           "Review a measure's agenda entries in meeting order. The schedule cannot establish attendance.",
           (_SESSION, _MEASURE)),
    Report(DOCUMENTS, "Testimony and documents",
           "Search documents for a measure or look for an exact name in public testimony across one session. "
           "A shared spelling cannot confirm identity. City or organization cannot establish representation. "
           "A meeting date does not give a submission date. See Session coverage for known gaps.",
           (_SESSION,
            Field("measure", "Measure", "Enter HB 1234 or leave blank with an exact testimony name.", False, 20),
            Field("name", "Exact testimony name", "Matches the full Submitter or On behalf of field, ignoring "
                  "ASCII letter case. Leave the two partial filters blank.", False, 120),
            Field("submitter", "Submitter", "Partial · Enter at least two characters and a measure.", False),
            Field("organization", "Organization", "Partial · With a measure, searches city or organization "
                  "and on behalf of.", False),
            Field("position", "Reported position", "An empty filter includes documents without a position.",
                  False, 10, (("", "All positions"), ("Support", "Support"), ("Oppose", "Oppose"),
                              ("Neutral", "Neutral"))))),
    Report(VERSIONS, "Document versions",
           "Compare archive observations for a document. Checksums come from the archive. "
           "No file is retrieved or verified here.",
           (Field("document_id", "LegiView document ID", "Use the local document ID from Testimony and documents.",
                  maximum=19),)),
)
_BY_KEY = {report.key: report for report in _REPORTS}

_REVIEW = ("session", "measure", "entity", "source", "document_id", "version_number", "version_id", "digest")
REVIEW_FIELDS = {DOCUMENTS: _REVIEW, VERSIONS: _REVIEW}


def revisit(tool, fields):
    """Prepare an independent lookup. No case or identity is resolved by these fields."""
    if (tool not in REVIEW_FIELDS or set(fields) != set(_REVIEW)
            or any(type(value) is not str for value in fields.values())):
        raise ValueError("Invalid legislative review")
    session, measure, entity, source, document, number, version, digest = (fields[key] for key in _REVIEW)
    if (not re.fullmatch(r"20[0-9]{2}[A-Z][A-Z0-9]{0,4}", session)
            or not re.fullmatch(r"[HS](?:B|JR|CR|R|JM|M)[1-9][0-9]{0,5}", measure)
            or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9]{0,64}", entity)
            or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", source)
            or entity == "CommitteePublicTestimony" and not re.fullmatch("[0-9]{1,20}", source)):
        raise ValueError("Invalid legislative identifiers")
    _filters(VERSIONS, {"document_id": document})
    criteria = (("Session", session), ("Measure", measure), ("OLIS entity", entity),
                ("Source ID", source), ("LegiView document ID", document))
    title = f"{session} {measure} · {entity} {source} · LegiView document {document}"
    if tool == DOCUMENTS:
        if number or version or digest:
            raise ValueError("Use version history for a versioned reference")
        return dict(session=session, measure=measure), title + " · Document identifiers only", criteria
    if (not all(re.fullmatch("[1-9][0-9]{0,18}", item) and int(item) < 2**63 for item in (number, version))
            or digest and not re.fullmatch("[0-9a-f]{64}", digest)):
        raise ValueError("Invalid archive version")
    archive = f"Archive version {number} (ID {version})"
    criteria += (("Archive version", archive),)
    if digest:
        criteria += (("Recorded SHA-256", digest),)
    comparison = "Include recorded SHA-256" if digest else "No checksum comparison"
    return dict(document_id=document), f"{title} · {archive} · {comparison}", criteria


def review_rows(keys, batch):
    """A later current pointer cannot stand in for the originally identified version."""
    checks = tuple((batch.columns.index(column), value) for column, value in keys)
    return tuple(i for i, row in enumerate(batch.rows, 1)
                 if all(row[column] == value for column, value in checks))

# Column names are intentionally independent of the source page and CSVs. Keep
# paths, URLs, raw JSON, bodies, administrative runs and error details out.
_PUBLIC = {
    "sessions": "session_key session_name session_year begin_date end_date",
    "session_archive_state": """session_key inventory_status last_inventory_completed_at last_download_completed_at
        display_reconciliation_status last_testimony_reconciled_at source_anomaly_count material_anomaly_count""",
    "bills": """id session_key measure_id measure_prefix measure_number bill_id_compact
        measure_type bill_chamber bill_title chapter_number effective_date vetoed enacted current_version
        last_synced_at source_presence""",
    "bill_sponsors": """id bill_id source_measure_sponsor_id normalized_category legislator_code committee_code
        resolved_display_name sponsor_kind print_order pre_session_filed_message source_modified_at last_seen_at""",
    "committee_meetings": """id session_key source_meeting_id committee_code committee_name meeting_date meeting_type""",
    "committee_agenda_items": """id session_key source_agenda_item_id committee_meeting_id bill_id bill_id_compact
        agenda_order agenda_item_type""",
    "documents": """id bill_id session_key bill_id_compact document_kind source_entity_type source_id title submitter
        on_behalf_of testimony_position city_organization meeting_date letter_date committee_name download_status
        source_presence displayed_in_olis current_version_id""",
    "document_versions": """id document_id version_number observed_at downloaded_bytes sha256 status validation_status""",
}
_COLUMNS = {table: frozenset(names.split()) for table, names in _PUBLIC.items()}
_TABLES = {
    SESSIONS: {"sessions", "session_archive_state"},
    BILLS: {"sessions", "bills"},
    SPONSORS: {"sessions", "bills", "bill_sponsors"},
    HEARINGS: {"sessions", "bills", "committee_agenda_items", "committee_meetings"},
    DOCUMENTS: {"sessions", "bills", "documents", "document_versions"},
    VERSIONS: {"sessions", "bills", "documents", "document_versions"},
}

_SESSION_SQL = """
    SELECT s.session_key, s.session_name, s.begin_date, s.end_date, a.inventory_status,
           a.last_inventory_completed_at, a.last_download_completed_at, a.display_reconciliation_status,
           a.last_testimony_reconciled_at, a.source_anomaly_count, a.material_anomaly_count
    FROM sessions s LEFT JOIN session_archive_state a ON a.session_key=s.session_key
    WHERE julianday(s.begin_date)>=:boundary AND (:session IS NULL OR s.session_key=:session)
    ORDER BY s.session_year DESC,s.begin_date DESC,s.session_key DESC LIMIT :limit
"""
_BILL_SQL = """
    SELECT b.id, b.session_key, b.bill_id_compact, b.measure_id, b.measure_type,
           b.bill_chamber, b.bill_title, b.current_version, b.enacted, b.chapter_number, b.effective_date,
           b.vetoed, b.source_presence, b.last_synced_at
    FROM bills b INDEXED BY idx_bills_session_compact WHERE b.session_key=:session
    {where} ORDER BY b.measure_prefix, CAST(b.measure_number AS INTEGER), b.measure_number, b.id LIMIT :limit
"""
_SPONSOR_SQL = """
    SELECT source_measure_sponsor_id, normalized_category, sponsor_kind, legislator_code, committee_code,
           resolved_display_name, print_order, pre_session_filed_message, source_modified_at, last_seen_at
    FROM bill_sponsors INDEXED BY idx_bill_sponsors_bill_category_order WHERE bill_id=:bill_id
    ORDER BY CASE normalized_category WHEN 'chief' THEN 0 WHEN 'regular' THEN 1 ELSE 2 END,
             coalesce(print_order,2147483647),id LIMIT :limit
"""
_AGENDA_SQL = """
    SELECT a.session_key, a.bill_id_compact, a.source_agenda_item_id, a.agenda_order, a.agenda_item_type,
           a.committee_meeting_id, m.session_key AS meeting_session, m.source_meeting_id,
           m.committee_code, m.committee_name, m.meeting_type, m.meeting_date
    FROM committee_agenda_items a INDEXED BY idx_committee_agenda_items_bill
    LEFT JOIN committee_meetings m ON m.id=a.committee_meeting_id
    WHERE a.bill_id=:bill_id ORDER BY coalesce(m.meeting_date,''),a.agenda_order,a.id LIMIT :limit
"""
_VERSION_FIELDS = """
    d.id, d.session_key, d.bill_id_compact, d.document_kind, d.source_entity_type, d.source_id,
    d.source_presence, d.download_status, d.displayed_in_olis, d.current_version_id,
    v.id AS version_id, v.document_id, v.version_number, v.observed_at, v.status, v.validation_status,
    v.downloaded_bytes, v.sha256
"""
# Published projections retain integer IDs but don't declare a type on foreign
# keys. Unary + on the INTEGER primary key removes its SQLite expression affinity
# so the other table's untyped index can be searched, including on a miss.
_DOCUMENT_FIELDS = f"""
    {_VERSION_FIELDS}, d.title, d.submitter, d.on_behalf_of, d.testimony_position, d.city_organization,
           d.meeting_date, d.letter_date, d.committee_name,
           EXISTS (SELECT v0.id FROM document_versions v0 INDEXED BY idx_document_versions_document_observed
                   WHERE v0.document_id=+d.id) AS has_archive
"""
_DOCUMENT_SQL = f"""
    SELECT {_DOCUMENT_FIELDS},
           d.submitter LIKE :submitter ESCAPE '!' AS submitter_match,
           d.city_organization LIKE :org ESCAPE '!' AS city_match,
           d.on_behalf_of LIKE :org ESCAPE '!' AS behalf_match
    FROM documents d INDEXED BY idx_documents_bill_kind
    LEFT JOIN document_versions v ON v.id=d.current_version_id AND v.document_id=d.id
    WHERE d.bill_id=:bill_id AND d.session_key=:session AND d.bill_id_compact=:measure
      AND (:submitter IS NULL OR d.submitter LIKE :submitter ESCAPE '!')
      AND (:org IS NULL OR d.city_organization LIKE :org ESCAPE '!' OR d.on_behalf_of LIKE :org ESCAPE '!')
      AND (:position IS NULL OR d.testimony_position=:position)
    ORDER BY d.document_kind,coalesce(d.meeting_date,d.letter_date,''),d.id LIMIT :limit
"""
# Traverse a single session's measures, then just each measure's public
# testimony. Check ambiguous compact codes even when only one bill has a hit.
_TESTIMONY_SQL = f"""
    SELECT {_DOCUMENT_FIELDS},
           d.submitter COLLATE NOCASE = :name AS submitter_match,
           0 AS city_match, d.on_behalf_of COLLATE NOCASE = :name AS behalf_match,
           EXISTS (SELECT other.id FROM bills other INDEXED BY idx_bills_session_compact
                   WHERE other.session_key=b.session_key AND other.bill_id_compact=b.bill_id_compact
                     AND other.id<>b.id) AS ambiguous
    FROM bills b INDEXED BY idx_bills_session_compact
    CROSS JOIN documents d INDEXED BY idx_documents_bill_kind
        ON d.bill_id=+b.id AND d.session_key=b.session_key AND d.bill_id_compact=b.bill_id_compact
    LEFT JOIN document_versions v ON v.id=d.current_version_id AND v.document_id=d.id
    WHERE b.session_key=:session AND (:measure IS NULL OR b.bill_id_compact=:measure)
      AND d.document_kind='public_testimony' AND d.source_entity_type='CommitteePublicTestimony'
      AND (d.submitter COLLATE NOCASE = :name OR d.on_behalf_of COLLATE NOCASE = :name)
      AND (:position IS NULL OR d.testimony_position=:position)
    ORDER BY b.bill_id_compact,b.id,d.meeting_date,d.id LIMIT :limit
"""
_HISTORY_SQL = f"""
    SELECT {_VERSION_FIELDS}, p.id AS pointer_id
    FROM documents d
    CROSS JOIN bills b ON b.id=d.bill_id AND b.session_key=d.session_key AND b.bill_id_compact=d.bill_id_compact
    CROSS JOIN sessions s ON s.session_key=b.session_key
    LEFT JOIN document_versions p ON p.id=d.current_version_id AND p.document_id=d.id
    LEFT JOIN document_versions v INDEXED BY idx_document_versions_document_observed ON v.document_id=d.id
    WHERE d.id=:document_id AND julianday(s.begin_date)>=:boundary
    ORDER BY v.observed_at DESC,v.id DESC LIMIT :limit
"""


def valid_testimony_name(value):
    """An explicit whole name. Reject missing-value labels and compound contact fields."""
    return (type(value) is str and 2 <= len(value) <= 120 and value == value.strip()
            and value.isprintable() and any(c.isalpha() for c in value)
            and value.casefold() not in {"unknown", "unreported", "not reported", "withheld", "undisclosed",
                                        "omitted", "none", "na", "self", "myself", "not applicable",
                                        "not provided", "anonymous"}
            and not re.search(r"[;|@<>\\/]|://|\bwww\.", value, re.I))


def testimony_problem(values):
    """Explain a rejected documents form without deciding whether a query may run."""
    session, measure = values["session"], values["measure"]
    if (not session.isascii() or not session.isprintable()
            or not re.fullmatch("20[0-9]{2}[A-Z][A-Z0-9]{0,4}", session.strip().upper())):
        return ("session",), "Enter a session code such as 2025R. Check Session coverage if you need the code."
    name = values["name"]
    partial = tuple(field for field in ("submitter", "organization") if values[field])
    if name and partial:
        return ("name", *partial), ("Use one name search at a time. For an exact name, clear Submitter and "
                                    "Organization. For a partial search, clear Exact testimony name and enter a measure.")
    if name and not valid_testimony_name(name):
        return ("name",), "Enter one complete name as it appears in testimony, without extra spaces or contact details."
    if not name and not measure.strip():
        if partial:
            return ("measure",), "Enter a measure such as HB 1234 to use partial name filters."
        return ("measure", "name"), "Enter a measure such as HB 1234 or an exact testimony name."
    if measure.strip():
        try:
            LegislativeQuery(session, measure)
        except ValueError:
            return ("measure",), "Enter the measure prefix and number, for example HB 1234."
    for field in partial:
        term = values[field].strip()
        if len(term) < 2 or not any(c.isalnum() for c in term):
            return (field,), "Use at least two characters including a letter or number, or clear this partial filter."
    return (), ""


def _filters(tool, values):
    if type(tool) is str and tool == DOCUMENTS and type(values) is dict:
        # Preserve earlier measure requests. Only an exact name can stand in for a measure.
        defaults = (dict(measure="", submitter="", organization="", position="")
                    if values.get("name") else dict(name=""))
        values = {**defaults, **values}
    if (type(tool) is not str or tool not in _BY_KEY or type(values) is not dict
            or set(values) != {f.name for f in _BY_KEY[tool].fields}):
        raise ValueError("Invalid legislative report")
    for field in _BY_KEY[tool].fields:
        value = values[field.name]
        if (type(value) is not str or not value.isprintable() or len(value) > field.maximum
                or field.required and not value.strip()):
            raise ValueError("Invalid archive filter")
    if tool == VERSIONS:
        value = values["document_id"]
        if not re.fullmatch("[1-9][0-9]{0,18}", value) or int(value) >= 2**63:
            raise ValueError("Invalid document ID")
        return dict(document_id=int(value))
    session = values["session"].strip().upper()
    if session and (not values["session"].isascii() or not re.fullmatch("20[0-9]{2}[A-Z][A-Z0-9]{0,4}", session)):
        raise ValueError("Invalid session")
    if tool == SESSIONS or tool == BILLS and not values["measure"].strip():
        return dict(session=session or None)
    if tool == DOCUMENTS and values["name"]:
        if (not valid_testimony_name(values["name"]) or values["submitter"] or values["organization"]
                or values["position"] not in ("", "Support", "Oppose", "Neutral")):
            raise ValueError("Expected an exact testimony name without partial filters")
        measure = values["measure"].strip()
        return dict(session=session, measure=LegislativeQuery(session, measure).measure if measure else None,
                    name=values["name"], position=values["position"] or None)
    request = LegislativeQuery(session, values["measure"], submitter=values.get("submitter", ""),
                               position=values.get("position", ""), organization=values.get("organization", ""))
    return dict(session=session, measure=request.measure, submitter=_pattern(request.submitter),
                org=_pattern(request.organization), position=request.position or None)


def _require(condition):
    if not condition:
        raise RuntimeError("Legislative archive unavailable")


def _read(db, tool, args, limit):
    # The archived support boundary is data, so it must exist in this release.
    boundary = db.execute("SELECT julianday(begin_date) FROM sessions WHERE session_key='2014R1'").fetchone()
    _require(boundary is not None and boundary[0] is not None)
    args = dict(args, boundary=boundary[0], limit=limit + 1)
    if tool == VERSIONS:
        return db.execute(_HISTORY_SQL, args)
    if tool == SESSIONS:
        return db.execute(_SESSION_SQL, args)
    session = db.execute("SELECT julianday(begin_date) FROM sessions WHERE session_key=:session", args).fetchone()
    _require(session is not None and session[0] is not None and session[0] >= boundary[0])
    if tool == DOCUMENTS and args.get("name"):
        return db.execute(_TESTIMONY_SQL, args)
    exact = "measure" in args
    query = _BILL_SQL.format(where="AND b.bill_id_compact=:measure" if exact else "")
    if not exact:
        return db.execute(query, args)
    # A second exact match is an ambiguous measure, even for a full export.
    bills = db.execute(query, dict(args, limit=2)).fetchall()
    _require(len(bills) <= 1)
    if tool == BILLS or not bills:
        return bills
    args["bill_id"] = bills[0]["id"]
    sql = {SPONSORS: _SPONSOR_SQL, HEARINGS: _AGENDA_SQL, DOCUMENTS: _DOCUMENT_SQL}[tool]
    return db.execute(sql, args)


_HEADERS = {
    SESSIONS: ("Session", "Name", "Begins", "Ends", "Inventory", "Inventory completed",
               "Download completed", "Display reconciliation", "Testimony reconciled",
               "Source anomalies", "Material anomalies"),
    BILLS: ("Session", "Measure", "Title", "Type", "Chamber", "Version", "Enacted", "Chapter",
            "Effective date", "Vetoed", "Source presence", "Last sync", "OLIS measure ID"),
    SPONSORS: ("Session", "Measure", "Category", "Kind", "Name", "Legislator code", "Committee code",
               "Order", "Filing notice", "OLIS sponsor ID", "OLIS modified", "Last seen"),
    HEARINGS: ("Session", "Measure", "Meeting date", "Committee", "Committee code", "Meeting type",
               "Agenda item type", "Agenda order", "OLIS meeting ID", "OLIS agenda item ID"),
    DOCUMENTS: ("Session", "Measure", "Kind", "Title", "Submitter", "On behalf of", "City or organization",
                "Position", "Matched fields", "Meeting date", "Letter date", "Committee",
                "OLIS entity", "Source ID", "LegiView document ID", "Presence", "Displayed in OLIS",
                "Download status", "Archive version", "Version observed", "Validation", "Recorded SHA-256"),
    VERSIONS: ("Session", "Measure", "LegiView document ID", "Kind", "OLIS entity", "Source ID",
               "Archive version", "Current pointer", "Version observed", "Version status", "Validation",
               "Downloaded bytes", "Recorded SHA-256", "Document presence", "Document download status"),
}
_UNKNOWN = "Unknown"
_OMITTED = "Omitted"
_PATH = re.compile(r"(?i)(?:[a-z]+://|[a-z]:[/\\]|\\|(?:^|\s)/[\w.-]+/|\b(?:www\.|mailto:|file:|data:))")


def _cell(value):
    if type(value) is int:
        return str(value)
    if value is None or value == "":
        return _UNKNOWN
    _require(type(value) is str)
    if len(value) > 400 or _PATH.search(value):
        return _OMITTED
    return " ".join(value.split()) or _UNKNOWN


def _flag(value):
    _require(value is None or type(value) is int and value in (0, 1))
    return _UNKNOWN if value is None else ("Yes" if value else "No")


def _ref(tool, title, where, version, detail, digest=""):
    return archive_observation("legiview", tool, title=title, locator="OLIS · " + where,
                               version=version, detail=detail, digest=digest)


def _session(row, cite):
    cells = tuple(map(_cell, row))
    code, name, _, _, state, inventory, _, display, _, anomalies, material = cells
    _require(re.fullmatch("20[0-9]{2}[A-Z][A-Z0-9]{0,4}", code))
    if not cite:
        return cells, None
    ref = _ref(SESSIONS, f"{code} · Session coverage", f"Session {code}",
               f"Inventory {state} · Completed {inventory}",
               f"{name} · Display reconciliation {display} · Source anomalies {anomalies} · "
               f"Material anomalies {material}. Inventory alone does not prove file coverage.")
    return cells, ref


def _measure_key(row):
    session, compact = row["session_key"], row["bill_id_compact"]
    _require(type(session) is str and re.fullmatch("20[0-9]{2}[A-Z][A-Z0-9]{0,4}", session)
             and type(compact) is str and re.fullmatch("[HS](?:B|JR|CR|R|JM|M)[1-9][0-9]{0,5}", compact))
    return session, compact


def _bill(row, cite):
    session, compact = _measure_key(row)
    _require(type(row["id"]) is int and row["id"] > 0)
    values = (session, compact, row["bill_title"], row["measure_type"], row["bill_chamber"],
              row["current_version"], _flag(row["enacted"]), row["chapter_number"], row["effective_date"],
              _flag(row["vetoed"]), row["source_presence"], row["last_synced_at"], row["measure_id"])
    cells = tuple(map(_cell, values))
    if not cite:
        return cells, None
    key = f"{session} {compact}"
    item = _ref(BILLS, key, f"{key} · Measure ID {cells[12]} · LegiView measure {row['id']}",
                f"Recorded version {cells[5]} · Last sync {cells[11]}",
                f"{cells[2]} · Enacted {cells[6]} · Vetoed {cells[9]} · Effective date {cells[8]} · "
                f"Source presence {cells[10]}")
    return cells, item


def _sponsor(row, args, cite):
    session, measure = args["session"], args["measure"]
    code, category, kind, legislator, committee, name, order, notice, modified, seen = map(_cell, row)
    if row["pre_session_filed_message"] and kind == "other":
        category = "Filing notice"
    elif kind not in ("legislator", "committee") or category not in ("chief", "regular"):
        category = "Unmapped · " + category
    cells = (session, measure, category, kind, name, legislator, committee, order, notice, code, modified, seen)
    if not cite:
        return cells, None
    where = f"{session} {measure} · Sponsor record {code}"
    item = _ref(SPONSORS, f"{session} {measure} · {category} · {name if name != _UNKNOWN else kind}",
                where, f"OLIS modified {modified} · Archive last seen {seen}",
                f"Kind {kind} · Legislator code {legislator} · Committee code {committee} · Notice {notice}. "
                "Sponsorship does not establish a vote.")
    return cells, item


def _hearing(row, args, cite):
    session, measure = args["session"], args["measure"]
    _require(row["session_key"] == session and row["bill_id_compact"] in (None, "", measure)
             and (row["committee_meeting_id"] is None or row["meeting_session"] == session))
    _, _, agenda, order, kind, _, _, meeting, code, committee, meeting_type, date = map(_cell, row)
    cells = (session, measure, date, committee, code, meeting_type, kind, order, meeting, agenda)
    if not cite:
        return cells, None
    item = _ref(HEARINGS, f"{session} {measure} · {committee}",
                f"{session} {measure} · Agenda item {agenda} · Meeting {meeting}",
                f"Meeting date {date} · Agenda order {order}",
                f"Committee {code} · Meeting type {meeting_type} · Agenda item {kind}. "
                "An agenda does not establish attendance or action.")
    return cells, item


def _version(row):
    current = row["current_version_id"]
    key = row["version_id"]
    if key is None:
        _require(current is None)
        if "has_archive" in row.keys() and row["has_archive"]:
            return "No current archive version selected", "", "No pointer"
        return "No archived file version recorded", "", "No pointer"
    _require(type(key) is int and key > 0 and row["document_id"] == row["id"]
             and type(row["version_number"]) is int and row["version_number"] > 0)
    size = row["downloaded_bytes"]
    _require(size is None or type(size) is int and size >= 0)
    digest = row["sha256"]
    _require(digest is None or type(digest) is str and re.fullmatch("[0-9a-fA-F]{64}", digest))
    if row["validation_status"] != "valid" or row["status"] != "downloaded":
        digest = None
    version = f"Archive version {row['version_number']} (ID {key})"
    return version, (digest or "").lower(), _flag(int(current == key)) if current is not None else "No pointer"


def _document(row, tool, args, cite):
    session, compact = _measure_key(row)
    document, family, source = row["id"], row["source_entity_type"], row["source_id"]
    kind = row["document_kind"]
    _require(type(document) is int and document > 0 and type(family) is str and type(source) is str
             and re.fullmatch("[a-zA-Z][a-zA-Z0-9]{0,64}", family) and re.fullmatch("[a-zA-Z0-9_.-]{1,80}", source))
    testimony = kind == "public_testimony"
    if testimony:
        _require(family == "CommitteePublicTestimony" and re.fullmatch("[0-9]{1,20}", source))
    measure = f"{session} {compact}"
    title = f"{measure} · {'Written testimony' if testimony else family} {source}"
    locator = f"{measure} · {family} {source} · LegiView document {document}"
    version, digest, pointer = _version(row)
    observed, validation = _cell(row["observed_at"]), _cell(row["validation_status"])
    presence, download = _cell(row["source_presence"]), _cell(row["download_status"])
    displayed = _flag(row["displayed_in_olis"])
    if tool == VERSIONS:
        _require(row["pointer_id"] == row["current_version_id"])
        # Never attach today's position, submitter or title to an earlier payload.
        cells = (session, compact, document, kind, family, source, version, pointer, observed, row["status"],
                 validation, row["downloaded_bytes"], digest, presence, download)
        if not cite:
            return tuple(map(_cell, cells)), None
        detail = (f"Version status {_cell(row['status'])} · Validation {validation} · Observed {observed} · "
                  f"Current pointer {pointer}. Current document presence {presence} · Download {download}.")
    else:
        _require(row["version_id"] == row["current_version_id"])
        if args.get("name"):
            _require(not row["ambiguous"] and testimony and (row["submitter_match"] or row["behalf_match"]))
        matched = ", ".join(label for label, present in (
            ("Submitter", row["submitter_match"]), ("On behalf of", row["behalf_match"]),
            ("City or organization", row["city_match"]), ("Position", args["position"])) if present)
        cells = (session, compact, kind, row["title"], row["submitter"], row["on_behalf_of"],
                 row["city_organization"], row["testimony_position"], matched or "Measure",
                 row["meeting_date"], row["letter_date"], row["committee_name"], family, source,
                 document, presence, displayed, download, version, observed, validation, digest)
        if not cite:
            return tuple(map(_cell, cells)), None
        date = (f"Letter date {_cell(row['letter_date'])}" if kind == "floor_letter"
                else f"Meeting date {_cell(row['meeting_date'])}")
        detail = (f"Submitter · {_cell(row['submitter'])}. On behalf of · {_cell(row['on_behalf_of'])}. "
                  f"City or organization · {_cell(row['city_organization'])}. "
                  f"Reported position · {_cell(row['testimony_position'])}. {date} · Source presence {presence} · "
                  f"Displayed in OLIS {displayed} · Download {download} · Version observed {observed}.")
    if download in ("missing_local", "changed_remote"):
        detail += " Verify the file before relying on this record."
    detail += " Recorded file hash only." if digest else " No validated file hash recorded."
    return tuple(map(_cell, cells)), _ref(tool, title, locator, version, detail, digest)


class LegiViewReports:
    reports = _REPORTS

    def __init__(self, database, release_id):
        self.snapshot = Snapshot(database, release_id)

    def release(self):
        return self.snapshot.release()

    def run(self, tool, values, *, limit=_LIMIT):
        if type(limit) is not int or limit not in (_LIMIT, 10000):
            raise ValueError("Invalid legislative result limit")
        args = _filters(tool, values)
        preview = limit == _LIMIT
        rows, evidence = [], []
        budget = 256 * 1024 if preview else 16 * 1024**2
        with self.snapshot.open(_TABLES[tool], functions=("julianday", "coalesce", "like"), columns=_COLUMNS) as db:
            for raw in _read(db, tool, args, limit):
                if len(rows) == limit:
                    return Batch(_HEADERS[tool], tuple(rows), tuple(evidence), partial=True)
                if tool == SESSIONS:
                    cells, ref = _session(raw, preview)
                elif tool == BILLS:
                    cells, ref = _bill(raw, preview)
                elif tool == SPONSORS:
                    cells, ref = _sponsor(raw, args, preview)
                elif tool == HEARINGS:
                    cells, ref = _hearing(raw, args, preview)
                else:
                    cells, ref = _document(raw, tool, args, preview)
                budget -= sum(len(cell.encode()) for cell in cells)
                _require(budget >= 0 and all("\0" not in cell for cell in cells))
                rows.append(cells)
                evidence.append(ref)
        return Batch(_HEADERS[tool], tuple(rows), tuple(evidence))
