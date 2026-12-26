"""Private local case and record views. No source file or credential access."""

from flask import abort, g, redirect, render_template, request, url_for

from . import sources
from .access import proof, revalidate, verify_proof
from .reader import reader
from .store import Store, StoreError
from .web import pilot, recall


def storage():
    return Store(g.workspace, check_access=revalidate)


def allowed():
    return frozenset(key for key, info in pilot().directory().items() if info.version == 1)


def visible_cases():
    return storage().list_cases(allowed())


def require_case(case_id, revision=None):
    case = storage().get(case_id, allowed(), revision)
    if case is None:
        abort(404)
    return case


def origin(raw):
    fields = raw.split("/")
    if len(fields) != 3:
        abort(400)
    record = pilot().resolve(*fields)
    if not record:
        abort(404)
    return record


def _includes(hit, record):
    if record == hit.record:
        return True
    # Avoid reopening unrelated fixtures to check an amendment link.
    parent = hit.record
    return ((parent.source, parent.release, parent.event) == (record.source, record.release, record.event)
            and record in reader().history(parent))


def _candidate(state, record):
    if state:
        return next((hit for _, page in state.groups for hit in page.hits if _includes(hit, record)), None)
    return None


def source_record(record, back):
    if not back:
        return None
    state = recall(back)
    if not _candidate(state, record):
        abort(404)
    return state


def describe_search(state, record):
    if not state:
        return "Direct record selection"
    q = state.query
    labels = ", ".join(pilot().directory()[key].title for key, _ in state.groups)
    scope = f"{labels} · {q.text} · {q.kind} · {q.year} · {q.mode} · {q.role or 'all roles'}"
    scope += f" · {q.limit} per page"
    if "cfor" in dict(state.groups):
        scope += f" · CFOR name mode {q.name_mode} · transaction scope {q.scope}"
        scope += " · statements without expiration" if q.current_statements else " · all statements"
    if q.variants:
        scope += " · variants " + ", ".join(q.variants)
    if state.anchor:
        scope += f" · from {state.anchor.source} {state.anchor.release}/{state.anchor.key}"
    hit = _candidate(state, record)
    if hit:
        if record != hit.record:
            scope += f" · history of {hit.record.key}"
        return " · ".join((scope, hit.reason, *hit.conflicts))
    return scope


def register_cases(app):
    from .evidence import register_evidence, render_case

    register_evidence(app)
    @app.errorhandler(StoreError)
    def storage_error(_):
        return render_template("issue.html", message="Case storage could not be verified or the case changed. "
                               "Reopen your cases before trying again."), 409

    @app.get("/record/<source>/<release>/<key>")
    def record(source, release, key):
        rec = origin(f"{source}/{release}/{key}")
        back = request.args.get("back", "")
        state = source_record(rec, back)
        others = set(pilot().directory()) - {source}
        offer_business = source == "irs" and key == "F1" and "cfor" in others
        inquiry = request.args.get("inquiry", "")
        if inquiry and (inquiry != "business" or not offer_business):
            abort(404)
        query = (sources.Query("Casey Vale LLC", "business") if inquiry
                 else sources.Query(rec.name, rec.kind))
        chain = reader().history(rec)
        versions = [v for v in chain if pilot().resolve(v.source, v.release, v.key) == v]
        original = reader().original_details(rec)
        return render_template("record.html", rec=rec, versions=versions, back=back,
                               original=original, offer_business=offer_business, inquiry=inquiry,
                               state=state, candidate=_candidate(state, rec),
                               incomplete=not chain or len(versions) != len(chain),
                               scope=describe_search(state, rec), cases=visible_cases(),
                               proof=proof(("save", rec.digest, rec.active, original, release, back)),
                               selected=others or {source}, query=query)

    @app.post("/record/<source>/<release>/<key>/save")
    def save_record(source, release, key):
        rec = origin(f"{source}/{release}/{key}")
        back = request.form.get("back", "")
        original = reader().original_details(rec)
        verify_proof(("save", rec.digest, rec.active, original, release, back))
        if not original:
            abort(409)
        state = source_record(rec, back)
        scope = describe_search(state, rec)
        dependencies = set(dict(state.groups)) if state else set()
        if state and state.anchor:
            dependencies.add(state.anchor.source)
        context = tuple(sorted(dependencies))
        if g.started_with != pilot().binding():
            abort(403)
        note = request.form.get("note", "").strip()
        title = request.form.get("title", "").strip()
        selection = request.form.get("case", "")
        if len(note) > 1000 or len(title) > 100:
            abort(400)
        if selection == "new":
            selection = ""
        if selection:
            if title:
                abort(400)
            case_id, sep, rev = selection.partition("@")
            if not sep or not rev.isascii() or not rev.isdigit() or len(rev) > 12:
                abort(400)
            existing = require_case(case_id)
            if any(c.record.source == rec.source and c.record.event == rec.event
                   and rec.release == "B" and c.record.release == "A"
                   and c.record.active and rec.active and rec.key != c.record.key
                   for c in existing.citations):
                return render_template("issue.html", message="Use Compare release B in the saved case "
                                       "to verify and adopt this correction."), 409
            case = storage().add(case_id, int(rev), rec, note, allowed(), scope, context, original)
        else:
            if not title:
                return render_template("issue.html", message="Enter a title for the new case."), 400
            case = storage().create(title, rec, note, allowed(), scope, context, original)
        return redirect(url_for("case_detail", case_id=case.case_id, back=back or None), 303)

    @app.get("/cases")
    def cases():
        return render_template("cases.html", cases=visible_cases())

    @app.get("/cases/<case_id>")
    def case_detail(case_id):
        case = require_case(case_id)
        back = request.args.get("back", "")
        return_link = None
        if back:
            state = pilot().navigation.read(back, pilot().binding())
            if state:
                hit_keys = {hit.record for _, page in state.groups for hit in page.hits}
                selected = next((item.record.key for item in reversed(case.citations)
                                 if item.record in hit_keys), None)
                if selected:
                    return_link = url_for("results", token=back, _anchor="hit-" + selected)
        return render_case(case, return_link=return_link)
