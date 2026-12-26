"""Explicit, version-bound review, revision comparison and in-memory downloads."""

from datetime import datetime, timezone

from flask import abort, g, redirect, render_template, request, url_for

from . import exports, review
from .access import proof, verify_proof
from .cases import allowed, require_case, storage
from .store import StoreError
from .web import pilot


def missing_originals(case):
    missing = set()
    for index, cite in enumerate(case.citations, 1):
        saved = cite.record
        original = pilot().resolve(saved.source, saved.release, saved.key)
        if original is None or original.digest != saved.digest:
            missing.add(index)
    return frozenset(missing)


def render_case(case, *, return_link=None, historical=False):
    return render_template(
        "case.html", case=case, review=review, totals=review.totals(case),
        supports=review.supporting_indices(case), missing=missing_originals(case),
        historical=historical, return_link=return_link,
        export_proof=proof(("download", case.case_id, case.revision)),
    )


def compare(case):
    changes = {}
    unavailable = set(missing_originals(case))
    for index, item in enumerate(case.citations, 1):
        rec = item.record
        if index in unavailable or not review.eligible(case, index):
            continue
        prior = pilot().resolve(rec.source, "B", rec.key)
        if not prior or prior.digest != rec.digest:
            unavailable.add(index)
            continue
        revised = review.replacement(case, index)
        expected = revised or rec
        current = pilot().resolve(rec.source, "B", expected.key) if revised else prior
        if not current or not current.active or current.digest != expected.digest:
            unavailable.add(index)
        elif revised:
            changes[index] = revised
    return changes, unavailable


def latest(case_id, revision):
    case = require_case(case_id)
    if case.revision != revision:
        raise StoreError("Stale action")
    return case


def citation_at(case, index):
    if not 1 <= index <= len(case.citations):
        abort(404)
    return case.citations[index - 1]


def register_evidence(app):
    @app.template_filter()
    def stamp(value):
        return datetime.fromisoformat(value).astimezone(timezone.utc).strftime("%d %b %Y · %H:%M UTC")

    @app.errorhandler(review.ReviewError)
    def invalid_review(error):
        return render_template("issue.html", message=str(error)), 400

    @app.get("/cases/<case_id>/revisions/<int:revision>")
    def saved_revision(case_id, revision):
        return render_case(require_case(case_id, revision), historical=True)

    @app.get("/cases/<case_id>/revisions/<int:revision>/citations/<int:index>")
    def citation(case_id, revision, index):
        case = require_case(case_id, revision)
        item = citation_at(case, index)
        current = require_case(case_id).revision == revision
        missing = missing_originals(case)
        history = [(i, d) for i, d in enumerate(case.decisions, 1) if d.citation == index]
        editable = (current and index != 1 and review.eligible(case, index)
                    and index not in missing and 1 not in missing)
        documents = {}
        if editable:
            key = review.document(case.citations[0].record, item.record)
            if key:
                documents[key] = review.EVIDENCE[key]
        return render_template(
            "citation.html", case=case, index=index, cite=item, history=history,
            current=current, editable=editable, missing=missing, documents=documents,
            states=review.STATES, proof=proof(("review", case_id, revision, index)),
        )

    @app.get("/cases/<case_id>/compare")
    def comparison(case_id):
        case = require_case(case_id)
        changes, missing = compare(case)
        return render_template(
            "compare.html", case=case, changes=changes, missing=missing, review=review,
            totals=review.totals(case, current=True) if not missing else None,
            proofs={i: proof(("adopt", case_id, case.revision, i, row.digest))
                    for i, row in changes.items()
                    if not missing and i != 1 and review.document(case.citations[0].record, row) == "V3"},
        )

    @app.post("/cases/<case_id>/revisions/<int:revision>/citations/<int:index>/<operation>")
    def apply_review(case_id, revision, index, operation):
        if operation not in ("review", "adopt"):
            abort(404)
        case = latest(case_id, revision)
        item = citation_at(case, index)
        if index == 1 or missing_originals(case).intersection({1, index}):
            abort(409)
        reason = request.form.get("reason", "").replace("\r\n", "\n").strip()
        evidence = request.form.get("evidence", "")
        status = request.form.get("status", "")
        action = (operation, case_id, revision, index)
        target = item.record
        if operation == "adopt":
            status = "verified"
            changes, unavailable = compare(case)
            target = changes.get(index)
            if unavailable or not target:
                abort(409)
            action += (target.digest,)
        confirmed = request.form.get("confirm") == "yes"
        commit_action = action + ("confirm", status, reason, evidence)
        verify_proof(commit_action if confirmed else action)
        if operation == "review":
            updated = review.decide(case, index, status, reason, evidence, g.workspace.owner)
        else:
            updated = review.adopt(case, index, reason, evidence, g.workspace.owner)
            if updated.citations[-1].record != target:
                abort(409)
        if not confirmed:
            return render_template(
                "confirm.html", case=case, index=index, operation=operation, record=target,
                decision=updated.decisions[-1], before=review.totals(case), after=review.totals(updated),
                proof=proof(commit_action),
            )
        if g.started_with != pilot().binding():
            abort(403)
        saved = storage().save(updated, allowed())
        return redirect(url_for("case_detail", case_id=saved.case_id), 303)

    @app.post("/cases/<case_id>/revisions/<int:revision>/export")
    def download(case_id, revision):
        case = require_case(case_id, revision)
        verify_proof(("download", case_id, revision))
        fmt = request.form.get("format")
        if fmt not in {"csv", "json"}:
            abort(400)
        exporter = exports.register_json if fmt == "json" else exports.register_csv
        include_notes = request.form.get("notes") == "yes"
        body = exporter(case, missing_originals(case), include_notes)
        if g.started_with != pilot().binding() or require_case(case_id, revision) != case:
            abort(403)
        return body, {
            "Content-Type": "application/json" if fmt == "json" else "text/csv; charset=utf-8",
            "Content-Disposition": f'attachment; filename="research-r{revision}.{fmt}"',
        }
