"""Local fixture routes. Only opaque navigation handles leave the POST response."""

from dataclasses import dataclass

from flask import abort, current_app, g, redirect, render_template, request, session, url_for

from . import sources
from .access import revalidate
from .navigation import Navigation
from .reader import reader
from .sources import Page, Query, Record


class Pilot:
    """Shared fixture catalog, availability and bound navigation. No user grants."""

    def __init__(self):
        self.catalog = dict(sources.SOURCES)
        self.release = "A"
        self.failures = {}
        self.missing = set()
        self.navigation = Navigation()

    def binding(self):
        registered = tuple((k, v.version) for k, v in self.directory().items())
        return (session["binding"], session["nonce"], self.release, registered)

    def directory(self):
        return {k: v for k, v in self.catalog.items() if k in g.scope.sources}

    def resolve(self, source, release, key):
        revalidate()
        descriptor = self.directory().get(source)
        if (not descriptor or descriptor.version != 1 or source in self.failures
                or (source, release, key) in self.missing):
            return None
        return reader().get_record(source, key, release)

    def query(self, source, query, offset=0):
        revalidate()
        descriptor = self.directory().get(source)
        if not descriptor:
            abort(404)
        if descriptor.version != 1:
            return Page((), "unavailable", "Unsupported interface version. Check the source.", None, None)
        failure = self.failures.get(source)
        if failure:
            return Page((), failure, "Source unavailable. Retry after checking its status.", None, None)
        try:
            return reader().search(source, query, release=self.release, offset=offset)
        except (TimeoutError, OSError) as exc:
            state = "timed out" if isinstance(exc, TimeoutError) else "unavailable"
            return Page((), state, "Search did not finish. Try again.", None, None)


@dataclass(frozen=True)
class Results:
    query: Query
    groups: tuple[tuple[str, Page], ...]
    previous: str = ""
    anchor: Record | None = None
    back: str = ""


def pilot():
    return current_app.extensions["pilot"]


def remember(results, binding):
    revalidate()
    if pilot().binding() != binding:
        abort(403)
    token = pilot().navigation.save(binding, results)
    return redirect(url_for("results", token=token), 303)


def recall(token):
    results = pilot().navigation.read(token, pilot().binding())
    if not isinstance(results, Results):
        abort(410)
    return results


def read_query():
    form = request.form
    if form.getlist("current_statements") not in ([], ["1"]):
        abort(400)
    try:
        query = Query(text=form["text"].strip(), year=int(form["year"]),
                      kind=form["kind"], mode=form["mode"], role=form["role"],
                      name_mode=form.get("name_mode", "auto"), scope=form.get("scope", "default"),
                      current_statements="current_statements" in form,
                      limit=int(form["limit"]), variants=tuple(
                          line.strip() for line in form.get("variants", "").splitlines() if line.strip()
                      ))
    except (ValueError, KeyError):
        abort(400)
    if (not 1 <= len(query.text) <= 120 or not 1 <= query.limit <= 100
            or len(form.get("variants", "")) > 900):
        abort(400)
    return query


def money(cents):
    if cents is None:
        return "—"
    dollars, fraction = divmod(abs(cents), 100)
    return ("−" if cents < 0 else "") + f"${dollars:,}.{fraction:02}"


def register(app):
    from .cases import register_cases, visible_cases, origin, source_record

    app.extensions["pilot"] = Pilot()
    app.add_template_filter(money)
    register_cases(app)

    @app.context_processor
    def context():
        return dict(directory=pilot().directory(), release=pilot().release, example=sources.NAME)

    @app.errorhandler(410)
    def gone(_):
        return render_template("gone.html"), 410

    @app.get("/")
    def home():
        samples = []
        for key, code in (("irs", "F1"), ("cfor", "102" if pilot().release == "A" else "106")):
            descriptor = pilot().directory().get(key)
            if descriptor and descriptor.version == 1 and key not in pilot().failures:
                record = pilot().resolve(key, pilot().release, code)
                if record and record.active:
                    samples.append(record)
        return render_template("home.html", query=Query(text=""), selected=pilot().directory(),
                               samples=samples, recent=visible_cases()[:3])

    @app.get("/sources")
    def directory():
        return render_template("directory.html")

    @app.post("/search")
    def search():
        binding = pilot().binding()
        query = read_query()
        selected = set(request.form.getlist("source"))
        if not selected or not selected <= pilot().directory().keys():
            abort(400)
        anchor = None
        back = request.form.get("back", "")
        if raw := request.form.get("origin_record"):
            anchor = origin(raw)
            source_record(anchor, back)
        elif back:
            abort(400)
        groups = tuple((key, pilot().query(key, query)) for key in pilot().directory() if key in selected)
        return remember(Results(query, groups, anchor=anchor, back=back), binding)

    @app.get("/search/<token>")
    def results(token):
        state = recall(token)
        return render_template("results.html", query=state.query, groups=state.groups,
                               selected=dict(state.groups), token=token, previous=state.previous,
                               anchor=state.anchor, back=state.back)

    @app.post("/search/<token>/more/<source>")
    def more(token, source):
        binding = pilot().binding()
        state = recall(token)
        page = dict(state.groups).get(source)
        if page is None or page.next_offset is None:
            abort(400)
        updated = pilot().query(source, state.query, page.next_offset)
        groups = tuple((k, updated if source == k else p) for k, p in state.groups)
        return remember(Results(state.query, groups, token, state.anchor, state.back), binding)
