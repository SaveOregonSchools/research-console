"""Signed-in finance investigation. Only buffered, independently authorized responses."""
import hashlib
import hmac
import json
import os
import re
import secrets
import unicodedata
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, Response, abort, g, render_template, request
from itsdangerous import BadData, URLSafeTimedSerializer
from werkzeug.exceptions import HTTPException

from .access import canonical_id, valid_origin
from .finance_cases import MAX_REVIEWS, MAX_SEARCHES, Cases, validate_search
from .finance_compare import case_view, compare_latest, compare_lead, saved_record
from .finance_connections import connections
from .finance_screen import screen
from .finance_history import can_compare, can_revisit, valid_chain, valid_revisit
from .finance_irs import filing_citation, valid_filed_name
from .finance_report import render_report
from .recovery import Recovery
from .finance_wire import (APPS, CONSOLE, ROLES, TOKEN, Readers, credential,
                           check_search_results, grants, manager_check, party_reason, require, validate)

MOUNT = "/research-console"
SCOPE = {
    "irs": "Form 990 contractors and officers. EIN uses canonical filings. Name searches also include earlier filings.",
    "cfor": "Current transactions and committee statement snapshots. Employer mentions carry no payment amount.",
    "olms": "Latest available filing per reporting period, across all unions. Some imported rows were repaired or excluded. Coverage can be incomplete.",
}
LABOR = ("union", "payee", "report", "counterparty")
RESULT_ACTIONS = {"save_specialist": {"case_id"}, "new_specialist": {"title"}, "cancel_specialist": set()}
EXPLORER = {
    "explore": set(), "case_reports": set(), "link_log": set(), "questions": set(),
    "trace": {"start", "source", "role", "year", "basis", "status", "depth", "page"},
    "pair": {"left", "right"}, "relate": {"kind", "decision", "note"},
    "case_lead": {"slot", "target"},
}
FORMS = {
    **RESULT_ACTIONS,
    **EXPLORER,
    "review_reference": {"reference"}, "review_document": {"collection", "document"},
    "save_reference": {"receipt"}, "cancel_reference": {"receipt"},
    "search": {"term", "source", "role"}, "pivot": {"ref"}, "more": {"target"}, "back": set(),
    "create": {"title"}, "open": {"case_id"}, "close": set(), "save": {"ref"},
    "review": {"ref", "version", "note", "decision"}, "export": {"full_copy"},
    "save_search": {"label"}, "run_search": {"search_id"},
    "remove_search": {"search_id", "confirm"},
    "history": {"ref"}, "save_version": {"ref", "version_ref"}, "report": set(),
    "follow": {"ref", "target"}, "follow_name": {"ref"}, "compare": {"left", "right"},
    "connections": {"source", "role", "decision"},
    "review_names": {"anchor", "name_decision"}, "end_names": set(),
    "focus": {"ref"}, "finish_focus": set(),
    "focus_save": {"ref", "version", "note", "decision"},
    "payee_screen": {"page_ref"}, "payee_results": {"ref"},
    "compare_lead": {"candidate"}, "refine_lead": {"spelling", "campaign_role"}, "reset_lead": set(),
    "save_compared": {"selected"}, "new_compared": {"selected", "title"},
    "save_origin": {"origin_proof"},
    "choose_destination": {"ref"}, "place_in_case": {"ref", "case_id", "selection"},
    "revisit": {"ref"}, "save_latest": {"ref", "latest_proof"}, "clear_year": set(),
    "clear_exact": set(), "clear_filed_name": set(), "clear_statement_title": set(),
}
FOCUS = frozenset({"focus", "finish_focus", "focus_save"})


def _display_cases(visible):
    """Label lookalike titles only within the authorized list, before any dashboard cutoff."""
    def normalized(title):
        return " ".join(unicodedata.normalize("NFKC", title).casefold().split())

    counts = Counter(normalized(row["title"]) for row in visible)
    occupied = set(counts)
    labels = {}
    for row in sorted(visible, key=lambda item: item["id"]):
        title = row["title"]
        if counts[normalized(title)] == 1:
            continue
        # Display codes are not ID fragments or form tokens. Resolve even a
        # short-code collision independently of recent activity or sort order.
        code = hashlib.sha256(("case-label:" + row["id"]).encode()).hexdigest()[:6].upper()
        label = f"Case {code} · {title}"
        serial = 1
        while normalized(label) in occupied:
            serial += 1
            label = f"Case {code}-{serial} · {title}"
        labels[row["id"]] = label
        occupied.add(normalized(label))
    # Keep stored titles, signed picker snapshots and downloads untouched.
    return [dict(row, title=labels.get(row["id"], row["title"])) for row in visible]


def _display_case(case, choices):
    if case:
        for row in choices:
            if row["id"] == case["id"]:
                return dict(case, title=row["title"])
    return case


def _focus(case, selected):
    """Derive the entire sequence from this saved case, in its original order."""
    items = case["items"]
    index = next((i for i, item in enumerate(items) if item["ref"] == selected), None)
    if index is None:
        raise LookupError("Citation unavailable")
    ordered = items[index + 1:] + items[:index]
    return dict(number=index + 1, item=items[index], total=len(items),
                previous=items[index - 1]["ref"] if index else "",
                following=items[index + 1]["ref"] if index + 1 < len(items) else "",
                count=sum(r["decision"] == "unresolved" for r in items),
                pending=next((r["ref"] for r in ordered if r["decision"] == "unresolved"), ""))


def money(cents):
    return ("-$" if cents < 0 else "$") + f"{abs(cents)//100:,}.{abs(cents)%100:02}"


def create_finance(*, origin, manager, installation, proxy, key, root, console_check, readers,
                   directory=None, labor=False, recheck=False, lead_years=False, precise_leads=False,
                   evidence=None, relationships=False, specialists=None):
    require(valid_origin(origin) and valid_origin(manager) and canonical_id(installation)
            and urlsplit(origin).hostname == urlsplit(manager).hostname and origin != manager
            and TOKEN.fullmatch(proxy) and TOKEN.fullmatch(key) and proxy != key)
    app = Flask(__name__, static_folder=None)
    app.config.update(MAX_CONTENT_LENGTH=16384, APPLICATION_ROOT=MOUNT, DEBUG=False)
    app.add_url_rule("/", endpoint="home", build_only=True)
    app.jinja_env.filters["money"] = money
    app.jinja_env.globals["filing_citation"] = filing_citation
    require(type(relationships) is bool and (not relationships or evidence is not None and directory is not None))
    issuers = {}
    if specialists is not None:
        from .case_reference import SPECIALISTS, redeem_result
        require(relationships and type(specialists) is dict and set(specialists) == set(SPECIALISTS)
                and all(type(k) is str and TOKEN.fullmatch(k) for k in specialists.values())
                and len(set(specialists.values())) == 2
                and not set(specialists.values()).intersection({key, proxy, *evidence.keys.values()})
                and origin == manager + ":8453")
        specialists = dict(specialists)
        issuers = {manager + ":8446": "irs990", manager + ":8447": "cfor"}
    require(type(labor) is bool and type(lead_years) is bool and type(precise_leads) is bool)
    titles = ()
    if precise_leads:
        from .finance_cfor import STATEMENT_TITLES
        titles = STATEMENT_TITLES
    require(type(recheck) is bool and (not recheck or callable(getattr(readers, "revisit", None))))
    if labor:
        from . import finance_olms
        require(callable(getattr(readers, "labor", None)))
    paths = {"/finance", "/static/finance.css"}
    if directory is not None:
        from .access import Login
        from .workspace import WorkspaceUI
        require(callable(directory))
        paths.update({"/finance/summary", "/finance/cases", "/finance/saved"})
    # Changing lead controls invalidates older forms. Never save a scoped
    # search without its filters, including one restored from the Back stack.
    # A report without a notes selection means omit. Reject forms from an
    # older release that could interpret the very same POST as include.
    salt = f"finance-form-v4-{int(lead_years)}-{int(precise_leads)}"
    if evidence is not None:
        salt += "-references-v1"
    if relationships:
        salt += "-relationships-v1"
    signer = URLSafeTimedSerializer(key, salt=salt,
                                    signer_kwargs={"digest_method": hashlib.sha256})

    def refresh():
        scopes = {}
        for source, app_id in APPS.items():
            scopes[source], _ = readers(source, g.actors[app_id])
        console_check(g.actors[CONSOLE])
        if "labor_scope" in g:
            require(readers.labor(g.actors[APPS["irs"]])[0] == g.labor_scope)
        if directory is not None and request.path != "/static/finance.css":
            uid, role, session = g.actors[CONSOLE]
            listing = directory(installation, Login(uid, CONSOLE, role, session))
            require(listing is not None)
            ui = WorkspaceUI(listing, manager, True, labor=labor)
            require(ui.can_search and ("ui" not in g or g.ui == ui))
            g.ui = ui
        if "scopes" in g:
            require(scopes == g.scopes)
        else:
            g.scopes = scopes
        if "reference_access" in g:
            g.reference_access.recheck()

    @app.before_request
    def access():
        env = request.environ
        allowed = {"HTTP_HOST", "HTTP_CONNECTION", "HTTP_X_RC_PROXY", "HTTP_X_RC_GRANTS", "HTTP_ORIGIN"}
        supplied = env.get("HTTP_X_RC_PROXY", "")
        require(request.script_root == MOUNT and request.path in paths
                and not request.query_string and request.method in ("GET", "HEAD", "POST")
                and env.get("HTTP_HOST") == urlsplit(origin).netloc
                and not any(k.startswith("HTTP_") and k not in allowed for k in env)
                and TOKEN.fullmatch(supplied) and secrets.compare_digest(supplied, proxy))
        if request.method == "POST":
            require(request.path == "/finance"
                    and request.mimetype == "application/x-www-form-urlencoded"
                    and 0 < (request.content_length or 0) <= 16384)
            sender = request.headers.get("Origin")
            if sender != origin:
                # Only an authenticated, read-only preview can arrive from
                # a report. No normal form is accepted across origins.
                require(sender in issuers and set(request.form) == {"selection"}
                        and len(request.form.getlist("selection")) == 1)
                g.issuer = issuers[sender]
        else:
            require(not request.content_length)
        g.actors = grants(env.get("HTTP_X_RC_GRANTS"), references=evidence is not None)
        if directory is not None and request.method != "HEAD" and request.path in (
                "/finance", "/finance/cases", "/finance/saved"):
            g.document = True
        refresh()
        binding = json.dumps([installation, origin, g.actors, g.scopes], sort_keys=True).encode()
        g.binding = hmac.digest(key.encode(), binding, "sha256")
        controls = {}
        if evidence is not None:
            g.reference_access = evidence.session(g.actors, g.binding)
            controls.update(permits=g.reference_access.permits, recheck=refresh)
        g.vault = Cases(root, installation, g.actors[CONSOLE][0], g.scopes["cfor"][1], **controls)

    def csrf(state):
        return hmac.digest(g.binding, state.encode(), "sha256").hex()

    @app.errorhandler(Exception)
    def unavailable(exc):
        if isinstance(exc, PermissionError):
            code = 403
        elif isinstance(exc, HTTPException):
            code = exc.code
        elif isinstance(exc, LookupError):
            code = 404
        else:
            code = 503
        if "document" in g and code in (403, 404, 409, 503):
            return Recovery(code)
        return Response("Research unavailable. Reopen Financial search from the dashboard. "
                        "Check your access and any saved changes before trying again.",
                        status=code, mimetype="text/plain")

    @app.after_request
    def seal(response):
        if response.status_code < 400:
            try:
                refresh()
            except Exception as exc:
                response.close()
                response = unavailable(exc)
        if isinstance(response, Recovery):
            return response
        response.headers.update({
            "Cache-Control": "private, no-store", "Referrer-Policy": "same-origin",
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'self'; form-action 'self'; "
                "frame-ancestors 'none'; base-uri 'none'" +
                ("; script-src 'self'" if directory is not None else "")),
        })
        return response

    @app.get("/static/finance.css")
    def finance_css():
        with app.open_resource("static/finance.css") as css:
            sheet = css.read()
        if directory is not None:
            # Scope the existing form, table and icon rules to the report area.
            # The shared navigation must keep its own layout at every width.
            with app.open_resource("static/workspace_finance.css") as extra:
                sheet = (b".rc-body .rc-page .rc-finance {\n" +
                         sheet.replace(b":root {", b"& {", 1) + b"\n}\n" + extra.read())
        return Response(sheet, mimetype="text/css")

    def read_state():
        if request.method != "POST":
            return {"current": ["", "both", "", 0, 0], "stack": [], "case": ""}, None
        f = request.form
        require(all(len(f.getlist(k)) == 1 for k in f))
        token, proof, action = f.get("state", ""), f.get("csrf", ""), f.get("action")
        require(token.isascii() and proof.isascii() and secrets.compare_digest(proof, csrf(token)))
        try:
            state = signer.loads(token, max_age=1800)
        except BadData:
            abort(403)
        require(action in FORMS)
        if action in RESULT_ACTIONS or "result" in state:
            require(specialists is not None and action in RESULT_ACTIONS and "result" in state)
        if action in EXPLORER:
            require(relationships and state.get("case") and "case_stamp" in state)
        if action == "relate":
            require("pair" in state)
        else:
            state.pop("pair", None)
        if action in FOCUS or "focus" in state:
            require(directory is not None and action in FOCUS and state.get("case")
                    and (action == "focus" or "focus" in state))
            if action == "focus_save":
                require(f.get("ref") == state["focus"])
        extra = {"title"} if action in {"save", "save_version"} and not state["case"] else set()
        if action in {"new_compared", "choose_destination", "place_in_case"}:
            require(not state["case"])
        if action == "save_compared" and not state["case"]:
            extra.add("case_id")
        if lead_years and action == "refine_lead" and state["current"][1] in APPS:
            extra.add("lead_year")
        if precise_leads and action == "refine_lead" and state["current"][1] in APPS:
            extra.add("party_mode" if state["current"][1] == "cfor" else "filing_mode")
        if action == "export":
            require(f.get("full_copy") == "all")
        if action == "report" and "include_notes" in f:
            require(f["include_notes"] == "all")
            extra.add("include_notes")
        require(set(f) == {"state", "csrf", "action"} | FORMS[action] | extra)
        return state, action

    if directory is not None:
        @app.get("/finance/summary")
        def summary():
            token = signer.dumps(read_state()[0])
            # Module overviews need a blank form. Don't read case titles or
            # saved searches there. Keep the same grant and delivery checks.
            if request.method == "HEAD":
                return Response(headers={"X-RC-Form": token, "X-RC-Proof": csrf(token)})
            # Hand out only enough for the signed-in user's first three shortcuts.
            recent = _display_cases(g.vault.list_cases(include_activity=True))[:3]
            for item in recent:
                item["count"] += item.pop("reference_count", 0)
            return dict(state=token, csrf=csrf(token), cases=recent,
                        saved=[{key: item[key] for key in ("id", "label", "source", "role")}
                               for item in g.vault.list_searches()[:3]])

        @app.get("/finance/cases")
        @app.get("/finance/saved")
        def library():
            token = signer.dumps(read_state()[0])
            section = request.path.rsplit("/", 1)[1]
            return render_template("unified/library.html", ui=g.ui, state=token, csrf=csrf(token),
                                   evidence_enabled=evidence is not None,
                                   section=section, cases=_display_cases(g.vault.review_queue())
                                   if section == "cases" else [],
                                   searches=g.vault.list_searches() if section == "saved" else [])

    def result_stamp(available):
        # Bind the complete authorized picker, including activity and counts,
        # without exposing any case title, ID or source record in signed state.
        data = json.dumps(available, sort_keys=True, separators=(",", ":")).encode()
        return "result:" + hmac.digest(g.binding, data, "sha256").hex()

    def review_result():
        source, code = g.issuer, request.form["selection"]
        try:
            item, until = redeem_result(code, source, g.actors[source], specialists[source], evidence.clock())
        except (ValueError, TypeError, RecursionError):
            abort(403)
        available = g.vault.list_cases(include_activity=True)
        stamp = result_stamp(available)
        receipt = g.reference_access.stage_result(item, stamp, hashlib.sha256(code.encode()).digest(), until)
        token = signer.dumps({"result": receipt, "stamp": stamp})
        return render_template("finance.html", specialist=item, destinations=_display_cases(available), ui=g.ui,
                               ref_access=g.reference_access, state=token, csrf=csrf(token))

    def store_result(state, action, f):
        receipt, stamp = state["result"], state["stamp"]
        if action == "cancel_specialist":
            evidence.consume(receipt, g.binding, stamp)
            return "", "Selection discarded. No evidence was saved."
        available = g.vault.list_cases(include_activity=True)
        if not secrets.compare_digest(result_stamp(available), stamp):
            evidence.consume(receipt, g.binding, stamp)
            abort(409)
        item = g.reference_access.confirm(stamp, receipt)
        g.result_saved = asdict(item)
        try:
            if action == "new_specialist":
                case_id = g.vault.create_with_reference(f["title"], item)
            else:
                case_id = f["case_id"]
                require(any(row["id"] == case_id for row in available))
                previous = g.vault.get(case_id)
                g.vault.attach(case_id, item, expected_case=previous)
                if g.vault.get(case_id)["reference_count"] == previous.get("reference_count", 0):
                    return case_id, "This report observation is already saved."
        except (ValueError, RuntimeError):
            abort(409)
        return case_id, "Specialist report reference saved."

    @app.route("/finance", methods=["GET", "POST"])
    def finance():
        if "issuer" in g:
            return review_result()
        state, action = read_state()
        f, vault = request.form, g.vault
        cache = {}
        message = error = ""
        preview = None
        reference_error = ""
        comparison = None
        matched_fields = None
        chooser = saved_ref = None
        added = True
        latest = None
        case = view = names = None
        expected_case = None
        flow = filters = None
        screening = None
        name_windows = []
        pair_error = ""

        def rows(query):
            term, selected, role, fi, fc = query[:5]
            filters = query[5] if len(query) == 6 else {}
            require(len(query) == 5 or (len(query) == 6 and selected in APPS and term
                                        and type(filters) is dict and filters
                                        and filters.keys() <= {"year", "exact", "filed_name", "statement_title"}
                                        and ("year" not in filters or lead_years)
                                        and (precise_leads or set(filters) == {"year"})))
            if not term:
                return {}
            if selected in LABOR:
                require(labor and not role and not fc)
                actor = g.actors[APPS["irs"]]
                if "labor_scope" not in g:
                    g.labor_scope, _ = readers.labor(actor)
                    require(g.labor_scope[1] == g.scopes["irs"][1])
                    stamp = hashlib.sha256(json.dumps(g.labor_scope).encode()).hexdigest()
                    if state.setdefault("labor_stamp", stamp) != stamp:
                        abort(409)
                key = ("olms", term, selected, fi)
                if key not in cache:
                    opts = {"term": term, "mode": selected, "offset": fi}
                    current, found = readers.labor(actor, opts, g.labor_scope)
                    require(current == g.labor_scope)
                    cache[key] = found
                return {"olms": cache[key]}
            out = {}
            for name, offset in (("irs", fi), ("cfor", fc)):
                if selected not in ("both", name):
                    continue
                opts = {"term": term, "role": role if name == "cfor" else "", "offset": offset, **filters}
                validate(opts, name)
                token = (name, *opts.items())
                if token not in cache:
                    scope, records = readers(name, g.actors[APPS[name]], opts, g.scopes[name])
                    require(scope == g.scopes[name])
                    if filters:
                        try:
                            check_search_results(opts, records)
                            require(all(r.source == name and r.release == scope[0] for r in records))
                        except PermissionError:
                            raise OSError("Lead scope unavailable") from None
                    cache[token] = records
                out[name] = cache[token]
            return out

        def ref(r):
            values = [r["digest"], r["release"], r["active"]] if isinstance(r, dict) else [
                r.digest, r.release, r.active]
            return hashlib.sha256(json.dumps(values).encode()).hexdigest()

        def lookup():
            return vault.get(state["case"]) if state["case"] else None

        def case_stamp(saved):
            # Bind the entire authorized snapshot, including citations outside
            # a filtered connection view, without copying notes into the form.
            data = json.dumps(saved, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
            return hmac.digest(g.binding, b"case-copy-v1:" + data, "sha256").hex()

        def page_reference(records):
            if not any(r.role == "contractor" and r.active for r in records[:25]):
                return ""
            # Bind the ordered page, including its continuation sentinel.
            page = json.dumps([state["current"], [ref(r) for r in records]]).encode()
            return hmac.digest(g.binding, b"payee-screen-v1:" + page, "sha256").hex()

        def window_reference(base, start):
            if not start:
                return base
            return hmac.digest(g.binding, f"payee-window-v1:{base}:{start}".encode(), "sha256").hex()

        def selected_record():
            for records in rows(state["current"]).values():
                for row in records[:25]:
                    if ref(row) == f["ref"]:
                        return row
            abort(409)

        def selection_proof(token, record, choices):
            payload = json.dumps(["save-result-v1", token, ref(record), result_stamp(choices)]).encode()
            return hmac.digest(g.binding, payload, "sha256").hex()

        def live_origin(record):
            # Keep just the signed lookup and exact reference. Do not retain
            # copies of source rows or repeat the initial read on every page.
            query = state["current"].copy()
            if query[1] == "both":
                query[1] = record.source
            return dict(source=record.source, query=query, ref=ref(record))

        def starting_record(lead):
            nonlocal case
            if "case_id" in lead:
                require(state["case"] == lead["case_id"])
                case = lookup()
                for item in case["items"]:
                    if item["ref"] == lead["ref"] and ref(item) == lead["version"]:
                        return item
            else:
                records = rows(lead["query"])[lead["source"]]
                for item in records[:25]:
                    if ref(item) == lead["ref"]:
                        return item
            abort(409)

        def candidates(token, records, *, destination=None, save_start=False):
            # Bind each button to this exact origin, owner, displayed page
            # and continuation sentinel. Never accept a posted source key.
            purpose = "compare-lead-v1" if destination is None else ["save-compared-v1", destination]
            if save_start:
                # The token already binds the starting query, row, version and case.
                # A different purpose prevents swapping either save with the other.
                require(destination is not None)
                purpose = ["save-origin-v1", destination]
            page = json.dumps([purpose, token, [ref(r) for r in records]]).encode()
            base = hmac.digest(g.binding, page, "sha256")
            return [hmac.digest(base, bytes([index]), "sha256").hex()
                    for index in range(min(25, len(records)))]

        def check_latest(saved):
            # Resolve references only inside this login's currently open case.
            require(recheck and saved is not None)
            selected = next(((i, r) for i, r in enumerate(saved["items"], 1)
                             if r["ref"] == f["ref"]), None)
            if selected is None:
                abort(409)
            index, item = selected
            original = saved_record(item)
            require(can_revisit(original))
            scope, records = readers.revisit(g.actors[APPS["cfor"]], original, g.scopes["cfor"])
            require(scope == g.scopes["cfor"])
            if not records:
                return dict(number=index)
            require(all(r.release == scope[0] for r in records)
                    and valid_revisit(original.key, original.event, dict(original.details)["Filer ID"], records))
            # A new current version or any changed predecessor requires another look.
            # No source ID or free-form query is accepted from the browser.
            payload = ["latest-v1", saved["id"], item["ref"], item["version"], ref(item),
                       [ref(r) for r in records]]
            proof = hmac.digest(g.binding, json.dumps(payload).encode(), "sha256").hex()
            present = next((i for i, r in enumerate(saved["items"], 1)
                            if ref(r) == ref(records[0])), None)
            return dict(number=index, ref=item["ref"], present=present, proof=proof,
                        **compare_latest(item, records))

        def compare():
            anchor = selected_record()
            require(can_compare(anchor))
            scope, chain = readers.history(g.actors[APPS["cfor"]], anchor, g.scopes["cfor"])
            require(scope == g.scopes["cfor"])
            if not chain:
                return None, None
            require(valid_chain(anchor, chain))
            # Bind each choice to the exact versions, active anchor, session
            # and read scopes. No submitted source identifier is queried.
            chain_key = hmac.digest(g.binding, "".join(map(ref, chain)).encode(), "sha256")
            def version_key(row):
                return hmac.digest(chain_key, ref(row).encode(), "sha256").hex()
            records = [(row, version_key(row)) for row in chain]
            prior = None
            if action == "save_version":
                require(f["version_ref"].isascii())
                prior = next((r for r, k in records[1:] if secrets.compare_digest(k, f["version_ref"])), None)
                if prior is None:
                    abort(409)
            return dict(anchor=ref(anchor), original=anchor.event, versions=[
                dict(asdict(r), version_ref=k, fields=dict(r.details)) for r, k in records
            ]), prior

        def push(query, *, next_page=False):
            if state["current"][0]:
                state["stack"] = (state["stack"] + [state["current"]])[-5:]
            state["current"] = query
            if not next_page:
                state.pop("lead", None)

        def search(term, source, role):
            if source in ("union", "payee"):
                require(labor and role in ROLES)
                term = term.strip()
                validate_search(term, source, "")
                push([term, source, "", 0, 0])
                return
            term = " ".join(term.split())
            require(source in ("both", *APPS) and role in ROLES)
            if source == "irs":
                role = ""
            validate_search(term, source, role)
            push([term, source, role, 0, 0])

        # These writes redisplay the current search without selecting a row.
        # Verify the page (including its optional union stamp) before writing.
        # The final refresh checks it again and rendering reuses the rows.
        if action in {"create", "review", "remove_search"}:
            rows(state["current"])

        # The visible role selector can refine a campaign lead. An actual
        # new search clears the lead in push(), after input validation.
        change_role = (action == "search" and "lead" in state
                       and f["source"] == state["current"][1] == "cfor"
                       and " ".join(f["term"].split()) == state["current"][0]
                       and f["role"] != state["current"][2])
        if action in {"back", "open", "close", "create", "run_search"}:
            state.pop("lead", None)
        # The reference citation and view filter live only in the signed
        # form. A different case, new query or return ends this comparison.
        if action not in {"review_names", "compare", "review", "end_names"} | FOCUS:
            state.pop("names", None)
        if (action in FOCUS or action == "review_names"
                or ("names" in state and action in {"compare", "review"})):
            snapshot = lookup()
            require(snapshot is not None and snapshot["count"] >= (1 if action in FOCUS else 2)
                    and "case_stamp" in state)
            if not secrets.compare_digest(case_stamp(snapshot), state["case_stamp"]):
                refresh()
                if "document" in g:
                    return Recovery(409, "focus" if action in FOCUS else "names")
                return Response("This case changed. Reopen it from My cases to compare the latest saved names. "
                                "No review was submitted.", status=409, mimetype="text/plain")
            if action in {"review", "focus_save"}:
                expected_case = snapshot
            else:
                case = snapshot
        if action in RESULT_ACTIONS:
            case_id, message = store_result(state, action, f)
            state = {"current": ["", "both", "", 0, 0], "stack": [], "case": case_id}
            case = lookup()
        elif action in EXPLORER:
            from . import relationships as rel
            case = lookup()
            require(case is not None and (case["items"] or case.get("references")))
            if not secrets.compare_digest(case_stamp(case), state["case_stamp"]):
                refresh()
                return Recovery(409)
            graph = rel.Explorer(case)
            if action == "case_lead":
                require((f["slot"], f["target"]) in graph.leads(labor))
                refresh()
                try:
                    item = graph.active[f["slot"]]
                    choice = next(r for r in case["items"] if r["ref"] == item.ref)
                    search(item.title, f["target"], "")
                    state["lead"] = dict(source=choice["source"], case_id=case["id"],
                                         ref=choice["ref"], version=ref(choice))
                    message = "Following a saved spelling. Compare each result with the starting citation."
                except ValueError:
                    abort(403)
            else:
                # Keep the old search reachable via Back, without replaying it
                # when returning from the explorer to the saved case.
                push(["", "both", "", 0, 0])
                mode = {"case_reports": "reports", "link_log": "log", "questions": "questions",
                        "pair": "pair", "relate": "pair"}.get(action, "paths")
                trail = pair = None
                draft = {}
                if action in ("pair", "relate"):
                    left, right = state.pop("pair") if action == "relate" else (f["left"], f["right"])
                    require(left in graph.items and right in graph.items)
                    if left == right:
                        mode, error = "log", "Select two different records."
                    else:
                        pair = graph.pair(left, right)
                        if action == "relate":
                            a, b, prior = pair
                            require(f["kind"] in rel.KINDS and f["decision"] in rel.DECISIONS)
                            note = f["note"].replace("\r\n", "\n")
                            try:
                                vault.relate(state["case"], a.ref, b.ref, f["kind"], f["decision"],
                                             note, prior["version"] if prior else 0, expected_case=case)
                            except ValueError:
                                error = "Enter a reason of 1–600 characters. Check the case and revision limits."
                                draft = dict(kind=f["kind"], decision=f["decision"], note=note[:600])
                            except RuntimeError:
                                abort(409)
                            else:
                                case = lookup()
                                graph = rel.Explorer(case)
                                mode, message = "log", "Relationship review saved."
                        if mode == "pair":
                            state["pair"] = [left, right]
                elif mode == "paths":
                    try:
                        trail = graph.trace(**{k: f[k] for k in EXPLORER[action]})
                    except ValueError:
                        abort(403)
                state["case_stamp"] = case_stamp(case)
                token = signer.dumps(state)
                return render_template("finance.html", explorer=graph, mode=mode, trail=trail, pair=pair,
                                       case=_display_case(case, _display_cases(vault.list_cases())),
                                       draft=draft, kinds=rel.KINDS, link_decisions=rel.DECISIONS,
                                       leads=graph.leads(labor) if mode == "reports" else {},
                                       reports=tuple(graph.reports(g.ui)) if mode == "reports" else (),
                                       ui=g.ui, state=token, csrf=csrf(token), message=message, error=error)
        elif action in {"review_reference", "review_document", "save_reference", "cancel_reference"}:
            require(evidence is not None and "case_stamp" in state)
            case = lookup()
            require(case is not None)
            stamp = case_stamp(case)
            if action == "cancel_reference":
                try:
                    evidence.consume(f["receipt"], g.binding, state["case_stamp"])
                except PermissionError:
                    pass  # An expired review already meets the cancellation request.
            elif not secrets.compare_digest(stamp, state["case_stamp"]):
                reference_error = "The case changed. Review the latest case and select the evidence again."
            elif action == "save_reference":
                try:
                    item = g.reference_access.confirm(stamp, f["receipt"])
                except (ValueError, OSError):
                    reference_error = "Review expired, access changed or the source no longer matches. Select it again."
                else:
                    try:
                        vault.attach(state["case"], item, expected_case=case)
                    except ValueError:
                        reference_error = "Check the case limit. No reference was added."
                    else:
                        previous = case.get("reference_count", 0)
                        case = lookup()
                        message = ("Reference saved." if case.get("reference_count", 0) > previous
                                   else "This reference is already saved.")
            else:
                try:
                    preview = g.reference_access.preview(stamp, manager, f)
                except (ValueError, OSError):
                    reference_error = ("Cannot verify this selection. Check the source and your access, "
                                       "then copy a fresh code or current file ID.")
        elif action == "search" and not change_role:
            try:
                search(f["term"], f["source"], f["role"])
            except ValueError:
                if f["source"] == "union":
                    error = "Enter the union file number, for example 123-456."
                elif f["source"] == "payee":
                    error = "Enter 2 to 120 characters from the beginning of the payee name as reported."
                elif directory is None:
                    error = "Use 2 to 120 characters. CFOR needs a spelling with A–Z or digits. You can also search IRS990 alone."
                else:
                    error = "Use 2 to 120 characters. Campaign finance needs a spelling with A–Z or digits. You can also search Form 990 alone."
        elif action == "payee_screen":
            require(state["current"][1] in ("irs", "both"))
            page = rows(state["current"]).get("irs", [])
            expected = page_reference(page)
            supplied = f["page_ref"].encode()
            start = next((i for i in range(min(25, len(page))) if expected and
                          secrets.compare_digest(supplied, window_reference(expected, i).encode())), None)
            if start is None:
                abort(409)

            def payees(options):
                return rows([options["term"], "cfor", "payee", 0, 0])["cfor"]

            screening = screen(page, payees, irs_release=g.scopes["irs"][0],
                               cfor_release=g.scopes["cfor"][0], start=start)
            for label, index in (("Check previous names", screening.previous_start),
                                 ("Check next names", screening.next_start)):
                if index is not None:
                    name_windows.append((label, window_reference(expected, index)))
        elif action == "payee_results":
            record = selected_record()
            require(record.source == "irs" and record.active and record.role == "contractor")
            lead = live_origin(record)
            try:
                search(record.name, "cfor", "payee")
                state["lead"] = lead
            except ValueError:
                abort(409)
            message = "Showing current campaign payee results for the contractor’s filed name. Check the original transaction IDs."
        elif action == "save_search":
            # Accept the label alone. The signed state proves the exact
            # criteria previously displayed, irrespective of pagination.
            require(len(state["current"]) == 5 and state["current"][0]
                    and state["current"][1] not in ("counterparty", "report"))
            rows(state["current"])
            refresh()
            try:
                vault.save_search(f["label"], *state["current"][:3])
                message = "Search saved. Running it again uses current records."
            except ValueError:
                error = (f"Choose a unique name of 1 to 80 characters. "
                         f"You can keep up to {MAX_SEARCHES} saved searches.")
        elif action == "run_search":
            saved = vault.get_search(f["search_id"])
            if not labor and saved["source"] in LABOR:
                error = "Union search is currently unavailable. Your saved search is unchanged."
            else:
                search(saved["term"], saved["source"], saved["role"])
        elif action == "remove_search":
            require(f["confirm"] == "remove")
            refresh()
            vault.remove_search(f["search_id"])
            message = "Saved search removed. Your cases are unchanged."
        elif action == "more":
            target = f["target"]
            require((target in APPS or labor and target == "olms")
                    and len(rows(state["current"]).get(target, [])) > 25)
            query = state["current"].copy()
            index = 4 if target == "cfor" else 3
            query[index] += 25
            require(query[index] <= 500)
            push(query, next_page=True)
        elif action == "back":
            require(state["stack"])
            state["current"] = state["stack"].pop()
        elif action == "follow":
            require(labor)
            record = selected_record()
            target = f["target"]
            if target in ("report", "counterparty", "union"):
                require(record.source == "olms" and
                        (record.role == "union report") == (target == "report"))
                field = {"report": "Report ID", "counterparty": "Counterparty ID", "union": "F_NUM"}[target]
                key = dict(record.details).get(field)
                require(bool(key))
                finance_olms.validate(key, target)
                push([key, target, "", 0, 0])
                if target == "counterparty":
                    message = "Other reports may use the same payee signature. Confirm identity using the source details."
            else:
                require((target == "payee" and record.source in APPS)
                        or (target == "cfor" and record.source == "olms"))
                lead = live_origin(record)
                try:
                    search(record.name, target, "")
                    state["lead"] = lead
                    message = "Following a reported name. Verify the match before linking identities."
                except ValueError:
                    error = "Try a shorter spelling or a different form of this name."
        elif action in ("pivot", "follow_name"):
            saved = lookup()
            choice = next((r for r in saved["items"] if r["ref"] == f["ref"]), None) if saved else None
            if choice:
                lead = dict(source=choice["source"], case_id=saved["id"],
                            ref=choice["ref"], version=ref(choice))
            else:
                require(action == "pivot")
                record = selected_record()
                lead, choice = live_origin(record), asdict(record)
            if action == "follow_name":
                # A saved name is a lead for a fresh search. Historical grouping
                # keys and report IDs need not identify the same rows today.
                require(labor and choice is not None)
                target = "cfor" if choice["source"] == "olms" else "payee"
            else:
                target = "cfor" if choice["source"] == "irs" else "irs"
            try:
                search(choice["name"], target, "")
                state["lead"] = lead
                message = "Following a reported name. Review the evidence before linking identities."
            except ValueError:
                error = "Edit the name and try again. Use 2 to 120 characters and include letters or digits."
        elif action in ("clear_year", "clear_exact", "clear_filed_name", "clear_statement_title"):
            # Back may restore a filtered page without the comparison.
            # Clear only the selected scope and return to page one.
            key = action.removeprefix("clear_")
            query = state["current"]
            require(len(query) == 6 and key in query[5] and query[1] in APPS)
            retained = {k: v for k, v in query[5].items() if k != key}
            state["current"] = [*query[:3], 0, 0] + ([retained] if retained else [])
            if key == "year":
                message = "Searching all available years with the same name and role."
            elif key == "statement_title":
                message = "Checking all committee roles for the same name."
            else:
                message = "Searching name prefixes with the same spelling and role."
        elif action in ("refine_lead", "reset_lead") or change_role:
            # Start from the signed lead, never a browser-supplied destination,
            # source row, or saved identifier. Replace only this results page.
            require("lead" in state)
            target = state["current"][1]
            reset = action == "reset_lead"
            lead = state["lead"]
            require(not reset or "initial_role" in lead)
            if change_role:
                role = f["role"]
                require(role in ROLES)
            else:
                role = lead["initial_role"] if reset else f["campaign_role"]
            title = ""
            if role.startswith("statement:"):
                role, title = role.split(":", 1)
                require(target == "cfor" and title in titles)
            require(target in ("irs", "cfor", "payee") and (labor or target != "payee")
                    and ("olms" if target == "payee" else target) != state["lead"]["source"]
                    and role in ROLES and (target == "cfor" or not role))
            origin_record = starting_record(lead)
            if reset:
                name = origin_record["name"] if isinstance(origin_record, dict) else origin_record.name
            else:
                name = state["current"][0] if change_role else f["spelling"]
            term = name.strip() if target == "payee" else " ".join(name.split())
            year = f.get("lead_year", "")
            mode = f.get("party_mode", "prefix")
            filing_mode = f.get("filing_mode", "prefix")
            if change_role and len(state["current"]) == 6:
                prior = state["current"][5]
                year = str(prior.get("year", ""))
                mode = "exact" if prior.get("exact") else "prefix"
            require(mode in ("prefix", "exact") and filing_mode in ("prefix", "filed"))
            try:
                validate_search(term, target, role)
                if not reset and target == "irs" and re.fullmatch(r"[0-9]{2}-?[0-9]{7}", term):
                    raise ValueError
            except ValueError:
                error = ("Use a name of 2 to 120 characters. For a filer EIN, start a separate search."
                         if target == "irs" else
                         "Enter 2 to 120 characters from the beginning of the payee name as reported."
                         if target == "payee" else
                         "Use a name of 2 to 120 characters with A–Z or digits.")
            else:
                if year and not re.fullmatch(r"(?:19|20)[0-9]{2}", year):
                    error = "Use a year from 1900 to 2099 or leave it blank. The previous results are unchanged."
                elif mode == "exact" and role not in ("", "contributor", "payee"):
                    error = "Use a name prefix for employer mentions or committee roles. The previous results are unchanged."
                elif mode == "exact" and (";" in term or "|" in term or not name.isprintable()):
                    error = "Enter one name without separators. The previous results are unchanged."
                elif filing_mode == "filed" and (not valid_filed_name(name) or term != name):
                    error = ("Use single spaces with no surrounding blanks and at most 12 spaces and hyphens "
                             "combined. The previous results are unchanged.")
                else:
                    if reset:
                        del lead["initial_role"]
                        message = "Original spelling and search filters restored."
                    else:
                        lead.setdefault("initial_role", state["current"][2])
                        message = "Search updated. You can still compare results with the starting record."
                    state["current"] = [term, target, role, 0, 0]
                    criteria = {"year": int(year)} if year else {}
                    if mode == "exact":
                        criteria["exact"] = True
                    if filing_mode == "filed":
                        criteria["filed_name"] = True
                    if title:
                        criteria["statement_title"] = title
                    if criteria:
                        state["current"].append(criteria)
        elif action in ("compare_lead", "save_compared", "new_compared", "save_origin"):
            require("lead" in state)
            current = rows(state["current"])
            require(len(current) == 1 and state["lead"]["source"] not in current)
            source, records = next(iter(current.items()))
            saving = action != "compare_lead"
            save_start = action == "save_origin"
            if save_start:
                require(state["case"] and "case_id" not in state["lead"])
            destination = None
            expected_destination = available = None
            if saving:
                # The comparison exposes a save proof for exactly one row.
                # It cannot be substituted with a compare button, reused
                # after a case change or sent to another user's case.
                if state["case"]:
                    expected_destination = lookup()
                    destination = case_stamp(expected_destination)
                else:
                    available = vault.list_cases(include_activity=True)
                    destination = result_stamp(available)
                    if action == "save_compared":
                        require(any(entry["id"] == f["case_id"] for entry in available))
            buttons = candidates(f["state"], records, destination=destination, save_start=save_start)
            supplied = f["origin_proof" if save_start else "selected" if saving else "candidate"].encode()
            index = next((i for i, proof in enumerate(buttons)
                          if secrets.compare_digest(supplied, proof.encode())), None)
            if index is None:
                abort(409)
            start = starting_record(state["lead"])
            matched_fields = dict(rows=compare_lead(start, records[index]),
                                  result=f"result-{source}-{index + 1}")
            if saving:
                refresh()
                try:
                    state["case"], added = vault.save_selection(
                        start if save_start else records[index], case_id=state["case"] or f.get("case_id"),
                        title=f.get("title"), expected_case=expected_destination,
                        expected_choices=available)
                except ValueError:
                    error = "Check the case title and limits. No citation was added."
                except RuntimeError:
                    abort(409)
                else:
                    case = lookup()
                    message = ("The starting record is in this case. No match decision was made." if save_start else
                               "The selected citation is in this case. No match decision was made.")
        elif action in ("choose_destination", "place_in_case"):
            record = selected_record()
            if action == "choose_destination":
                chooser = record
            else:
                available = vault.list_cases(include_activity=True)
                expected = selection_proof(f["state"], record, available)
                require(any(row["id"] == f["case_id"] for row in available))
                if not secrets.compare_digest(expected.encode(), f["selection"].encode()):
                    abort(409)
                refresh()
                try:
                    state["case"], added = vault.save_selection(
                        record, case_id=f["case_id"], expected_choices=available)
                except ValueError:
                    chooser = record
                    error = "Check the case limit. No citation was added."
                except RuntimeError:
                    abort(409)
                else:
                    saved_ref = ref(record)
        elif action in {"revisit", "save_latest"}:
            require(recheck)
            case = lookup()
            latest = check_latest(case)
            if action == "save_latest":
                supplied = f["latest_proof"]
                if ("proof" not in latest or not supplied.isascii()
                        or not secrets.compare_digest(latest["proof"], supplied)):
                    abort(409)
                if latest["present"] is None:
                    rows(state["current"])
                    refresh()
                    try:
                        vault.save(case["id"], latest["current"])
                    except ValueError:
                        error = "Check the case limit. No citation was added."
                    else:
                        case = lookup()
                        latest["present"] = next(i for i, r in enumerate(case["items"], 1)
                                                 if ref(r) == ref(latest["current"]))
                        message = "Current citation saved separately. Earlier evidence and reviews are unchanged."
        elif action in {"save", "create", "review", "focus_save", "history", "save_version"}:
            record = selected_record() if action == "save" else None
            if action in {"history", "save_version"}:
                comparison, record = compare()
                if not comparison:
                    error = "A complete amendment history is unavailable. No citation was added."
            refresh()
            try:
                if action == "history" or error:
                    pass
                elif action in {"review", "focus_save"}:
                    # Browsers count an editor newline once but submit CRLF.
                    # Preserve that length when enforcing the case note limit.
                    note = f["note"].replace("\r\n", "\n")
                    vault.review(state["case"], f["ref"], f["decision"], note, int(f["version"]),
                                 expected_case=expected_case)
                    message = "Review saved."
                elif action == "create" or not state["case"]:
                    state["case"] = vault.create(f["title"], record)
                    message = "Case created and citation saved." if record else "Case created."
                else:
                    added = vault.save(state["case"], record)
                    message = "Citation saved in this case." if added else "Already saved in this case."
                if action == "save" and not error:
                    saved_ref = ref(record)
            except ValueError:
                error = "Check the title or review text and case limits. No change was made."
            except RuntimeError:
                abort(409)
        elif action == "open":
            state["case"] = f["case_id"]
        elif action == "close":
            state["case"] = ""
        elif action == "focus":
            state["focus"] = f["ref"]
            push(["", "both", "", 0, 0])
        elif action == "finish_focus":
            del state["focus"]
        elif action == "review_names":
            state["names"] = [f["anchor"], f["name_decision"]]
            push(["", "both", "", 0, 0])
        elif action == "end_names":
            require("names" in state)
            del state["names"]
        elif action == "connections":
            case = lookup()
            require(case is not None)
            filters = {k: f[k] for k in FORMS[action]}
            try:
                view = case_view(case)
                flow = connections(case, view, **filters)
            except ValueError:
                abort(403)
            push(["", "both", "", 0, 0])
        elif action == "compare":
            # Use a single owner-scoped snapshot for the pair and its numbered
            # links. Never resolve a posted citation against some other case.
            if case is None:
                case = lookup()
            require(case is not None)
            left, right = f["left"], f["right"]
            if left == right and any(item["ref"] == left for item in case["items"]):
                pair_error = "Choose two different citations."
            else:
                try:
                    view = case_view(case, left, right)
                except ValueError:
                    abort(403)
            push(["", "both", "", 0, 0])
        elif action in {"export", "report"}:
            case = lookup()
            require(case is not None and (case["items"] or case.get("references")) and "case_stamp" in state)
            if not secrets.compare_digest(case_stamp(case), state["case_stamp"]):
                refresh()
                if "document" in g:
                    return Recovery(409, "download")
                return Response("This case changed. Reopen it from My cases and check the latest citations "
                                "and reviews before downloading. No file was created.",
                                status=409, mimetype="text/plain")
            if action == "report":
                return Response(render_report(case, include_notes="include_notes" in f), mimetype="text/html",
                                headers={"Content-Disposition": 'attachment; filename="case-report.html"'})
            version = "v1"
            if case.get("links"):
                from .relationships import export_reviews
                case = dict(case, links=export_reviews(case))
            if case.get("references"):
                version = "v2"
                public = ("source", "title", "locator", "version", "digest", "observed", "detail", "saved_at")
                case = dict(case, references=[{k: r[k] for k in public} for r in case["references"]])
            if case.get("links"):
                version = "v3"
            data = json.dumps({"format": "Research Console citations " + version, "case": case},
                              sort_keys=True, indent=2, ensure_ascii=False).encode()
            return Response(data, mimetype="application/json",
                            headers={"Content-Disposition": 'attachment; filename="citations.json"'})

        groups = []
        term, source, role, irs_offset, cfor_offset = state["current"][:5]
        criteria = state["current"][5] if len(state["current"]) == 6 else {}
        exact = criteria.get("exact", False)
        displayed = rows(state["current"])
        if case is None:
            case = lookup()
        state.pop("case_stamp", None)
        if case and (case["items"] or evidence is not None):
            state["case_stamp"] = case_stamp(case)
        token = signer.dumps(state)
        if "focus" in state:
            return render_template("finance.html", ui=g.ui, state=token, csrf=csrf(token),
                                   focus=_focus(case, state["focus"]),
                                   case=_display_case(case, _display_cases(vault.list_cases())),
                                   return_names="names" in state, message=message, error=error,
                                   max_reviews=MAX_REVIEWS)
        cases = vault.list_cases(include_activity=True)
        choice = None
        if chooser is not None:
            choice = dict(ref=ref(chooser), proof=selection_proof(token, chooser, cases))
        feedback = None
        if saved_ref is not None:
            number = next(i for i, item in enumerate(case["items"], 1) if ref(item) == saved_ref)
            feedback = dict(ref=saved_ref, number=number, added=added)
        if matched_fields:
            # Active comparisons have one destination source. Issue the
            # save control against the newly rendered state and case list.
            compared, = displayed.values()
            selected = compared[index]
            present = next((n for n, item in enumerate(case["items"], 1)
                            if ref(item) == ref(selected)), None) if case else None
            matched_fields["present"] = present
            if case:
                saved_start = next((n for n, item in enumerate(case["items"], 1)
                                    if ref(item) == ref(start)), None)
                matched_fields["saved_start"] = saved_start
                if saved_start is None and "case_id" not in state["lead"]:
                    matched_fields["origin_proof"] = candidates(
                        token, compared, destination=case_stamp(case), save_start=True)[index]
            if present is None:
                destination = case_stamp(case) if case else result_stamp(cases)
                matched_fields["selected"] = candidates(token, compared, destination=destination)[index]
        for name, records in displayed.items():
            offset = cfor_offset if name == "cfor" else irs_offset
            at_cap = len(records) > 25 and offset == 500
            buttons = candidates(token, records) if "lead" in state else ()
            caption = "Current transaction parties only. Employer mentions and committee statements are outside this search." if exact else SCOPE[name]
            groups.append(dict(source=name, scope=caption, offset=offset, candidates=buttons,
                               screen_ref=page_reference(records) if name == "irs" else "",
                               more=len(records) > 25 and not at_cap,
                               error="Display limit reached. Refine your search." if at_cap else "",
                               records=[dict(asdict(r), ref=ref(r), compare=can_compare(r),
                                             reason=party_reason(term, r) if exact else "") for r in records[:25]]))
        if case and view is None:
            view = case_view(case)
        if "names" in state:
            from .finance_compare import review_names
            try:
                names = review_names(case, *state["names"])
            except ValueError:
                abort(403)
        eligible = {r["ref"] for r in case["items"] if can_revisit(saved_record(r))} if recheck and case else set()
        versions = ()
        reference_groups = ()
        if case and case.get("references"):
            from .reference_links import links
            reference_groups = links(case["references"])
        follow_result = None
        if case and "result_saved" in g:
            from .relationships import Explorer
            index = next(i for i, row in enumerate(case["references"], 1)
                         if all(row[k] == v for k, v in g.result_saved.items()))
            graph = Explorer(case)
            follow_result = dict(item=graph.items[f"R{index}"],
                                 others=[v for k, v in graph.active.items() if k != f"R{index}"])
        if view and view.campaign_references:
            from .version_index import version_index
            versions = version_index(case, view)
        choices = _display_cases(cases)
        return render_template("finance.html", manager=manager + "/usermgr/", term=term, source=source,
                               version_groups=versions, reference_groups=reference_groups, relationships=relationships,
                               ref_access=g.get("reference_access"), preview=preview, reference_error=reference_error,
                               follow_result=follow_result,
                               ui=g.get("ui"), active_year=criteria.get("year"), year_choice=lead_years and source in APPS,
                               exact=exact, mode_choice=precise_leads and source == "cfor",
                               filed=criteria.get("filed_name"), filing_choice=precise_leads and source == "irs",
                               scoped=bool(criteria), statement_title=criteria.get("statement_title"), titles=titles,
                               eligible=eligible, latest=latest,
                               lead=state.get("lead"), matched_fields=matched_fields,
                               role=role, state=token, csrf=csrf(token), results=groups,
                               case=_display_case(case, choices), case_view=view, pair_error=pair_error,
                               names=names, max_reviews=MAX_REVIEWS,
                               flow=flow, flow_filters=filters,
                               screening=screening, name_windows=name_windows, record_ref=ref,
                               cases=choices, choice=choice, feedback=feedback,
                               saved_searches=vault.list_searches(), can_back=bool(state["stack"]),
                               comparison=comparison, message=message, error=error, labor=labor)
    return app


def application():
    manager = os.environ["RC_MANAGER_ORIGIN"]
    keys = {name: credential(name) for name in ("proxy", "console", "forms", "irs", "cfor")}
    evidence = None
    if os.environ.get("RC_CASE_REFERENCES") == "1":
        from .case_session import Evidence, SOURCES
        signed = {name: credential("ref-" + name) for name in SOURCES}
        require(not set(signed.values()).intersection(keys.values()))
        evidence = Evidence(signed)
    specialists = None
    if os.environ.get("RC_SPECIALIST_SAVE") == "1":
        from .case_reference import SPECIALISTS
        specialists = {name: credential("report-" + name) for name in SPECIALISTS}
        require(not set(specialists.values()).intersection(keys.values()))
    require(len(set(keys.values())) == len(keys))
    directory = None
    if os.environ.get("RC_WORKSPACE_ENABLED") == "1":
        from .module_access import directory_client
        directory = directory_client(manager, os.environ["RC_INSTALLATION"], keys["console"])
    app = create_finance(origin=os.environ["RC_ORIGIN"], manager=manager, directory=directory,
                         evidence=evidence, specialists=specialists,
                         relationships=os.environ.get("RC_RELATIONSHIPS") == "1",
                         labor=os.environ.get("RC_LABOR_ENABLED") == "1",
                         recheck=os.environ.get("RC_CAMPAIGN_RECHECK") == "1",
                         lead_years=os.environ.get("RC_LEAD_YEARS") == "1",
                         precise_leads=os.environ.get("RC_PRECISE_LEADS") == "1",
                         installation=os.environ["RC_INSTALLATION"], root=Path(os.environ["STATE_DIRECTORY"]),
                         proxy=keys["proxy"], key=keys["forms"],
                         console_check=manager_check(manager, CONSOLE, keys["console"]),
                         readers=Readers({name: keys[name].encode() for name in APPS}))

    def wrapped(env, start):
        env["SCRIPT_NAME"] = MOUNT
        env["wsgi.url_scheme"] = "https"
        return app(env, start)
    return wrapped
