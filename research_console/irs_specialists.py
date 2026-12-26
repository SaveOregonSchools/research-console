"""Local question routing and a bounded, read-only federal lobbying adapter.

Only matches() and filings() initiate provider requests. The protected worker
must authorize the action, collect consent and retain each selection server-side.
"""

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
import http.client
import json
import re
import ssl
from time import monotonic
from urllib.parse import parse_qsl, urlencode, urlsplit


_EIN = r"[0-9]{2}-?[0-9]{7}"
_YEAR = r"((?:19|20)[0-9]{2})"
_QUESTION = "Ask about one report and include a nine-digit EIN, optionally with a tax year or year range."
# Each entry names an existing report, never SQL or a provider operation.
_TOPICS = (
    (r"(?:form 990 )?(?:filings|returns|filing history)", "filings_by_eins", ""),
    (r"all (?:filing )?versions|all filings|amended and original filings", "filings_by_eins", "all"),
    (r"(?:independent )?contractors|contractor (?:payments|compensation|pay)", "ngo_contractors_out", ""),
    (r"related (?:organizations|entities)|schedule r", "ngo_related_orgs_sched_r", ""),
    (r"(?:annual |financial |annual financial )?profile|annual overview", "nonprofit_deep_dive", ""),
    (r"officers|officer (?:pay|compensation|salaries)", "nonprofit_deep_dive", "compensation"),
    (r"top (?:five |5 )?grantors", "nonprofit_deep_dive", "grantors"),
    (r"top (?:five |5 )?grantees", "nonprofit_deep_dive", "grantees"),
    (r"grants (?:paid|made|given)|outgoing grants", "ngo_grants_out", ""),
    (r"grants received|incoming grants", "ngo_grants_in", ""),
    (r"grants|grants paid and received", "ngo_grants_io", ""),
    (r"lobbying(?: activity| expenses)?", "lobbying_political_activity", "lobbying"),
    (r"political activity|campaign activity", "lobbying_political_activity", "political"),
    (r"schedule c|lobbying and political activity", "lobbying_political_activity", "all_rows"),
    (r"(?:annual |total )?(?:financials|finances|revenue(?: and expenses)?|expenses|assets|net assets|"
     r"liabilities|employees|volunteers|employee count|volunteer count|income|government grants)|"
     r"core (?:data|financial data)|mission", "ngo_core_data_lookup", ""),
)


def _ein(value):
    if type(value) is not str or not re.fullmatch(_EIN, value) or value.replace("-", "") == "000000000":
        raise ValueError("Enter one valid nine-digit EIN.")
    return value.replace("-", "")


def _years(text):
    for pattern in (rf" (?:from |in |for )?(?:tax years )?{_YEAR}(?: to | through | *- *){_YEAR}$",
                    rf" between {_YEAR} and {_YEAR}$", rf" (?:in |for |during )?(?:tax year )?{_YEAR}$"):
        match = re.search(pattern, text)
        if match:
            start, end = match[1], match.groups()[-1]
            if start > end:
                raise ValueError("Start with the earlier tax year.")
            return text[:match.start()], dict(min_year=start, max_year=end)
    return text, dict(min_year="", max_year="")


def parse_question(text):
    """Return a reviewable form. Refuse unknown qualifiers instead of dropping them."""
    if type(text) is not str or len(text) > 360 or not text.isprintable() or "#" in text:
        raise ValueError(_QUESTION)
    text = " ".join(text.lower().replace("–", "-").replace("’", "'").split()).removesuffix("?").removesuffix(".")
    text, years = _years(text)
    match = re.search(rf"\b(?:eins? )?({_EIN}(?:(?:, ?(?:and )?| and ){_EIN}){{0,19}})\b", text)
    if not match:
        raise ValueError(_QUESTION)
    eins = [_ein(item) for item in re.findall(_EIN, match[1])]
    # The sentinel cannot appear in user input. Match the entire remaining
    # sentence so a second subject, unsupported restriction or negation fails.
    phrase = text[:match.start()] + "#" + text[match.end():]
    phrase = re.sub(r"^(?:please )?(?:show(?: me)?|list|find|get|compare|what (?:are|were|is|was)|"
                    r"who (?:are|were)) (?:the )?", "", phrase)
    if natural := re.fullmatch(r"how (?:many|much) (employees|volunteers|revenue|income) did # (?:report|have|earn)", phrase):
        topic = natural[1]
    elif natural := re.fullmatch(r"what grants did # (pay|receive)", phrase):
        topic = "grants paid" if natural[1] == "pay" else "grants received"
    elif natural := re.fullmatch(r"(.+?) (?:for |of |by )?#|#(?:'s)? (.+)", phrase):
        topic = natural[1] or natural[2]
    else:
        raise ValueError(_QUESTION)
    for pattern, tool, option in _TOPICS:
        if re.fullmatch(pattern, topic):
            break
    else:
        raise ValueError(_QUESTION)
    if tool == "nonprofit_deep_dive":
        if len(eins) != 1:
            raise ValueError("Choose one EIN for a profile or ask to compare revenue.")
        return tool, dict(years, ein=eins[0], view=option)
    values = dict(years, ein_list=", ".join(eins))
    if tool in ("filings_by_eins", "ngo_contractors_out", "ngo_related_orgs_sched_r"):
        values.update(state="", org_prefix="", filing_scope=option)
    elif tool == "ngo_core_data_lookup":
        values.update(state="", return_type="", min_revenue="", max_revenue="", min_expenses="", max_expenses="")
    elif tool == "ngo_grants_io":
        values.update(mode="", filer_state="", recipient_state="", dedupe="")
    elif tool == "lobbying_political_activity":
        values.update(activity_mode=option, min_amount="")
    else:
        values.update(state="")
    return tool, values


@dataclass(frozen=True)
class Candidate:
    role: str
    entity_id: int
    name: str
    state: str
    registrant: str


HEADERS = ("Registrant Name", "Client Name", "Report Type", "Amount Reported", "Filing Year",
           "Posted Date", "Filing URL")
_ROLES = ("registrant", "client")
_ROOT = "/api/v1/"
_LIMIT = 2 * 1024 * 1024
_ERROR = "LDA.gov results could not be verified or exceeded the lookup limit. No partial results shown."


def _text(value, maximum=300, minimum=0):
    if (type(value) is not str or not minimum <= len(value) <= maximum or value != value.strip()
            or not value.isprintable() or any(ch in value for ch in "<>\ufffd")):
        raise ValueError("Invalid text.")
    return value


def _name(value, maximum=300):
    if not any(ch.isalpha() for ch in _text(value, maximum, 2)):
        raise ValueError("Enter an organization name.")
    return value


def names(adapter, ein):
    """Up to five distinct filed organization names from the newest canonical rows."""
    value = _ein(ein)
    batch = adapter.run("filings_by_eins", dict(ein_list=value, min_year="", max_year=""))
    if batch.columns != ("ein", "org_name", "tax_year", "filing_type", "filing_id") or len(batch.rows) > 25:
        raise RuntimeError("Unexpected filing index.")
    choices = {}
    for record in batch.rows:
        if len(record) != 5 or record[0] != value:
            raise RuntimeError("Unexpected filing record.")
        if record[1]:
            name = _name(record[1], 200)
            choices.setdefault(name.casefold(), name)
            if len(choices) == 5:
                break
    return tuple(choices.values())


def _positive(value):
    if type(value) is not int or not 1 <= value <= 2**63 - 1:
        raise ValueError("Invalid LDA.gov ID.")
    return value


def _object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def _invalid_number(_):
    raise ValueError


def _get(path, seconds):
    # Direct TLS only. No ambient HTTP proxy, redirect handling, API credentials
    # or environment-controlled TLS key logging. Verify both host and chain.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    with closing(http.client.HTTPSConnection("lda.gov", 443, context=context,
                                              timeout=min(seconds, 6))) as client:
        client.request("GET", path, headers={"Accept": "application/json", "User-Agent": "ResearchConsole/1.0"})
        with client.getresponse() as response:
            if (response.status != 200 or response.getheader("Content-Encoding", "identity") != "identity"
                    or response.getheader("Content-Type", "").split(";")[0].strip().lower() != "application/json"):
                raise ValueError
            data = response.read(_LIMIT + 1)
            if len(data) > _LIMIT:
                raise ValueError
    # Avoid rounding a JSON monetary amount through binary floating point.
    return json.loads(data.decode("utf-8"), object_pairs_hook=_object,
                      parse_float=Decimal, parse_constant=_invalid_number)


def _pages(collection, params, limit, deadline):
    # Construct every request locally. A continuation can only confirm the next
    # sequential page of this same search. Never fetch a provider-supplied URL.
    path = _ROOT + collection + "/"
    filters = dict(params, page_size="25")
    count = 0
    declared = None
    for page in range(1, limit // 25 + 1):
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise ValueError
        query = filters if page == 1 else dict(filters, page=str(page))
        body = _get(path + "?" + urlencode(query), remaining)
        if type(body) is not dict or type(body.get("results")) is not list or len(body["results"]) > 25:
            raise ValueError
        rows = body["results"]
        count += len(rows)
        if monotonic() >= deadline or any(type(row) is not dict for row in rows):
            raise ValueError
        total = body.get("count")
        if page == 1:
            declared = total
        if total != declared or total is not None and (type(total) is not int or total < count or total > limit):
            raise ValueError
        yield from rows
        if body.get("next") is None:
            if total is not None and count != total:
                raise ValueError
            return
        nxt = urlsplit(_text(body["next"], 4096, 1))
        expected = dict(filters, page=str(page + 1))
        if (not rows or nxt.scheme != "https" or nxt.netloc != "lda.gov" or nxt.path != path or nxt.fragment
                or sorted(parse_qsl(nxt.query, keep_blank_values=True, strict_parsing=True,
                                    errors="strict", max_num_fields=6)) != sorted(expected.items())):
            raise ValueError
    raise ValueError


def matches(name):
    """Search both roles. A candidate is a lead and never an identity decision."""
    _name(name, 200)
    by_id = {}
    deadline = monotonic() + 18
    try:
        for role in _ROLES:
            for row in _pages(role + "s", {role + "_name": name}, 50, deadline):
                entity_id = _positive(row["id"])
                parent = row.get("registrant") if role == "client" else None
                candidate = Candidate(role, entity_id, _name(row["name"]),
                                      _text(row.get("state_display") or row.get("state") or "", 80),
                                      _text(parent["name"]) if parent is not None else "")
                if by_id.setdefault((role, entity_id), candidate) != candidate:
                    raise ValueError
    except (ValueError, KeyError, TypeError, OverflowError, InvalidOperation, RecursionError, OSError, http.client.HTTPException):
        raise RuntimeError(_ERROR) from None
    return tuple(by_id.values())


def _row(item, selected):
    registrant = _name(item["registrant"]["name"])
    client = _name(item["client"]["name"])
    party = item[selected.role]
    if (_positive(party["id"]) != selected.entity_id
            or party["name"].casefold().split() != selected.name.casefold().split()):
        raise ValueError
    uuid = item.get("filing_uuid")
    if uuid is None:
        uuid = ""
    if type(uuid) is not str:
        raise ValueError
    if uuid and not re.fullmatch(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", uuid):
        raise ValueError
    url = "https://lda.gov/filings/public/filing/" + uuid.lower() + "/print/" if uuid else ""
    year = str(item["filing_year"])
    if not re.fullmatch(_YEAR, year):
        raise ValueError
    amount = item.get("income")
    if amount in (None, ""):
        amount = item.get("expenses")
    amount = "" if amount is None else str(amount)
    if amount and not re.fullmatch(r"-?[0-9]{1,18}(?:\.[0-9]{1,6})?", amount):
        raise ValueError
    posted = _text(item["dt_posted"], 48, 1)
    date = datetime.fromisoformat(posted)
    if date.tzinfo is None:
        raise ValueError
    label = _text(item.get("filing_type_display") or item.get("filing_type"), 160, 1)
    return date, (registrant, client, label, amount, year, posted, url)


def filings(candidate):
    """Retrieve only the selected role, ID and filed name. Preserve amendments."""
    if type(candidate) is not Candidate or type(candidate.role) is not str or candidate.role not in _ROLES:
        raise ValueError("Choose a registrant or client.")
    _positive(candidate.entity_id)
    _name(candidate.name)
    _text(candidate.state, 80)
    _text(candidate.registrant)
    params = {candidate.role + "_id": str(candidate.entity_id), "ordering": "-dt_posted"}
    seen, rows = {}, []
    try:
        for item in _pages("filings", params, 100, monotonic() + 18):
            date, record = _row(item, candidate)
            link = record[-1]
            if link and link in seen:
                if seen[link] != record:
                    raise ValueError
                continue
            if link:
                seen[link] = record
            rows.append((date, record))
    except (ValueError, KeyError, TypeError, OverflowError, InvalidOperation, RecursionError, OSError, http.client.HTTPException):
        raise RuntimeError(_ERROR) from None
    return tuple(row for _, row in sorted(rows, key=lambda pair: pair[0], reverse=True))
