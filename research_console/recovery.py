"""Fixed recovery pages. Deliberately independent of private UI and template state."""
from base64 import b64encode
from hashlib import sha256

from flask import Response


_STYLE = """*{box-sizing:border-box}
body{margin:0;color:#142b48;background:#f3f7fa;font:1rem/1.55 system-ui,sans-serif}
header{display:flex;align-items:center;gap:12px;padding:1rem 6%;color:white;background:#102a46;font-size:1.15rem;font-weight:650}
header svg{color:#64d6c2;flex:none}
main{max-width:34rem;margin:clamp(2rem,10vh,7rem) auto;padding:0 1rem}
article{background:white;padding:clamp(1.25rem,5vw,2.4rem);border:1px solid #d4e0eb;border-top:4px solid #087566;border-radius:12px;box-shadow:0 6px 20px #142b4809}
h1{font-size:clamp(1.5rem,5.5vw,2rem);line-height:1.22;margin:0 0 .85rem;letter-spacing:-.025em}
p{color:#425871;margin:0 0 1rem}
a{display:inline-block;margin-top:.5rem;background:#087464;color:white;font-weight:650;text-decoration:none;border-radius:7px;padding:.75rem 1rem}
a:focus{outline:3px solid #b55600;outline-offset:4px}
a:hover{background:#065646}
footer{color:#526880;font-size:.875rem;text-align:center;margin-top:1.3rem}"""
_STYLE_HASH = b64encode(sha256(_STYLE.encode("ascii")).digest()).decode("ascii")
POLICY = ("default-src 'none'; style-src 'sha256-" + _STYLE_HASH +
          "'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")

_OUTAGE = (
    "Service unavailable",
    "We could not finish this request. Try again later. An interrupted search does not tell you whether records exist.",
)
_MESSAGES = {
    401: ("Sign in again",
          "Return to the dashboard to sign in. Start any unfinished search again."),
    403: ("Start from the dashboard",
          "This page is no longer available. Check that you are signed in with the right account and have access."),
    404: ("Page unavailable",
          "Use the dashboard to find the tools and records available to you."),
    409: ("Reopen the latest version",
          "This page may be out of date. Reopen your work from the dashboard before continuing."),
    500: _OUTAGE, 502: _OUTAGE, 503: _OUTAGE, 504: _OUTAGE,
}
_CASE = {
    "focus": "This case changed. Reopen it from My cases to review the latest citation. No review was submitted.",
    "download": "This case changed. Reopen it from My cases and check the latest citations and reviews before downloading. No file was created.",
    "names": "This case changed. Reopen it from My cases to compare the latest saved names. No review was submitted.",
}


def document(code: int, reason: str = "") -> str:
    """Only literal messages and a fresh dashboard GET. Never echo the request."""
    if type(code) is not int or type(reason) is not str:
        raise ValueError("Unexpected recovery message")
    title, message = _MESSAGES[code]
    if reason:
        if code != 409:
            raise ValueError("Unexpected recovery message")
        message = _CASE[reason]
    advice = "" if reason else "<p>If you submitted a change, check whether it was saved before trying again.</p>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} | Research Console</title><style>{_STYLE}</style></head>
<body><header><svg aria-hidden="true" viewBox="0 0 40 40" width="32" height="32" fill="none">
<g stroke="currentColor" stroke-width="3.8" stroke-linecap="round" stroke-linejoin="round">
<path d="M27.5 27.5 36 36"/><circle cx="17.5" cy="17.5" r="13.7"/>
<path d="m8.5 20 6-6 5 5 6.5-7" stroke-width="2.6"/></g>
<circle cx="25.7" cy="12.1" r="2.9" fill="currentColor"/></svg>Research Console</header>
<main><article><h1>{title}</h1><p>{message}</p>{advice}
<a href="/research-console/" rel="noreferrer">Open dashboard</a></article>
<footer>Request status {code}</footer></main></body></html>"""


class Recovery(Response):
    def __init__(self, code: int, reason: str = ""):
        super().__init__(document(code, reason), status=code, mimetype="text/html")
        self.headers.update({
            "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": POLICY, "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY", "Cross-Origin-Resource-Policy": "same-origin",
        })
