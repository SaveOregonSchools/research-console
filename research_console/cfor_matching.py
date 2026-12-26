"""CFOR contributor/payee retrieval rules. A hit is a candidate for review."""

import re


_SUFFIXES = {"jr", "sr", "ii", "iii", "iv", "v"}
_LOOSE_SUFFIXES = _SUFFIXES | {"vi", "esq"}


def text(value: str | None) -> str:
    words = re.findall("[a-z0-9]+", (value or "").lower().replace("&", " and "))
    return " ".join(words)


def person(value: str | None) -> str:
    words = text(value).split()
    while words and words[-1] in _SUFFIXES:
        words.pop()
    return " ".join(word for i, word in enumerate(words)
                    if len(word) > 1 or i in (0, len(words) - 1))


def _loose(needle, fields):
    # Native loose mode uses substring alternatives regardless of search type.
    words = [w for w in needle.split() if w not in {"and", "the"}]
    while words and words[-1] in _LOOSE_SUFFIXES:
        words.pop()
    words = [w for w in words if len(w) > 1]
    ends = f"{words[0]} {words[-1]}" if len(words) > 1 else " ".join(words)
    for method, value in (("full text", needle), ("first/last", ends)):
        for label, field in fields:
            if value and value in field:
                return f"Contributor/payee loose {method} match in normalized {label} “{value}”"
    tokens = [w for w in words if w not in _LOOSE_SUFFIXES]
    if len(tokens) >= 2 and all(any(w in field for _, field in fields) for w in tokens):
        return f"Contributor/payee loose match on all tokens in any order “{' '.join(tokens)}”"
    return ""


def match_party(term: str, normalized_text: str | None, normalized_name: str | None,
                mode: str, name_mode: str) -> str:
    """Explain the first matching rule for one term using the two imported fields."""
    needle = text(term)
    if not needle:
        return ""
    fields = (("text", normalized_text or ""), ("name", normalized_name or ""))
    if name_mode == "loose_person":
        return _loose(needle, fields)
    for label, field in fields:
        if name_mode not in ("auto", label):
            continue
        value = needle if label == "text" else person(term) or needle
        if mode == "exact" and field == value:
            return f"Contributor/payee matches exact normalized {label} “{value}”"
        if ((mode == "contains" and value in field)
                or (mode == "starts_with" and field.startswith(value))
                or (mode == "ends_with" and field.endswith(value))):
            return f"Contributor/payee normalized {label} {mode.replace('_', ' ')} “{value}”"
    return ""
