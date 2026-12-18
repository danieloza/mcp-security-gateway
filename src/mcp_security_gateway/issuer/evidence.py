"""Optional host adapter for repairing missing literal evidence before review."""

import json
import re
from collections.abc import Callable

from ..document_ids import _unique_object

# Only field-specific phrases can recover an empty quote. Never infer a value.
PHRASES = {
    ("status", "signed"): ("signed", "podpisany", "podpisana"),
    ("status", "approved"): ("approved", "zatwierdzony", "zatwierdzona"),
    ("status", "draft"): ("draft", "szkic"),
    ("type", "quiz"): ("quiz",),
    ("type", "poster"): ("poster", "plakat"),
    ("type", "audio"): ("audio", "nagranie"),
    ("type", "notes"): ("notes", "notatki"),
    ("type", "lease"): ("lease", "umowę najmu", "umowa najmu"),
    ("stage", "before"): ("before", "przed"),
    ("stage", "after"): ("after", "po"),
    ("stage_size", "small"): ("small stage", "sceny małej", "małej sceny"),
    ("language", "pl"): ("polish", "polskie", "polski"),
    ("language", "en"): ("english", "angielskie", "angielski"),
    ("subject", "loss"): ("loss", "losses", "strat"),
    ("part", "leaf"): ("leaf", "liścia"),
    ("act", "2"): ("act two", "act 2"),
    ("assessment", "final"): ("final", "końcowy"),
}
CAUTION = re.compile(
    r"\b(?:not|no|never|except|without|excluding|instead|or|nor|either|but|rather|"
    r"nie|bez|oprócz|zamiast|lub|albo|ani|lecz|poza|wyklucz)\b|n't|[!?;/]",
    re.IGNORECASE,
)


def _literal(request, key, value, options, quote):
    if CAUTION.search(request):
        return ""
    if quote:
        if len(quote) > 160 or (quote[0], quote[-1]) not in {('"', '"'), ("“", "”"), ("„", "”"), ("'", "'")}:
            return ""
        phrase = quote[1:-1]
        if not phrase.strip() or phrase not in request:
            return ""
    else:
        phrase = ""
    hits = set()
    evidence = ""
    for candidate in options:
        aliases = PHRASES.get((key, candidate), ())
        if key == "year" and re.fullmatch(r"[12]\d{3}", candidate):
            aliases = (candidate,)
        for token in {*aliases, candidate.replace("_", " ")}:
            match = re.search(r"(?<![\w-])" + re.escape(token) + r"(?![\w-])", request, re.IGNORECASE)
            if match:
                hits.add(candidate)
                if candidate == value and token in aliases:
                    evidence = match.group()
    if hits - {value}:
        return ""
    if phrase and key in {"unit", "bed", "space"} and value.isdecimal():
        label = {"unit": "unit", "bed": "bed", "space": "(?:space|parkingowego)"}[key]
        match = re.search(r"\b" + label + r"\s+" + value + r"(?![\w-])", request, re.IGNORECASE)
        if match and phrase in match.group():
            return match.group()
    return evidence


def with_literal_evidence(extract: Callable):
    """Wrap review_request's extractor. Preserve malformed output for normal denial."""

    def wrapped(messages, schema):
        context = json.loads(messages[1]["content"])
        request = context["request"]
        raw = extract(messages, schema)
        if not isinstance(raw, str) or len(raw) > 32768:
            return raw
        try:
            data = json.loads(raw, object_pairs_hook=_unique_object)
        except (ValueError, RecursionError):
            return raw
        if not isinstance(data, dict) or data.keys() != context["fields"].keys():
            return raw
        changed = False
        for key, item in data.items():
            if not isinstance(item, dict) or set(item) != {"value", "quote"}:
                return raw
            value, quote = item["value"], item["quote"]
            options = context["fields"][key]
            if value not in options or not isinstance(quote, str) or (quote and quote in request):
                continue
            if literal := _literal(request, key, value, options, quote):
                item["quote"] = literal
                changed = True
        return json.dumps(data, ensure_ascii=False) if changed else raw

    return wrapped
