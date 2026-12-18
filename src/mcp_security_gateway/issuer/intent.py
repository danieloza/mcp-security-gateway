"""Conservative bilingual checks before crediting an extracted field."""

import json
import re
from collections.abc import Callable
from enum import StrEnum

from ..document_ids import _unique_object
from .evidence import PHRASES, with_literal_evidence


class Intent(StrEnum):
    CONFIRMED = "confirmed"
    EXCLUDED = "excluded"
    AMBIGUOUS = "ambiguous"
    CONFLICT = "conflict"


ALTERNATIVE = re.compile(
    r"\b(?:or|either|whether|maybe|perhaps|unsure|not sure|can't recall|"
    r"lub|albo|czy|chyba|może|nie wiem|nie pamiętam)\b",
    re.IGNORECASE,
)
BOUNDARY = re.compile(r"[.,;:!?\n]|\b(?:and|but|instead of|i|a|ale|oraz|lecz|zamiast)\b", re.IGNORECASE)
NEGATIVE = re.compile(
    r"\b(?:not|no|never|skip|exclude|excluding|except|without|instead of|"
    r"nie|bez|oprócz|zamiast|wyklucz\w*|różn\w* od)\b|n't\b",
    re.IGNORECASE,
)
ALIASES = {
    ("month", "may"): ("maj", "maju", "majem"),
    ("month", "august"): ("sierpień", "sierpniu", "sierpniem"),
    ("measurement", "rainfall"): ("opady", "opadów"),
    ("measurement", "wind"): ("wiatr", "wiatru"),
    ("language", "en"): ("angielski", "angielskiego"),
    ("language", "pl"): ("polskiego",),
}


def classify(request: str, field: str, values: list[str], proposed: str) -> Intent:
    """Track inclusion and exclusion separately, including repeated mentions."""
    if ALTERNATIVE.search(request):
        return Intent.AMBIGUOUS
    positive, negative = set(), set()
    boundaries = list(BOUNDARY.finditer(request))
    for value in values:
        terms = {value.replace("_", " "), *PHRASES.get((field, value), ()), *ALIASES.get((field, value), ())}
        for term in terms:
            for hit in re.finditer(r"(?<![\w-])" + re.escape(term) + r"(?![\w-])", request, re.IGNORECASE):
                start = next((b.start() for b in reversed(boundaries) if b.end() <= hit.start()), 0)
                prefix = request[start : hit.start()]
                (negative if NEGATIVE.search(prefix) else positive).add(value)
    if positive & negative or len(positive) > 1:
        return Intent.CONFLICT
    if proposed in negative:
        return Intent.EXCLUDED
    if (positive and proposed not in positive) or (NEGATIVE.search(request) and not negative):
        return Intent.AMBIGUOUS
    if negative and proposed not in positive:
        return Intent.AMBIGUOUS
    return Intent.CONFIRMED


def guarded_extractor(extract: Callable):
    """Downgrade suspect values to unresolved fields. Never choose a replacement."""
    extract_literal = with_literal_evidence(extract)

    def wrapped(messages, schema):
        context = json.loads(messages[1]["content"])
        raw = extract_literal(messages, schema)
        if not isinstance(raw, str) or len(raw) > 32768:
            return raw
        try:
            data = json.loads(raw, object_pairs_hook=_unique_object)
        except (ValueError, RecursionError):
            return raw
        if not isinstance(data, dict) or data.keys() != context["fields"].keys():
            return raw
        for field, item in data.items():
            if (
                not isinstance(item, dict)
                or set(item) != {"value", "quote"}
                or not isinstance(item["quote"], str)
            ):
                return raw
            proposed = item["value"]
            values = context["fields"][field]
            if (
                proposed in values
                and classify(context["request"], field, values, proposed) != Intent.CONFIRMED
            ):
                data[field] = {"value": None, "quote": ""}
        return json.dumps(data, ensure_ascii=False)

    return wrapped
