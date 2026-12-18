"""Recheck explicit corrections independently for each proposed attribute."""

import json
import re
from collections.abc import Callable

from ..document_ids import _unique_object
from .intent import (
    ALIASES,
    ALTERNATIVE,
    NEGATIVE,
    PHRASES,
    Intent,
    classify,
    with_literal_evidence,
)

REVISION = re.compile(
    r"\b(?:actually|correction|on second thought|scratch that|i meant|make that|wait|sorry|"
    r"poprawka|prostuję|zmieniam zdanie|jednak|cofam to)\b",
    re.IGNORECASE,
)
POSITIVE = re.compile(
    r"\b(?:don't exclude|do not exclude|no \w+ other than|can't accept anything that isn't|"
    r"(?:skip|exclude) (?:all|every) \w+ except|off limits except|"
    r"pomiń wszystkie oprócz|bez zmian)\b",
    re.IGNORECASE,
)
FRONT_EXCEPTION = re.compile(r"^except for ([^,;.!?]+),\s*ignore every \w+\.", re.IGNORECASE)
EXTRA = {
    ("month", "march"): ("marzec", "marcu"),
    ("month", "october"): ("październik", "październiku"),
    ("direction", "north"): ("północny", "północnego"),
    ("direction", "south"): ("południowy", "południowego"),
    ("language", "pl"): ("polską",),
}


def mentions(text, field, values):
    found = set()
    for value in values:
        key = field, value
        terms = {value.replace("_", " "), *ALIASES.get(key, ()), *PHRASES.get(key, ()), *EXTRA.get(key, ())}
        if any(re.search(r"(?<![\w-])" + re.escape(term) + r"(?![\w-])", text, re.IGNORECASE) for term in terms):
            found.add(value)
    return found


def accepts(request, field, values, proposed):
    original = classify(request, field, values, proposed) == Intent.CONFIRMED
    if ALTERNATIVE.search(request):
        return False
    clauses = REVISION.split(request)
    if len(clauses) > 1:
        # A later clause supersedes only fields it explicitly mentions.
        clause = clauses[-1]
        hits = mentions(clause, field, values)
        if hits:
            return hits == {proposed} and not NEGATIVE.search(clause.replace("bez zmian", ""))
        if not re.search(r"\b(?:same|unchanged|bez zmian|nadal)\b", clause, re.IGNORECASE):
            return False
        prior = " ".join(clauses[:-1])
        return (
            mentions(prior, field, values) == {proposed}
            and classify(prior, field, values, proposed) == Intent.CONFIRMED
        )
    normalized = FRONT_EXCEPTION.sub(r"\1.", request)
    normalized = POSITIVE.sub(" ", normalized)
    if normalized == request:
        return original
    return not NEGATIVE.search(normalized) and mentions(normalized, field, values) == {proposed}


def field_extractor(extract: Callable):
    """Keep the original proposal and its evidence or ask about that field."""
    literal = with_literal_evidence(extract)

    def wrapped(messages, schema):
        context = json.loads(messages[1]["content"])
        raw = literal(messages, schema)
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
            values = context["fields"][field]
            if item["value"] in values and not accepts(context["request"], field, values, item["value"]):
                data[field] = {"value": None, "quote": ""}
        return json.dumps(data, ensure_ascii=False)

    return wrapped
