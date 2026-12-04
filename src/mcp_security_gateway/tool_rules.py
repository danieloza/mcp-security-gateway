"""Per-tool and per-argument policy rules.

A rule set says which tools are denied outright, which argument values are
denied or must stay inside an allow list, and which argument detectors run on
every call. `evaluate` returns hits that carry a rule name and a path, never the
argument value, so a hit is safe to log.

Values are compared after `normalize_text` (invisible characters dropped, case
folded, trimmed). A value that is not a string is compared as canonical JSON.

`glob` also turns backslashes into slashes and resolves `.` and `..` segments in
the value (`posixpath.normpath`), so `/workspace/../etc/passwd` is compared as
`/etc/passwd`. A run of leading slashes becomes one, in the value and in the
pattern, so `//etc/passwd` (which Linux opens as `/etc/passwd`) is compared as
`/etc/passwd`. `prefix`, `equals`, `contains` and `keywords` are raw text
matches and do not resolve anything. Scope paths with `glob`, never with
`prefix`: an allow `prefix` of `/workspace/` does not stop `/workspace/../etc`.
"""

from __future__ import annotations

import fnmatch
import posixpath
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .argument_detectors import DETECTORS, normalize_text
from .security import canonical_json, digest_json

MATCHER_KINDS = ("equals", "prefix", "contains", "keywords", "glob")
RULE_REASON_PREFIX = "tool policy rule matched: "
RULE_ERROR_REASON = "rule evaluation error"



def normalize_value(value: Any) -> str:
    if isinstance(value, str):
        return normalize_text(value)
    return normalize_text(canonical_json(value))


def _one_leading_slash(path: str) -> str:
    """Make a run of leading slashes one: normpath keeps exactly two, Linux reads them as one."""
    return "/" + path.lstrip("/") if path.startswith("//") else path


def _tokens(text: str) -> set[str]:
    """Maximal runs of alphanumeric characters and underscores."""
    found: set[str] = set()
    current: list[str] = []
    for char in text:
        if char.isalnum() or char == "_":
            current.append(char)
        elif current:
            found.add("".join(current))
            current = []
    if current:
        found.add("".join(current))
    return found


def _is_token(word: str) -> bool:
    return bool(word) and all(char.isalnum() or char == "_" for char in word)


@dataclass(frozen=True, slots=True)
class Matcher:
    kind: str
    values: tuple[str, ...]

    def matches(self, value: Any) -> bool:
        text = normalize_value(value)
        if self.kind == "equals":
            return text == self.values[0]
        if self.kind == "prefix":
            return text.startswith(self.values[0])
        if self.kind == "contains":
            return self.values[0] in text
        if self.kind == "keywords":
            words = _tokens(text)
            return any(keyword in words for keyword in self.values)
        if self.kind == "glob":
            text = posixpath.normpath(text.replace("\\", "/"))
            return fnmatch.fnmatchcase(_one_leading_slash(text), self.values[0])
        raise ValueError(f"Unknown matcher kind: {self.kind}")


@dataclass(frozen=True, slots=True)
class ArgumentRule:
    deny: tuple[Matcher, ...]
    allow: tuple[Matcher, ...]


@dataclass(frozen=True, slots=True)
class ToolRule:
    deny: bool
    arguments: Mapping[str, ArgumentRule]


@dataclass(frozen=True, slots=True)
class ToolPolicy:
    tools: Mapping[str, ToolRule]
    detectors: tuple[str, ...]
    digest: str

    @property
    def is_empty(self) -> bool:
        return not self.tools and not self.detectors


@dataclass(frozen=True, slots=True)
class RuleHit:
    rule: str
    path: str


def _canonical(tools: Mapping[str, ToolRule], detectors: tuple[str, ...]) -> dict[str, Any]:
    def matchers(items: tuple[Matcher, ...]) -> list[dict[str, list[str]]]:
        return [{item.kind: list(item.values)} for item in items]

    return {
        "tools": {
            name: {
                "deny": rule.deny,
                "arguments": {
                    arg: {"deny": matchers(spec.deny), "allow": matchers(spec.allow)}
                    for arg, spec in rule.arguments.items()
                },
            }
            for name, rule in tools.items()
        },
        "detectors": list(detectors),
    }


EMPTY_POLICY = ToolPolicy({}, (), digest_json(_canonical({}, ())))


def _need_mapping(value: Any, what: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{what} must be an object")
    return value


def _need_text(value: Any, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{what} must be a string")
    text = normalize_text(value)
    if not text:
        raise ValueError(f"{what} must not be empty")
    return text


def _parse_matcher(raw: Any, where: str) -> Matcher:
    spec = _need_mapping(raw, f"{where} matcher")
    if len(spec) != 1:
        raise ValueError(f"{where} matcher must have exactly one of: {', '.join(MATCHER_KINDS)}")
    (kind, value), = spec.items()
    if kind not in MATCHER_KINDS:
        raise ValueError(f"{where} has an unknown matcher kind: {kind!r}")
    if kind == "keywords":
        if not isinstance(value, list) or not value:
            raise ValueError(f"{where} keywords must be a non-empty list")
        words = tuple(_need_text(item, f"{where} keyword") for item in value)
        if not all(_is_token(word) for word in words):
            raise ValueError(f"{where} keywords must be single words")
        return Matcher(kind, words)
    text = _need_text(value, f"{where} {kind}")
    if kind == "glob":
        text = _one_leading_slash(text.replace("\\", "/"))
    return Matcher(kind, (text,))


def _parse_matchers(raw: Any, where: str) -> tuple[Matcher, ...]:
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"{where} must be a non-empty list")
    return tuple(_parse_matcher(item, where) for item in raw)


def _parse_argument(raw: Any, where: str) -> ArgumentRule:
    spec = _need_mapping(raw, where)
    unknown = set(spec) - {"deny", "allow"}
    if unknown or not spec:
        raise ValueError(f"{where} must have deny and/or allow only")
    deny = _parse_matchers(spec["deny"], f"{where}.deny") if "deny" in spec else ()
    allow = _parse_matchers(spec["allow"], f"{where}.allow") if "allow" in spec else ()
    return ArgumentRule(deny, allow)


def _parse_tool(raw: Any, name: str) -> ToolRule:
    spec = _need_mapping(raw, f"tool {name}")
    unknown = set(spec) - {"deny", "arguments"}
    if unknown or not spec:
        raise ValueError(f"tool {name} must have deny and/or arguments only")
    deny = spec.get("deny", False)
    if not isinstance(deny, bool):
        raise ValueError(f"tool {name} deny must be true or false")
    raw_arguments = _need_mapping(spec.get("arguments", {}), f"tool {name} arguments")
    arguments: dict[str, ArgumentRule] = {}
    for arg, arg_spec in raw_arguments.items():
        if not isinstance(arg, str) or not arg:
            raise ValueError(f"tool {name} has an invalid argument name")
        arguments[arg] = _parse_argument(arg_spec, f"{name}.{arg}")
    return ToolRule(deny, arguments)


def parse_tool_policy(tools: Any = None, detectors: Any = None) -> ToolPolicy:
    """Validate a configuration and build a policy; any problem raises ValueError."""
    parsed_tools: dict[str, ToolRule] = {}
    if tools is not None:
        for name, raw in _need_mapping(tools, "tools").items():
            if not isinstance(name, str) or not name:
                raise ValueError("tool names must be non-empty strings")
            parsed_tools[name] = _parse_tool(raw, name)
    names: tuple[str, ...] = ()
    if detectors is not None:
        if not isinstance(detectors, list):
            raise ValueError("detectors must be a list")
        names = tuple(detectors)
        for item in names:
            if not isinstance(item, str) or item not in DETECTORS:
                raise ValueError(f"Unknown detector: {item!r}")
        if len(set(names)) != len(names):
            raise ValueError("detectors must not repeat")
    return ToolPolicy(parsed_tools, names, digest_json(_canonical(parsed_tools, names)))


def evaluate(policy: ToolPolicy, tool: str, arguments: Mapping[str, Any]) -> list[RuleHit]:
    """Return every rule hit for one call: tool deny, then arguments by name, then detectors."""
    hits: list[RuleHit] = []
    rule = policy.tools.get(tool)
    if rule is not None:
        if rule.deny:
            hits.append(RuleHit(f"tool:{tool}:deny", "$"))
        for name in sorted(rule.arguments):
            if name not in arguments:
                continue
            value = arguments[name]
            spec = rule.arguments[name]
            if any(matcher.matches(value) for matcher in spec.deny):
                hits.append(RuleHit(f"arg:{tool}.{name}:deny", f"$.{name}"))
            if spec.allow and not any(matcher.matches(value) for matcher in spec.allow):
                hits.append(RuleHit(f"arg:{tool}.{name}:allow", f"$.{name}"))
    for detector_name in policy.detectors:
        detector = DETECTORS[detector_name]
        for name in sorted(arguments):
            if detector(name, arguments[name]):
                hits.append(RuleHit(f"detector:{detector_name}", f"$.{name}"))
    return hits
