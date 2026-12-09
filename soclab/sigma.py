"""A small Sigma rule loader and evaluator.

It supports the subset of the Sigma specification used by the rules in
``detections/sigma``: field maps and lists of maps, the ``contains``,
``startswith``, ``endswith``, ``re`` and ``all`` modifiers, and conditions
built from ``and``, ``or``, ``not``, parentheses, ``1 of x*`` and ``all of x*``.

It exists so detections can be tested in CI against synthetic logs. It is not
a replacement for a real backend such as pySigma or a SIEM.
"""

from __future__ import annotations

import fnmatch
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# Sigma logsource -> (Windows event channel, event IDs) for the synthetic logs.
SYSMON = "Microsoft-Windows-Sysmon/Operational"
LOGSOURCES: dict[tuple[str, str], tuple[str, set[int]]] = {
    ("category", "process_creation"): (SYSMON, {1}),
    ("category", "network_connection"): (SYSMON, {3}),
    ("category", "process_access"): (SYSMON, {10}),
    ("category", "file_event"): (SYSMON, {11}),
    ("category", "registry_set"): (SYSMON, {13}),
    ("category", "registry_event"): (SYSMON, {12, 13, 14}),
    ("category", "dns_query"): (SYSMON, {22}),
    ("service", "security"): ("Security", set()),
    ("service", "system"): ("System", set()),
    ("service", "powershell"): ("Microsoft-Windows-PowerShell/Operational", set()),
}

REQUIRED_KEYS = ("title", "id", "status", "description", "logsource", "detection", "level", "tags")
LEVELS = ("informational", "low", "medium", "high", "critical")
STATUSES = ("stable", "test", "experimental", "deprecated", "unsupported")
MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}
TECHNIQUE_TAG = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")


class SigmaError(ValueError):
    """Raised when a rule cannot be parsed or uses unsupported syntax."""


@dataclass
class SigmaRule:
    path: Path
    raw: dict[str, Any]
    title: str = ""
    rule_id: str = ""
    level: str = ""
    tags: list[str] = field(default_factory=list)

    @property
    def techniques(self) -> list[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags if TECHNIQUE_TAG.match(t)]

    @property
    def tactics(self) -> list[str]:
        return [t.split(".", 1)[1] for t in self.tags if t.startswith("attack.") and not TECHNIQUE_TAG.match(t)]

    def logsource_filter(self) -> tuple[str | None, set[int]]:
        logsource = self.raw.get("logsource", {})
        for key in ("category", "service"):
            if key in logsource:
                try:
                    return LOGSOURCES[(key, logsource[key])]
                except KeyError:
                    raise SigmaError(f"{self.path.name}: unsupported logsource {key}: {logsource[key]}") from None
        return None, set()

    def matches(self, event: dict[str, Any]) -> bool:
        channel, event_ids = self.logsource_filter()
        if channel and event.get("Channel") != channel:
            return False
        if event_ids and _as_int(event.get("EventID")) not in event_ids:
            return False
        detection = self.raw["detection"]
        names = [k for k in detection if k != "condition"]
        results = {name: _match_selection(detection[name], event) for name in names}
        return _Condition(str(detection["condition"]), results).evaluate()


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def load_rule(path: str | Path) -> SigmaRule:
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise SigmaError(f"{path.name}: invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise SigmaError(f"{path.name}: rule must be a YAML mapping")
    return SigmaRule(
        path=path,
        raw=raw,
        title=str(raw.get("title", "")),
        rule_id=str(raw.get("id", "")),
        level=str(raw.get("level", "")),
        tags=[str(t).lower() for t in raw.get("tags", []) or []],
    )


def load_rules(directory: str | Path) -> list[SigmaRule]:
    return [load_rule(p) for p in sorted(Path(directory).glob("*.yml"))]


def validate_rule(rule: SigmaRule) -> list[str]:
    """Return a list of problems with a rule. An empty list means it is valid."""
    name = rule.path.name
    problems = [f"{name}: missing '{key}'" for key in REQUIRED_KEYS if key not in rule.raw]
    if problems:
        return problems
    try:
        uuid.UUID(rule.rule_id)
    except ValueError:
        problems.append(f"{name}: id is not a UUID")
    if rule.level not in LEVELS:
        problems.append(f"{name}: level must be one of {', '.join(LEVELS)}")
    if rule.raw["status"] not in STATUSES:
        problems.append(f"{name}: status must be one of {', '.join(STATUSES)}")
    if not rule.techniques:
        problems.append(f"{name}: needs at least one ATT&CK technique tag (attack.tNNNN)")
    if not rule.tactics:
        problems.append(f"{name}: needs at least one ATT&CK tactic tag (e.g. attack.execution)")
    detection = rule.raw["detection"]
    if not isinstance(detection, dict) or "condition" not in detection:
        problems.append(f"{name}: detection needs a condition")
        return problems
    try:
        rule.logsource_filter()
        for key, selection in detection.items():
            if key != "condition":
                _check_selection(selection)
        names = {k: False for k in detection if k != "condition"}
        _Condition(str(detection["condition"]), names).evaluate()
    except SigmaError as exc:
        problems.append(f"{name}: {exc}")
    return problems


# --- selections -------------------------------------------------------------

def _check_selection(selection: Any) -> None:
    items = selection if isinstance(selection, list) else [selection]
    for item in items:
        if not isinstance(item, dict):
            raise SigmaError("keyword (list of strings) selections are not supported")
        for key, value in item.items():
            modifiers = key.split("|")[1:]
            unknown = set(modifiers) - MODIFIERS
            if unknown:
                raise SigmaError(f"unsupported modifier(s): {', '.join(sorted(unknown))}")
            if "re" in modifiers:
                for pattern in value if isinstance(value, list) else [value]:
                    try:
                        re.compile(str(pattern))
                    except re.error as exc:
                        raise SigmaError(f"bad regex {pattern!r}: {exc}") from exc


def _match_selection(selection: Any, event: dict[str, Any]) -> bool:
    if isinstance(selection, list):
        return any(_match_map(item, event) for item in selection)
    return _match_map(selection, event)


def _match_map(selection: dict[str, Any], event: dict[str, Any]) -> bool:
    return all(_match_field(key, value, event) for key, value in selection.items())


def _match_field(key: str, expected: Any, event: dict[str, Any]) -> bool:
    field_name, *modifiers = key.split("|")
    actual = event.get(field_name)
    values = expected if isinstance(expected, list) else [expected]
    if actual is None:
        return any(v is None for v in values)
    actual_text = str(actual)
    checks = [_match_value(actual_text, v, modifiers) for v in values if v is not None]
    return all(checks) if "all" in modifiers else any(checks)


def _match_value(actual: str, expected: Any, modifiers: list[str]) -> bool:
    expected = str(expected)
    if "re" in modifiers:
        return re.search(expected, actual) is not None
    a, e = actual.lower(), expected.lower()
    if "contains" in modifiers:
        return e in a
    if "startswith" in modifiers:
        return a.startswith(e)
    if "endswith" in modifiers:
        return a.endswith(e)
    return a == e


# --- condition parser ---------------------------------------------------------

class _Condition:
    """Recursive-descent parser: or_expr := and_expr ('or' and_expr)*, etc."""

    TOKEN = re.compile(r"\(|\)|[A-Za-z0-9_*]+")

    def __init__(self, text: str, results: dict[str, bool]):
        self.tokens = self.TOKEN.findall(text)
        self.results = results
        self.pos = 0
        if not self.tokens:
            raise SigmaError("empty condition")

    def evaluate(self) -> bool:
        value = self._or()
        if self.pos != len(self.tokens):
            raise SigmaError(f"unexpected token {self.tokens[self.pos]!r} in condition")
        return value

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        token = self._peek()
        if token is None:
            raise SigmaError("condition ended early")
        self.pos += 1
        return token

    def _or(self) -> bool:
        value = self._and()
        while self._peek() == "or":
            self._take()
            right = self._and()
            value = value or right
        return value

    def _and(self) -> bool:
        value = self._not()
        while self._peek() == "and":
            self._take()
            right = self._not()
            value = value and right
        return value

    def _not(self) -> bool:
        if self._peek() == "not":
            self._take()
            return not self._not()
        return self._atom()

    def _atom(self) -> bool:
        token = self._take()
        if token == "(":
            value = self._or()
            if self._take() != ")":
                raise SigmaError("missing ')' in condition")
            return value
        if token in ("1", "all") and self._peek() == "of":
            self._take()
            pattern = self._take()
            names = list(self.results) if pattern == "them" else fnmatch.filter(self.results, pattern)
            if not names:
                raise SigmaError(f"'{token} of {pattern}' matches no selection")
            values = [self.results[n] for n in names]
            return any(values) if token == "1" else all(values)
        if token not in self.results:
            raise SigmaError(f"condition refers to unknown selection {token!r}")
        return self.results[token]
