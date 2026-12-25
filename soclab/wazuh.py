"""Load, validate and approximately evaluate custom Wazuh rules.

The evaluator mimics how the Wazuh analysis engine applies the custom rules in
``detections/wazuh/local_rules.xml`` to Sysmon events: an event first gets the
built-in Sysmon group (``sysmon_event1``, ``sysmon_event_10`` ...) and then each
custom rule whose ``if_group``/``if_sid`` and ``field`` conditions match fires.

This lets CI catch broken regexes and rules that no longer fire on the
synthetic samples. The real check is ``/var/ossec/bin/wazuh-logtest`` on the
manager (see docs/04-detection-engineering.md).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .sigma import SYSMON

CUSTOM_ID_RANGE = range(100000, 120000)
MITRE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")

# Built-in Sysmon rules from the Wazuh ruleset (0595-win-sysmon_rules.xml):
# Sysmon event ID -> (rule ID, group).
SYSMON_BASE = {
    1: (61603, "sysmon_event1"),
    2: (61604, "sysmon_event2"),
    3: (61605, "sysmon_event3"),
    4: (61606, "sysmon_event4"),
    5: (61607, "sysmon_event5"),
    6: (61608, "sysmon_event6"),
    7: (61609, "sysmon_event7"),
    8: (61610, "sysmon_event8"),
    9: (61611, "sysmon_event9"),
    10: (61612, "sysmon_event_10"),
    11: (61613, "sysmon_event_11"),
    12: (61614, "sysmon_event_12"),
    13: (61615, "sysmon_event_13"),
    14: (61616, "sysmon_event_14"),
    15: (61617, "sysmon_event_15"),
}

# Built-in Wazuh rules known to take an event before a custom sibling rule can. Copied from the
# 4.14 ruleset (0800-sysmon_id_1.xml and 0860-sysmon_id_13.xml). This is not the full ruleset: add a
# rule here when a replay on the real manager shows it pre-empting one of ours.
# (ID, level, parent IDs, parent groups, {field: pattern})
BUILTIN_RULES = [
    (92032, 3, [61603], [], {
        "win.eventdata.parentImage": r"(?i)cmd\.EXE",
        "win.eventdata.parentCommandLine": r"(?i)\s/C\s",
    }),
    (92300, 0, [], ["sysmon_event_13"], {
        "win.eventdata.targetObject":
            r"(?i)SOFTWARE\\(WOW6432NODE\\)?MICROSOFT\\WINDOWS( NT)?\\CURRENTVERSION\\RUN",
    }),
]


class WazuhRuleError(ValueError):
    """Raised when the rules file cannot be parsed."""


@dataclass
class FieldCheck:
    name: str
    pattern: str
    negate: bool = False


@dataclass
class WazuhRule:
    rule_id: int
    level: int
    description: str
    if_group: list[str] = field(default_factory=list)
    if_sid: list[int] = field(default_factory=list)
    fields: list[FieldCheck] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)


def _builtin_rules() -> list[WazuhRule]:
    return [
        WazuhRule(rule_id=sid, level=level, description="built-in", if_sid=parents, if_group=groups,
                  fields=[FieldCheck(name, pattern) for name, pattern in fields.items()])
        for sid, level, parents, groups, fields in BUILTIN_RULES
    ]


def load_rules(path: str | Path) -> list[WazuhRule]:
    text = Path(path).read_text(encoding="utf-8")
    # A Wazuh rules file is a list of <group> elements with no single root.
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    try:
        root = ET.fromstring(f"<root>{text}</root>")
    except ET.ParseError as exc:
        raise WazuhRuleError(f"{Path(path).name}: not well-formed XML: {exc}") from exc
    rules = []
    for group in root.iter("group"):
        group_names = [g for g in (group.get("name") or "").split(",") if g]
        for node in group.findall("rule"):
            rules.append(_parse_rule(node, group_names))
    return rules


def _parse_rule(node: ET.Element, group_names: list[str]) -> WazuhRule:
    def ints(tag: str) -> list[int]:
        values = []
        for el in node.findall(tag):
            values += [int(v) for v in re.split(r"[,\s]+", el.text or "") if v]
        return values

    return WazuhRule(
        rule_id=int(node.get("id", "0")),
        level=int(node.get("level", "-1")),
        description=(node.findtext("description") or "").strip(),
        if_group=[g for el in node.findall("if_group") for g in (el.text or "").split(",") if g],
        if_sid=ints("if_sid"),
        fields=[
            FieldCheck(el.get("name", ""), (el.text or "").strip(), el.get("negate") == "yes")
            for el in node.findall("field")
        ],
        mitre=[(el.text or "").strip() for el in node.findall("mitre/id")],
        groups=group_names + [g for el in node.findall("group") for g in (el.text or "").split(",") if g],
    )


def validate_rules(rules: list[WazuhRule]) -> list[str]:
    problems = []
    seen: set[int] = set()
    known_sids = {sid for sid, _ in SYSMON_BASE.values()} | {row[0] for row in BUILTIN_RULES}
    known_sids |= {r.rule_id for r in rules}
    for rule in rules:
        tag = f"rule {rule.rule_id}"
        if rule.rule_id not in CUSTOM_ID_RANGE:
            problems.append(f"{tag}: custom rule IDs must be between 100000 and 119999")
        if rule.rule_id in seen:
            problems.append(f"{tag}: duplicate rule ID")
        seen.add(rule.rule_id)
        if not 0 <= rule.level <= 16:
            problems.append(f"{tag}: level must be 0-16")
        if not rule.description:
            problems.append(f"{tag}: missing description")
        if not (rule.if_group or rule.if_sid):
            problems.append(f"{tag}: needs if_group or if_sid so it only runs on the right events")
        if not rule.fields:
            problems.append(f"{tag}: needs at least one <field> condition")
        if rule.level >= 3 and not rule.mitre:
            problems.append(f"{tag}: alerting rules (level >= 3) need a <mitre><id>")
        for technique in rule.mitre:
            if not MITRE_ID.match(technique):
                problems.append(f"{tag}: bad ATT&CK ID {technique!r}")
        for sid in rule.if_sid:
            if sid not in known_sids:
                problems.append(f"{tag}: if_sid {sid} is not a known parent rule")
        for check in rule.fields:
            try:
                re.compile(check.pattern)
            except re.error as exc:
                problems.append(f"{tag}: field {check.name} regex does not compile: {exc}")
    return problems


def to_wazuh_event(event: dict[str, Any]) -> dict[str, str]:
    """Flatten a synthetic Sysmon event into Wazuh's decoded field names.

    Wazuh's eventchannel decoder lower-cases the first letter of each
    EventData field: CommandLine -> win.eventdata.commandLine.
    """
    flat = {
        "win.system.eventID": str(event.get("EventID", "")),
        "win.system.channel": str(event.get("Channel", "")),
        "win.system.computer": str(event.get("Computer", "")),
    }
    for key, value in event.items():
        if key in ("EventID", "Channel", "Computer") or value is None:
            continue
        flat[f"win.eventdata.{key[0].lower()}{key[1:]}"] = str(value)
    return flat


def _walk(rules: list[WazuhRule], event: dict[str, Any]) -> list[WazuhRule]:
    """Every rule, built-in or custom, that Wazuh would walk through for an event.

    Like the real engine, it starts at the built-in Sysmon rule, then takes the first
    child rule whose conditions match, then that rule's first matching child, and so on.
    Siblings are tried in Wazuh's order: level 0 first, then highest level, then load
    order (the built-in ruleset loads before local_rules.xml).
    """
    flat = to_wazuh_event(event)
    if event.get("Channel") != SYSMON:
        return []
    base = SYSMON_BASE.get(int(event.get("EventID", 0)))
    if not base:
        return []
    ordered = sorted(_builtin_rules() + rules, key=lambda r: (r.level != 0, -r.level))
    current_sid, groups = base[0], {base[1]}
    chain: list[WazuhRule] = []
    while True:
        child = next(
            (
                rule
                for rule in ordered
                if rule not in chain
                and (current_sid in rule.if_sid or groups.intersection(rule.if_group))
                and all(_field_matches(check, flat) for check in rule.fields)
            ),
            None,
        )
        if child is None:
            return chain
        chain.append(child)
        current_sid, groups = child.rule_id, set(child.groups)


def evaluate(rules: list[WazuhRule], event: dict[str, Any]) -> list[WazuhRule]:
    """The custom rules in the chain. The last rule in the chain is the alert."""
    builtin_ids = {row[0] for row in BUILTIN_RULES}
    return [rule for rule in _walk(rules, event) if rule.rule_id not in builtin_ids]


def alert_for(rules: list[WazuhRule], event: dict[str, Any]) -> WazuhRule | None:
    """The custom rule that would raise the alert for this event, if any."""
    chain = evaluate(rules, event)
    return chain[-1] if chain else None


def _field_matches(check: FieldCheck, flat: dict[str, str]) -> bool:
    value = flat.get(check.name)
    found = value is not None and re.search(check.pattern, value) is not None
    return not found if check.negate else found
