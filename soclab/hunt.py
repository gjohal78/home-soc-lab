"""Run every Sigma and Wazuh rule over a set of events and build a timeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable

from . import sigma, wazuh
from .logs import summarize

SIGMA_LEVEL_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Hit:
    time: str
    host: str
    user: str
    engine: str  # "sigma" or "wazuh"
    rule: str
    title: str
    severity: str
    techniques: list[str]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def wazuh_severity(level: int) -> str:
    if level >= 15:
        return "critical"
    if level >= 12:
        return "high"
    if level >= 7:
        return "medium"
    return "low"


def hunt(
    events: Iterable[dict[str, Any]],
    sigma_rules: list[sigma.SigmaRule],
    wazuh_rules: list[wazuh.WazuhRule],
) -> list[Hit]:
    hits: list[Hit] = []
    for event in events:
        base = {
            "time": str(event.get("UtcTime", "")),
            "host": str(event.get("Computer", "")),
            "user": str(event.get("User") or event.get("SourceUser") or event.get("SubjectUserName") or ""),
            "summary": summarize(event),
        }
        for rule in sigma_rules:
            if rule.matches(event):
                hits.append(Hit(engine="sigma", rule=rule.path.stem, title=rule.title,
                                severity=rule.level, techniques=rule.techniques, **base))
        alert = wazuh.alert_for(wazuh_rules, event)
        if alert:
            hits.append(Hit(engine="wazuh", rule=str(alert.rule_id), title=alert.description,
                            severity=wazuh_severity(alert.level), techniques=alert.mitre, **base))
    return sorted(hits, key=lambda h: (h.time, h.engine, h.rule))


def render_table(hits: list[Hit]) -> str:
    if not hits:
        return "No detections."
    rows = [("TIME (UTC)", "ENGINE", "RULE", "SEV", "ATT&CK", "WHAT")]
    for h in hits:
        what = h.summary if len(h.summary) <= 70 else h.summary[:67] + "..."
        rows.append((h.time, h.engine, h.rule, h.severity, ",".join(h.techniques), what))
    widths = [max(len(r[i]) for r in rows) for i in range(5)]
    lines = ["  ".join(r[i].ljust(widths[i]) for i in range(5)) + "  " + r[5] for r in rows]
    techniques = sorted({t for h in hits for t in h.techniques})
    lines.append("")
    lines.append(f"{len(hits)} detections, {len(techniques)} techniques: {', '.join(techniques)}")
    return "\n".join(lines)


def render_markdown(hits: list[Hit]) -> str:
    if not hits:
        return "_No detections._\n"
    out = ["| Time (UTC) | Engine | Rule | Severity | ATT&CK | What happened |", "|---|---|---|---|---|---|"]
    for h in hits:
        what = h.summary.replace("|", "\\|")
        out.append(f"| {h.time} | {h.engine} | `{h.rule}` | {h.severity} | {', '.join(h.techniques)} | `{what}` |")
    return "\n".join(out) + "\n"
