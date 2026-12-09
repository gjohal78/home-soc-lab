"""Read Windows event logs exported as JSON Lines (one event per line)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator


class LogError(ValueError):
    pass


def read_events(path: str | Path) -> Iterator[dict[str, Any]]:
    path = Path(path)
    with path.open(encoding="utf-8-sig") as handle:
        for number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise LogError(f"{path.name}:{number}: not valid JSON ({exc.msg})") from exc
            if not isinstance(event, dict) or "EventID" not in event:
                raise LogError(f"{path.name}:{number}: each line must be an object with an EventID")
            yield event


def summarize(event: dict[str, Any]) -> str:
    """One readable line describing what the event shows."""
    for key in ("CommandLine", "TargetObject", "TargetFilename"):
        if event.get(key):
            return str(event[key]).replace("\n", " ")
    if event.get("TargetImage"):
        return f"{event.get('SourceImage')} -> {event['TargetImage']} ({event.get('GrantedAccess')})"
    if event.get("DestinationIp"):
        return f"{event.get('Image')} -> {event.get('DestinationHostname')} {event['DestinationIp']}:{event.get('DestinationPort')}"
    if event.get("TargetUserName"):
        return f"account {event['TargetUserName']} (by {event.get('SubjectUserName', '?')})"
    return f"event {event.get('EventID')}"
