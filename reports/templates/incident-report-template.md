# Incident Report: IR-YYYY-NNN <short title>

| Field | Value |
|---|---|
| Report ID | IR-YYYY-NNN |
| Severity | Critical / High / Medium / Low |
| Status | Open / Contained / Eradicated / Closed |
| Detected | YYYY-MM-DD HH:MM UTC by <rule ID / user report / threat hunt> |
| Analyst | <name> |
| Affected assets | <hostnames, accounts> |
| ATT&CK techniques | <IDs> |
| Related tickets | <triage ticket IDs> |

## 1. Executive summary

Three to five sentences for a manager: what happened, when, how bad, whether it is contained, and what the business
needs to do. No jargon.

## 2. Detection

- Which alert(s) fired, with rule IDs and times.
- How it was escalated from Tier 1 (ticket link).

## 3. Timeline (UTC)

| Time | Host | Account | Event | Evidence (rule / log) | ATT&CK |
|---|---|---|---|---|---|
| | | | | | |

Tip: `soclab hunt <exported-log>.jsonl -f md` produces the detection rows; add context rows from manual review.

## 4. Scope and impact

- Hosts and accounts confirmed affected / ruled out (and how).
- Data accessed or at risk.
- Credentials to treat as compromised.

## 5. Indicators of compromise (defanged)

| Type | Value | Context |
|---|---|---|
| Domain | | |
| IP | | |
| File (SHA256) | | |
| Registry | | |
| Account | | |

## 6. Root cause

How the attacker got in and which control did not stop them.

## 7. Containment, eradication and recovery

| Action | Owner | Time (UTC) | Done |
|---|---|---|---|
| Isolate host | | | [ ] |
| Disable / reset accounts | | | [ ] |
| Block IOCs (proxy, DNS, EDR) | | | [ ] |
| Remove persistence | | | [ ] |
| Reimage / restore | | | [ ] |

## 8. Detection gaps and lessons learned

- What should have alerted earlier but did not?
- Which rule, log source or control will be added?

## 9. Recommendations

Numbered, each with an owner and a priority.

## Appendix: evidence

Queries used, screenshots, hashes of collected artefacts.
