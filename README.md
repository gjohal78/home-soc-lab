# Home SOC Lab

A home Security Operations Center built to practise the SOC Tier 1 job end to end: **collect** Windows telemetry
with Sysmon, **centralise** it in a Wazuh SIEM running on Docker, **attack** the endpoint with Atomic Red Team,
**detect** it with custom rules mapped to MITRE ATT&CK, and **respond** with triage tickets and incident reports.

Detections are managed as code: every rule exists as a portable **Sigma** rule and a **Wazuh** rule, and a small
Python tool (`soclab`) tests both against synthetic logs in CI.

![tests](https://github.com/gjohal78/home-soc-lab/actions/workflows/tests.yml/badge.svg)

```mermaid
flowchart LR
    win["Windows 11 VM<br/>Sysmon + Wazuh agent<br/>Atomic Red Team"] -- "TCP 1514" --> siem["Wazuh 4.14 on Docker<br/>manager / indexer / dashboard<br/>+ custom rules 1001xx"]
    siem --> analyst["Analyst: triage ticket<br/>incident report"]
```

## What's inside

| Path | What it is |
|---|---|
| [`docs/`](docs/) | Build guides: [architecture](docs/ARCHITECTURE.md), [Wazuh server](docs/01-wazuh-server.md), [Windows endpoint](docs/02-windows-endpoint.md), [attack simulation](docs/03-attack-simulation.md), [detection engineering](docs/04-detection-engineering.md) |
| [`scripts/deploy-wazuh.sh`](scripts/deploy-wazuh.sh) | Deploys Wazuh 4.14.11 single-node with Docker Compose and mounts the custom rules |
| [`scripts/install-endpoint.ps1`](scripts/install-endpoint.ps1) | Installs Sysmon, audit policy, PowerShell logging and the Wazuh agent on the lab VM |
| [`scripts/run-simulations.ps1`](scripts/run-simulations.ps1) | Runs the nine Atomic Red Team tests one by one (by GUID), pausing to check the SIEM, then cleans up |
| [`scripts/export-events-jsonl.ps1`](scripts/export-events-jsonl.ps1) | Exports Sysmon/Security events to JSON Lines for `soclab hunt` |
| [`sysmon/sysmonconfig.xml`](sysmon/sysmonconfig.xml) | Commented Sysmon config focused on what the detections need |
| [`detections/sigma/`](detections/sigma/) | 11 Sigma rules |
| [`detections/wazuh/local_rules.xml`](detections/wazuh/local_rules.xml) | 10 custom Wazuh rules (IDs 100100-100180) |
| [`simulations/`](simulations/) | [`simulations.yml`](simulations/simulations.yml) (source of truth), generated [ATT&CK matrix](simulations/ATTACK-MATRIX.md) and [Navigator layer](simulations/navigator-layer.json) |
| [`samples/`](samples/) | Synthetic Sysmon/Security logs: one per simulation, a benign baseline, and a full intrusion scenario |
| [`reports/`](reports/) | [Incident report](reports/templates/incident-report-template.md) and [triage ticket](reports/templates/alert-triage-ticket.md) templates, plus worked **examples** |
| [`soclab/`](soclab/) | The detection-as-code tool |

## Detection coverage

| Simulation | ATT&CK (v20) | Tactic | Sigma | Wazuh |
|---|---|---|---|---|
| Encoded PowerShell | T1059.001 | Execution | yes | 100100 |
| certutil download | T1105 | Command and Control | yes | 100140 |
| Registry Run key | T1547.001 | Persistence | yes | 100130 |
| Scheduled task | T1053.005 | Persistence | yes | 100120 |
| `whoami /all` | T1033 | Discovery | yes | 100150 |
| `net user /add` + 4720 | T1136.001 | Persistence | 2 rules | 100160 (+ built-in 60109) |
| LSASS dump via comsvcs.dll + LSASS access | T1003.001 | Credential Access | 2 rules | 100110, 100111 |
| Defender disabled with Set-MpPreference | T1685 | Defense Impairment | yes | 100170 |
| Event log cleared with wevtutil | T1685.005 | Defense Impairment | yes | 100180 |

Full matrix with Atomic test names, telemetry and lab-run status: [`simulations/ATTACK-MATRIX.md`](simulations/ATTACK-MATRIX.md).
ATT&CK v19 split *Defense Evasion* into *Stealth* and *Defense Impairment*, so the old T1562.001 is now T1685.

## The soclab tool

```bash
git clone https://github.com/gjohal78/home-soc-lab.git
cd home-soc-lab
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

soclab validate                                                     # lint all rules + simulations.yml
soclab hunt samples/scenarios/scenario01_invoice_macro_intrusion.jsonl   # timeline of detections
soclab hunt samples/sysmon/benign_baseline.jsonl                    # should print "No detections."
soclab hunt private-logs/run1.jsonl -f md --engine wazuh             # Markdown table for a report
soclab coverage --write                                              # rebuild the ATT&CK matrix + Navigator layer
```

Example output (trimmed):

```text
TIME (UTC)               ENGINE  RULE    SEV       ATT&CK     WHAT
2026-12-05 18:41:19.871  wazuh   100100  medium    T1059.001  powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3...
2026-12-05 18:41:24.015  wazuh   100140  high      T1105      certutil.exe -urlcache -split -f https://cdn.files.example/...
2026-12-05 18:41:27.440  wazuh   100130  medium    T1547.001  HKU\S-1-5-21-...\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\...
2026-12-05 19:03:40.870  wazuh   100110  critical  T1003.001  rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 812 ...
2026-12-05 19:06:02.775  wazuh   100180  high      T1685.005  wevtutil cl System
```

| Command | What it checks |
|---|---|
| `validate` | Sigma: required fields, UUID ids, levels, ATT&CK tags, modifiers, regexes, condition syntax. Wazuh: ID range 100000-119999, unique IDs, levels 0-16, `if_group`/`if_sid` parents, regexes compile, ATT&CK IDs. `simulations.yml`: every rule and sample exists and is mapped to the right technique |
| `hunt` | Runs every Sigma rule (supported subset: `contains`/`startswith`/`endswith`/`re`/`all`, `1 of`/`all of`, `and`/`or`/`not`) and walks the Wazuh rule tree like the real engine (built-in Sysmon parent, then first matching child) |
| `coverage` | Builds the ATT&CK matrix and an ATT&CK Navigator layer; `--check` fails CI if they are stale or a rule stops firing |

The Wazuh evaluator is an approximation for CI. The final check is `wazuh-logtest` on the manager.

## Tests

```bash
pytest -q        # 38 tests: Sigma engine, Wazuh rule engine, every simulation fires, benign baseline is quiet, CLI
```

CI runs the tests, `soclab validate`, `soclab coverage --check` and XML/YAML checks on Python 3.10, 3.12 and 3.13.

## Synthetic data only

All sample logs and example reports are synthetic: IPs come from the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), domains end in `.example`, and users/hosts are fictional. A test
enforces this. Real logs from the lab go in `private-logs/`, which is git-ignored.

## Lab build status

| Step | Status |
|---|---|
| Wazuh stack running on Docker ([guide](docs/01-wazuh-server.md)) | TODO: screenshots |
| Windows 11 VM with Sysmon + agent ([guide](docs/02-windows-endpoint.md)) | TODO: screenshots |
| Nine simulations run on the VM, alerts captured ([guide](docs/03-attack-simulation.md)) | TODO: `lab_run` column |
| Lessons learned from real runs ([detection engineering](docs/04-detection-engineering.md#lessons-learned)) | TODO |

## Limitations and next steps

- Single Windows endpoint, no Active Directory. Next: add a Windows Server domain controller and Kerberos detections
  (T1558.003 Kerberoasting).
- No network sensor. Next: Suricata on the Docker host feeding Wazuh (reuse from my `ics-security-lab`).
- Rules match single events. Next: Wazuh frequency/correlation rules (e.g. `whoami` within 5 minutes of encoded
  PowerShell on the same host), and an Office-spawns-shell rule (gap found in the example incident).
- Convert the Sigma rules with pySigma to Splunk SPL and Elastic queries to show portability.

## License

MIT
