# Lab architecture

```mermaid
flowchart LR
    subgraph host["Host PC (16 GB+ RAM)"]
        subgraph vbox["Host-only network 192.168.56.0/24 (no route to home LAN)"]
            win["Windows 11 VM<br/>Sysmon + Wazuh agent<br/>Atomic Red Team"]
            siem["Ubuntu VM or Docker host<br/>Wazuh manager / indexer / dashboard<br/>(Docker Compose)"]
        end
    end
    win -- "events over TCP 1514<br/>enrolment TCP 1515" --> siem
    analyst["Analyst browser"] -- "HTTPS 443" --> siem
```

| Component | Role | Version used | Resources |
|---|---|---|---|
| Wazuh manager | Receives agent events, decodes them, runs built-in + custom rules, raises alerts | 4.14.11 | (shared with below) |
| Wazuh indexer | Stores alerts and events (OpenSearch) | 4.14.11 | JVM heap 1 GB |
| Wazuh dashboard | Search, dashboards, MITRE ATT&CK view | 4.14.11 | |
| Docker host total | Wazuh's stated minimum for single-node Docker | | 4 CPU, 8 GB RAM, 50 GB disk |
| Windows 11 VM | Monitored endpoint and attack target | Windows 11 Enterprise evaluation | 2 CPU, 4 GB RAM, 64 GB disk |
| Sysmon | Detailed process, registry, network and file telemetry | 15.x, config schema 4.50 | |
| Atomic Red Team | Small, safe, documented attack simulations mapped to ATT&CK | invoke-atomicredteam (latest) | |

## Data flow

1. Atomic Red Team runs a technique on the Windows VM (e.g. `rundll32 comsvcs.dll, MiniDump`).
2. Sysmon writes events to `Microsoft-Windows-Sysmon/Operational`; Windows writes Security events (4720, 4698, 1102).
3. The Wazuh agent reads those channels (`eventchannel` format) and ships them to the manager.
4. The manager decodes them into `win.system.*` / `win.eventdata.*` fields. Built-in Sysmon rules (61603 for event 1,
   61612 for event 10, ...) tag them, then the lab's custom rules in `local_rules.xml` (IDs 1001xx) fire.
5. Alerts land in the indexer and show in the dashboard with their ATT&CK technique.
6. The analyst triages the alert with the ticket template and, for a confirmed incident, writes an incident report.

## Detection-as-code loop

Every detection exists twice: as a **Sigma** rule (portable to Splunk, Elastic, Sentinel) and as a **Wazuh** rule
(what actually runs in the lab). Both are tested in CI against synthetic logs with the `soclab` tool:

```text
simulations.yml ──> Atomic test on VM ──> real alert in Wazuh (screenshot)
       │
       └──> synthetic sample log ──> soclab: Sigma + Wazuh rules must fire; benign baseline must not
```

## Safety

- The VMs use a **host-only** network (plus NAT only while installing). The Windows VM never touches your real LAN.
- Take a snapshot before every simulation run. Revert afterwards.
- Never run the Atomic tests or `install-endpoint.ps1` on your own computer.
- Change the default Wazuh `admin` password, and do not expose port 443 beyond the host.

## Why Wazuh instead of Elastic or Splunk

Wazuh is free, open source, ships an agent with Windows event channel support and a MITRE ATT&CK view, and runs on
one Docker host. Splunk Free has a 500 MB/day limit and no alerting; Elastic is a good alternative, and the Sigma
rules in this repo convert to Elastic queries with pySigma if I move the lab.
