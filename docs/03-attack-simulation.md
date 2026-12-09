# 3. Attack simulation with Atomic Red Team

[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) is a library of small tests, each mapped to one
MITRE ATT&CK technique. This lab runs nine of them. The list, with exact test names and GUIDs, lives in
[`simulations/simulations.yml`](../simulations/simulations.yml); the generated view is
[`simulations/ATTACK-MATRIX.md`](../simulations/ATTACK-MATRIX.md).

## Before you start

- **Lab VM only.** Revert to `clean-baseline` first.
- Microsoft Defender will block some tests and quarantine Atomic files. That is a valid result (prevention worked),
  but to see the *detections*, add an exclusion for `C:\AtomicRedTeam` in the lab VM only.
- Use an elevated PowerShell for SIM-06 to SIM-09.

## Install

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
```

## Run

```powershell
.\scripts\run-simulations.ps1 -CheckOnly          # print each test and check prerequisites
.\scripts\run-simulations.ps1 -Only SIM-01        # one test, pause, cleanup
.\scripts\run-simulations.ps1                     # all nine, pausing after each to check Wazuh
```

The script selects tests by **GUID** (not number), prints what each test will run, executes it, waits for you to
check the dashboard, then runs the Atomic cleanup command. It logs start times to `private-logs/` so you can line
them up with alerts.

## What to record for each simulation

1. The alert in Wazuh: **Threat Hunting** (or *Security events*), filter `rule.id:1001*`. Screenshot it as
   `docs/screenshots/sim-0N-<technique>.png`.
2. Expand the alert and note `rule.mitre.id`, the command line and the parent process.
3. Set `lab_run: "yes (2026-MM-DD)"` for that simulation in `simulations.yml`, then run
   `soclab coverage --write` so the matrix shows it.
4. If nothing fired, that is a **detection gap**. Work out why (missing telemetry? rule too narrow? Defender blocked
   the test?) and write it up in `docs/04-detection-engineering.md` under *Lessons learned*.

## The nine simulations

| ID | Technique | What the test does | Admin |
|---|---|---|---|
| SIM-01 | T1059.001 PowerShell | `powershell.exe -e <base64>` (prints a harmless message) | no |
| SIM-02 | T1105 Ingress Tool Transfer | `certutil -urlcache -split -f <url>` downloads a text file | no |
| SIM-03 | T1547.001 Run Keys | `reg add HKCU\...\Run /v "Atomic Red Team"` | no |
| SIM-04 | T1053.005 Scheduled Task | `schtasks /create /tn spawn /tr cmd.exe` | no |
| SIM-05 | T1033 User Discovery | `whoami /all` | no |
| SIM-06 | T1136.001 Local Account | `net user /add T1136.001_CMD ...` | yes |
| SIM-07 | T1003.001 LSASS Memory | `rundll32 comsvcs.dll, MiniDump <lsass pid> lsass-comsvcs.dmp full` | yes |
| SIM-08 | T1685 Disable or Modify Tools | `Set-MpPreference -DisableRealtimeMonitoring 1` and three more | yes |
| SIM-09 | T1685.005 Clear Windows Event Logs | `wevtutil cl System` | yes |

ATT&CK v19 (April 2026) split *Defense Evasion* into *Stealth* and *Defense Impairment*. What used to be
T1562.001 (Impair Defenses: Disable or Modify Tools) is now T1685, and clearing Windows event logs is T1685.005.
This repo uses the current IDs; older blog posts and the built-in Wazuh rule 60117 still show the old ones.
