# 2. Windows 11 endpoint with Sysmon and the Wazuh agent

## Create the VM

1. Download the **Windows 11 Enterprise evaluation** ISO from the Microsoft Evaluation Center (90-day licence; free).
2. In VirtualBox (or Hyper-V / VMware Workstation Pro, both free for personal use): 2 vCPU, 4 GB RAM, 64 GB disk,
   TPM 2.0 and Secure Boot on.
3. Network: adapter 1 **NAT** (only for installing), adapter 2 **Host-only** (`192.168.56.0/24`). Disable adapter 1
   once everything is installed.
4. Create a local account (example: `jdoe`, standard user) plus a separate local admin (`labadmin`).
5. Snapshot: `fresh-install`.

## Install Sysmon, audit policy, PowerShell logging and the agent

Copy this repo to the VM (download the ZIP from GitHub) and in an **elevated** PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\install-endpoint.ps1 -WazuhManager 192.168.56.10
```

What it does:

| Step | Why |
|---|---|
| Sysmon64 with [`sysmon/sysmonconfig.xml`](../sysmon/sysmonconfig.xml) | Process, LSASS access, registry autostart, network, DNS and file telemetry |
| `auditpol` for Process Creation, User Account Management, Other Object Access, Logon | Security events 4688, 4720, 4698, 4624/4625 |
| `ProcessCreationIncludeCmdLine_Enabled = 1` | Command lines in event 4688 |
| PowerShell Script Block Logging | Event 4104 shows de-obfuscated PowerShell, even after `-EncodedCommand` |
| Wazuh agent 4.14.11 MSI | Ships events to the manager |
| Adds Sysmon, PowerShell and Defender channels to `ossec.conf` | The agent only reads Security/System/Application by default ([snippet](../wazuh/agent/ossec-agent-localfile.xml)) |

## Verify

```powershell
Get-Service Sysmon64, wazuhsvc
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 3 | Format-List TimeCreated, Id, Message
```

In the dashboard: **Agents** shows the VM as *Active*; in **Discover**, filter `data.win.system.channel:
"Microsoft-Windows-Sysmon/Operational"` and you should see events within a minute.

Snapshot: `clean-baseline`.

## Note on built-in Sysmon

Microsoft announced in early 2026 that Sysmon functionality is coming to Windows 11 as an optional built-in
feature. This lab uses the standalone Sysinternals Sysmon because it is what most SOCs run today and the config
format is the same. *(Unverified for my build: check `Settings > System > Optional features` on your VM.)*

## Screenshots to capture

- `docs/screenshots/03-agent-active.png`: Agents page with the VM active
- `docs/screenshots/04-sysmon-events-discover.png`: Sysmon events in Discover
