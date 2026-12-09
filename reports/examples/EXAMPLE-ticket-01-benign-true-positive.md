# Triage ticket: TRI-2026-0419 Local account created from the command line

> **EXAMPLE.** Synthetic data; names and hosts are fictional. Shows a *benign true positive*: the rule worked,
> the activity was real, but it was authorised.

| Field | Value |
|---|---|
| Alert | 100160 Local account created from the command line by LAB\labadmin |
| Alert time (UTC) | 2026-12-08 14:12:09 |
| Host / user | WIN11-LAB02.lab.example / LAB\labadmin |
| ATT&CK | T1136.001 Create Account: Local Account |
| Analyst | Gurmandeep Johal |
| Verdict | **Benign true positive** |
| Escalated to | none |

## 1. What triggered

`net user kiosk01 ******** /add` run from an elevated `cmd.exe` whose parent was `explorer.exe` (interactive
session). Security event 4720 for `kiosk01` one second later (built-in rule 60109).

## 2. Context checks

- [x] Process tree: explorer -> cmd -> net -> net1; interactive admin session, nothing scripted or remote.
- [x] User/host: labadmin is the IT admin account; WIN11-LAB02 is the front-desk kiosk being rebuilt.
- [x] Change request CHG-2026-0087 "rebuild front-desk kiosk, create kiosk01" approved for 2026-12-08.
- [x] No other alerts on the host or user in 24 h (no encoded PowerShell, LSASS access, Defender changes).
- [x] No persistence besides the account itself; account is a standard user (not added to Administrators).

## 3. Verdict and reasoning

Authorised admin activity that matches an approved change request in time, host, account name and method. No other
suspicious activity around it.

## 4. Actions taken

- Confirmed with the admin by phone (not by replying to an email from the account in question).
- Linked the change request to this ticket and closed it.

## 5. Tuning suggestion

None. Account creation on workstations is rare and worth a look every time; suppressing it for labadmin would
hide the exact behaviour seen in IR-2026-001. Instead, ask IT to put the change number in the account's
description field so the next analyst can verify faster.
