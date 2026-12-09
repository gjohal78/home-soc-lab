# Triage ticket: <ticket ID> <alert name>

| Field | Value |
|---|---|
| Alert | <rule ID> <rule description> |
| Alert time (UTC) | |
| Host / user | |
| ATT&CK | |
| Analyst | |
| Verdict | True positive / Benign true positive / False positive |
| Escalated to | none / Tier 2 / IR (IR-YYYY-NNN) |

## 1. What triggered

Raw command line, parent process, registry key or file, copied from the alert.

## 2. Context checks

- [ ] Parent process and process tree make sense for this user?
- [ ] User and host: role, normal behaviour, recent tickets or change requests?
- [ ] Other alerts on the same host or user in the last 24 h?
- [ ] Network: connections from the process; reputation of domains/IPs (defanged in notes)?
- [ ] File: hash reputation, signer, path (user-writable?)
- [ ] Persistence created (Run key, task, service, account)?

## 3. Verdict and reasoning

Two or three sentences: why this is (or is not) malicious, and what evidence decided it.

## 4. Actions taken

- 

## 5. Tuning suggestion (for false / benign positives)

Rule change or exclusion, with the exact field and value, and the risk it introduces.
