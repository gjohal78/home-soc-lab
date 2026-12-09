# Synthetic sample logs

Every file is **synthetic**, written to look like Sysmon and Windows Security events exported with
[`scripts/export-events-jsonl.ps1`](../scripts/export-events-jsonl.ps1): one JSON object per line with `EventID`,
`Channel`, `Computer`, `UtcTime` and the event's EventData fields (`Image`, `CommandLine`, `TargetObject`, ...).

- IPs: RFC 5737 documentation ranges only (192.0.2.0/24 lab, 198.51.100.0/24 and 203.0.113.0/24 "internet").
- Domains: `.example` only. Users (`LAB\jdoe`, `LAB\labadmin`) and host `WIN11-LAB01` are fictional.
- Hashes are placeholders, not real file hashes.

| File | Purpose |
|---|---|
| `sysmon/simNN_*.jsonl` | What each Atomic Red Team test produces; its rules must fire (tested) |
| `sysmon/benign_baseline.jsonl` | Normal admin and user activity, including near-misses (`certutil -hashfile`, `schtasks` as SYSTEM, Defender reading LSASS); no rule may fire (tested) |
| `scenarios/scenario01_invoice_macro_intrusion.jsonl` | A full intrusion mixed with normal events, used for the [example incident report](../reports/examples/EXAMPLE-IR-2026-001-invoice-macro-intrusion.md) |

The SIM-01 command line is the default input of the Atomic test (a Base64 `Write-Host` that prints a greeting).
