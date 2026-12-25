# 4. Detection engineering workflow

Each detection goes through the same loop:

| Step | Output |
|---|---|
| 1. Hypothesis: "An attacker dumping LSASS with comsvcs.dll will run rundll32 with `MiniDump` in the command line and open lsass.exe with full access." | a line in `simulations.yml` |
| 2. Simulate it with Atomic Red Team and look at the raw events in Wazuh | screenshot, notes |
| 3. Write the **Sigma** rule (portable logic) | `detections/sigma/*.yml` |
| 4. Write the matching **Wazuh** rule (what runs in the lab) | `detections/wazuh/local_rules.xml` |
| 5. Add a sanitized sample log and make sure the benign baseline stays quiet | `samples/sysmon/*.jsonl` |
| 6. `pytest`, `soclab validate`, `soclab coverage --write`; CI must be green | commit |
| 7. Re-run the Atomic test on the VM and confirm the real alert | screenshot, `lab_run` |

## Writing Wazuh rules

```xml
<rule id="100110" level="15">
  <if_group>sysmon_event1</if_group>                       <!-- only Sysmon event 1 (process creation) -->
  <field name="win.eventdata.image" type="pcre2">(?i)rundll32\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)comsvcs.*minidump</field>
  <description>LSASS memory dump with comsvcs.dll MiniDump on $(win.system.computer)</description>
  <mitre><id>T1003.001</id></mitre>
</rule>
```

- Custom IDs go in 100000-120000. This lab uses 1001xx.
- `if_group` values for Sysmon come from Wazuh's `0595-win-sysmon_rules.xml`: `sysmon_event1`, `sysmon_event3`,
  `sysmon_event_10`, `sysmon_event_11`, `sysmon_event_13` (note the underscore from event 10 up).
- Field names are the Sysmon names with a lower-case first letter: `CommandLine` becomes `win.eventdata.commandLine`.
- If a built-in rule matches the same event, make the custom rule its child with `if_sid`. Wazuh follows one branch
  only, so a sibling that is tried later never sees the event. Siblings are tried level 0 first, then highest level,
  then load order.
- Avoid matching backslashes in paths. Match the file name (`rundll32\.exe$`) instead.
- Levels: 3 = low/correlation only, 7-11 = investigate, 12+ = high, 15 = drop everything.

Test on the manager:

```bash
docker compose exec wazuh.manager /var/ossec/bin/wazuh-logtest
```

## The soclab tool

```bash
soclab validate                                   # lint Sigma + Wazuh rules and simulations.yml
soclab hunt samples/scenarios/*.jsonl             # run every rule over a log and print a timeline
soclab hunt private-logs/run1.jsonl -f md         # same, as a Markdown table for a report
soclab coverage --write                           # rebuild ATTACK-MATRIX.md and navigator-layer.json
```

To hunt over real lab logs, export them on the VM with `scripts/export-events-jsonl.ps1` (writes to the
git-ignored `private-logs/`).

`soclab`'s Wazuh evaluator mimics the engine (base Sysmon rule, then the first matching child rule, including the
built-in rules listed in `BUILTIN_RULES`) so
CI can catch broken regexes and rules that stopped firing. It is not a full re-implementation of Wazuh:
`wazuh-logtest` on the real manager is the final check.

## Tuning notes

| Rule | Known noise | Tuning |
|---|---|---|
| 100111 LSASS access | Defender, EDR, backup agents | Excluded Defender and the Wazuh agent by path; add others after checking the signer |
| 100120 schtasks | Installers and Windows Update run as SYSTEM | Excluded SYSTEM; watch for `/tr` pointing into `AppData` |
| 100130 Run key | Apps that live in `AppData` (some chat clients) | Excluded `Program Files`; allow-list known per-user apps by Image |
| 100150 whoami | Help desk | Level 3 only: used for correlation, not paging |

## Lessons learned

### Replaying the sample logs into Wazuh 4.14.11 (2026-12-25)

The synthetic logs in `samples/` were replayed into a real manager. `soclab` said all 10 rules fire. The real engine
said 8 of 10.

| Rule | What happened | Fix |
|---|---|---|
| 100130 Run key | Built-in rule 92300 (level 0) took every Run key event first. When PowerShell wrote the key there was no alert at all | Child of 92300 |
| 100150 whoami | Built-in rule 92032 (`cmd.exe /c`) took the event first and raised a generic alert | Child of 61603 and 92032 |

After the fix, the same replay fires all 10 custom rules and none on the benign baseline. `soclab` now models these two
built-in rules, so the simulation tests fail if either rule goes back to its old parent.

Known overlap: built-in rule 92075 (level 12, T1105) still raises the alert instead of 100140 when certutil saves an
`.exe` or `.dll`. The level and technique are the same, so nothing is missed.

### Running the simulations on the VM

*(Fill in after running the simulations: what fired, what did not, and what I changed.)*

- TODO
