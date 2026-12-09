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

`soclab`'s Wazuh evaluator mimics the engine (base Sysmon rule, then the first matching child rule, and so on) so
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

*(Fill in after running the simulations on the VM: what fired, what did not, and what I changed.)*

- TODO
