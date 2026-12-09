from soclab import wazuh
from soclab.sigma import SYSMON


def test_repo_rules_are_valid(wazuh_rules):
    assert len(wazuh_rules) >= 10
    assert wazuh.validate_rules(wazuh_rules) == []


def test_field_names_follow_wazuh_decoder():
    flat = wazuh.to_wazuh_event({"EventID": 1, "Channel": SYSMON, "Computer": "h", "CommandLine": "x", "ParentImage": "p"})
    assert flat["win.system.eventID"] == "1"
    assert flat["win.eventdata.commandLine"] == "x"
    assert flat["win.eventdata.parentImage"] == "p"


def test_only_custom_rules_on_matching_group_fire(wazuh_rules):
    event = {"EventID": 1, "Channel": SYSMON, "Image": "C:\\Windows\\System32\\wevtutil.exe", "CommandLine": "wevtutil cl System"}
    assert [r.rule_id for r in wazuh.evaluate(wazuh_rules, event)] == [100180]
    # Same text in a registry event (group sysmon_event_13) must not hit a process-creation rule.
    assert wazuh.evaluate(wazuh_rules, event | {"EventID": 13}) == []
    # Non-Sysmon channels are left to the built-in ruleset.
    assert wazuh.evaluate(wazuh_rules, event | {"Channel": "Security"}) == []


def test_negated_field_suppresses_alert(wazuh_rules):
    event = {
        "EventID": 10,
        "Channel": SYSMON,
        "SourceImage": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe",
        "TargetImage": "C:\\Windows\\system32\\lsass.exe",
        "GrantedAccess": "0x1FFFFF",
    }
    assert wazuh.alert_for(wazuh_rules, event) is None
    event["SourceImage"] = "C:\\Users\\x\\procdump64.exe"
    assert wazuh.alert_for(wazuh_rules, event).rule_id == 100111


def test_child_rule_on_if_sid_extends_chain(tmp_path):
    path = tmp_path / "rules.xml"
    path.write_text(
        """<group name="t,">
          <rule id="100001" level="5"><if_group>sysmon_event1</if_group>
            <field name="win.eventdata.image" type="pcre2">(?i)cmd\\.exe$</field>
            <description>cmd</description><mitre><id>T1059.003</id></mitre></rule>
          <rule id="100002" level="12"><if_sid>100001</if_sid>
            <field name="win.eventdata.commandLine" type="pcre2">(?i)vssadmin</field>
            <description>cmd running vssadmin</description><mitre><id>T1490</id></mitre></rule>
        </group>"""
    )
    rules = wazuh.load_rules(path)
    assert wazuh.validate_rules(rules) == []
    event = {"EventID": 1, "Channel": SYSMON, "Image": "C:\\cmd.exe", "CommandLine": "cmd /c vssadmin delete shadows"}
    assert [r.rule_id for r in wazuh.evaluate(rules, event)] == [100001, 100002]
    assert wazuh.alert_for(rules, event).rule_id == 100002


def test_validation_catches_mistakes(tmp_path):
    path = tmp_path / "rules.xml"
    path.write_text(
        """<group name="t,">
          <rule id="5000" level="20"><field name="x" type="pcre2">(bad</field></rule>
          <rule id="100500" level="8"><if_sid>99999</if_sid><field name="x">y</field>
            <description>d</description><mitre><id>T15</id></mitre></rule>
          <rule id="100500" level="8"><if_group>g</if_group><field name="x">y</field>
            <description>d</description></rule>
        </group>"""
    )
    problems = " | ".join(wazuh.validate_rules(wazuh.load_rules(path)))
    for expected in ("between 100000", "level must be", "missing description", "needs if_group",
                     "does not compile", "not a known parent", "bad ATT&CK ID", "duplicate", "need a <mitre>"):
        assert expected in problems


def test_malformed_xml_raises(tmp_path):
    path = tmp_path / "rules.xml"
    path.write_text("<group><rule id='1'></group>")
    try:
        wazuh.load_rules(path)
    except wazuh.WazuhRuleError as exc:
        assert "well-formed" in str(exc)
    else:
        raise AssertionError("expected WazuhRuleError")
