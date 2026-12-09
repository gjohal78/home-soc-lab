import textwrap

import pytest

from soclab import sigma

PROC = {"EventID": 1, "Channel": sigma.SYSMON}


def make_rule(tmp_path, detection, logsource="  category: process_creation", extra=""):
    body = textwrap.dedent(
        """\
        title: Test rule
        id: 11111111-2222-4333-8444-555555555555
        status: test
        description: test
        tags: [attack.execution, attack.t1059.001]
        level: medium
        logsource:
          product: windows
        """
    ) + logsource + "\n" + "detection:\n" + textwrap.indent(textwrap.dedent(detection), "  ") + extra
    path = tmp_path / "rule.yml"
    path.write_text(body)
    return sigma.load_rule(path)


def test_all_repo_rules_are_valid(sigma_rules):
    assert len(sigma_rules) >= 10
    for rule in sigma_rules:
        assert sigma.validate_rule(rule) == [], rule.path.name


def test_rule_ids_are_unique(sigma_rules):
    ids = [r.rule_id for r in sigma_rules]
    assert len(ids) == len(set(ids))


def test_modifiers_are_case_insensitive_except_regex(tmp_path):
    rule = make_rule(tmp_path, """\
        sel:
          Image|endswith: '\\CERTUTIL.exe'
          CommandLine|contains|all: ['urlcache', 'HTTP']
        condition: sel
    """)
    event = PROC | {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil -URLCACHE -f http://a.example/x"}
    assert rule.matches(event)
    assert not rule.matches(event | {"CommandLine": "certutil -urlcache"})  # 'all' needs both


def test_list_of_maps_is_or_and_not_filter(tmp_path):
    rule = make_rule(tmp_path, """\
        sel:
          - Image|endswith: '\\powershell.exe'
          - OriginalFileName: 'PowerShell.EXE'
        filter:
          User|contains: 'SYSTEM'
        condition: sel and not filter
    """)
    assert rule.matches(PROC | {"Image": "C:\\x\\renamed.exe", "OriginalFileName": "PowerShell.EXE", "User": "LAB\\a"})
    assert not rule.matches(PROC | {"Image": "C:\\x\\powershell.exe", "User": "NT AUTHORITY\\SYSTEM"})


def test_one_of_and_all_of_wildcards(tmp_path):
    rule = make_rule(tmp_path, """\
        selection_a:
          CommandLine|contains: 'aaa'
        selection_b:
          CommandLine|contains: 'bbb'
        condition: all of selection_* or (1 of selection_* and CommandLine_never)
        CommandLine_never:
          CommandLine: 'zzz'
    """)
    assert rule.matches(PROC | {"CommandLine": "aaa bbb"})
    assert not rule.matches(PROC | {"CommandLine": "aaa"})


def test_logsource_limits_event_type(tmp_path):
    rule = make_rule(tmp_path, """\
        sel:
          CommandLine|contains: 'x'
        condition: sel
    """)
    assert not rule.matches({"EventID": 13, "Channel": sigma.SYSMON, "CommandLine": "x"})
    assert not rule.matches({"EventID": 1, "Channel": "Security", "CommandLine": "x"})


def test_missing_field_never_matches(tmp_path):
    rule = make_rule(tmp_path, """\
        sel:
          CommandLine|contains: 'x'
        condition: not sel
    """)
    assert rule.matches(PROC)


def test_validation_catches_common_mistakes(tmp_path):
    bad = make_rule(tmp_path, """\
        sel:
          CommandLine|wildcard: 'x'
        condition: sel and missing
    """)
    problems = " ".join(sigma.validate_rule(bad))
    assert "unsupported modifier" in problems

    rule = make_rule(tmp_path, """\
        sel:
          CommandLine|contains: 'x'
        condition: sel and missing
    """)
    assert any("unknown selection" in p for p in sigma.validate_rule(rule))


def test_validation_requires_technique_tag_and_uuid(tmp_path):
    rule = make_rule(tmp_path, "sel:\n  CommandLine: x\ncondition: sel\n")
    rule.raw["tags"] = ["attack.execution"]
    rule.tags = ["attack.execution"]
    rule.rule_id = "not-a-uuid"
    problems = " ".join(sigma.validate_rule(rule))
    assert "technique tag" in problems and "UUID" in problems


def test_bad_regex_is_reported(tmp_path):
    rule = make_rule(tmp_path, "sel:\n  CommandLine|re: '(unclosed'\ncondition: sel\n")
    assert any("bad regex" in p for p in sigma.validate_rule(rule))


def test_unbalanced_condition_raises(tmp_path):
    rule = make_rule(tmp_path, "sel:\n  CommandLine: x\ncondition: (sel\n")
    with pytest.raises(sigma.SigmaError):
        rule.matches(PROC | {"CommandLine": "x"})
