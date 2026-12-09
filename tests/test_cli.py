import json

from soclab.cli import main


def test_validate_passes_on_repo(in_repo, capsys):
    assert main(["validate"]) == 0
    assert "OK" in capsys.readouterr().out


def test_hunt_table_json_and_markdown(in_repo, capsys):
    scenario = "samples/scenarios/scenario01_invoice_macro_intrusion.jsonl"
    assert main(["hunt", scenario]) == 0
    assert "9 techniques" in capsys.readouterr().out

    assert main(["hunt", scenario, "-f", "json", "--engine", "wazuh"]) == 0
    hits = json.loads(capsys.readouterr().out)
    assert hits and all(h["engine"] == "wazuh" for h in hits)

    assert main(["hunt", scenario, "-f", "md", "--engine", "sigma"]) == 0
    assert capsys.readouterr().out.startswith("| Time (UTC) |")


def test_hunt_benign_prints_no_detections(in_repo, capsys):
    assert main(["hunt", "samples/sysmon/benign_baseline.jsonl"]) == 0
    assert "No detections." in capsys.readouterr().out


def test_coverage_files_are_up_to_date(in_repo, capsys):
    assert main(["coverage", "--check"]) == 0, capsys.readouterr().out


def test_navigator_layer_lists_detected_techniques(in_repo):
    layer = json.loads((in_repo / "simulations/navigator-layer.json").read_text())
    assert layer["domain"] == "enterprise-attack"
    assert {t["techniqueID"] for t in layer["techniques"]} >= {"T1003.001", "T1685.005"}


def test_bad_log_line_is_a_clean_error(in_repo, tmp_path, capsys):
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"EventID": 1}\nnot json\n')
    assert main(["hunt", str(bad)]) == 2
    assert "bad.jsonl:2" in capsys.readouterr().err
