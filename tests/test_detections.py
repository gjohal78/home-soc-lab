"""Every simulation's sample must fire its rules, and the benign baseline must fire none."""

import pytest

from soclab import coverage, wazuh
from soclab.hunt import hunt
from soclab.logs import read_events


def simulations(root):
    return coverage.load_simulations(root / "simulations/simulations.yml")["simulations"]


def test_simulations_file_is_consistent(root, sigma_rules, wazuh_rules):
    data = coverage.load_simulations(root / "simulations/simulations.yml")
    assert coverage.validate_simulations(data, root, sigma_rules, wazuh_rules) == []


def test_every_rule_is_exercised_by_a_simulation(root, sigma_rules, wazuh_rules):
    sims = simulations(root)
    used_sigma = {n for s in sims for n in s["sigma"]}
    used_wazuh = {i for s in sims for i in s["wazuh"]}
    assert {r.path.name for r in sigma_rules} == used_sigma
    assert {r.rule_id for r in wazuh_rules} == used_wazuh


@pytest.mark.parametrize("index", range(9))
def test_simulation_sample_fires_its_rules(root, sigma_rules, wazuh_rules, index):
    sim = simulations(root)[index]
    events = list(read_events(root / sim["sample"]))
    by_name = {r.path.name: r for r in sigma_rules}
    for name in sim["sigma"]:
        assert any(by_name[name].matches(e) for e in events), f"{sim['id']}: {name} did not fire"
    fired = {r.rule_id for e in events for r in wazuh.evaluate(wazuh_rules, e)}
    assert set(sim["wazuh"]) <= fired, f"{sim['id']}: Wazuh rules {set(sim['wazuh']) - fired} did not fire"


def test_benign_baseline_has_no_false_positives(root, sigma_rules, wazuh_rules):
    events = list(read_events(root / "samples/sysmon/benign_baseline.jsonl"))
    assert len(events) >= 15
    hits = hunt(events, sigma_rules, wazuh_rules)
    assert hits == [], [(h.rule, h.summary) for h in hits]


def test_scenario_timeline_covers_the_intrusion(root, sigma_rules, wazuh_rules):
    events = list(read_events(root / "samples/scenarios/scenario01_invoice_macro_intrusion.jsonl"))
    hits = hunt(events, sigma_rules, wazuh_rules)
    techniques = {t for h in hits for t in h.techniques}
    assert techniques == {"T1059.001", "T1105", "T1547.001", "T1033", "T1053.005",
                          "T1685", "T1003.001", "T1136.001", "T1685.005"}
    assert hits == sorted(hits, key=lambda h: (h.time, h.engine, h.rule))
    first = hits[0]
    assert first.time.endswith("18:41:19.871") and first.techniques == ["T1059.001"]


def test_samples_use_only_reserved_documentation_addresses(root):
    """Synthetic data rule: IPs from RFC 5737 and domains under .example only."""
    import ipaddress
    import re

    docs_nets = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    for path in sorted((root / "samples").rglob("*.jsonl")):
        text = path.read_text()
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
            assert any(ipaddress.ip_address(ip) in n for n in docs_nets), f"{path.name}: {ip}"
        for host in re.findall(r"https?://([^/\s\"]+)", text):
            assert host.endswith(".example"), f"{path.name}: {host}"
        for event in read_events(path):
            if event.get("DestinationHostname"):
                assert event["DestinationHostname"].endswith(".example")
