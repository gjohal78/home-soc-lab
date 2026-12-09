from pathlib import Path

import pytest

from soclab import sigma, wazuh

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def root():
    return ROOT


@pytest.fixture(scope="session")
def sigma_rules():
    return sigma.load_rules(ROOT / "detections/sigma")


@pytest.fixture(scope="session")
def wazuh_rules():
    return wazuh.load_rules(ROOT / "detections/wazuh/local_rules.xml")


@pytest.fixture
def in_repo(monkeypatch):
    """Run CLI commands from the repository root, as a user would."""
    monkeypatch.chdir(ROOT)
    monkeypatch.setattr("soclab.cli.ROOT", ROOT)
    return ROOT
