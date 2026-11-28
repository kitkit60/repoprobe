import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[1]
ACTION = yaml.safe_load((ROOT / "action.yml").read_text())
CI = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())


def test_action_is_composite_with_documented_inputs():
    assert ACTION["runs"]["using"] == "composite"
    assert {"path", "format", "severity-threshold", "fail-on-findings",
            "upload-artifact", "verify-readme", "fuzz", "ai"} <= set(ACTION["inputs"])
    assert len(ACTION["runs"]["steps"]) >= 4


def test_action_uses_least_privilege_patterns():
    text = (ROOT / "action.yml").read_text()
    assert "pull_request_target" not in text
    assert "secrets." not in text
    assert "verify-readme" in text and "Docker" in (ROOT / "README.md").read_text()


def test_third_party_actions_are_pinned_to_shas():
    for document in (ACTION, CI):
        for step in document["runs"]["steps"] if "runs" in document else document["jobs"]["test"]["steps"]:
            if "uses" not in step:
                continue
            sha = step["uses"].split("@")[-1]
            assert re.fullmatch(r"[0-9a-f]{40}", sha), step["uses"]


def test_ci_permissions_are_read_only():
    assert CI["permissions"] == {"contents": "read"}
    assert "pull_request_target" not in (ROOT / ".github" / "workflows" / "ci.yml").read_text()
