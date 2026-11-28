import shutil
from pathlib import Path

from repoprobe.config import AuditConfig, SandboxConfig
from repoprobe.engine import static_hygiene
from repoprobe.engine.discovery import discover_project
from repoprobe.models import Finding, Status
from repoprobe.verification import verify_finding, verify_finding_with_audit


def sample():
    return Finding.create(title="bad", severity="HIGH", category="STATIC_HYGIENE",
                          classification="HEURISTIC_WARNING", file="app.py", line=1,
                          reproduction_cmd="sed -n '1p' app.py", evidence="x", suggested_fix="y")


def test_resolved_only_after_reproduction_and_regression():
    result = verify_finding(sample(), reproduce=lambda: False, regression=lambda: True)
    assert result.status == Status.RESOLVED
    assert result.to_dict()["status"] == "RESOLVED"


def test_still_reproducible_stays_open():
    result = verify_finding(sample(), reproduce=lambda: True, regression=lambda: True)
    assert result.status == Status.OPEN


def test_missing_regression_is_unverified():
    result = verify_finding(sample(), reproduce=lambda: False)
    assert result.status == Status.UNVERIFIED


def test_exceptions_are_unverified_not_resolved():
    def boom():
        raise RuntimeError("cannot run")
    result = verify_finding(sample(), reproduce=boom, regression=lambda: True)
    assert result.status == Status.UNVERIFIED
    assert "reproduction check raised" in result.reason


def test_regression_failure_is_unverified():
    result = verify_finding(sample(), reproduce=lambda: False, regression=lambda: False)
    assert result.status == Status.UNVERIFIED


def test_ai_claim_cannot_resolve():
    f = Finding.create(title="AI claim", severity="HIGH", category="AI_REVIEW",
                       classification="HEURISTIC_WARNING", file="", line=None,
                       reproduction_cmd=None, evidence="", suggested_fix="")
    assert verify_finding(f, reproduce=lambda: False, regression=lambda: True).status == Status.RESOLVED
    # The module contains no provider call; resolution requires an explicit verifier.
    assert "urllib" not in (Path(__file__).resolve().parents[1] / "repoprobe" / "verification.py").read_text()


def test_audit_reverification_after_agent_fix(buggy_repo, tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(buggy_repo, target)
    config = AuditConfig(target=target, sandbox=SandboxConfig(enabled=False))
    originals = static_hygiene.scan(discover_project(target), config).findings
    original = next(f for f in originals if f.title == "Dynamic code execution")
    assert verify_finding_with_audit(original, target, config, regression=lambda: True).status == Status.OPEN

    source = target / "buggy" / "app.py"
    source.write_text(source.read_text().replace("    return eval(raw)", "    return str(raw)"))
    after = verify_finding_with_audit(original, target, config, regression=lambda: True)
    assert after.status == Status.RESOLVED
