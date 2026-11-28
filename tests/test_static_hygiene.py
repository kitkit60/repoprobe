import json

from repoprobe.engine import static_hygiene
from repoprobe.engine.discovery import discover_project
from repoprobe.config import AuditConfig, SandboxConfig
from repoprobe.models import Classification


def scan(path):
    config = AuditConfig(target=path, sandbox=SandboxConfig(enabled=False))
    return static_hygiene.scan(discover_project(path), config)


def test_buggy_fixture_expected_findings(buggy_repo):
    titles = {f.title for f in scan(buggy_repo).findings}
    for expected in ("Hardcoded credential candidate", "Subprocess with shell=True",
                     "Dynamic code execution", "Swallowed exception",
                     "HTTP request without timeout", "No environment variable example file"):
        assert expected in titles, expected


def test_secret_value_never_appears_in_report(buggy_repo):
    report = json.dumps([f.to_dict() for f in scan(buggy_repo).findings])
    assert "fake_test_key_1234567890abcdef" not in report
    assert "…" in report or "****" in report


def test_clean_fixture_has_no_findings(clean_repo):
    result = scan(clean_repo)
    assert result.status.value == "OK"
    assert result.findings == [], [f.title for f in result.findings]


def test_provider_secret_is_confirmed(tmp_path):
    fake_key = "ghp_" + "A" * 36  # assembled at runtime to avoid a literal in source
    (tmp_path / "app.py").write_text(f"token = {fake_key!r}\n")
    findings = [f for f in scan(tmp_path).findings if f.title == "Provider-specific credential literal"]
    assert findings
    assert findings[0].classification == Classification.CONFIRMED_FAILURE
    assert findings[0].severity.value == "CRITICAL"
    assert "ghp_" not in findings[0].evidence


def test_placeholder_secret_is_not_flagged(tmp_path):
    (tmp_path / "app.py").write_text('API_KEY = "your-key-here"\n')
    assert not [f for f in scan(tmp_path).findings if "credential" in f.title.lower()]


def test_fixture_context_is_skipped_when_nested(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_example.py").write_text("def f():\n    eval('1+1')\n")
    assert not [f for f in scan(tmp_path).findings if f.title == "Dynamic code execution"]


def test_malformed_python_does_not_crash(tmp_path):
    (tmp_path / "broken.py").write_text("def f(:\n  subprocess.run('x', shell=True)\n")
    result = scan(tmp_path)
    assert result.status.value == "OK"


def test_finding_ids_are_stable(buggy_repo):
    first = [f.id for f in scan(buggy_repo).findings]
    second = [f.id for f in scan(buggy_repo).findings]
    assert first == second
    assert all(f.startswith("RP-") and len(f) == 15 for f in first)
