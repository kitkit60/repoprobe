import json
import urllib.error

from repoprobe.ai_reviewer import _parse_response, build_context, scan
from repoprobe.config import AIConfig, AuditConfig, SandboxConfig
from repoprobe.engine.discovery import discover_project
from repoprobe.models import Classification, ScannerStatus, Status


def cfg(path, **kwargs):
    ai = AIConfig(enabled=True, provider="ollama", base_url="http://127.0.0.1:1/v1",
                  model="fake-model", api_key_env="", timeout_seconds=2)
    return AuditConfig(target=path, ai=True, ai_config=ai,
                       sandbox=SandboxConfig(enabled=False), **kwargs)


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, _limit=None):
        return self.payload


def test_disabled_by_default(buggy_repo):
    config = AuditConfig(target=buggy_repo, sandbox=SandboxConfig(enabled=False))
    result = scan(discover_project(buggy_repo), config)
    assert result.status == ScannerStatus.SKIPPED
    assert "--ai" in result.reason


def test_valid_response_produces_advisory_findings(monkeypatch, clean_repo):
    findings = [{"title": "Missing validation", "severity": "HIGH",
                 "evidence": "no check", "suggested_fix": "add one",
                 "file": "clean/app.py", "line": 4}]
    payload = json.dumps({"choices": [{"message": {"content": json.dumps(findings)}}]}).encode()
    monkeypatch.setattr("repoprobe.ai_reviewer.urllib.request.urlopen",
                        lambda *a, **k: FakeResponse(payload))
    result = scan(discover_project(clean_repo), cfg(clean_repo))
    assert result.status == ScannerStatus.OK
    assert result.findings[0].category == "AI_REVIEW"
    assert result.findings[0].classification == Classification.HEURISTIC_WARNING
    assert result.findings[0].status == Status.OPEN
    assert "[AI-generated, unverified]" in result.findings[0].evidence


def test_rate_limit_is_graceful(monkeypatch, clean_repo):
    def raise_429(*a, **k):
        raise urllib.error.HTTPError("http://x", 429, "rate", {}, None)
    monkeypatch.setattr("repoprobe.ai_reviewer.urllib.request.urlopen", raise_429)
    result = scan(discover_project(clean_repo), cfg(clean_repo))
    assert result.status == ScannerStatus.SKIPPED
    assert "rate limited" in result.reason


def test_malformed_response_is_graceful(monkeypatch, clean_repo):
    monkeypatch.setattr("repoprobe.ai_reviewer.urllib.request.urlopen",
                        lambda *a, **k: FakeResponse(b"not json"))
    result = scan(discover_project(clean_repo), cfg(clean_repo))
    assert result.status == ScannerStatus.SKIPPED and "invalid" in result.reason


def test_network_failure_is_graceful(monkeypatch, clean_repo):
    def fail(*a, **k):
        raise urllib.error.URLError("offline")
    monkeypatch.setattr("repoprobe.ai_reviewer.urllib.request.urlopen", fail)
    result = scan(discover_project(clean_repo), cfg(clean_repo))
    assert result.status == ScannerStatus.SKIPPED and "network failure" in result.reason


def test_strict_response_validation():
    items = _parse_response(json.dumps([
        {"title": "ok", "severity": "HIGH"},
        {"title": "clamped", "severity": "BOGUS"},
        {"severity": "HIGH"},
        "not-a-dict",
    ]))
    assert len(items) == 2
    assert items[1]["severity"] == "MEDIUM"


def test_context_is_bounded_and_scrubbed(tmp_path):
    (tmp_path / "app.py").write_text('token = "supersecretvalue123456"\nx=1\n')
    context = build_context(discover_project(tmp_path), 500)
    assert "supersecretvalue123456" not in context
    assert "REDACTED" in context
