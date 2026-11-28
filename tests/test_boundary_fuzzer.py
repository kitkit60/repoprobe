from repoprobe.config import AuditConfig, SandboxConfig
from repoprobe.engine import boundary_fuzzer
from repoprobe.engine.discovery import discover_project
from repoprobe.engine.sandbox import SandboxResult
from repoprobe.models import Classification, ScannerStatus


def cfg(path, **kwargs):
    return AuditConfig(target=path, sandbox=SandboxConfig(enabled=False), **kwargs)


def test_disabled_by_default(buggy_repo):
    result = boundary_fuzzer.scan(discover_project(buggy_repo), cfg(buggy_repo))
    assert result.status == ScannerStatus.SKIPPED
    assert "--fuzz" in result.reason


def test_no_entrypoint(tmp_path):
    result = boundary_fuzzer.scan(discover_project(tmp_path), cfg(tmp_path, fuzz=True))
    assert result.status == ScannerStatus.SKIPPED
    assert "no sandbox-supported entrypoint" in result.reason


def test_sandbox_unavailable(buggy_repo):
    result = boundary_fuzzer.scan(discover_project(buggy_repo), cfg(buggy_repo, fuzz=True))
    assert result.status == ScannerStatus.SKIPPED
    assert "sandbox disabled" in result.reason


class FakeSandbox:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def availability_reason(self):
        return ""

    def run(self, source, argv, timeout=None):
        self.calls.append(argv)
        return self.result


def test_traceback_becomes_finding(monkeypatch, buggy_repo):
    fake = FakeSandbox(SandboxResult(ok=True, returncode=1,
                                     stderr="Traceback (most recent call last):\nValueError: bad"))
    monkeypatch.setattr(boundary_fuzzer, "DockerSandbox", lambda _: fake)
    result = boundary_fuzzer.scan(discover_project(buggy_repo), cfg(buggy_repo, fuzz=True))
    findings = [f for f in result.findings if f.classification == Classification.CONFIRMED_FAILURE]
    assert findings
    assert fake.calls and fake.calls[0][-1] == "--help"
    assert all(f.reproduction_cmd.startswith("[sandbox]") for f in findings)


def test_help_failure_is_finding(monkeypatch, buggy_repo):
    fake = FakeSandbox(SandboxResult(ok=True, returncode=2, stdout="usage error"))
    monkeypatch.setattr(boundary_fuzzer, "DockerSandbox", lambda _: fake)
    result = boundary_fuzzer.scan(discover_project(buggy_repo), cfg(buggy_repo, fuzz=True))
    assert any("Documented --help entrypoint fails" in f.title for f in result.findings)


def test_sandbox_error_is_skipped_not_a_finding(monkeypatch, buggy_repo):
    fake = FakeSandbox(SandboxResult(ok=False, timed_out=True, reason="timeout"))
    monkeypatch.setattr(boundary_fuzzer, "DockerSandbox", lambda _: fake)
    result = boundary_fuzzer.scan(discover_project(buggy_repo), cfg(buggy_repo, fuzz=True))
    assert result.findings == []
    assert result.skipped_checks and result.skipped_checks[0]["reason"] == "timeout"


def test_case_corpus_is_bounded():
    cases = boundary_fuzzer._cases()
    assert len(cases) == 8
    assert {c[0] for c in cases} >= {"help", "malformed_json", "malformed_xml", "oversized_string"}
