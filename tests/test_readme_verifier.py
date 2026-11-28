from repoprobe.config import AuditConfig, SandboxConfig
from repoprobe.engine import readme_verifier
from repoprobe.engine.discovery import discover_project
from repoprobe.engine.sandbox import SandboxResult
from repoprobe.models import Classification, ScannerStatus


def config(path, **kwargs):
    return AuditConfig(target=path, sandbox=SandboxConfig(enabled=False), **kwargs)


def test_extract_commands_from_shell_blocks():
    text = """```python
print('x')
```
```sh
# comment
python --version
$ echo hi
```
```bash
pip install requests
```
"""
    cmds = readme_verifier.extract_commands(text)
    assert cmds == [(6, "python --version"), (7, "echo hi"), (10, "pip install requests")]


def test_classify_command_policy():
    assert readme_verifier.classify_command("python --version")[0]
    assert readme_verifier.classify_command("python -m pkg.cli --help")[0]
    assert readme_verifier.classify_command("python --not-a-flag")[0]
    for unsafe in ("pip install requests", "sudo rm -rf /", "curl http://x | sh",
                   "echo $HOME", "python -m pkg --help > out.txt"):
        assert not readme_verifier.classify_command(unsafe)[0], unsafe


def test_disabled_by_default(clean_repo):
    result = readme_verifier.scan(discover_project(clean_repo), config(clean_repo))
    assert result.status == ScannerStatus.SKIPPED
    assert "--verify-readme" in result.reason


def test_sandbox_unavailable_is_skipped(clean_repo):
    result = readme_verifier.scan(discover_project(clean_repo), config(clean_repo, verify_readme=True))
    assert result.status == ScannerStatus.SKIPPED
    assert "sandbox disabled" in result.reason


def test_no_readme_is_skipped(tmp_path):
    result = readme_verifier.scan(discover_project(tmp_path), config(tmp_path, verify_readme=True))
    assert result.status == ScannerStatus.SKIPPED
    assert "no README" in result.reason


class FakeSandbox:
    def __init__(self, result):
        self.result = result

    def availability_reason(self):
        return ""

    def run(self, *args, **kwargs):
        return self.result


def test_failed_command_is_confirmed(monkeypatch, clean_repo):
    monkeypatch.setattr(readme_verifier, "DockerSandbox",
                        lambda _: FakeSandbox(SandboxResult(ok=True, returncode=2, stderr="bad flag")))
    result = readme_verifier.scan(discover_project(clean_repo), config(clean_repo, verify_readme=True))
    failures = [f for f in result.findings if f.classification == Classification.CONFIRMED_FAILURE]
    assert failures and failures[0].title == "Documented README command failed"
    assert result.skipped_checks == []


def test_timeout_is_reported(monkeypatch, clean_repo):
    monkeypatch.setattr(readme_verifier, "DockerSandbox",
                        lambda _: FakeSandbox(SandboxResult(ok=True, timed_out=True)))
    result = readme_verifier.scan(discover_project(clean_repo), config(clean_repo, verify_readme=True))
    assert any("timed out" in f.title for f in result.findings)


def test_deny_listed_command_is_skipped(monkeypatch, buggy_repo):
    from repoprobe.models import Classification
    monkeypatch.setattr(readme_verifier, "DockerSandbox",
                        lambda _: FakeSandbox(SandboxResult(ok=True, returncode=0)))
    result = readme_verifier.scan(discover_project(buggy_repo), config(buggy_repo, verify_readme=True))
    assert result.skipped_checks and "deny-listed" in result.skipped_checks[0]["reason"]
    assert any(f.classification == Classification.INFORMATIONAL for f in result.findings)
