import shutil
import subprocess

import pytest

from repoprobe.config import SandboxConfig
from repoprobe.engine.sandbox import DockerSandbox, run_in_sandbox


def test_disabled_config_reason():
    box = DockerSandbox(SandboxConfig(enabled=False))
    assert "disabled" in box.availability_reason()
    assert not box.available()


def test_missing_docker_binary(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _: None)
    assert "not found" in DockerSandbox().availability_reason()


def test_hardening_flags_present():
    flags = DockerSandbox()._flags()
    joined = " ".join(flags)
    for token in ("--network", "none", "--cap-drop", "ALL",
                  "no-new-privileges", "65534:65534", "--pids-limit",
                  "--memory", "--cpus", "--tmpfs"):
        assert token in joined, token


def test_timeout_forces_cleanup(monkeypatch, tmp_path):
    box = DockerSandbox()
    monkeypatch.setattr(box, "availability_reason", lambda: "")
    monkeypatch.setattr(box, "ensure_image", lambda: True)
    box.docker = "docker"
    calls = []

    def fake_run(cmd, *args, **kwargs):
        calls.append(cmd)
        if "create" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "a" * 64 + "\n", "")
        if "exec" in cmd:
            raise subprocess.TimeoutExpired(cmd, 1)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("repoprobe.engine.sandbox.subprocess.run", fake_run)
    result = box.run(tmp_path, ["python", "--version"], timeout=1)
    assert result.timed_out and not result.ok
    assert any("rm" in c for c in calls)


def docker_daemon_available():
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=10).returncode == 0
    except OSError:
        return False


@pytest.mark.skipif(not docker_daemon_available(), reason="no Docker daemon available")
def test_real_sandbox_executes_without_network(clean_repo):
    result = run_in_sandbox(clean_repo, ["python", "-m", "clean.cli", "--help"], timeout=45)
    assert result.ok, result.reason
    assert result.returncode == 0
    assert "usage" in result.combined().lower()
