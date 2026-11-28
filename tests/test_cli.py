"""CLI, exit-code and integration tests."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from repoprobe.cli import build_parser, main
from repoprobe.schema import validate_report

ROOT = Path(__file__).resolve().parents[1]


def cli(*args):
    return subprocess.run([sys.executable, "-m", "repoprobe.cli", *args],
                          cwd=ROOT, capture_output=True, text=True, timeout=120)


def test_help_lists_commands():
    proc = cli("--help")
    assert proc.returncode == 0
    assert "audit" in proc.stdout and "version" in proc.stdout


def test_version_subcommand():
    proc = cli("version")
    assert proc.returncode == 0
    assert proc.stdout.strip() == "0.1.0"


def test_build_parser_rejects_missing_subcommand():
    parser = build_parser()
    with pytest.raises(SystemExit) as exc:
        parser.parse_args([])
    assert exc.value.code == 2


def test_text_audit_clean_fixture(clean_repo):
    proc = cli("audit", str(clean_repo), "--format", "text")
    assert proc.returncode == 0
    assert "Scanner status:" in proc.stdout
    assert "[repoprobe]" in proc.stderr


def test_json_audit_is_valid_and_unpolluted(clean_repo):
    proc = cli("audit", str(clean_repo), "--format", "json")
    assert proc.returncode == 0
    assert proc.stdout.startswith("{")
    data = json.loads(proc.stdout)
    assert validate_report(data) == []
    assert data["summary"]["total"] == 0
    assert proc.stderr == ""


def test_buggy_fixture_exits_one(buggy_repo):
    proc = cli("audit", str(buggy_repo), "--format", "json")
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    assert data["summary"]["confirmed_failures"] + data["summary"]["heuristic_warnings"] > 0


def test_strict_option_recorded(clean_repo):
    proc = cli("audit", str(clean_repo), "--format", "json", "--strict")
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["summary"]["strict"] is True


def test_invalid_path_exit_code():
    proc = cli("audit", "/nonexistent/repoprobe-no-such-dir")
    assert proc.returncode == 2
    assert "not a directory" in proc.stderr


def test_invalid_arguments_exit_code():
    proc = cli("audit", "--bogus")
    assert proc.returncode == 2


def test_cloud_option_is_gracefully_unavailable(clean_repo):
    proc = cli("audit", str(clean_repo), "--cloud")
    assert proc.returncode == 2
    assert "future capability" in proc.stderr


def test_main_returns_int_for_version(capsys):
    assert main(["version"]) == 0
    assert capsys.readouterr().out.strip() == "0.1.0"


def test_combined_options_are_accepted(buggy_repo):
    proc = cli("audit", str(buggy_repo), "--format", "json", "--strict",
               "--threshold", "LOW", "--fuzz", "--verify-readme", "--ai")
    assert proc.returncode in (0, 1, 3)
    data = json.loads(proc.stdout)
    assert validate_report(data) == []
    names = [s["name"] for s in data["scanners"]]
    assert names == ["static_hygiene", "readme_verifier", "boundary_fuzzer", "ai_reviewer"]
