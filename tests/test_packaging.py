import subprocess
import sys
from importlib.metadata import distribution
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_installed_metadata_and_entrypoint():
    dist = distribution("repoprobe")
    assert dist.version == "0.1.0"
    eps = [ep for ep in dist.entry_points if ep.group == "console_scripts" and ep.name == "repoprobe"]
    assert eps and eps[0].value == "repoprobe.cli:main"


def test_no_mandatory_runtime_dependencies():
    requires = distribution("repoprobe").requires or []
    mandatory = [r for r in requires if "extra ==" not in r]
    assert mandatory == [], mandatory


def test_dockerfile_runs_as_non_root():
    text = (ROOT / "Dockerfile").read_text()
    assert "USER repoprobe" in text
    assert "ENTRYPOINT [\"repoprobe\"]" in text


def test_build_produces_sdist_and_wheel(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(tmp_path)],
        cwd=ROOT, capture_output=True, text=True, timeout=240)
    assert result.returncode == 0, result.stdout + result.stderr
    artifacts = list(tmp_path.glob("repoprobe-0.1.0*"))
    assert len(artifacts) >= 2, [p.name for p in artifacts]
