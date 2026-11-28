"""Shared test helpers and deterministic defaults."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from repoprobe.config import AuditConfig, SandboxConfig  # noqa: E402
from repoprobe.engine.discovery import discover_project  # noqa: E402
from repoprobe.engine import static_hygiene  # noqa: E402

BUGGY = ROOT / "tests" / "fixtures" / "buggy_repo"
CLEAN = ROOT / "tests" / "fixtures" / "clean_repo"


@pytest.fixture
def buggy_repo():
    return BUGGY


@pytest.fixture
def clean_repo():
    return CLEAN


@pytest.fixture
def make_config():
    def factory(path, **kwargs):
        kwargs.setdefault("sandbox", SandboxConfig(enabled=False))
        return AuditConfig(target=Path(path), **kwargs)
    return factory


@pytest.fixture
def static_findings():
    def factory(path):
        config = AuditConfig(target=Path(path), sandbox=SandboxConfig(enabled=False))
        return static_hygiene.scan(discover_project(Path(path)), config).findings
    return factory
