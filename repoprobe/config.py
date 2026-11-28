"""Configuration, exit-code contract and option parsing helpers."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_AUDIT_ERROR = 3
EXIT_INTERNAL = 4

EXIT_CODE_DOC = {
    EXIT_OK: "Audit completed; no findings at or above the configured threshold.",
    EXIT_FINDINGS: "Audit completed; findings at or above the configured threshold.",
    EXIT_USAGE: "Invalid command-line arguments or target path.",
    EXIT_AUDIT_ERROR: "Audit could not complete: a required scanner failed to execute.",
    EXIT_INTERNAL: "Unexpected internal error.",
}

SEVERITY_THRESHOLDS = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


@dataclass
class SandboxConfig:
    enabled: bool = True
    image: str = "python:3.10-slim"
    timeout_seconds: int = 20
    memory_mb: int = 256
    cpus: float = 0.5
    pids_limit: int = 64

    @classmethod
    def from_env(cls) -> "SandboxConfig":
        return cls(
            enabled=os.environ.get("REPOPROBE_SANDBOX", "1") not in {"0", "false", "no"},
            image=os.environ.get("REPOPROBE_SANDBOX_IMAGE", "python:3.10-slim"),
            timeout_seconds=_env_int("REPOPROBE_SANDBOX_TIMEOUT", 20, 1, 600),
            memory_mb=_env_int("REPOPROBE_SANDBOX_MEMORY", 256, 64, 4096),
            cpus=_env_float("REPOPROBE_SANDBOX_CPUS", 0.5, 0.1, 8.0),
            pids_limit=_env_int("REPOPROBE_SANDBOX_PIDS", 64, 16, 1024),
        )


@dataclass
class AIConfig:
    enabled: bool = False
    provider: str = "ollama"
    base_url: str = "http://127.0.0.1:11434/v1"
    model: str = "llama3.2"
    api_key_env: str = "REPOPROBE_AI_API_KEY"
    timeout_seconds: int = 20
    max_chars: int = 20000

    @classmethod
    def from_env(cls) -> "AIConfig":
        provider = os.environ.get("REPOPROBE_AI_PROVIDER", "ollama").lower()
        defaults = {
            "openai": ("https://api.openai.com/v1", "gpt-4o-mini", "OPENAI_API_KEY"),
            "ollama": ("http://127.0.0.1:11434/v1", "llama3.2", ""),
            "openrouter": ("https://openrouter.ai/api/v1", "openai/gpt-4o-mini", "OPENROUTER_API_KEY"),
        }
        url, model, keyenv = defaults.get(provider, defaults["ollama"])
        return cls(
            enabled=False,  # only enabled by explicit --ai on the CLI
            provider=provider,
            base_url=os.environ.get("REPOPROBE_AI_BASE_URL", url),
            model=os.environ.get("REPOPROBE_AI_MODEL", model),
            api_key_env=os.environ.get("REPOPROBE_AI_KEY_ENV", keyenv),
            timeout_seconds=_env_int("REPOPROBE_AI_TIMEOUT", 20, 1, 300),
            max_chars=_env_int("REPOPROBE_AI_MAX_CHARS", 20000, 1000, 200000),
        )


@dataclass
class AuditConfig:
    target: Path
    fmt: str = "text"
    ai: bool = False
    verify_readme: bool = False
    fuzz: bool = False
    strict: bool = False
    threshold: str = "MEDIUM"
    sandbox: SandboxConfig = field(default_factory=SandboxConfig.from_env)
    ai_config: AIConfig = field(default_factory=AIConfig.from_env)

    @property
    def effective_threshold(self) -> str:
        return "LOW" if self.strict else self.threshold

    @property
    def threshold_rank(self) -> int:
        return SEVERITY_THRESHOLDS.get(self.effective_threshold.upper(), 3)


def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
        return max(lo, min(hi, value))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float, lo: float, hi: float) -> float:
    try:
        value = float(os.environ.get(name, str(default)))
        return max(lo, min(hi, value))
    except (TypeError, ValueError):
        return default


def should_fail(report, config: AuditConfig) -> bool:
    """Findings at/above threshold cause EXIT_FINDINGS. AI findings never flip the
    deterministic exit status on their own (they are advisory)."""
    for f in report.findings:
        if f.category == "AI_REVIEW":
            continue
        if f.status == Status.RESOLVED:
            continue
        if f.severity.rank >= config.threshold_rank:
            return True
    return False


# Imported late to avoid a circular import at module import time.
from .models import Status  # noqa: E402
