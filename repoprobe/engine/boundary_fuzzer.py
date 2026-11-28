"""Entrypoint discovery and bounded boundary testing inside the sandbox."""
from __future__ import annotations

import contextlib
import json
import shlex
import shutil
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Tuple

from ..config import AuditConfig
from ..models import Category, Classification, Finding, ScannerResult, ScannerStatus, Severity
from .discovery import Entrypoint, ProjectInfo
from .sandbox import DockerSandbox

MAX_ENTRYPOINTS = 2
TRACEBACK_MARKERS = ("Traceback (most recent call last)", "Unhandled exception",
                     "panic:", "FATAL ERROR")


def _cases() -> List[Tuple[str, List[str], Dict[str, str], Severity]]:
    return [
        ("help", ["--help"], {}, Severity.INFO),
        ("no_args", [], {}, Severity.MEDIUM),
        ("empty_input", ["input.json"], {"input.json": ""}, Severity.HIGH),
        ("malformed_json", ["input.json"], {"input.json": "{not json"}, Severity.HIGH),
        ("malformed_xml", ["input.xml"], {"input.xml": "<a><b>"}, Severity.HIGH),
        ("malformed_yaml", ["input.yaml"], {"input.yaml": "a: [unclosed"}, Severity.HIGH),
        ("oversized_string", ["A" * 4096], {}, Severity.LOW),
        ("missing_path", ["/nonexistent/repoprobe-boundary-input"], {}, Severity.MEDIUM),
    ]


def _finding(title: str, severity: Severity, classification: Classification,
             entry: Entrypoint, case: str, evidence: str, fix: str, argv: List[str]) -> Finding:
    repro = "[sandbox] " + " ".join(shlex.quote(a) for a in argv)
    return Finding.create(
        title=title, severity=severity, category=Category.BOUNDARY_FUZZ.value,
        classification=classification, file="", line=None,
        reproduction_cmd=repro, evidence=evidence, suggested_fix=fix,
        metadata={"engine": "boundary_fuzzer", "entrypoint": entry.name,
                  "case": case, "argv": argv})


def scan(project: ProjectInfo, config: AuditConfig) -> ScannerResult:
    started = time.monotonic()
    result = ScannerResult(name="boundary_fuzzer", status=ScannerStatus.OK)
    if not config.fuzz:
        result.status = ScannerStatus.SKIPPED
        result.reason = "boundary fuzzing not requested (pass --fuzz to opt in)"
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result
    supported = [e for e in project.entrypoints if e.supported]
    for e in project.entrypoints:
        if not e.supported:
            result.skipped_checks.append({"check": f"entrypoint:{e.name}", "reason": e.reason})
    if not supported:
        result.status = ScannerStatus.SKIPPED
        result.reason = "no sandbox-supported entrypoint discovered"
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result
    sandbox = DockerSandbox(config.sandbox)
    reason = sandbox.availability_reason()
    if reason:
        result.status = ScannerStatus.SKIPPED
        result.reason = f"isolated execution unavailable: {reason}"
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result
    try:
        with tempfile.TemporaryDirectory(prefix="repoprobe-fuzz-") as tmp:
            staged = Path(tmp) / "repo"
            shutil.copytree(project.root, staged, symlinks=False,
                            ignore=shutil.ignore_patterns(".git", ".venv", "node_modules",
                                                          "__pycache__", "*.pyc"))
            for entry in supported[:MAX_ENTRYPOINTS]:
                for case, extra_args, files, severity in _cases():
                    for name, payload in files.items():
                        (staged / name).write_text(payload, encoding="utf-8")
                    argv = entry.argv + extra_args
                    execution = sandbox.run(staged, argv, timeout=config.sandbox.timeout_seconds)
                    if not execution.ok:
                        result.skipped_checks.append({"check": f"{entry.name}:{case}",
                                                      "reason": execution.reason})
                        continue
                    combined = execution.combined()
                    crashed = any(m in combined for m in TRACEBACK_MARKERS)
                    if case == "help" and execution.returncode != 0:
                        result.findings.append(_finding(
                            "Documented --help entrypoint fails", Severity.HIGH,
                            Classification.CONFIRMED_FAILURE, entry, case,
                            f"exit {execution.returncode}: {combined[-300:]}",
                            "Ensure the CLI parser exits 0 for --help.", argv))
                    elif crashed:
                        result.findings.append(_finding(
                            "Unhandled exception on boundary input", severity,
                            Classification.CONFIRMED_FAILURE, entry, case,
                            f"exit {execution.returncode}: {combined[-400:]}",
                            "Validate inputs and convert malformed data into a clean error with a non-crashing exit code.",
                            argv))
                    for name in files:
                        with contextlib.suppress(OSError):
                            (staged / name).unlink()
    except (OSError, ValueError, TypeError) as exc:
        result.status = ScannerStatus.ERROR
        result.error = f"{type(exc).__name__}: {str(exc)[:200]}"
    result.duration_ms = int((time.monotonic() - started) * 1000)
    return result
