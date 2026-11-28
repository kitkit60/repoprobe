"""Conservative README command verification inside a disposable container.

Arbitrary README commands are never executed on the host. Only an explicit
allow-list of deterministic, non-mutating commands is eligible, and even those
run only inside the hardened sandbox when --verify-readme is supplied.
"""
from __future__ import annotations

import re
import shlex
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..config import AuditConfig
from ..models import Category, Classification, Finding, ScannerResult, ScannerStatus, Severity
from .discovery import ProjectInfo
from .sandbox import DockerSandbox

FENCE_RE = re.compile(r'^\s*(```|~~~)\s*([A-Za-z0-9_+-]*)\s*$')
SAFE_LANGS = {"sh", "bash", "shell", "console", "zsh"}
ALLOWED_STARTS = (
    "python --version", "python3 --version", "pip --version", "pip3 --version",
    "pytest --help", "repoprobe --help", "repoprobe version", "echo ",
    "pwd", "ls ", "cat ", "git --version",
)
DENY_SUBSTRINGS = (
    "pip install", "pip3 install", "python -m pip install", "npm install",
    "yarn ", "apt ", "apt-get", "brew ", "sudo ", "curl ", "wget ",
    "docker ", "git clone", "make ", "tox ", "uv ", "pipx ", "rm ",
    "mv ", "cp ", "chmod ", "chown ", "su ", "ssh ", "eval ", ">",
    "<", "&&", "||", ";", "`", "$(", "\n",
)


def extract_commands(readme: str) -> List[Tuple[int, str]]:
    """Return (line_number, command) pairs from shell fenced blocks."""
    out: List[Tuple[int, str]] = []
    in_block = False
    lang = ""
    for lineno, line in enumerate(readme.splitlines(), 1):
        m = FENCE_RE.match(line)
        if m:
            if not in_block:
                in_block = True
                lang = m.group(2).lower()
            else:
                in_block = False
                lang = ""
            continue
        if not in_block or lang not in SAFE_LANGS:
            continue
        cmd = line.strip()
        if cmd.startswith("$ "):
            cmd = cmd[2:].strip()
        if cmd and not cmd.startswith("#"):
            out.append((lineno, cmd))
    return out[:50]


def classify_command(command: str) -> Tuple[bool, str]:
    """Conservative policy: executable only if provably read-only and local."""
    if any(token in command for token in DENY_SUBSTRINGS):
        return False, "command matches a deny-listed install, network, mutation or shell-chaining pattern"
    if len(command) > 500:
        return False, "command exceeds the 500-character policy limit"
    if re.search(r"\$\{?[A-Za-z_]", command):
        return False, "command expands environment variables"
    lowered = command.lower()
    if lowered.startswith(ALLOWED_STARTS):
        return True, ""
    if re.fullmatch(r'python(?:3)?\s+--[A-Za-z0-9-]+', lowered):
        return True, ""
    if lowered.startswith("python -m ") and lowered.endswith(" --help"):
        return True, ""
    if lowered.startswith("python ") and lowered.endswith(" --help") and ".py" in lowered:
        return True, ""
    return False, "command is not on the read-only local command allow-list"


def _finding(title: str, severity: Severity, classification: Classification,
             rel: str, line: int, evidence: str, fix: str, reproduction: str) -> Finding:
    return Finding.create(
        title=title, severity=severity, category=Category.README_VERIFICATION.value,
        classification=classification, file=rel, line=line,
        reproduction_cmd=reproduction, evidence=evidence, suggested_fix=fix,
        metadata={"engine": "readme_verifier"})


def scan(project: ProjectInfo, config: AuditConfig) -> ScannerResult:
    started = time.monotonic()
    result = ScannerResult(name="readme_verifier", status=ScannerStatus.OK)
    if not config.verify_readme:
        result.status = ScannerStatus.SKIPPED
        result.reason = "README execution not requested (pass --verify-readme to opt in)"
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result
    if not project.readme:
        result.status = ScannerStatus.SKIPPED
        result.reason = "no README file found"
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
        text = (project.root / project.readme).read_text(encoding="utf-8", errors="replace")
        commands = extract_commands(text)
        if not commands:
            result.reason = "no executable shell code blocks found in README"
        for lineno, command in commands:
            allowed, why = classify_command(command)
            if not allowed:
                result.skipped_checks.append({"check": f"{project.readme}:{lineno}",
                                              "reason": why, "command": _safe_display(command)})
                result.findings.append(_finding(
                    "README command skipped for safety", Severity.INFO,
                    Classification.INFORMATIONAL, project.readme, lineno,
                    f"skipped: {why}", "Mark the example as illustrative or provide a non-mutating equivalent.",
                    f"sed -n '{lineno}p' {project.readme}"))
                continue
            try:
                argv = shlex.split(command)
            except ValueError:
                result.skipped_checks.append({"check": f"{project.readme}:{lineno}",
                                              "reason": "command cannot be tokenized safely"})
                continue
            if argv and argv[0] in {"python3", "pip3"}:
                argv[0] = argv[0].replace("3", "")
            execution = sandbox.run(project.root, argv)
            repro = f"[sandbox] {' '.join(shlex.quote(a) for a in argv)}"
            if not execution.ok:
                result.findings.append(_finding(
                    "README command could not be executed", Severity.LOW,
                    Classification.HEURISTIC_WARNING, project.readme, lineno,
                    f"sandbox result: {execution.reason}",
                    "Ensure the documented command is runnable in a minimal, network-free environment.", repro))
                continue
            if execution.timed_out:
                result.findings.append(_finding(
                    "README command timed out", Severity.MEDIUM,
                    Classification.CONFIRMED_FAILURE, project.readme, lineno,
                    f"command exceeded {config.sandbox.timeout_seconds}s in the sandbox",
                    "Reduce the command's work or document that it is long-running.", repro))
            elif execution.returncode != 0:
                detail = execution.combined()[-400:]
                result.findings.append(_finding(
                    "Documented README command failed", Severity.MEDIUM,
                    Classification.CONFIRMED_FAILURE, project.readme, lineno,
                    f"exit code {execution.returncode}: {detail}",
                    "Fix the command or update the README so the example reproduces successfully.", repro))
    except (OSError, ValueError) as exc:
        result.status = ScannerStatus.ERROR
        result.error = f"{type(exc).__name__}: {str(exc)[:200]}"
    result.duration_ms = int((time.monotonic() - started) * 1000)
    return result


def _safe_display(command: str) -> str:
    return command[:200]
