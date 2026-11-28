"""Deterministic static hygiene scanner (Python first, extensible by language)."""
from __future__ import annotations

import contextlib
import io
import re
import tokenize
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..config import AuditConfig
from ..models import Category, Classification, Finding, ScannerResult, ScannerStatus, Severity
from .discovery import MAX_FILE_BYTES, ProjectInfo

SECRET_ASSIGN = re.compile(
    r'\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|'
    r'password|passwd|client[_-]?secret|private[_-]?key)\s*[:=]\s*'
    r'["\']([^"\'\n]{6,120})["\']', re.IGNORECASE)
PROVIDER_SECRET = re.compile(
    r'(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|'
    r'xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})')
PLACEHOLDERS = {
    "your-key", "your_key", "your-api-key", "your_api_key", "changeme",
    "change-me", "example", "placeholder", "dummy", "fake", "test",
    "test-key", "sample", "xxx", "xxxx", "none", "null", "todo",
}
ENV_RE = re.compile(r'(?:os\.environ(?:\.get)?(?:\[|\()|os\.getenv\(|getenv\()\s*["\']([A-Z][A-Z0-9_]{2,})["\']')
ENV_DEF_RE = re.compile(r'^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=', re.MULTILINE)
COMMON_ENV = {"PATH", "HOME", "TMPDIR", "TEMP", "USER", "SHELL", "LANG", "TERM",
              "PWD", "PYTHONPATH", "VIRTUAL_ENV", "CI", "HOSTNAME", "USERPROFILE"}
TEST_PARTS = {"test", "tests", "fixture", "fixtures", "examples", "example", "docs"}


def redact(value: str) -> str:
    """Never emit a full candidate secret value into a report."""
    v = value.strip()
    if len(v) <= 4:
        return "****"
    return v[:2] + "…" + "*" * min(8, len(v))


def _is_test_context(rel: str) -> bool:
    parts = set(Path(rel).parts)
    name = Path(rel).name
    return bool(parts & TEST_PARTS) or name.startswith("test_") or name.endswith("_test.py")


def _sanitize_python(text: str) -> str:
    """Blank comments and string literals, preserving line/column positions.

    Code-pattern rules must not fire on documentation strings, regex literals or
    examples inside a scanner's own source. Secret rules still inspect the raw text.
    """
    try:
        lines = text.splitlines(keepends=True)
        grid = [list(line) for line in lines]
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for tok in tokens:
            if tok.type not in (tokenize.STRING, tokenize.COMMENT):
                continue
            (sr, sc), (er, ec) = tok.start, tok.end
            for row in range(sr, min(er, len(grid)) + 1):
                if row - 1 >= len(grid):
                    continue
                line = grid[row - 1]
                start = sc if row == sr else 0
                end = ec if row == er else len(line)
                for col in range(start, min(end, len(line))):
                    if line[col] not in "\r\n":
                        line[col] = " "
        return "".join("".join(line) for line in grid)
    except (tokenize.TokenError, IndentationError, SyntaxError, ValueError):
        return text


def _finding(title: str, severity: Severity, classification: Classification,
             rel: str, line: int, evidence: str, fix: str,
             reproduction: Optional[str] = None, metadata: Optional[Dict] = None) -> Finding:
    return Finding.create(
        title=title, severity=severity, category=Category.STATIC_HYGIENE.value,
        classification=classification, file=rel, line=line,
        reproduction_cmd=reproduction or f"sed -n '{line}p' {rel}",
        evidence=evidence, suggested_fix=fix, metadata=metadata or {},
    )


def scan(project: ProjectInfo, config: AuditConfig) -> ScannerResult:
    import time
    started = time.monotonic()
    result = ScannerResult(name="static_hygiene", status=ScannerStatus.OK)
    try:
        findings = _scan_files(project)
        result.findings = findings
        if not project.python_files:
            result.skipped_checks.append({"check": "python-code-patterns",
                                          "reason": "no Python source files discovered"})
    except Exception as exc:  # scanner-level failure, never a repository finding
        result.status = ScannerStatus.ERROR
        result.error = f"{type(exc).__name__}: {str(exc)[:200]}"
    result.duration_ms = int((time.monotonic() - started) * 1000)
    return result


def _scan_files(project: ProjectInfo) -> List[Finding]:
    out: List[Finding] = []
    for rel in project.python_files:
        path = project.root / rel
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        code = _sanitize_python(raw)
        out.extend(_scan_secret_lines(raw, rel, _is_test_context(rel)))
        out.extend(_scan_code_lines(code, rel, _is_test_context(rel)))
    out.extend(_scan_gitignore(project))
    out.extend(_scan_env_docs(project))
    # Stable ordering and de-duplication by finding id.
    seen = set()
    unique = []
    for f in out:
        if f.id not in seen:
            seen.add(f.id)
            unique.append(f)
    return sorted(unique, key=lambda f: (f.file, f.line or 0, f.id))


def _scan_secret_lines(text: str, rel: str, test_context: bool) -> List[Finding]:
    out: List[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in PROVIDER_SECRET.finditer(line):
            value = m.group(0)
            # A provider-shaped literal inside a fixture or example is a candidate,
            # not proof of an exposed production credential.
            classification = (Classification.HEURISTIC_WARNING if test_context
                              else Classification.CONFIRMED_FAILURE)
            severity = Severity.MEDIUM if test_context else Severity.CRITICAL
            out.append(_finding(
                "Provider-specific credential literal" + (" in test fixture" if test_context else ""),
                severity, classification, rel, lineno,
                f"high-confidence token pattern matched: {redact(value)}",
                "Remove the credential from source, revoke it, and load it from a secret manager or environment variable.",
                metadata={"detector": "provider-secret", "redacted": True,
                          "test_context": test_context}))
        for m in SECRET_ASSIGN.finditer(line):
            value = m.group(1)
            low = value.lower()
            if (low in PLACEHOLDERS or low.startswith(("your-", "your_", "your "))
                    or any(x in low for x in ("environ", "getenv", "example", "placeholder", "your_", "-here"))):
                continue
            if PROVIDER_SECRET.search(value):
                continue  # already reported with high confidence
            if test_context:
                continue  # documented example / fixture, not a production secret
            out.append(_finding(
                "Hardcoded credential candidate", Severity.HIGH,
                Classification.HEURISTIC_WARNING, rel, lineno,
                f"credential-like assignment with value {redact(value)}",
                "Replace the literal with an environment variable or secret store reference and document the variable in .env.example.",
                metadata={"detector": "secret-assignment", "redacted": True}))
    return out


def _scan_code_lines(code: str, rel: str, test_context: bool) -> List[Finding]:
    if test_context:
        # Fixtures and examples intentionally contain bad patterns; they are not
        # production code. Auditing the fixture itself roots at its own directory,
        # so its files are still scanned normally.
        return []
    out: List[Finding] = []
    lines = code.splitlines()
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if re.search(r'\b(?:eval|exec)\s*\(', line):
            out.append(_finding("Dynamic code execution", Severity.HIGH,
                Classification.HEURISTIC_WARNING, rel, lineno,
                "call to eval()/exec() in source code",
                "Replace dynamic execution with an explicit parser or a restricted dispatch table.",
                metadata={"detector": "eval-exec"}))
        if re.search(r'\b(?:os\.system|pickle\.loads?|yaml\.load)\s*\(', line) and not re.search(r'SafeLoader|BaseLoader', line):
            out.append(_finding("Unsafe deserialization or shell bridge", Severity.HIGH,
                Classification.HEURISTIC_WARNING, rel, lineno,
                "call to os.system, pickle.load(s) or yaml.load without a safe loader",
                "Use subprocess with an argument list and yaml.safe_load; never deserialize untrusted pickle data.",
                metadata={"detector": "unsafe-call"}))
        if re.search(r'verify\s*=\s*False', line):
            out.append(_finding("TLS verification disabled", Severity.HIGH,
                Classification.HEURISTIC_WARNING, rel, lineno,
                "TLS certificate verification explicitly disabled",
                "Remove verify=False and install the correct CA bundle instead.",
                metadata={"detector": "tls-verify-disabled"}))
        m = re.search(r'(?:requests|httpx)\.(?:get|post|put|patch|delete|head|request)\s*\(', line)
        if m:
            window = "\n".join(lines[lineno - 1: lineno + 7])
            if not re.search(r'\btimeout\s*=', window):
                out.append(_finding("HTTP request without timeout", Severity.MEDIUM,
                    Classification.HEURISTIC_WARNING, rel, lineno,
                    "HTTP call has no explicit timeout argument",
                    "Pass an explicit timeout (for example timeout=10) to every HTTP call.",
                    metadata={"detector": "http-timeout"}))
        if re.search(r'\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\(', line):
            window = "\n".join(lines[lineno - 1: lineno + 6])
            if re.search(r'shell\s*=\s*True', window):
                out.append(_finding("Subprocess with shell=True", Severity.HIGH,
                    Classification.HEURISTIC_WARNING, rel, lineno,
                    "subprocess call enables shell interpretation",
                    "Pass an argument list and keep shell=False; validate or escape any interpolated input.",
                    metadata={"detector": "shell-true"}))
        if re.match(r'^except\b', stripped) or 'except ' in line:
            window = "\n".join(lines[lineno - 1: lineno + 4])
            if re.search(r'except[^\n:]*:\s*(?:#.*\n\s*)?pass\b', window):
                out.append(_finding("Swallowed exception", Severity.MEDIUM,
                    Classification.HEURISTIC_WARNING, rel, lineno,
                    "exception handler silently discards the error with pass",
                    "Log or re-raise the exception, or handle the specific failure explicitly.",
                    metadata={"detector": "swallowed-exception"}))
    return out


def _scan_gitignore(project: ProjectInfo) -> List[Finding]:
    if not project.gitignore:
        return [_finding(
            "Missing .gitignore secret protections", Severity.MEDIUM,
            Classification.HEURISTIC_WARNING, ".gitignore", 1,
            "repository has no .gitignore file; secret and environment files may be committed",
            "Add a .gitignore covering .env, *.pem, *.key, credentials.json and other local secrets.",
            reproduction="test -f .gitignore && echo present || echo missing",
            metadata={"detector": "gitignore"})]
    try:
        text = (project.root / project.gitignore).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    expected = {".env": "environment files", "*.pem": "private key files",
                "secrets": "secret directories", "__pycache__": "Python bytecode"}
    missing = [pattern for pattern in expected
               if not any(pattern.strip("*") in line for line in text.splitlines())]
    if missing:
        return [_finding(
            "Incomplete .gitignore secret protections", Severity.LOW,
            Classification.HEURISTIC_WARNING, project.gitignore, 1,
            "missing ignore patterns: " + ", ".join(sorted(missing)),
            "Add the missing patterns to .gitignore and rotate any secrets already committed.",
            reproduction=f"grep -nE '({ '|'.join(re.escape(m) for m in missing) })' {project.gitignore} || echo 'patterns absent'",
            metadata={"detector": "gitignore"})]
    return []


def _scan_env_docs(project: ProjectInfo) -> List[Finding]:
    referenced: Dict[str, Tuple[str, int]] = {}
    for rel in project.python_files:
        if _is_test_context(rel):
            continue
        try:
            text = (project.root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in ENV_RE.finditer(text):
            name = m.group(1)
            if name in COMMON_ENV or name in referenced:
                continue
            line = text.count("\n", 0, m.start()) + 1
            referenced[name] = (rel, line)
    if not referenced:
        return []
    documented = set()
    if project.env_example:
        with contextlib.suppress(OSError):
            text = (project.root / project.env_example).read_text(encoding="utf-8", errors="replace")
            documented = set(ENV_DEF_RE.findall(text))
    else:
        return [_finding(
            "No environment variable example file", Severity.LOW,
            Classification.HEURISTIC_WARNING, ".env.example", 1,
            f"source references {len(referenced)} configuration variable(s) but no .env.example exists: "
            + ", ".join(sorted(referenced)[:8]),
            "Add .env.example listing every required variable with a placeholder value and no secrets.",
            reproduction="test -f .env.example && echo present || echo missing",
            metadata={"detector": "env-docs"})]
    missing = sorted(set(referenced) - documented)
    out = []
    for name in missing[:10]:
        rel, line = referenced[name]
        out.append(_finding(
            f"Undocumented environment variable {name}", Severity.LOW,
            Classification.HEURISTIC_WARNING, rel, line,
            f"{name} is read from the environment but absent from {project.env_example}",
            f"Document {name} in {project.env_example} with a safe placeholder value.",
            metadata={"detector": "env-docs", "variable": name}))
    return out
