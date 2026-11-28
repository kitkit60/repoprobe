"""Optional, BYOK AI review. Never required for a deterministic audit."""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import AIConfig, AuditConfig
from .models import Category, Classification, Finding, ScannerResult, ScannerStatus, Severity
from .engine.discovery import MAX_FILE_BYTES, ProjectInfo
from .engine.static_hygiene import redact

SYSTEM_PROMPT = (
    "You are a conservative code reviewer. Return ONLY a JSON array. Each item must "
    "have keys: title, severity (CRITICAL|HIGH|MEDIUM|LOW), evidence, suggested_fix, "
    "file (string), line (integer or null). Focus on cross-file architectural gaps, "
    "specification versus implementation mismatches, authentication/authorization "
    "weaknesses, missing validation, reliability risks, missing tests, and the five "
    "most important actionable risks. Never invent facts. Keep evidence short."
)


def build_context(project: ProjectInfo, max_chars: int) -> str:
    """Bounded, redacted project context. No environment values are transmitted."""
    chunks: List[str] = []
    total = 0
    candidates = [p for p in project.python_files if not p.startswith(("test", "docs"))]
    candidates += [p for p in (project.readme, project.config_file) if p]
    for rel in candidates:
        if total >= max_chars:
            break
        try:
            path = project.root / rel
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        text = _scrub(text)
        chunk = f"--- {rel} ---\n{text}\n"
        if total + len(chunk) > max_chars:
            chunk = chunk[:max(0, max_chars - total)]
        chunks.append(chunk)
        total += len(chunk)
    return "".join(chunks)


def _scrub(text: str) -> str:
    def mask(m: re.Match) -> str:
        return m.group(1) + " = \"[REDACTED]\""
    text = re.sub(r'(?i)(api[_-]?key|token|password|secret)\s*[:=]\s*["\']([^"\']+)["\']', mask, text)
    text = re.sub(r'(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,})', redact, text)
    return text[:MAX_FILE_BYTES]


def _parse_response(content: str) -> List[Dict[str, Any]]:
    """Strict response validation; tolerate fenced JSON but reject junk."""
    text = content.strip()
    if text.startswith("```"):
        text = re.sub(r'^```(?:json)?\s*', "", text)
        text = re.sub(r'\s*```$', "", text)
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("AI response must be a JSON array")
    valid: List[Dict[str, Any]] = []
    for item in data[:10]:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()
        if not title:
            continue
        sev = str(item.get("severity") or "MEDIUM").upper()
        if sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
            sev = "MEDIUM"
        valid.append({
            "title": title[:200],
            "severity": sev,
            "evidence": str(item.get("evidence") or "")[:600],
            "suggested_fix": str(item.get("suggested_fix") or "")[:600],
            "file": str(item.get("file") or "")[:300],
            "line": item.get("line") if isinstance(item.get("line"), int) else None,
        })
    return valid


def scan(project: ProjectInfo, config: AuditConfig) -> ScannerResult:
    started = time.monotonic()
    result = ScannerResult(name="ai_reviewer", status=ScannerStatus.OK)
    ai: AIConfig = config.ai_config
    if not (config.ai and ai.enabled):
        result.status = ScannerStatus.SKIPPED
        result.reason = "AI review not requested (pass --ai to opt in)"
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result
    key = os.environ.get(ai.api_key_env, "") if ai.api_key_env else ""
    payload = {
        "model": ai.model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "Repository files:\n" + build_context(project, ai.max_chars)},
        ],
        "temperature": 0,
        "max_tokens": 2000,
    }
    try:
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        req = urllib.request.Request(ai.base_url.rstrip("/") + "/chat/completions",
                                     data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=ai.timeout_seconds) as resp:
            raw = resp.read(1024 * 1024).decode("utf-8", "replace")
        data = json.loads(raw)
        content = data["choices"][0]["message"]["content"]
        items = _parse_response(str(content))
        for item in items:
            result.findings.append(Finding.create(
                title="AI: " + item["title"],
                severity=Severity(item["severity"]),
                category=Category.AI_REVIEW.value,
                classification=Classification.HEURISTIC_WARNING,
                file=item["file"], line=item["line"],
                reproduction_cmd=None,
                evidence="[AI-generated, unverified] " + item["evidence"],
                suggested_fix=item["suggested_fix"],
                metadata={"source": "ai", "model": ai.model, "provider": ai.provider,
                          "verified": False}))
        result.reason = f"AI provider responded with {len(items)} advisory finding(s)"
    except urllib.error.HTTPError as exc:
        result.status = ScannerStatus.SKIPPED
        if exc.code == 429:
            result.reason = "AI provider rate limited the request; deterministic audit unaffected"
        else:
            result.reason = f"AI provider returned HTTP {exc.code}; deterministic audit unaffected"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        result.status = ScannerStatus.SKIPPED
        result.reason = f"AI provider network failure ({type(exc).__name__}); deterministic audit unaffected"
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        result.status = ScannerStatus.SKIPPED
        result.reason = f"AI response invalid ({type(exc).__name__}); deterministic audit unaffected"
    result.duration_ms = int((time.monotonic() - started) * 1000)
    return result
