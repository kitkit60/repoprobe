"""Stable data models for deterministic, machine-readable audit results."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from . import __version__

SCHEMA_VERSION = "1.0.0"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}[self.value]


class Classification(str, Enum):
    CONFIRMED_FAILURE = "CONFIRMED_FAILURE"
    HEURISTIC_WARNING = "HEURISTIC_WARNING"
    INFORMATIONAL = "INFORMATIONAL"


class Status(str, Enum):
    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    RESOLVED = "RESOLVED"
    UNVERIFIED = "UNVERIFIED"


class ScannerStatus(str, Enum):
    OK = "OK"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


class Category(str, Enum):
    STATIC_HYGIENE = "STATIC_HYGIENE"
    README_VERIFICATION = "README_VERIFICATION"
    BOUNDARY_FUZZ = "BOUNDARY_FUZZ"
    AI_REVIEW = "AI_REVIEW"
    SANDBOX = "SANDBOX"
    CONFIG = "CONFIG"


@dataclass
class Finding:
    id: str
    title: str
    severity: Severity
    category: str
    classification: Classification
    status: Status
    file: str
    line: Optional[int]
    reproduction_cmd: Optional[str]
    evidence: str
    suggested_fix: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def make_id(category: str, file: str, line: Optional[int], title: str,
                reproduction_cmd: Optional[str] = None) -> str:
        raw = "|".join([category, file or "", str(line or 0), title,
                        reproduction_cmd or ""])
        digest = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:12]
        return "RP-" + digest.upper()

    @classmethod
    def create(cls, *, title: str, severity: Severity, category: str,
               classification: Classification, file: str = "",
               line: Optional[int] = None, reproduction_cmd: Optional[str] = None,
               evidence: str = "", suggested_fix: str = "",
               status: Status = Status.OPEN,
               metadata: Optional[Dict[str, Any]] = None) -> "Finding":
        return cls(
            id=cls.make_id(category, file, line, title, reproduction_cmd),
            title=title, severity=severity, category=category,
            classification=classification, status=status, file=file, line=line,
            reproduction_cmd=reproduction_cmd, evidence=evidence,
            suggested_fix=suggested_fix, metadata=metadata or {},
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value if isinstance(self.severity, Severity) else self.severity,
            "category": self.category,
            "classification": self.classification.value if isinstance(self.classification, Classification) else self.classification,
            "status": self.status.value if isinstance(self.status, Status) else self.status,
            "file": self.file,
            "line": self.line,
            "reproduction_cmd": self.reproduction_cmd,
            "evidence": self.evidence,
            "suggested_fix": self.suggested_fix,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Finding":
        return cls(
            id=str(d["id"]), title=str(d["title"]),
            severity=Severity(str(d["severity"]).upper()),
            category=str(d["category"]),
            classification=Classification(str(d["classification"]).upper()),
            status=Status(str(d["status"]).upper()),
            file=str(d.get("file") or ""),
            line=d.get("line"),
            reproduction_cmd=d.get("reproduction_cmd"),
            evidence=str(d.get("evidence") or ""),
            suggested_fix=str(d.get("suggested_fix") or ""),
            metadata=dict(d.get("metadata") or {}),
        )


@dataclass
class ScannerResult:
    name: str
    status: ScannerStatus
    findings: List[Finding] = field(default_factory=list)
    reason: Optional[str] = None
    skipped_checks: List[Dict[str, str]] = field(default_factory=list)
    duration_ms: int = 0
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status.value if isinstance(self.status, ScannerStatus) else self.status,
            "reason": self.reason,
            "error": self.error,
            "duration_ms": self.duration_ms,
            "finding_count": len(self.findings),
            "skipped_checks": self.skipped_checks,
        }


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class AuditReport:
    target: str
    started_at: str
    duration_ms: int
    tool_version: str
    schema_version: str
    scanners: List[ScannerResult]
    findings: List[Finding]
    summary: Dict[str, Any]
    exit_code: int

    def to_dict(self) -> Dict[str, Any]:
        # Sorted output is applied by reporting.render_json; keys are stable here.
        return {
            "schema_version": self.schema_version,
            "tool_version": self.tool_version,
            "target": self.target,
            "started_at": self.started_at,
            "duration_ms": self.duration_ms,
            "exit_code": self.exit_code,
            "summary": self.summary,
            "scanners": [s.to_dict() for s in self.scanners],
            "findings": [f.to_dict() for f in self.findings],
        }


def build_report(target: str, started_at: str, duration_ms: int,
                 scanners: List[ScannerResult], exit_code: int,
                 strict: bool = False) -> AuditReport:
    findings: List[Finding] = []
    for s in scanners:
        findings.extend(s.findings)
    # Deterministic ordering: severity rank desc, then id.
    findings.sort(key=lambda f: (-f.severity.rank, f.id))
    by_class: Dict[str, int] = {}
    by_severity: Dict[str, int] = {}
    by_status: Dict[str, int] = {}
    for f in findings:
        by_class[f.classification.value] = by_class.get(f.classification.value, 0) + 1
        by_severity[f.severity.value] = by_severity.get(f.severity.value, 0) + 1
        by_status[f.status.value] = by_status.get(f.status.value, 0) + 1
    summary = {
        "total": len(findings),
        "confirmed_failures": by_class.get("CONFIRMED_FAILURE", 0),
        "heuristic_warnings": by_class.get("HEURISTIC_WARNING", 0),
        "informational": by_class.get("INFORMATIONAL", 0),
        "by_severity": {k: by_severity.get(k, 0) for k in
                        ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]},
        "by_status": {k: by_status.get(k, 0) for k in
                      ["OPEN", "IN_PROGRESS", "RESOLVED", "UNVERIFIED"]},
        "scanners_ok": sum(1 for s in scanners if s.status == ScannerStatus.OK),
        "scanners_skipped": sum(1 for s in scanners if s.status == ScannerStatus.SKIPPED),
        "scanners_error": sum(1 for s in scanners if s.status == ScannerStatus.ERROR),
        "strict": strict,
    }
    return AuditReport(
        target=target, started_at=started_at, duration_ms=duration_ms,
        tool_version=__version__, schema_version=SCHEMA_VERSION,
        scanners=scanners, findings=findings, summary=summary,
        exit_code=exit_code,
    )
