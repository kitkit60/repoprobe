"""Deterministic, explainable scoring derived from findings."""
from __future__ import annotations

from typing import Any, Dict

from .models import AuditReport, Classification, Status

WEIGHTS = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 7, "LOW": 3, "INFO": 0}


def score_report(report: AuditReport) -> Dict[str, Any]:
    penalty = 0
    for f in report.findings:
        if f.category == "AI_REVIEW" or f.status == Status.RESOLVED:
            continue
        weight = WEIGHTS.get(f.severity.value, 0)
        if f.classification == Classification.HEURISTIC_WARNING:
            weight = int(weight * 0.5)
        penalty += weight
    value = max(0, 100 - penalty)
    if value >= 90:
        grade = "A"
    elif value >= 75:
        grade = "B"
    elif value >= 60:
        grade = "C"
    elif value >= 40:
        grade = "D"
    else:
        grade = "F"
    return {"score": value, "grade": grade, "penalty": penalty,
            "basis": "deterministic findings only; AI findings and RESOLVED findings are excluded"}
