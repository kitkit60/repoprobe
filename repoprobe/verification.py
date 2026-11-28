"""Agent-fix verification workflow.

A finding is RESOLVED only when its original reproduction no longer succeeds AND
the required regression checks pass. AI claims never resolve a finding: this
module contains no code path from an AI finding to RESOLVED.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Optional

from .models import Finding, Status


@dataclass
class VerificationResult:
    finding_id: str
    status: Status
    reproduction_passed: bool
    regression_passed: bool
    reason: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "finding_id": self.finding_id,
            "status": self.status.value,
            "reproduction_passed": self.reproduction_passed,
            "regression_passed": self.regression_passed,
            "reason": self.reason,
        }


def verify_finding(
    finding: Finding,
    *,
    reproduce: Optional[Callable[[], bool]] = None,
    regression: Optional[Callable[[], bool]] = None,
) -> VerificationResult:
    """Verify a fix against the preserved reproduction procedure.

    ``reproduce`` returns True when the ORIGINAL failure is still reproducible.
    ``regression`` returns True when the relevant regression checks pass.
    Missing checks produce UNVERIFIED, never RESOLVED.
    """
    if finding.status == Status.RESOLVED:
        return VerificationResult(finding.id, Status.RESOLVED, False, True,
                                  "already resolved")
    if reproduce is None or regression is None:
        missing = "reproduction" if reproduce is None else "regression checks"
        return VerificationResult(finding.id, Status.UNVERIFIED, False, False,
                                  f"cannot verify: {missing} unavailable")
    try:
        still_fails = bool(reproduce())
    except Exception as exc:
        return VerificationResult(finding.id, Status.UNVERIFIED, False, False,
                                  f"reproduction check raised {type(exc).__name__}")
    try:
        regressions_pass = bool(regression())
    except Exception as exc:
        return VerificationResult(finding.id, Status.UNVERIFIED, False, False,
                                  f"regression check raised {type(exc).__name__}")
    if still_fails:
        return VerificationResult(finding.id, Status.OPEN, True, regressions_pass,
                                  "original failure is still reproducible")
    if not regressions_pass:
        return VerificationResult(finding.id, Status.UNVERIFIED, False, False,
                                  "failure gone but regression checks failed")
    return VerificationResult(finding.id, Status.RESOLVED, False, True,
                              "reproduction no longer fails and regression checks pass")


def verify_finding_with_audit(finding: Finding, root: Path,
                              config, regression: Optional[Callable[[], bool]] = None) -> VerificationResult:
    """Convenience wrapper: re-run the deterministic audit and compare stable IDs."""
    from .cli import _run_scanner
    from .engine import discovery, static_hygiene

    project = discovery.discover_project(Path(root))
    scan = _run_scanner("static_hygiene", static_hygiene.scan, project, config)

    def reproduce() -> bool:
        return any(f.id == finding.id for f in scan.findings)

    return verify_finding(finding, reproduce=reproduce, regression=regression)
