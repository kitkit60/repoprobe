"""Human-readable and deterministic JSON reporting."""
from __future__ import annotations

import json
from typing import Any, Dict

from .models import AuditReport, Classification, ScannerStatus, Severity


def render_json(report: AuditReport) -> str:
    """Canonical JSON: sorted keys and stable formatting for agent consumption."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def render_text(report: AuditReport) -> str:
    lines: list[str] = []
    lines.append(f"Repoprobe v{report.tool_version} - audit of {report.target}")
    lines.append(f"Started: {report.started_at}    Duration: {report.duration_ms} ms")
    lines.append("")
    lines.append("Scanner status:")
    for s in report.scanners:
        detail = f" ({s.reason})" if s.reason else ""
        if s.error:
            detail += f" [error: {s.error}]"
        lines.append(f"  {s.status:<7} {s.name}{detail}")
    lines.append("")
    if not report.findings:
        lines.append("No findings.")
    else:
        lines.append(f"Findings ({len(report.findings)}):")
        for f in report.findings:
            loc = f.file or "<repository>"
            if f.line:
                loc += f":{f.line}"
            lines.append(f"  [{f.severity.value}] {f.classification.value} {f.id}")
            lines.append(f"      {f.title}  @ {loc}")
            if f.evidence:
                lines.append(f"      evidence: {f.evidence}")
            if f.reproduction_cmd:
                lines.append(f"      reproduce: {f.reproduction_cmd}")
            if f.suggested_fix:
                lines.append(f"      fix: {f.suggested_fix}")
    lines.append("")
    sm = report.summary
    lines.append(
        "Summary: {} findings ({} confirmed, {} heuristic, {} informational); "
        "scanners {}/{} OK, {} skipped, {} errors.".format(
            sm["total"], sm["confirmed_failures"], sm["heuristic_warnings"],
            sm["informational"], sm["scanners_ok"],
            sm["scanners_ok"] + sm["scanners_skipped"] + sm["scanners_error"],
            sm["scanners_skipped"], sm["scanners_error"],
        )
    )
    lines.append(f"Exit code: {report.exit_code}")
    return "\n".join(lines) + "\n"


def render(report: AuditReport, fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    return render_text(report)
