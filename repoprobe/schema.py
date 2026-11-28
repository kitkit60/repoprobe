"""Dependency-free JSON schema and validator for audit reports."""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

REPORT_SCHEMA: Dict[str, Any] = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "$id": "https://github.com/kitkit60/repoprobe/blob/v0.1.0/docs/report-schema.json",
    "title": "Repoprobe audit report",
    "type": "object",
    "required": ["schema_version", "tool_version", "target", "started_at",
                 "duration_ms", "exit_code", "summary", "scanners", "findings"],
    "additionalProperties": False,
    "properties": {
        "schema_version": {"type": "string"},
        "tool_version": {"type": "string"},
        "target": {"type": "string"},
        "started_at": {"type": "string", "format": "date-time"},
        "duration_ms": {"type": "integer", "minimum": 0},
        "exit_code": {"type": "integer", "enum": [0, 1, 2, 3, 4]},
        "summary": {"type": "object"},
        "scanners": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["name", "status", "reason", "error", "duration_ms",
                             "finding_count", "skipped_checks"],
                "properties": {
                    "name": {"type": "string"},
                    "status": {"type": "string", "enum": ["OK", "ERROR", "SKIPPED"]},
                    "reason": {"type": ["string", "null"]},
                    "error": {"type": ["string", "null"]},
                    "duration_ms": {"type": "integer", "minimum": 0},
                    "finding_count": {"type": "integer", "minimum": 0},
                    "skipped_checks": {"type": "array"},
                },
            },
        },
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["id", "title", "severity", "category", "classification",
                             "status", "file", "line", "reproduction_cmd", "evidence",
                             "suggested_fix", "metadata"],
                "properties": {
                    "id": {"type": "string", "pattern": "^RP-[0-9A-F]{12}$"},
                    "title": {"type": "string"},
                    "severity": {"type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]},
                    "category": {"type": "string"},
                    "classification": {"type": "string", "enum": ["CONFIRMED_FAILURE", "HEURISTIC_WARNING", "INFORMATIONAL"]},
                    "status": {"type": "string", "enum": ["OPEN", "IN_PROGRESS", "RESOLVED", "UNVERIFIED"]},
                    "file": {"type": "string"},
                    "line": {"type": ["integer", "null"]},
                    "reproduction_cmd": {"type": ["string", "null"]},
                    "evidence": {"type": "string"},
                    "suggested_fix": {"type": "string"},
                    "metadata": {"type": "object"},
                },
            },
        },
    },
}


def validate_report(data: Dict[str, Any]) -> List[str]:
    """Return a list of schema violations. Empty list means valid.

    A small, purpose-built validator keeps the runtime dependency-free while
    retaining a stable, documented contract for machine consumers.
    """
    errors: List[str] = []

    def check(cond: bool, msg: str) -> None:
        if not cond:
            errors.append(msg)

    def typ(value: Any, expected: Any, path: str) -> None:
        if isinstance(expected, (tuple, list)):
            if not any(_is_type(value, e) for e in expected):
                errors.append(f"{path}: expected one of {expected}, got {type(value).__name__}")
            return
        if not _is_type(value, expected):
            errors.append(f"{path}: expected {expected}, got {type(value).__name__}")

    for key in REPORT_SCHEMA["required"]:
        check(key in data, f"$: missing required property '{key}'")
    for key in data:
        check(key in REPORT_SCHEMA["properties"], f"$: unexpected property '{key}'")
    if not errors:
        for key, spec in REPORT_SCHEMA["properties"].items():
            if key not in data:
                continue
            val = data[key]
            expected = spec["type"]
            typ(val, expected, f"$.{key}")
            if "enum" in spec and val not in spec["enum"]:
                errors.append(f"$.{key}: {val!r} not in {spec['enum']}")
        for i, s in enumerate(data.get("scanners", [])):
            prefix = f"$.scanners[{i}]"
            if not isinstance(s, dict):
                errors.append(f"{prefix}: expected object")
                continue
            _validate_object(s, REPORT_SCHEMA["properties"]["scanners"]["items"], prefix, check, typ)
            if s.get("status") not in {"OK", "ERROR", "SKIPPED"}:
                errors.append(f"{prefix}.status: invalid status")
        for i, f in enumerate(data.get("findings", [])):
            prefix = f"$.findings[{i}]"
            if not isinstance(f, dict):
                errors.append(f"{prefix}: expected object")
                continue
            _validate_object(f, REPORT_SCHEMA["properties"]["findings"]["items"], prefix, check, typ)
            for field in ("severity", "classification", "status"):
                spec = REPORT_SCHEMA["properties"]["findings"]["items"]["properties"][field]
                if f.get(field) not in spec["enum"]:
                    errors.append(f"{prefix}.{field}: invalid value {f.get(field)!r}")
            import re
            if not re.match(r"^RP-[0-9A-F]{12}$", str(f.get("id", ""))):
                errors.append(f"{prefix}.id: invalid finding id")
    return errors


def _validate_object(obj: Any, spec: Dict[str, Any], prefix: str, check, typ) -> None:
    typ(obj, "object", prefix)
    if not isinstance(obj, dict):
        return
    for key in spec.get("required", []):
        check(key in obj, f"{prefix}: missing required property '{key}'")
    for key, value in obj.items():
        if key not in spec.get("properties", {}):
            continue
        es = spec["properties"][key]
        typ(value, es["type"], f"{prefix}.{key}")


def _is_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "null":
        return value is None
    return False
