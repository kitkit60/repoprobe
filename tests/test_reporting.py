import json

from repoprobe.config import AuditConfig, SandboxConfig, should_fail
from repoprobe.models import (AuditReport, Classification, Finding, ScannerResult,
                              ScannerStatus, Severity, Status, build_report, utc_now)
from repoprobe.reporting import render_json, render_text
from repoprobe.schema import validate_report
from repoprobe.scoring import score_report


def finding(title, severity=Severity.HIGH, classification=Classification.HEURISTIC_WARNING,
            category="STATIC_HYGIENE", status=Status.OPEN):
    return Finding.create(title=title, severity=severity, category=category,
                          classification=classification, status=status, file="app.py", line=3,
                          reproduction_cmd="sed -n '3p' app.py", evidence="evidence",
                          suggested_fix="fix")


def report(findings):
    scanners = [ScannerResult("static_hygiene", ScannerStatus.OK, findings=findings)]
    rep = build_report("/tmp/repo", utc_now(), 5, scanners, 0)
    rep.summary["score"] = score_report(rep)
    return rep


def test_json_report_is_canonical_and_schema_valid():
    text = render_json(report([finding("a")]))
    assert text.endswith("\n")
    assert list(json.loads(text).keys()) == sorted(json.loads(text).keys())
    assert validate_report(json.loads(text)) == []


def test_schema_rejects_invalid_reports():
    data = report([finding("a")]).to_dict()
    del data["findings"][0]["suggested_fix"]
    errors = validate_report(data)
    assert any("suggested_fix" in e for e in errors)
    data = report([finding("a")]).to_dict()
    data["exit_code"] = 99
    assert any("exit_code" in e for e in validate_report(data))


def test_finding_roundtrip_and_id_stability():
    f = finding("stable")
    assert Finding.from_dict(f.to_dict()).to_dict() == f.to_dict()
    assert f.id == finding("stable").id
    assert f.id != finding("other").id


def test_text_report_includes_key_fields():
    text = render_text(report([finding("a")]))
    assert "Scanner status:" in text and "RP-" in text and "Exit code:" in text


def test_summary_counts_and_ordering():
    rep = report([finding("low", Severity.LOW), finding("high", Severity.HIGH),
                  finding("info", Severity.INFO, Classification.INFORMATIONAL)])
    assert rep.findings[0].severity == Severity.HIGH
    assert rep.summary["total"] == 3
    assert rep.summary["heuristic_warnings"] == 2
    assert rep.summary["informational"] == 1


def test_exit_decision_excludes_ai_and_resolved():
    config = AuditConfig(target="/tmp", sandbox=SandboxConfig(enabled=False))
    assert not should_fail(report([finding("ai", category="AI_REVIEW")]), config)
    assert not should_fail(report([finding("done", status=Status.RESOLVED)]), config)
    assert should_fail(report([finding("real")]), config)


def test_score_is_bounded_and_explained():
    rep = report([finding("a", Severity.CRITICAL)])
    result = score_report(rep)
    assert 0 <= result["score"] <= 100
    assert result["grade"] in {"A", "B", "C", "D", "F"}
    assert "AI findings" in result["basis"]
