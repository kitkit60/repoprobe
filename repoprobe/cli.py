"""Command-line interface for repoprobe."""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import List, Optional

from . import __version__
from . import ai_reviewer, cloud_client
from .config import (EXIT_AUDIT_ERROR, EXIT_FINDINGS, EXIT_INTERNAL, EXIT_OK,
                     EXIT_USAGE, AuditConfig, should_fail)
from .engine import boundary_fuzzer, discovery, readme_verifier, static_hygiene
from .models import (SCHEMA_VERSION, ScannerResult, ScannerStatus, Status,
                     build_report, utc_now)
from .reporting import render
from .scoring import score_report
from .schema import validate_report

DESCRIPTION = (
    "Verify what a repository claims, reproduce what fails, and produce actionable "
    "evidence for developers and AI coding agents."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="repoprobe", description=DESCRIPTION)
    parser.add_argument("-V", "--version", action="version", version=f"repoprobe {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="audit a repository directory")
    audit.add_argument("path", help="path to the repository root")
    audit.add_argument("--format", choices=["text", "json"], default="text",
                       help="output format (default: text)")
    audit.add_argument("--ai", action="store_true",
                       help="enable optional BYOK AI review (never required)")
    audit.add_argument("--verify-readme", action="store_true",
                       help="execute allow-listed README examples in the isolated sandbox")
    audit.add_argument("--fuzz", action="store_true",
                       help="run bounded boundary tests against discovered entrypoints")
    audit.add_argument("--strict", action="store_true",
                       help="fail on LOW severity findings instead of MEDIUM")
    audit.add_argument("--threshold", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                       default="MEDIUM", help="failure threshold (default: MEDIUM)")
    audit.add_argument("--cloud", action="store_true",
                       help="reserved for a future hosted service (unavailable in v0.1.0)")

    version = sub.add_parser("version", help="print the repoprobe version")
    version.set_defaults(func=_version)
    audit.set_defaults(func=_audit)
    return parser


def _version(args: argparse.Namespace) -> int:
    print(__version__)
    return EXIT_OK


def _progress(message: str, config: AuditConfig) -> None:
    if config.fmt == "text":
        print(f"[repoprobe] {message}", file=sys.stderr, flush=True)


def _run_scanner(name: str, func, project, config: AuditConfig) -> ScannerResult:
    try:
        return func(project, config)
    except Exception as exc:  # isolate scanner faults from repository findings
        return ScannerResult(name=name, status=ScannerStatus.ERROR,
                             error=f"{type(exc).__name__}: {str(exc)[:200]}")


def _audit(args: argparse.Namespace) -> int:
    if args.cloud:
        print("repoprobe: --cloud is a future capability with no documented service contract; "
              "run a local audit instead (no API key required).", file=sys.stderr)
        return EXIT_USAGE
    target = Path(args.path).expanduser()
    if not target.exists() or not target.is_dir():
        print(f"repoprobe: not a directory: {args.path}", file=sys.stderr)
        return EXIT_USAGE
    config = AuditConfig(
        target=target, fmt=args.format, ai=args.ai, verify_readme=args.verify_readme,
        fuzz=args.fuzz, strict=args.strict, threshold=args.threshold,
    )
    if args.ai:
        config.ai_config.enabled = True
    started_at = utc_now()
    started = time.monotonic()
    _progress(f"discovering project at {target}", config)
    try:
        project = discovery.discover_project(target)
    except Exception as exc:
        print(f"repoprobe: discovery failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_INTERNAL

    scanners: List[ScannerResult] = []
    _progress("running static hygiene scan", config)
    scanners.append(_run_scanner("static_hygiene", static_hygiene.scan, project, config))
    for enabled, name, func, label in (
        (config.verify_readme, "readme_verifier", readme_verifier.scan, "verifying README examples"),
        (config.fuzz, "boundary_fuzzer", boundary_fuzzer.scan, "running boundary tests"),
    ):
        if enabled:
            _progress(label, config)
        scanners.append(_run_scanner(name, func, project, config))
    scanners.append(_run_scanner("ai_reviewer", ai_reviewer.scan, project, config))

    errors = [s for s in scanners if s.status == ScannerStatus.ERROR]
    provisional = build_report(str(target), started_at, 0, scanners, EXIT_OK, config.strict)
    exit_code = EXIT_AUDIT_ERROR if errors else (EXIT_FINDINGS if should_fail(provisional, config) else EXIT_OK)
    duration_ms = int((time.monotonic() - started) * 1000)
    report = build_report(str(target), started_at, duration_ms, scanners, exit_code, config.strict)
    report.summary["score"] = score_report(report)
    violations = validate_report(report.to_dict())
    if violations:
        print("repoprobe: internal error: report failed schema validation: " + "; ".join(violations[:5]),
              file=sys.stderr)
        return EXIT_INTERNAL
    try:
        sys.stdout.write(render(report, config.fmt))
    except BrokenPipeError:
        return EXIT_OK
    return exit_code


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("repoprobe: interrupted", file=sys.stderr)
        return EXIT_INTERNAL
    except Exception as exc:
        print(f"repoprobe: unexpected error: {type(exc).__name__}: {str(exc)[:200]}", file=sys.stderr)
        return EXIT_INTERNAL


if __name__ == "__main__":
    raise SystemExit(main())
