# Repoprobe

**Verify what a repository claims, reproduce what fails, and produce actionable evidence that developers and AI coding agents can use to fix it.**

Repoprobe is an independent repository verification tool: a CLI and reusable GitHub Action that audits repositories across deterministic static checks, opt-in README execution, adversarial boundary tests, and optional AI review. It is not another linter — it is an evidence generator with a stable, machine-readable contract.

- Repository: https://github.com/kitkit60/repoprobe
- License: MIT
- Release: v0.1.0
- Python: 3.10+

---

## 1. What it does

Repoprobe answers four questions about a repository:

1. **Is the code hygienic?** Hardcoded credentials, dynamic execution, shell bridges, swallowed exceptions, missing HTTP timeouts, and missing secret-file protections are detected with file and line references.
2. **Do the README examples work?** Allow-listed, read-only commands can be replayed inside a disposable, network-free container — never on the host.
3. **Does the CLI handle bad inputs?** Discovered entrypoints are probed with empty, malformed, oversized and missing inputs; unhandled tracebacks become reproducible findings.
4. **What does a reviewer notice?** An optional, bring-your-own-key AI reviewer adds advisory findings. The deterministic audit never depends on it.

Every finding is a structured record with a stable ID, severity, classification, lifecycle status, file/line, reproduction command, evidence, and a suggested fix.

## 2. Why it exists

Documentation drifts. Examples rot. Error paths are rarely tested. Linters find style problems, but they do not ask *"does this repository actually do what its README says, and what happens when the input is wrong?"* Repoprobe closes that gap and formats its output so an autonomous coding agent can consume it without scraping terminal text.

## 3. Feature overview

| Engine | Default | Needs Docker | Needs API key | Output |
|---|---|---|---|---|
| Static hygiene | on | no | no | heuristic + confirmed findings |
| README verification | off (`--verify-readme`) | yes | no | confirmed failures + skipped reasons |
| Boundary fuzzer | off (`--fuzz`) | yes | no | confirmed crashes on bad input |
| Optional AI review | off (`--ai`) | no | only for hosted providers | advisory findings, clearly labelled |
| Cloud execution | not implemented | — | — | documented future interface only |

Python projects are supported first. Node/Go entrypoints are discovered but reported as unsupported by the Python-based sandbox image.

## 4. Installation

```sh
pipx install .
```

or from a checkout:

```sh
python -m pip install .
```

Equivalent `uv` commands once installed:

```sh
uv tool install .
uvx --from . repoprobe --help
```

No API key, account, or paid service is required. Runtime dependencies: none (standard library only on Python 3.10+).

## 5. 30-second quickstart

```sh
repoprobe --help
repoprobe version
repoprobe audit . --format text
repoprobe audit . --format json > report.json
repoprobe audit ./path/to/repo --verify-readme --fuzz --strict
```

## 6. Terminal output example

```
Repoprobe v0.1.0 - audit of /work/demo
Started: 2026-11-28T10:20:31+00:00    Duration: 412 ms

Scanner status:
  OK      static_hygiene
  SKIPPED readme_verifier (README execution not requested (pass --verify-readme to opt in))
  SKIPPED boundary_fuzzer (boundary fuzzing not requested (pass --fuzz to opt in))
  SKIPPED ai_reviewer (AI review not requested (pass --ai to opt in))

Findings (2):
  [HIGH] HEURISTIC_WARNING RP-8B0B2FB6A4E1
      Subprocess with shell=True  @ app.py:24
      evidence: subprocess call enables shell interpretation
      reproduce: sed -n '24p' app.py
      fix: Pass an argument list and keep shell=False; validate or escape any interpolated input.
Summary: 2 findings (0 confirmed, 2 heuristic, 0 informational); scanners 1/4 OK, 3 skipped, 0 errors.
Exit code: 1
```

## 7. JSON output example

```json
{
  "schema_version": "1.0.0",
  "tool_version": "0.1.0",
  "target": "/work/demo",
  "started_at": "2026-11-28T10:20:31+00:00",
  "duration_ms": 412,
  "exit_code": 1,
  "summary": {
    "total": 2,
    "confirmed_failures": 0,
    "heuristic_warnings": 2,
    "informational": 0,
    "by_severity": {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 0, "LOW": 0, "INFO": 0},
    "by_status": {"OPEN": 2, "IN_PROGRESS": 0, "RESOLVED": 0, "UNVERIFIED": 0},
    "scanners_ok": 1, "scanners_skipped": 3, "scanners_error": 0, "strict": false
  },
  "scanners": [{"name": "static_hygiene", "status": "OK", "reason": null, "error": null,
                "duration_ms": 40, "finding_count": 2, "skipped_checks": []}],
  "findings": [{
    "id": "RP-8B0B2FB6A4E1",
    "title": "Subprocess with shell=True",
    "severity": "HIGH",
    "category": "STATIC_HYGIENE",
    "classification": "HEURISTIC_WARNING",
    "status": "OPEN",
    "file": "app.py",
    "line": 24,
    "reproduction_cmd": "sed -n '24p' app.py",
    "evidence": "subprocess call enables shell interpretation",
    "suggested_fix": "Pass an argument list and keep shell=False; validate or escape any interpolated input.",
    "metadata": {"detector": "shell-true"}
  }]
}
```

The canonical schema is [`docs/report-schema.json`](docs/report-schema.json) and is enforced by `repoprobe.schema.validate_report` before every JSON/text report is printed. Keys are sorted and output is deterministic for identical inputs (apart from timing and target path).

## 8. Finding classifications

- **CONFIRMED_FAILURE** — a failure was reproduced (provider-specific credential literal, failed README command, unhandled exception on boundary input).
- **HEURISTIC_WARNING** — needs human judgement; a heuristic fired with file and line evidence.
- **INFORMATIONAL** — skipped commands and other context, never a defect on its own.

Lifecycle statuses: `OPEN`, `IN_PROGRESS`, `RESOLVED`, `UNVERIFIED`. A finding is never marked `RESOLVED` by repoprobe on the basis of an AI claim — only an external verification workflow may do so, and only after re-running the reproduction and regression checks.

## 9. README sandbox safety

README execution is **opt-in** (`--verify-readme`). Commands are never run on the host. Each eligible command runs inside a newly created Docker container with:

- `--network none` — no network access;
- `--cap-drop ALL` and `no-new-privileges`;
- UID/GID 65534 (non-root);
- 256 MB memory, 0.5 CPU, 64 processes, bounded tmpfs;
- the repository **copied** into `/workspace` (never a host directory mount, no home directory, no Docker socket);
- a strict timeout and forced removal of the container afterwards.

Only a conservative allow-list of read-only commands is eligible; installers, package managers, shell chaining, redirections, variable expansion and destructive commands are skipped with a recorded reason. A temporary directory is not treated as a secure sandbox. Without Docker the check is reported as **SKIPPED**, not silently passed.

## 10. CLI boundary testing

`--fuzz` discovers console scripts from `pyproject.toml`, `bin` entries in `package.json`, and Go main packages. Sandbox-supported entrypoints receive bounded inputs: `--help`, no arguments, empty files, malformed JSON/XML/YAML, an oversized string, and a missing path. Unhandled tracebacks, failed `--help`, and timeouts become findings with the exact sandbox command in `reproduction_cmd`. Node and Go entrypoints are listed as skipped because the default image is Python-only.

## 11. AI / BYOK configuration

AI is optional and off by default. No provider, account or key is needed for the deterministic audit.

```sh
export REPOPROBE_AI_PROVIDER=openai        # or ollama / openrouter
export OPENAI_API_KEY=...                  # only for hosted providers
repoprobe audit . --ai --format json
```

Variables: `REPOPROBE_AI_PROVIDER`, `REPOPROBE_AI_BASE_URL`, `REPOPROBE_AI_MODEL`, `REPOPROBE_AI_KEY_ENV`, `REPOPROBE_AI_TIMEOUT`, `REPOPROBE_AI_MAX_CHARS`. Keys are read from an environment variable named by `REPOPROBE_AI_KEY_ENV` and are never printed, committed or sent anywhere except the configured endpoint. Responses are strictly validated; rate limits, network failures and malformed JSON downgrade the AI scanner to SKIPPED without affecting the deterministic result. AI findings carry `category: AI_REVIEW`, are marked unverified, and never flip the exit code on their own.

## 12. Ollama

Run a local model and point repoprobe at its OpenAI-compatible endpoint — no API key required:

```sh
ollama pull llama3.2
ollama serve
export REPOPROBE_AI_PROVIDER=ollama
export REPOPROBE_AI_MODEL=llama3.2
repoprobe audit . --ai --format json
```

## 13. GitHub Action integration

```yaml
- uses: kitkit60/repoprobe@v0.1.0
  with:
    path: .
    format: json
    severity-threshold: HIGH
    upload-artifact: true
```

Inputs: `path`, `format`, `severity-threshold`, `strict`, `ai`, `verify-readme`, `fuzz`, `fail-on-findings`, `upload-artifact`, `python-version`. The action runs the deterministic audit, writes `repoprobe-report.json`, optionally uploads it, and fails the job when findings breach the threshold. It never runs README commands unless explicitly asked, receives no secrets by default, uses least-privilege permissions, and pins third-party actions to immutable commit SHAs. It does not use `pull_request_target`. Sandbox-dependent checks require a Linux runner with a working Docker daemon and are skipped otherwise.

## 14. Exit codes

| Code | Meaning |
|---|---|
| 0 | Audit completed; no findings at or above the threshold |
| 1 | Audit completed; findings at or above the threshold |
| 2 | Invalid arguments, invalid path, or an unavailable future option (`--cloud`) |
| 3 | A scanner failed to execute; the audit could not fully complete |
| 4 | Unexpected internal error (including schema validation failure) |

Default threshold is MEDIUM; `--strict` lowers it to LOW. AI findings are advisory and excluded from the exit decision.

## 15. Agent fix loop (realistic example)

An agent reads `report.json` (not terminal text), selects a finding and fixes it:

1. **Original finding:** `RP-8B0B2FB6A4E1`, `reproduction_cmd: "sed -n '24p' app.py"`, `suggested_fix: "Pass an argument list and keep shell=False..."`.
2. **Agent action:** edit `app.py` to use `subprocess.run(["git", "status"], shell=False, check=True)` and add a regression test asserting no shell is used.
3. **Re-run reproduction:** `sed -n '24p' app.py` no longer shows the shell bridge; the static scanner no longer emits that ID.
4. **Regression checks:** `python -m pytest tests/test_subprocess.py` passes.
5. **Verification:** only then may the finding's status become `RESOLVED`. If the reproduction cannot be re-run, status is `UNVERIFIED`.

Repoprobe does not perform step 5 automatically; it supplies the stable ID, reproduction command and evidence that make an external verifier possible. The helper API `repoprobe.verification.verify_finding` (and `verify_finding_with_audit` for re-running the scanner) implements the status transition: a missing reproduction or regression check yields `UNVERIFIED`, a still-reproducible failure stays `OPEN`, and only both checks passing yields `RESOLVED`.

## 16. Limitations

- Static analysis is Python-first and heuristic; it can miss obfuscated secrets and can produce false positives.
- README verification executes only a conservative allow-list; most real build/test commands are skipped by design.
- Sandbox checks need Docker; without it they are skipped, never simulated.
- Boundary fuzzing covers a small fixed corpus and two entrypoints per repository.
- Go/Node entrypoints are discovered but not executed by the Python sandbox image.
- Reports include timing and absolute target path, so byte-for-byte determinism requires identical inputs.

## 17. Security model

See [SECURITY.md](SECURITY.md). Summary: deterministic checks are read-only; execution happens only with explicit opt-in inside a disposable, network-free, non-root, capability-dropped, resource-limited container; secrets are redacted from all output; no host credentials, home directory or Docker socket are exposed to target code.

## 18. Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Development setup:

```sh
python -m venv .venv && . .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest
```

## 19. Roadmap (future, not implemented)

- Hosted audit execution and a documented cloud API contract (`--cloud` is reserved).
- GitHub App integration and pull-request automation.
- Managed LLM execution with provider failover.
- Organization dashboards and HTML/PDF reports.
- Additional language analyzers (JavaScript/TypeScript, Go, Rust).

## License

MIT — see [LICENSE](LICENSE).
