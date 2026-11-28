# Contributing to Repoprobe

## Development setup

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest
```

Python 3.10+ is required. Runtime dependencies are intentionally zero; please do not add one without a clear need. The AI reviewer uses the standard library only.

## Repository layout

- `repoprobe/models.py` — finding/report models and stable ID derivation
- `repoprobe/schema.py` — versioned JSON schema and validator
- `repoprobe/cli.py` — argument parsing, scanner orchestration, exit codes
- `repoprobe/engine/` — discovery, static hygiene, sandbox, README verifier, fuzzer, scoring
- `repoprobe/ai_reviewer.py` — optional BYOK reviewer
- `repoprobe/verification.py` — agent-fix verification and RESOLVED/UNVERIFIED transitions
- `repoprobe/cloud_client.py` — future hosted interface (non-functional by design)
- `tests/` — unit, integration, CLI, schema and fixture tests

## Adding a detector

1. Emit a `Finding` via `Finding.create(...)`. Never print secret values in evidence.
2. Distinguish `CONFIRMED_FAILURE` from `HEURISTIC_WARNING` honestly.
3. Include a reproduction command and suggested fix.
4. Add tests for both a positive and a negative case, including malformed input.
5. Ensure the detector cannot fire on its own source strings (code patterns are checked against tokenized, string-blanked source).

## Tests

```sh
python -m pytest
python -m build
repoprobe audit tests/fixtures/clean_repo --format json
repoprobe audit tests/fixtures/buggy_repo --format json
```

Docker-dependent tests skip (with a recorded reason) when no daemon is available; never turn a skipped test into a silent pass of an untested behaviour. Do not add paid services or mandatory API keys.

## Pull requests

Keep changes focused, preserve the stable JSON schema (bump `SCHEMA_VERSION` deliberately if it must change), update documentation when behaviour changes, and include test evidence in the PR description.
