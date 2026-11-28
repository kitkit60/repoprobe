# Security Policy

## Threat model

Repoprobe audits untrusted repositories. The dangerous capability is executing code or commands from a target repository. The tool assumes the audited repository may be hostile: it may contain credential-stealing code, network callbacks, fork bombs, path traversal payloads, symlinks to host files, or misleading documentation.

Deterministic static scanning never executes target code. Optional execution engines treat the target as untrusted input to a disposable container, never as a process on the host.

## Supported sandbox protections

When Docker is available and `--verify-readme` or `--fuzz` is used:

- the repository is **copied** into the container; no host directory, home directory, SSH agent, credential file or Docker socket is mounted;
- network access is disabled (`--network none`);
- Linux capabilities are dropped (`--cap-drop ALL`) and privilege escalation is blocked (`no-new-privileges`);
- the target process runs as UID/GID 65534, not root;
- CPU (0.5), memory (256 MB with swap disabled), process count (64) and writable tmpfs sizes are bounded;
- strict timeouts apply; a timeout causes forced container removal;
- the container is force-removed after every execution;
- only conservative, read-only, allow-listed README commands are eligible.

Without Docker these checks are reported as `SKIPPED` with an explicit reason. A host temporary directory is **not** treated as equivalent isolation.

## Additional controls

- Reports redact credential candidates; full secret values are never emitted.
- Prompts sent to an optional AI provider are size-bounded and scrubbed of credential literals; no environment variables are collected.
- Discovery does not follow symlinks and skips dependency/build directories.
- Fuzz inputs are bounded and stored only in a disposable staging directory used to seed the container.
- JSON is emitted from validated, typed models with sorted keys.
- The GitHub Action uses least-privilege permissions, pins third-party actions to commit SHAs, does not use `pull_request_target`, and receives no secrets by default.

## Known limitations

- Static detection is heuristic and cannot guarantee discovery of all secrets or vulnerabilities.
- Container isolation depends on the host Docker daemon's security; a misconfigured daemon can weaken it.
- Side channels (timing, resource consumption inside the limits) are not eliminated.
- Node and Go code is not executed; those entrypoints are reported as unsupported.
- Optional AI providers see bounded repository source snippets; do not enable `--ai` on confidential code with a third-party endpoint.
- This release has not been independently security-audited; do not describe it as production-secure.

## Reporting a vulnerability

Open a private security advisory at https://github.com/kitkit60/repoprobe/security/advisories/new or contact the maintainer through GitHub. Include reproduction steps, affected version and impact. Please do not open public issues for unpatched vulnerabilities.
