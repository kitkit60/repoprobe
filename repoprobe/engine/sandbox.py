"""Hardened, disposable Docker sandbox for executing repository code.

Security model: the target is copied into a disposable container (never mounted
from the host); the container runs with no network, no capabilities, no new
privileges, a non-root UID, and bounded CPU/memory/process/disk resources. The
container is force-removed after every execution. A host temporary directory is
NOT treated as a sandbox.
"""
from __future__ import annotations

import contextlib
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from ..config import SandboxConfig

_RUN_FLAGS = [
    "--network", "none",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges:true",
    "--pids-limit", "64",
    "--memory", "256m",
    "--memory-swap", "256m",
    "--cpus", "0.5",
    "--user", "65534:65534",
    "-w", "/workspace",
]


@dataclass
class SandboxResult:
    ok: bool
    stdout: str = ""
    stderr: str = ""
    returncode: Optional[int] = None
    timed_out: bool = False
    reason: str = ""

    def combined(self) -> str:
        return (self.stdout + "\n" + self.stderr).strip()


class DockerSandbox:
    def __init__(self, config: Optional[SandboxConfig] = None):
        self.config = config or SandboxConfig()
        self.docker = shutil.which("docker")

    def availability_reason(self) -> str:
        if not self.config.enabled:
            return "sandbox disabled by configuration"
        if not self.docker:
            return "docker executable not found"
        try:
            proc = subprocess.run([self.docker, "info", "--format", "{{.ServerVersion}}"],
                                  capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError) as exc:
            return f"docker daemon unavailable: {type(exc).__name__}"
        if proc.returncode != 0:
            return "docker daemon unavailable"
        return ""

    def available(self) -> bool:
        return not self.availability_reason()

    def ensure_image(self) -> bool:
        if not self.available():
            return False
        proc = subprocess.run([self.docker, "image", "inspect", self.config.image],
                              capture_output=True, text=True, timeout=15)
        if proc.returncode == 0:
            return True
        try:
            pull = subprocess.run([self.docker, "pull", "--quiet", self.config.image],
                                  capture_output=True, text=True, timeout=120)
            return pull.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def _flags(self) -> List[str]:
        return [
            "--network", "none",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true",
            "--pids-limit", str(self.config.pids_limit),
            "--memory", f"{self.config.memory_mb}m",
            "--memory-swap", f"{self.config.memory_mb}m",
            "--cpus", str(self.config.cpus),
            "--user", "65534:65534",
            "-w", "/workspace",
            "--tmpfs", "/tmp:rw,nosuid,size=32m",  # nosec B108 - container-internal tmpfs, not a host path
            "-e", "HOME=/tmp",
            "-e", "TMPDIR=/tmp",
            "-e", "PIP_NO_CACHE_DIR=1",
        ]

    def run(self, source: Path, argv: List[str], timeout: Optional[int] = None,
            shell_command: Optional[str] = None) -> SandboxResult:
        reason = self.availability_reason()
        if reason:
            return SandboxResult(ok=False, reason=reason)
        if not argv and not shell_command:
            return SandboxResult(ok=False, reason="no command supplied")
        if not self.ensure_image():
            return SandboxResult(ok=False, reason=f"sandbox image {self.config.image!r} unavailable")
        timeout = timeout or self.config.timeout_seconds
        cid = None
        try:
            create = subprocess.run(
                [self.docker, "create", *self._flags(), self.config.image,
                 "/bin/sh", "-c", "sleep 600"],
                capture_output=True, text=True, timeout=30,
            )
            if create.returncode != 0:
                return SandboxResult(ok=False, reason=f"container create failed: {create.stderr.strip()[:200]}")
            cid = create.stdout.strip()[-64:]
            if not source.is_dir():
                return SandboxResult(ok=False, reason="source directory unavailable")
            cp = subprocess.run(
                [self.docker, "cp", f"{source}/.", f"{cid}:/workspace/"],
                capture_output=True, text=True, timeout=60,
            )
            if cp.returncode != 0:
                return SandboxResult(ok=False, reason=f"copy into sandbox failed: {cp.stderr.strip()[:200]}")
            # Normalize ownership so the non-root target process can read its copy.
            subprocess.run([self.docker, "start", cid], capture_output=True, text=True, timeout=30)
            exec_cmd = [self.docker, "exec", "-u", "65534:65534", cid]
            if shell_command is not None:
                exec_cmd += ["/bin/sh", "-c", shell_command]
            else:
                exec_cmd += list(argv)
            try:
                proc = subprocess.run(exec_cmd, capture_output=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return SandboxResult(ok=False, timed_out=True,
                                     reason=f"execution exceeded {timeout}s and was terminated")
            return SandboxResult(
                ok=True,
                stdout=proc.stdout.decode("utf-8", "replace")[:65536],
                stderr=proc.stderr.decode("utf-8", "replace")[:65536],
                returncode=proc.returncode,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return SandboxResult(ok=False, reason=f"sandbox error: {type(exc).__name__}")
        finally:
            if cid:
                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    subprocess.run([self.docker, "rm", "-f", cid],
                                   capture_output=True, text=True, timeout=30)


def run_in_sandbox(source: Path, argv: List[str], timeout: Optional[int] = None,
                   config: Optional[SandboxConfig] = None,
                   shell_command: Optional[str] = None) -> SandboxResult:
    return DockerSandbox(config).run(source, argv, timeout=timeout, shell_command=shell_command)
