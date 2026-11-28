"""Repository discovery: project type, important files, and executable entrypoints."""
from __future__ import annotations

import contextlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

MAX_FILES = 3000
MAX_FILE_BYTES = 512 * 1024
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".tox", "dist", "build", ".idea", ".vscode", ".next", ".nuxt",
    "site-packages", ".gradle", ".dart_tool", ".flutter-plugins",
}


@dataclass
class Entrypoint:
    name: str
    kind: str
    argv: List[str]
    supported: bool = True
    reason: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {"name": self.name, "kind": self.kind, "argv": self.argv,
                "supported": self.supported, "reason": self.reason}


@dataclass
class ProjectInfo:
    root: Path
    project_type: str = "unknown"
    files: List[str] = field(default_factory=list)
    python_files: List[str] = field(default_factory=list)
    readme: Optional[str] = None
    config_file: Optional[str] = None
    gitignore: Optional[str] = None
    env_example: Optional[str] = None
    entrypoints: List[Entrypoint] = field(default_factory=list)
    truncated: bool = False

    def relative(self, path: Path) -> str:
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return str(path)


def discover_project(root: Path) -> ProjectInfo:
    root = Path(root).resolve()
    info = ProjectInfo(root=root)
    if not root.is_dir() or root.is_symlink():
        return info

    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not _is_symlink(Path(dirpath) / d))
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.is_symlink() or not p.is_file():
                continue
            count += 1
            if count > MAX_FILES:
                info.truncated = True
                break
            rel = info.relative(p)
            info.files.append(rel)
            if fn.endswith(".py"):
                info.python_files.append(rel)
            low = fn.lower()
            if info.readme is None and low in {"readme.md", "readme.rst", "readme.txt", "readme"}:
                info.readme = rel
            if low == "pyproject.toml":
                info.config_file = rel
            elif info.config_file is None and low in {"setup.py", "setup.cfg", "package.json", "go.mod", "requirements.txt"}:
                info.config_file = rel
            if info.gitignore is None and low == ".gitignore":
                info.gitignore = rel
            if info.env_example is None and low in {".env.example", ".env.sample", "env.example"}:
                info.env_example = rel

    names = {Path(f).name.lower() for f in info.files}
    if "pyproject.toml" in names or "setup.py" in names or "setup.cfg" in names or "requirements.txt" in names:
        info.project_type = "python"
    elif "package.json" in names:
        info.project_type = "node"
    elif "go.mod" in names:
        info.project_type = "go"
    else:
        info.project_type = "unknown"

    info.entrypoints = _discover_entrypoints(info)
    return info


def _is_symlink(path: Path) -> bool:
    try:
        return path.is_symlink()
    except OSError:
        return True


def _read_text(path: Path, limit: int = MAX_FILE_BYTES) -> str:
    try:
        if path.stat().st_size > limit:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return ""


def _discover_entrypoints(info: ProjectInfo) -> List[Entrypoint]:
    eps: List[Entrypoint] = []
    pyproject = info.root / "pyproject.toml" if info.config_file and info.config_file.endswith("pyproject.toml") else None
    if pyproject and pyproject.is_file():
        text = _read_text(pyproject)
        scripts = _parse_toml_scripts(text)
        for name, target in scripts.items():
            module, _, func = target.partition(":")
            module = module.strip()
            if not module:
                continue
            if func:
                code = f"import {module}; {module}.{func}()"
                argv = ["python", "-c", code]
            else:
                argv = ["python", "-m", module]
            eps.append(Entrypoint(name=name, kind="pyproject.script", argv=argv))
    package_json = info.root / "package.json"
    if package_json.is_file():
        with contextlib.suppress(json.JSONDecodeError, TypeError, ValueError):
            data = json.loads(_read_text(package_json))
            bins = data.get("bin", {}) if isinstance(data, dict) else {}
            if isinstance(bins, str):
                bins = {data.get("name", "cli"): bins}
            for name, target in (bins or {}).items():
                if isinstance(target, str):
                    eps.append(Entrypoint(name=str(name), kind="package.json.bin",
                                          argv=["node", target], supported=False,
                                          reason="Node entrypoints require a Node-enabled sandbox image"))
    go_mod = info.root / "go.mod"
    if go_mod.is_file():
        eps.append(Entrypoint(name="go-main", kind="go.main",
                              argv=["go", "run", "."], supported=False,
                              reason="Go entrypoints require a Go-enabled sandbox image"))
    return eps[:20]


def _parse_toml_scripts(text: str) -> Dict[str, str]:
    """Minimal TOML subsection reader for [project.scripts] and poetry scripts.
    Avoids a runtime TOML dependency on Python 3.10."""
    result: Dict[str, str] = {}
    in_section = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            in_section = line in {"[project.scripts]", "[tool.poetry.scripts]"}
            continue
        if not in_section or not line or line.startswith("#"):
            continue
        m = re.match(r'^([A-Za-z0-9_.-]+)\s*=\s*"([^"]+)"', line)
        if m:
            result[m.group(1)] = m.group(2)
    return result
