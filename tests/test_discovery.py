from pathlib import Path

from repoprobe.engine.discovery import discover_project, _parse_toml_scripts


def test_python_project_detection(buggy_repo):
    info = discover_project(buggy_repo)
    assert info.project_type == "python"
    assert info.readme == "README.md"
    assert info.config_file == "pyproject.toml"
    assert info.gitignore == ".gitignore"
    assert "buggy/app.py" in info.python_files


def test_entrypoints_from_pyproject(buggy_repo):
    info = discover_project(buggy_repo)
    names = {e.name for e in info.entrypoints}
    assert "buggy-cli" in names
    entry = next(e for e in info.entrypoints if e.name == "buggy-cli")
    assert entry.supported
    assert entry.argv[:2] == ["python", "-c"]


def test_parse_toml_scripts_handles_poetry_and_noise():
    text = '[project]\nname="x"\n[project.scripts]\na = "pkg.cli:main"\n# c = "ignored"\n'
    assert _parse_toml_scripts(text) == {"a": "pkg.cli:main"}


def test_node_project_entrypoint_unsupported(tmp_path):
    (tmp_path / "package.json").write_text('{"name":"x","bin":{"x":"cli.js"}}')
    info = discover_project(tmp_path)
    assert info.project_type == "node"
    assert info.entrypoints and not info.entrypoints[0].supported
    assert "Node" in info.entrypoints[0].reason


def test_malformed_package_json_does_not_crash(tmp_path):
    (tmp_path / "package.json").write_text("{not json")
    info = discover_project(tmp_path)
    assert info.project_type == "node"
    assert info.entrypoints == []


def test_unknown_project(tmp_path):
    info = discover_project(tmp_path)
    assert info.project_type == "unknown"
    assert info.entrypoints == []


def test_symlinked_directory_not_followed(tmp_path):
    outside = tmp_path.parent / ("outside-" + tmp_path.name)
    outside.mkdir(exist_ok=True)
    (outside / "secret.py").write_text("x=1")
    (tmp_path / "link").symlink_to(outside, target_is_directory=True)
    info = discover_project(tmp_path)
    assert all("link" not in f for f in info.files)
    (outside / "secret.py").unlink()
    outside.rmdir()


def test_nonexistent_root():
    info = discover_project(Path("/nonexistent/repoprobe-discovery"))
    assert info.files == []
