def test_cli_returns_zero_for_help():
    from clean.cli import main
    assert main(["--help"]) in (0, SystemExit)
