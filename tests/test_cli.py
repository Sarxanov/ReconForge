from reconforge.cli import main


def test_version_and_python_module_help(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert "2.0.0" in capsys.readouterr().out
    assert main([]) == 0
    assert "reconforge" in capsys.readouterr().out


def test_configuration_cli_workflow(tmp_path, capsys):
    path = tmp_path / "config.ini"
    assert main(["--config", str(path), "config", "init"]) == 0
    assert path.exists()
    assert main(["--config", str(path), "config", "validate"]) == 0
    assert "valid" in capsys.readouterr().out


def test_xml_import_report_and_history_workflow(tmp_path, capsys):
    config = tmp_path / "config.ini"
    config.write_text(
        "[general]\n"
        f"output_directory = {tmp_path / 'reports'}\n"
        f"database_path = {tmp_path / 'history.sqlite3'}\n\n"
        "[scope]\ntargets = 127.0.0.1\nrequire_confirmation = true\n\n"
        "[network]\nenabled = true\n\n[web]\nenabled = true\n"
    )
    fixture = "tests/fixtures/sample_scan.xml"
    assert main(["--config", str(config), "analyze", "--input", fixture, "--format", "json"]) == 0
    assert list((tmp_path / "reports").glob("reconforge-*.json"))
    output = capsys.readouterr().out
    assert "Report written" in output
    assert main(["--config", str(config), "history"]) == 0
    assert "nmap-import" in capsys.readouterr().out


def test_quiet_mode_suppresses_nonessential_history_output(tmp_path, capsys):
    config = tmp_path / "config.ini"
    config.write_text(
        "[general]\n"
        f"database_path = {tmp_path / 'history.sqlite3'}\n"
        "[scope]\ntargets = 127.0.0.1\n"
    )
    assert main(["--config", str(config), "--quiet", "history"]) == 0
    assert capsys.readouterr().out == ""
