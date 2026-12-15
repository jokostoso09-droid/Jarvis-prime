from jarvis_prime import cli


def test_interactive_menu_renders_terminal_hud_and_exits(monkeypatch, capsys):
    answers = iter(["0"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    cli.interactive_menu()
    output = capsys.readouterr().out
    assert "SEC-OPS TERMINAL" in output
    assert "[15] MODULE CATALOG" in output
    assert "JARVIS PRIME closed." in output


def test_interactive_menu_dispatches_registered_command(monkeypatch):
    answers = iter(["1", "example.org", "", "0"])
    calls = []
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    monkeypatch.setattr(cli, "main", lambda argv=None: calls.append(argv))
    cli.interactive_menu()
    assert calls == [["dns-records", "example.org"]]


def test_command_guide_shows_examples(capsys):
    cli.print_guide("dns-records")
    output = capsys.readouterr().out
    assert "FUNGSI" in output
    assert "jarvis-prime dns-records example.org" in output
    assert "--help" in output


def test_full_guide_lists_command_examples(capsys):
    cli.print_guide()
    output = capsys.readouterr().out
    assert "QUICK COMMAND GUIDE" in output
    assert "evidence-verify" in output
    assert "rdap" in output


def test_menu_includes_multi_tool_workflows(monkeypatch, capsys):
    answers = iter(["0"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    cli.interactive_menu()
    output = capsys.readouterr().out
    assert "[20] DOMAIN WORKFLOW" in output
    assert "[21] IP WORKFLOW" in output
    assert "[22] EXTERNAL TOOLS" in output
