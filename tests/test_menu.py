from jarvis_prime import cli


def test_interactive_menu_renders_terminal_hud_and_exits(monkeypatch, capsys):
    answers = iter(["0"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    cli.interactive_menu()
    output = capsys.readouterr().out
    assert "J.A.R.V.I.S. | SEC-OPS TERMINAL" in output
    assert "[15] TOOL MODULES" in output
    assert "JARVIS PRIME closed." in output


def test_interactive_menu_dispatches_registered_command(monkeypatch):
    answers = iter(["1", "example.org", "", "0"])
    calls = []
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    monkeypatch.setattr(cli, "main", lambda argv=None: calls.append(argv))
    cli.interactive_menu()
    assert calls == [["dns-records", "example.org"]]
