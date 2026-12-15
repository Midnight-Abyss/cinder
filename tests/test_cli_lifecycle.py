"""CLI lifecycle tests: help and unavailable training must not initialize services."""

import sys
from unittest.mock import patch

import pytest

import MalwareForge as cli


def test_help_does_not_initialize_toolkit(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["MalwareForge.py", "--help"])
    with patch.object(cli, "MalwareForge", side_effect=AssertionError("runtime initialized")):
        with pytest.raises(SystemExit) as result:
            cli.main()
    assert result.value.code == 0


def test_no_command_prints_help_without_initializing_toolkit(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["MalwareForge.py"])
    with patch.object(cli, "MalwareForge", side_effect=AssertionError("runtime initialized")):
        cli.main()
    assert "usage:" in capsys.readouterr().out.lower()


def test_incompatible_training_command_fails_explicitly(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["MalwareForge.py", "train", "--epochs", "1"])
    with patch.object(cli, "MalwareForge", side_effect=AssertionError("runtime initialized")):
        with pytest.raises(SystemExit) as result:
            cli.main()
    assert result.value.code == 2
    assert "Training is disabled" in capsys.readouterr().err
