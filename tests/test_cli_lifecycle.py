"""CLI lifecycle tests: help and training must not initialize runtime services."""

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


def test_training_does_not_initialize_scanner_or_quarantine(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["MalwareForge.py", "train", "--epochs", "1"])
    with (
        patch.object(cli, "MalwareForge", side_effect=AssertionError("runtime initialized")),
        patch("ai.lstm_detector.train_lstm_model") as train_model,
    ):
        cli.main()
    train_model.assert_called_once_with(
        train_data_dir="training_data/",
        model_save_path="ai_model/malware_lstm.pt",
        epochs=1,
    )
