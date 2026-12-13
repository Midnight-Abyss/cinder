import os
import json
import hashlib
from pathlib import Path
from unittest.mock import patch

import pytest
import torch
from cryptography.fernet import Fernet

from ai.lstm_detector import EmberLSTM, LSTMMalwareDetector
from isolation.quarantine import QuarantineVault


def test_model_loader_accepts_safe_state_dict(tmp_path):
    model_path = tmp_path / "model.pt"
    source_model = EmberLSTM(input_dim=692, hidden_dim=128, num_layers=2)
    torch.save(source_model.state_dict(), model_path)

    detector = LSTMMalwareDetector(model_path=str(model_path))

    assert detector.model_loaded is True


def test_model_loader_fails_closed_for_invalid_checkpoint(tmp_path):
    model_path = tmp_path / "invalid.pt"
    torch.save({"unexpected": "non-tensor"}, model_path)

    detector = LSTMMalwareDetector(model_path=str(model_path))

    assert detector.model_loaded is False
    assert detector.predict_from_json({}) == (0.5, "UNKNOWN", 0.0)


def test_quarantine_requires_operator_supplied_key(tmp_path):
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": ""}):
        with pytest.raises(RuntimeError, match="MALWAREFORGE_QUARANTINE_FERNET_KEY"):
            QuarantineVault(vault_path=str(tmp_path / "vault"))


def test_quarantine_encrypts_verifies_and_restores_file(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "sample.bin"
    restored = tmp_path / "restored.bin"
    payload = b"malware sample fixture - never execute"
    source.write_bytes(payload)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        entry = vault.quarantine_file(
            str(source),
            malware_type="test",
            expected_sha256=hashlib.sha256(payload).hexdigest(),
        )

        assert entry is not None
        assert not source.exists()
        encrypted = Path(entry.quarantined_path).read_bytes()
        assert payload not in encrypted
        assert vault.restore_file(entry.entry_id, str(restored)) is True
        assert restored.read_bytes() == payload


def test_quarantine_preserves_source_if_it_changes_during_encryption(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "changing.bin"
    source.write_bytes(b"original fixture")
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        encrypt = vault._encrypt_file

        def mutate_after_encryption(src, dst):
            result = encrypt(src, dst)
            Path(src).write_bytes(b"changed fixture")
            return result

        with patch.object(vault, "_encrypt_file", side_effect=mutate_after_encryption):
            entry = vault.quarantine_file(str(source), malware_type="test")

        assert entry is None
        assert source.read_bytes() == b"changed fixture"
        assert list(Path(vault.files_path).iterdir()) == []



def test_quarantine_refuses_bytes_that_differ_from_analyzed_snapshot(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "changed-after-analysis.bin"
    payload = b"current source bytes"
    source.write_bytes(payload)
    analyzed_hash = hashlib.sha256(b"different analyzed bytes").hexdigest()

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        entry = vault.quarantine_file(str(source), expected_sha256=analyzed_hash)

    assert entry is None
    assert source.read_bytes() == payload
    assert list(Path(vault.files_path).iterdir()) == []



def test_quarantine_manifest_corruption_fails_closed(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    vault_path = tmp_path / "vault"
    metadata = vault_path / "metadata"
    metadata.mkdir(parents=True)
    (metadata / "manifest.json").write_text('{"truncated":', encoding="utf-8")

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        with pytest.raises(RuntimeError, match="refusing to initialize an empty vault"):
            QuarantineVault(vault_path=str(vault_path))


def test_quarantine_manifest_write_is_atomic_and_uses_absolute_vault_paths(tmp_path, monkeypatch):
    key = Fernet.generate_key().decode("ascii")
    relative_vault = tmp_path / "relative-vault"
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(relative_vault))
        assert Path(vault.files_path).is_absolute()
        assert Path(vault.metadata_path).is_absolute()
        assert Path(vault.logs_path).is_absolute()

        vault.manifest = [{"entry_id": "atomic-test"}]
        vault._save_manifest()
        assert json.loads(Path(vault.manifest_file).read_text(encoding="utf-8")) == vault.manifest
        assert list(Path(vault.metadata_path).glob(".manifest-*.tmp")) == []
