import os
from concurrent.futures import ThreadPoolExecutor
import json
import hashlib
import stat
import tarfile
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


def test_quarantine_fails_closed_when_pinned_files_directory_is_replaced(tmp_path):
    if os.name == "nt" or os.open not in getattr(os, "supports_dir_fd", set()):
        pytest.skip("Pinned directory descriptors are unavailable on this platform")
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "pinned-source.bin"
    source.write_bytes(b"pinned directory fixture")
    vault_path = tmp_path / "vault"
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(vault_path))
        try:
            entry = vault.quarantine_file(str(source), malware_type="test")
            assert entry is not None
            files_path = vault_path / "files"
            files_path.rename(vault_path / "files-original")
            files_path.mkdir(mode=0o700)
            replacement = files_path / Path(entry.quarantined_path).name
            replacement.write_bytes(b"attacker-controlled replacement")
            assert vault.verify_integrity(entry.entry_id) is False
            recovery = next(item for item in vault.recovery_report() if item["entry_id"] == entry.entry_id)
            assert recovery["encrypted_present"] is False
            assert recovery["needs_operator_review"] is True
            assert vault.delete_file(entry.entry_id, permanent=True) is False
            assert replacement.read_bytes() == b"attacker-controlled replacement"
        finally:
            vault.close()


def test_quarantine_requires_operator_supplied_key(tmp_path):
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": ""}):
        with pytest.raises(RuntimeError, match="MALWAREFORGE_QUARANTINE_FERNET_KEY"):
            QuarantineVault(vault_path=str(tmp_path / "vault"))


def test_quarantine_rejects_oversized_source_before_staging(tmp_path, monkeypatch):
    import isolation.quarantine as quarantine_module

    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "oversized.bin"
    source.write_bytes(b"x" * 17)
    monkeypatch.setattr(quarantine_module, "MAX_QUARANTINE_FILE_BYTES", 16)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        assert vault.quarantine_file(str(source)) is None

    assert source.read_bytes() == b"x" * 17
    assert list(tmp_path.glob(".quarantine-stage-*")) == []


def test_quarantine_encrypt_and_decrypt_enforce_memory_bounds(tmp_path, monkeypatch):
    import isolation.quarantine as quarantine_module

    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "source.bin"
    source.write_bytes(b"x" * 17)
    encrypted = tmp_path / "encrypted.bin"
    restored = tmp_path / "restored.bin"
    monkeypatch.setattr(quarantine_module, "MAX_QUARANTINE_FILE_BYTES", 16)
    monkeypatch.setattr(quarantine_module, "MAX_QUARANTINE_CIPHERTEXT_BYTES", 128)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        assert vault._encrypt_file(str(source), str(encrypted)) is False
        oversized_plaintext_token = vault._cipher.encrypt(b"x" * 17)
        encrypted.write_bytes(oversized_plaintext_token)
        assert vault._decrypt_file(str(encrypted), str(restored)) is False

    assert not encrypted.exists() or encrypted.read_bytes() == oversized_plaintext_token
    assert not restored.exists()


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

        def mutate_after_encryption(src, dst, **kwargs):
            result = encrypt(src, dst, **kwargs)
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



def test_quarantine_rejects_oversized_metadata_before_staging_source(tmp_path, monkeypatch):
    import isolation.quarantine as quarantine_module

    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "metadata-bound.bin"
    source.write_bytes(b"preserve source")
    monkeypatch.setattr(quarantine_module, "MAX_MANIFEST_ENTRY_METADATA_BYTES", 32)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        assert vault.quarantine_file(str(source), metadata={"operator_note": "x" * 64}) is None
        assert vault.quarantine_file(str(source), ai_score=float("nan")) is None
        assert vault.quarantine_file(str(source), ai_score=10 ** 10000) is None

    assert source.read_bytes() == b"preserve source"
    assert list(tmp_path.glob(".quarantine-stage-*")) == []


def test_quarantine_manifest_write_refuses_oversized_payload_without_replacing_file(tmp_path, monkeypatch):
    import isolation.quarantine as quarantine_module

    key = Fernet.generate_key().decode("ascii")
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        manifest_path = Path(vault.manifest_file)
        manifest_path.write_text("[]\n", encoding="utf-8")
        original = manifest_path.read_bytes()
        vault.manifest = [{"entry_id": "oversized", "metadata": {"note": "x" * 128}}]
        monkeypatch.setattr(quarantine_module, "MAX_MANIFEST_BYTES", 32)

        with pytest.raises(RuntimeError, match="4 MiB limit"):
            vault._save_manifest()

        assert manifest_path.read_bytes() == original


def test_quarantine_manifest_write_refuses_excess_entry_count(tmp_path, monkeypatch):
    import isolation.quarantine as quarantine_module

    key = Fernet.generate_key().decode("ascii")
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        vault.manifest = [{}, {}]
        monkeypatch.setattr(quarantine_module, "MAX_MANIFEST_ENTRIES", 1)

        with pytest.raises(RuntimeError, match="10000-entry limit"):
            vault._save_manifest()


def test_quarantine_manifest_limit_counts_utf8_bytes_before_decode(tmp_path, monkeypatch):
    import isolation.quarantine as quarantine_module

    key = Fernet.generate_key().decode("ascii")
    vault_path = tmp_path / "vault"
    vault_path.mkdir(mode=0o700)
    vault_path.chmod(0o700)
    metadata = vault_path / "metadata"
    metadata.mkdir(mode=0o700)
    manifest = metadata / "manifest.json"
    encoded = '"ééééé"'.encode("utf-8")
    assert len(encoded) > len(encoded.decode("utf-8"))
    manifest.write_bytes(encoded)
    monkeypatch.setattr(quarantine_module, "MAX_MANIFEST_BYTES", 8)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        with pytest.raises(RuntimeError, match="4 MiB limit"):
            QuarantineVault(vault_path=str(vault_path))


def test_quarantine_manifest_corruption_fails_closed(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    vault_path = tmp_path / "vault"
    vault_path.mkdir(mode=0o700)
    vault_path.chmod(0o700)
    metadata = vault_path / "metadata"
    metadata.mkdir(mode=0o700)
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


def test_quarantine_audit_failure_preserves_staged_source_for_recovery(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "audit-failure.bin"
    payload = b"recoverable quarantine fixture"
    source.write_bytes(payload)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        with patch.object(vault, "_log_action", side_effect=OSError("audit store unavailable")):
            entry = vault.quarantine_file(str(source))

        assert entry is not None
        assert entry.status.value == "failed"
        assert not source.exists()
        staged = Path(entry.metadata["staging_path"])
        assert staged.read_bytes() == payload
        assert vault.verify_integrity(entry.entry_id) is True
        persisted = vault._get_entry(entry.entry_id)
        assert persisted["status"] == "failed"
        assert persisted["metadata"]["staging_path"] == str(staged)
        recovery = vault.recovery_report()
        assert recovery == [{
            "entry_id": entry.entry_id,
            "status": "failed",
            "staging_present": True,
            "staging_matches_manifest": True,
            "encrypted_present": True,
            "needs_operator_review": True,
        }]


def test_startup_recovery_report_discovers_orphaned_staging_without_mutation(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "interrupted-startup.bin"
    source.write_bytes(b"original")
    orphan = tmp_path / ".quarantine-stage-startup"
    orphan.write_bytes(b"preserve at startup")
    vault_root = tmp_path / "vault"
    vault_root.mkdir(mode=0o700)
    vault_root.chmod(0o700)
    metadata = vault_root / "metadata"
    metadata.mkdir(mode=0o700)
    manifest = [{
        "entry_id": "startup-fixture",
        "original_path": str(source),
        "quarantined_path": str(vault_root / "files" / "missing.enc"),
        "file_hash": hashlib.sha256(b"original").hexdigest(),
        "status": "failed",
        "metadata": {},
    }]
    (metadata / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(vault_root))

    assert any(row["status"] == "orphaned_staging" for row in vault.startup_recovery_report)
    assert orphan.read_bytes() == b"preserve at startup"
    assert source.read_bytes() == b"original"


def test_recovery_report_discovers_unmanifested_staging_without_mutating_it(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "interrupted.bin"
    source.write_bytes(b"original")
    orphan = tmp_path / ".quarantine-stage-interrupted"
    orphan.write_bytes(b"preserve me")

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        vault.manifest = [{
            "entry_id": "fixture",
            "original_path": str(source),
            "quarantined_path": str(Path(vault.files_path) / "missing.enc"),
            "file_hash": hashlib.sha256(b"original").hexdigest(),
            "status": "failed",
            "metadata": {},
        }]
        report = vault.recovery_report()

    orphan_rows = [row for row in report if row["status"] == "orphaned_staging"]
    assert orphan_rows == [{
        "entry_id": None,
        "status": "orphaned_staging",
        "staging_present": True,
        "staging_matches_manifest": False,
        "encrypted_present": False,
        "needs_operator_review": True,
    }]
    assert orphan.read_bytes() == b"preserve me"
    assert source.read_bytes() == b"original"


def test_final_audit_failure_does_not_report_success_or_lose_encrypted_copy(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "final-audit-failure.bin"
    source.write_bytes(b"verified encrypted fixture")

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        original_log = vault._log_action

        def fail_final_log(action, entry):
            if action == "QUARANTINE":
                raise OSError("audit store unavailable")
            original_log(action, entry)

        with patch.object(vault, "_log_action", side_effect=fail_final_log):
            entry = vault.quarantine_file(str(source))

        assert entry is not None
        assert entry.status.value == "failed"
        assert not source.exists()
        assert entry.metadata["staging_path"] is None
        assert vault.verify_integrity(entry.entry_id) is True
        assert vault._get_entry(entry.entry_id)["status"] == "failed"
        recovery = vault.recovery_report()
        assert recovery == [{
            "entry_id": entry.entry_id,
            "status": "failed",
            "staging_present": False,
            "staging_matches_manifest": False,
            "encrypted_present": True,
            "needs_operator_review": True,
        }]


def test_staged_source_recovery_requires_approval_and_manifest_hash(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "recovery-approved.bin"
    payload = b"operator approved recovery fixture"
    source.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        with patch.object(vault, "_log_action", side_effect=OSError("audit unavailable")):
            entry = vault.quarantine_file(str(source))
        assert entry is not None
        assert entry.status.value == "failed"
        staged = Path(entry.metadata["staging_path"])

        assert vault.recover_staged_source(
            entry.entry_id, expected_sha256=digest, operator_approved=False
        ) is False
        assert vault.recover_staged_source(
            entry.entry_id, expected_sha256="0" * 64, operator_approved=True
        ) is False
        assert staged.read_bytes() == payload
        assert not source.exists()

        with patch.object(vault, "_log_action"):
            assert vault.recover_staged_source(
                entry.entry_id, expected_sha256=digest, operator_approved=True
            ) is True

        assert source.read_bytes() == payload
        assert not staged.exists()
        persisted = vault._get_entry(entry.entry_id)
        assert persisted["status"] == "restored"
        assert persisted["metadata"]["staged_source_recovered"] is True
        assert persisted["metadata"]["staging_path"] is None


def test_staged_source_recovery_never_overwrites_existing_destination(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "recovery-no-overwrite.bin"
    payload = b"preserve staged source"
    source.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        with patch.object(vault, "_log_action", side_effect=OSError("audit unavailable")):
            entry = vault.quarantine_file(str(source))
        assert entry is not None
        staged = Path(entry.metadata["staging_path"])
        source.write_bytes(b"operator-created replacement")

        assert vault.recover_staged_source(
            entry.entry_id, expected_sha256=digest, operator_approved=True
        ) is False
        assert source.read_bytes() == b"operator-created replacement"
        assert staged.read_bytes() == payload


def test_quarantine_encrypted_object_creation_never_follows_existing_symlink(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "sample.bin"
    source.write_bytes(b"fixture")
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        destination = Path(vault.files_path) / "preexisting.enc"
        sentinel = tmp_path / "sentinel"
        sentinel.write_bytes(b"do-not-overwrite")
        destination.symlink_to(sentinel)
        assert vault._encrypt_file(str(source), str(destination)) is False
        assert sentinel.read_bytes() == b"do-not-overwrite"


def test_quarantine_encryption_failure_removes_only_its_partial_object(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "sample.bin"
    source.write_bytes(b"fixture")
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        destination = Path(vault.files_path) / "partial.enc"
        with patch("isolation.quarantine.os.fsync", side_effect=OSError("simulated flush failure")):
            assert vault._encrypt_file(str(source), str(destination)) is False
        assert not destination.exists()




def test_quarantine_encryption_rejects_replaced_staged_inode(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "staged.bin"
    replacement = tmp_path / "replacement.bin"
    destination = tmp_path / "vault-object.enc"
    source.write_bytes(b"captured staged inode")
    replacement.write_bytes(b"replacement inode")
    captured = os.stat(source, follow_symlinks=False)
    expected_identity = (captured.st_dev, captured.st_ino)
    os.replace(replacement, source)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        assert vault._encrypt_file(
            str(source), str(destination), expected_identity=expected_identity
        ) is False

    assert source.read_bytes() == b"replacement inode"
    assert not destination.exists()


def test_quarantine_encryption_error_does_not_log_raw_exception_details(tmp_path, capsys):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "sensitive-source-name.bin"
    source.write_bytes(b"fixture")
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        destination = Path(vault.files_path) / "failed.enc"
        with patch("isolation.quarantine.os.fsync", side_effect=OSError("secret-path-detail")):
            assert vault._encrypt_file(str(source), str(destination)) is False
    output = capsys.readouterr().out
    assert "OSError" in output
    assert "secret-path-detail" not in output
    assert str(source) not in output



def test_manifest_paths_cannot_escape_quarantine_vault(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    outside = tmp_path / "operator-data.txt"
    outside.write_bytes(b"must not be deleted or exported")
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        vault.manifest = [{
            "entry_id": "tampered-entry",
            "original_path": str(tmp_path / "restored.txt"),
            "quarantined_path": str(outside),
            "file_hash": hashlib.sha256(outside.read_bytes()).hexdigest(),
            "timestamp": "2026-12-14T00:00:00",
            "malware_type": "test",
            "ai_score": 0.0,
            "status": "quarantined",
            "metadata": {},
        }]
        assert vault.delete_file("tampered-entry", permanent=True) is False
        assert vault.restore_file("tampered-entry") is False
        assert vault.verify_integrity("tampered-entry") is False
        assert vault.export_evidence("tampered-entry", str(tmp_path / "evidence.tar.gz")) is False
    assert outside.read_bytes() == b"must not be deleted or exported"


def test_manifest_symlink_object_is_rejected_for_destructive_operations(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    outside = tmp_path / "external-sample.bin"
    outside.write_bytes(b"external sample")
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        link = Path(vault.files_path) / "linked.enc"
        link.symlink_to(outside)
        vault.manifest = [{
            "entry_id": "symlink-entry",
            "original_path": str(tmp_path / "restored.bin"),
            "quarantined_path": str(link),
            "file_hash": hashlib.sha256(outside.read_bytes()).hexdigest(),
            "timestamp": "2026-12-14T00:00:00",
            "malware_type": "test",
            "ai_score": 0.0,
            "status": "quarantined",
            "metadata": {},
        }]
        assert vault.delete_file("symlink-entry", permanent=True) is False
        assert vault.verify_integrity("symlink-entry") is False
    assert outside.read_bytes() == b"external sample"
    assert link.is_symlink()


def test_evidence_export_refuses_existing_symlink_without_touching_target(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "export-source.bin"
    source.write_bytes(b"evidence sample")
    sentinel = tmp_path / "sentinel.bin"
    sentinel.write_bytes(b"preserve existing evidence")
    export_link = tmp_path / "evidence.tar.gz"
    export_link.symlink_to(sentinel)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        entry = vault.quarantine_file(str(source), malware_type="test")
        assert entry is not None
        assert vault.export_evidence(entry.entry_id, str(export_link)) is False

    assert sentinel.read_bytes() == b"preserve existing evidence"
    assert export_link.is_symlink()


def test_evidence_export_uses_exclusive_private_file_creation(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "export-source.bin"
    payload = b"verified evidence payload"
    source.write_bytes(payload)
    export_path = tmp_path / "evidence.tar.gz"

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        entry = vault.quarantine_file(str(source), malware_type="test")
        assert entry is not None
        assert vault.export_evidence(entry.entry_id, str(export_path)) is True
        assert vault.export_evidence(entry.entry_id, str(export_path)) is False

    assert stat.S_IMODE(export_path.stat().st_mode) == 0o600
    with tarfile.open(export_path, "r:gz") as archive:
        sample = archive.extractfile(f"{entry.entry_id}/sample")
        assert sample is not None
        assert vault._cipher.decrypt(sample.read()) == payload


def test_quarantine_read_paths_reject_symlink_swap_after_manifest_validation(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "descriptor-source.bin"
    outside = tmp_path / "external-object.bin"
    source.write_bytes(b"original quarantine fixture")
    outside.write_bytes(b"external object must remain untouched")

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        entry = vault.quarantine_file(str(source), malware_type="test")
        assert entry is not None
        original_validator = vault._validated_quarantine_path

        def replace_with_symlink(entry_data):
            path = original_validator(entry_data)
            Path(path).unlink()
            Path(path).symlink_to(outside)
            return path

        with patch.object(vault, "_validated_quarantine_path", side_effect=replace_with_symlink):
            assert vault.verify_integrity(entry.entry_id) is False

    assert outside.read_bytes() == b"external object must remain untouched"


def test_permanent_quarantine_delete_is_descriptor_anchored_and_rejects_symlink(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "delete-sample.bin"
    source.write_bytes(b"forensic fixture - never execute")
    sentinel = tmp_path / "external-sentinel"
    sentinel.write_bytes(b"preserve external data")

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        entry = vault.quarantine_file(
            str(source),
            expected_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
        )
        assert entry is not None
        encrypted = Path(entry.quarantined_path)

        encrypted.unlink()
        encrypted.symlink_to(sentinel)
        assert vault.delete_file(entry.entry_id, permanent=True) is False
        assert sentinel.read_bytes() == b"preserve external data"
        assert encrypted.is_symlink()

        encrypted.unlink()
        # Recreate a regular encrypted object for the positive deletion case.
        replacement_source = tmp_path / "replacement-fixture.bin"
        replacement_source.write_bytes(b"forensic fixture - never execute")
        assert vault._encrypt_file(str(replacement_source), str(encrypted)) is True
        assert vault.delete_file(entry.entry_id, permanent=True) is True
        assert not encrypted.exists()
        assert vault._get_entry(entry.entry_id)["status"] == "deleted"


def test_quarantine_vault_rejects_symlinked_private_directory(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    outside = tmp_path / "outside"
    outside.mkdir()
    vault_root = tmp_path / "vault"
    vault_root.mkdir(mode=0o700)
    vault_root.chmod(0o700)
    (vault_root / "files").symlink_to(outside, target_is_directory=True)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        with pytest.raises(RuntimeError, match="real directories"):
            QuarantineVault(vault_path=str(vault_root))
    assert list(outside.iterdir()) == []


def test_quarantine_refuses_permissive_existing_vault_without_chmod(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    vault_root = tmp_path / "permissive-vault"
    vault_root.mkdir(mode=0o755)
    vault_root.chmod(0o755)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        with pytest.raises(RuntimeError, match="already have private 0700"):
            QuarantineVault(vault_path=str(vault_root))
    assert stat.S_IMODE(vault_root.stat().st_mode) == 0o755


def test_vault_size_accounting_does_not_follow_symlinked_files(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    external = tmp_path / "external-large-object.bin"
    external.write_bytes(b"x" * 4096)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        regular = Path(vault.files_path) / "regular.enc"
        regular.write_bytes(b"vault-data")
        link = Path(vault.files_path) / "external-link.enc"
        link.symlink_to(external)

        assert vault._get_vault_size() == len(b"vault-data")


def test_quarantine_fails_closed_when_pinned_files_directory_is_replaced(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "pinned-source.bin"
    source.write_bytes(b"pinned directory fixture")
    vault_path = tmp_path / "vault"
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(vault_path))
        entry = vault.quarantine_file(str(source), malware_type="test")
        assert entry is not None
        files_path = vault_path / "files"
        moved_path = vault_path / "files-original"
        files_path.rename(moved_path)
        files_path.mkdir(mode=0o700)
        replacement = files_path / Path(entry.quarantined_path).name
        replacement.write_bytes(b"attacker-controlled replacement")
        assert vault.verify_integrity(entry.entry_id) is False
        assert vault.delete_file(entry.entry_id, permanent=True) is False
        assert replacement.read_bytes() == b"attacker-controlled replacement"
        vault.close()


def test_quarantine_closes_metadata_descriptor_if_files_descriptor_open_fails(tmp_path):
    if os.name == "nt" or os.open not in getattr(os, "supports_dir_fd", set()):
        pytest.skip("Pinned directory descriptors are unavailable on this platform")

    key = Fernet.generate_key().decode("ascii")
    real_open = os.open
    real_close = os.close
    acquired = []
    closed = []

    def fail_files_directory_open(path, flags, *args, **kwargs):
        if flags & getattr(os, "O_DIRECTORY", 0):
            if os.fspath(path) == os.fspath(tmp_path / "vault" / "files"):
                raise OSError("simulated files descriptor failure")
            descriptor = real_open(path, flags, *args, **kwargs)
            acquired.append(descriptor)
            return descriptor
        return real_open(path, flags, *args, **kwargs)

    def track_close(descriptor):
        closed.append(descriptor)
        return real_close(descriptor)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        with patch("isolation.quarantine.os.open", side_effect=fail_files_directory_open) as patched_open:
            # Preserve the platform capability check while intercepting os.open.
            with patch("isolation.quarantine.os.supports_dir_fd", set(os.supports_dir_fd) | {patched_open}):
                with patch("isolation.quarantine.os.close", side_effect=track_close):
                    with pytest.raises(OSError, match="simulated files descriptor failure"):
                        QuarantineVault(vault_path=str(tmp_path / "vault"))

    assert len(acquired) == 1
    assert acquired[0] in closed

def test_quarantine_restore_rejects_oversized_ciphertext_before_decryption(
    tmp_path, monkeypatch, capsys
):
    import io
    from contextlib import contextmanager
    import isolation.quarantine as quarantine_module

    vault = QuarantineVault.__new__(QuarantineVault)
    destination = tmp_path / "restored.bin"
    monkeypatch.setattr(quarantine_module, "MAX_QUARANTINE_CIPHERTEXT_BYTES", 8)

    @contextmanager
    def oversized_object(_entry):
        yield io.BytesIO(b"x" * 9), None

    monkeypatch.setattr(vault, "_open_quarantine_object", oversized_object)

    assert vault._decrypt_quarantine_object({}, str(destination)) is False
    assert not destination.exists()
    assert "ValueError" in capsys.readouterr().out


def test_restore_hash_mismatch_does_not_create_destination(tmp_path):
    import io
    from contextlib import contextmanager

    key = Fernet.generate_key()
    destination = tmp_path / "must-not-exist.bin"
    plaintext = b"authenticated but not the manifest snapshot"
    encrypted = Fernet(key).encrypt(plaintext)
    vault = QuarantineVault.__new__(QuarantineVault)
    vault._cipher = Fernet(key)

    @contextmanager
    def open_fixture(_entry):
        yield io.BytesIO(encrypted), None

    vault._open_quarantine_object = open_fixture
    assert vault._decrypt_quarantine_object(
        {}, str(destination), expected_sha256=hashlib.sha256(b"different").hexdigest()
    ) is False
    assert not destination.exists()


def test_quarantine_without_directory_relative_support_fails_closed(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "unsupported-platform-sample.bin"
    payload = b"preserve encrypted sample"
    source.write_bytes(payload)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        try:
            entry = vault.quarantine_file(
                str(source),
                expected_sha256=hashlib.sha256(payload).hexdigest(),
            )
            assert entry is not None
            encrypted = Path(entry.quarantined_path)
            original_ciphertext = encrypted.read_bytes()

            # Simulate a platform without dir_fd/O_NOFOLLOW-equivalent support.
            vault._files_dir_fd = None

            assert vault.verify_integrity(entry.entry_id) is False
            assert vault.restore_file(
                entry.entry_id, str(tmp_path / "restored.bin")
            ) is False
            assert vault.delete_file(entry.entry_id, permanent=True) is False
            assert encrypted.read_bytes() == original_ciphertext
            assert not (tmp_path / "restored.bin").exists()
        finally:
            vault.close()


def test_quarantine_manifest_excessive_json_nesting_fails_closed(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    vault_path = tmp_path / "vault"
    metadata = vault_path / "metadata"
    metadata.mkdir(parents=True, mode=0o700)
    vault_path.chmod(0o700)
    metadata.chmod(0o700)
    (metadata / "manifest.json").write_text(
        "[" * 2000 + "0" + "]" * 2000, encoding="utf-8"
    )

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        with pytest.raises(RuntimeError, match="refusing to initialize an empty vault"):
            QuarantineVault(vault_path=str(vault_path))



def test_quarantine_manifest_fifo_is_rejected_without_blocking(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO creation is unavailable on this platform")
    key = Fernet.generate_key().decode("ascii")
    vault_path = tmp_path / "vault"
    metadata = vault_path / "metadata"
    metadata.mkdir(parents=True, mode=0o700)
    vault_path.chmod(0o700)
    metadata.chmod(0o700)
    os.mkfifo(metadata / "manifest.json")

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        with pytest.raises(RuntimeError, match="refusing to initialize an empty vault"):
            QuarantineVault(vault_path=str(vault_path))



def test_concurrent_quarantine_operations_preserve_manifest_entries(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    sources = []
    for index in range(6):
        source = tmp_path / f"concurrent-{index}.bin"
        source.write_bytes(f"quarantine fixture {index}".encode())
        sources.append(source)

    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        try:
            with ThreadPoolExecutor(max_workers=6) as executor:
                entries = list(executor.map(lambda path: vault.quarantine_file(str(path)), sources))

            assert all(entry is not None for entry in entries)
            assert all(not source.exists() for source in sources)
            persisted = json.loads(Path(vault.manifest_file).read_text(encoding="utf-8"))
            entry_ids = {entry["entry_id"] for entry in persisted}
            assert entry_ids == {entry.entry_id for entry in entries}
            assert len(persisted) == len(sources)
            assert all(Path(entry["quarantined_path"]).is_file() for entry in persisted)
        finally:
            vault.close()


def test_quarantine_audit_log_is_private_append_only_and_newline_delimited(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        try:
            entry = {
                "entry_id": "audit-fixture-001",
                "original_path": str(tmp_path / "sample.bin"),
                "file_hash": hashlib.sha256(b"fixture").hexdigest(),
            }
            vault._log_action("LAB_VALIDATION", entry)
            vault._log_action("LAB_VALIDATION_2", entry)
            log_file = next(Path(vault.logs_path).glob("quarantine_*.log"))
            payload = log_file.read_bytes()
            assert payload.count(b"\n") == 2
            assert payload.endswith(b"\n")
            if os.name != "nt":
                assert stat.S_IMODE(log_file.stat().st_mode) == 0o600
        finally:
            vault.close()


def test_quarantine_audit_log_rejects_symlink_without_touching_target(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    with patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
        try:
            target = tmp_path / "attacker-controlled.log"
            target.write_text("untouched", encoding="utf-8")
            log_file = Path(vault.logs_path) / (
                f"quarantine_{__import__('datetime').datetime.now().strftime('%Y%m%d')}.log"
            )
            log_file.symlink_to(target)
            entry = {
                "entry_id": "audit-fixture-002",
                "original_path": str(tmp_path / "sample.bin"),
                "file_hash": hashlib.sha256(b"fixture").hexdigest(),
            }
            with pytest.raises(OSError):
                vault._log_action("LAB_VALIDATION", entry)
            assert target.read_text(encoding="utf-8") == "untouched"
        finally:
            vault.close()
