import os
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.fernet import Fernet

from isolation.quarantine import QuarantineVault


pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows pathname fallback only")


def _vault(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    patcher = patch.dict(os.environ, {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key})
    patcher.start()
    vault = QuarantineVault(vault_path=str(tmp_path / "vault"))
    assert vault._files_dir_fd is None
    assert vault._metadata_dir_fd is None
    return vault, patcher


def test_windows_path_fallback_quarantines_but_disables_unanchored_reads(tmp_path):
    source = tmp_path / "sample.bin"
    restored = tmp_path / "restored.bin"
    payload = b"Windows pathname fallback fixture; never execute"
    source.write_bytes(payload)
    vault, patcher = _vault(tmp_path)
    try:
        entry = vault.quarantine_file(str(source))
        assert entry is not None
        encrypted = Path(entry.quarantined_path)
        ciphertext = encrypted.read_bytes()
        assert source.exists() is False
        assert vault.verify_integrity(entry.entry_id) is False
        assert vault.restore_file(entry.entry_id, str(restored)) is False
        assert vault.delete_file(entry.entry_id, permanent=True) is False
        assert not restored.exists()
        assert encrypted.read_bytes() == ciphertext
    finally:
        vault.close()
        patcher.stop()


def test_windows_path_fallback_rejects_static_file_symlink(tmp_path):
    target = tmp_path / "outside.bin"
    target.write_bytes(b"outside the quarantine vault")
    vault, patcher = _vault(tmp_path)
    try:
        alias = Path(vault.files_path) / "symlink.enc"
        try:
            alias.symlink_to(target)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"Windows symlink creation is unavailable: {exc}")

        entry = {"quarantined_path": str(alias)}
        with pytest.raises(ValueError, match="regular file"):
            vault._validated_quarantine_path(entry)
        with pytest.raises(ValueError):
            with vault._open_quarantine_object(entry):
                pass
        assert target.read_bytes() == b"outside the quarantine vault"
    finally:
        vault.close()
        patcher.stop()


def test_windows_path_fallback_detects_files_directory_replacement(tmp_path):
    vault, patcher = _vault(tmp_path)
    try:
        files_path = Path(vault.files_path)
        original_path = files_path.with_name("files-original")
        files_path.rename(original_path)
        files_path.mkdir()

        with pytest.raises(RuntimeError, match="replaced or moved"):
            vault._assert_files_directory_current()
    finally:
        vault.close()
        patcher.stop()


def test_windows_path_fallback_rejects_files_directory_symlink_replacement(tmp_path):
    outside = tmp_path / "outside-files"
    outside.mkdir()
    vault, patcher = _vault(tmp_path)
    try:
        files_path = Path(vault.files_path)
        original_path = files_path.with_name("files-original")
        files_path.rename(original_path)
        try:
            files_path.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"Windows directory symlink creation is unavailable: {exc}")

        with pytest.raises(RuntimeError, match="replaced or moved"):
            vault._assert_files_directory_current()
    finally:
        vault.close()
        patcher.stop()
