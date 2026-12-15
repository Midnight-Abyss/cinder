"""Restart recovery tests for quarantine's manifest/staging commit boundary."""
import hashlib
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from isolation.quarantine import QuarantineVault


def test_failed_audit_after_manifest_commit_recovers_after_vault_restart(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    source = tmp_path / "captured-sample.bin"
    payload = b"non-executable quarantine recovery fixture"
    source.write_bytes(payload)
    vault_path = tmp_path / "vault"
    digest = hashlib.sha256(payload).hexdigest()

    with patch.dict("os.environ", {"MALWAREFORGE_QUARANTINE_FERNET_KEY": key}):
        first = QuarantineVault(vault_path=str(vault_path))
        first._log_action = lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("simulated audit disk failure"))
        entry = first.quarantine_file(
            str(source), malware_type="lab-fixture", expected_sha256=digest
        )
        assert entry is not None
        assert entry.status.value == "failed"
        staged = Path(entry.metadata["staging_path"])
        assert staged.is_file()
        assert not source.exists()
        first.close()

        # A fresh instance must discover persisted state rather than relying on
        # the first process's in-memory manifest or object handles.
        restarted = QuarantineVault(vault_path=str(vault_path))
        try:
            report = restarted.recovery_report()
            state = next(item for item in report if item["entry_id"] == entry.entry_id)
            assert state["staging_present"] is True
            assert state["staging_matches_manifest"] is True
            assert state["needs_operator_review"] is True

            assert restarted.recover_staged_source(
                entry.entry_id, expected_sha256=digest, operator_approved=True
            ) is True
            assert source.read_bytes() == payload
            assert not staged.exists()
            recovered = restarted._get_entry(entry.entry_id)
            assert recovered["status"] == "restored"
        finally:
            restarted.close()
