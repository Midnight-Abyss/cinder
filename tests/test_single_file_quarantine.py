"""Regression tests for snapshot-bound single-file quarantine."""
import hashlib
from types import SimpleNamespace

from MalwareForge import MalwareForge


class _FakeVault:
    def __init__(self):
        self.expected_hash = None
        self.accepted = False

    def quarantine_file(self, path, *, expected_sha256, **_kwargs):
        self.expected_hash = expected_sha256
        current = hashlib.sha256(open(path, "rb").read()).hexdigest()
        self.accepted = current == expected_sha256
        return SimpleNamespace(to_dict=lambda: {"file_hash": current}) if self.accepted else None


def _toolkit(source, mutate_during_analysis=False):
    toolkit = MalwareForge.__new__(MalwareForge)
    toolkit.quarantine = _FakeVault()
    observed = {}

    def analyze(snapshot_path, use_ai=True):
        observed["snapshot_path"] = snapshot_path
        observed["snapshot_bytes"] = open(snapshot_path, "rb").read()
        if mutate_during_analysis:
            source.write_bytes(b"replacement after analysis")
        return {"verdict": "MALICIOUS", "combined_score": 0.99}

    toolkit.analyze_file = analyze
    return toolkit, observed


def test_single_file_quarantine_analyzes_snapshot_and_binds_hash(tmp_path):
    source = tmp_path / "sample.bin"
    payload = b"original sample bytes"
    source.write_bytes(payload)
    toolkit, observed = _toolkit(source)

    result = toolkit.quarantine_file(str(source))

    assert observed["snapshot_path"] != str(source)
    assert observed["snapshot_bytes"] == payload
    assert toolkit.quarantine.expected_hash == hashlib.sha256(payload).hexdigest()
    assert result["file_hash"] == toolkit.quarantine.expected_hash


def test_single_file_quarantine_refuses_source_changed_after_analysis(tmp_path):
    source = tmp_path / "sample.bin"
    source.write_bytes(b"original sample bytes")
    toolkit, observed = _toolkit(source, mutate_during_analysis=True)

    result = toolkit.quarantine_file(str(source))

    assert observed["snapshot_bytes"] == b"original sample bytes"
    assert result is None
    assert toolkit.quarantine.accepted is False
    assert source.read_bytes() == b"replacement after analysis"
