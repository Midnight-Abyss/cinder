from MalwareForge import MalwareForge
from core.signature_engine import ThreatLevel


class _SignatureEngine:
    def full_signature_analysis(self, _path):
        return {
            "severity_score": 0,
            "hash_match": False,
            "yara_matches": [],
            "threat_level": ThreatLevel.CLEAN,
            "details": [],
        }


class _FailingAiDetector:
    def predict(self, _path):
        raise OSError("/sensitive/host/path/sample.bin: permission denied")


def test_ai_analysis_error_redacts_exception_message():
    forge = MalwareForge.__new__(MalwareForge)
    forge.signature_engine = _SignatureEngine()
    forge.ai_detector = _FailingAiDetector()

    result = forge.analyze_file("/private/sample.bin", use_ai=True)

    assert result["ai_analysis"] == {"error": "OSError", "status": "unavailable"}
    assert "/sensitive/host/path" not in repr(result)



class _FailingAiDetectorWithSignature:
    def predict(self, _path):
        raise OSError("model unavailable")


class _HashMatchedSignatureEngine:
    def full_signature_analysis(self, _path):
        return {
            "severity_score": 10,
            "hash_match": True,
            "yara_matches": [],
            "threat_level": ThreatLevel.MALICIOUS,
            "details": ["known hash"],
        }


def test_ai_unavailable_without_signature_evidence_is_inconclusive():
    forge = MalwareForge.__new__(MalwareForge)
    forge.signature_engine = _SignatureEngine()
    forge.ai_detector = _FailingAiDetector()

    result = forge.analyze_file("/private/sample.bin", use_ai=True)

    assert result["verdict"] == "INCONCLUSIVE"
    assert result["actions_recommended"] == ["monitor"]


def test_ai_unavailable_does_not_override_known_malware_hash():
    forge = MalwareForge.__new__(MalwareForge)
    forge.signature_engine = _HashMatchedSignatureEngine()
    forge.ai_detector = _FailingAiDetectorWithSignature()

    result = forge.analyze_file("/private/sample.bin", use_ai=True)

    assert result["verdict"] == "MALICIOUS"
    assert result["actions_recommended"] == ["quarantine", "block_network"]


def test_signature_only_mode_remains_explicitly_signature_based():
    forge = MalwareForge.__new__(MalwareForge)
    forge.signature_engine = _SignatureEngine()
    forge.ai_detector = _FailingAiDetector()

    result = forge.analyze_file("/private/sample.bin", use_ai=False)

    assert result["verdict"] == "CLEAN"
