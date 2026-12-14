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
    assert "/private/sample.bin" not in repr(result)
