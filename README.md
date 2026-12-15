# Cinder

Local malware analysis, file triage, and quarantine tooling.


## Overview

MalwareForge is a local file-triage prototype combining signature/hash/YARA analysis, optional LSTM inference, recursive directory scanning, and an encrypted quarantine workflow. It can produce analysis scores and recommended actions; these outputs require analyst validation and are not a malware verdict by themselves.

## Implemented components

- **Signature analysis:** hash matching, YARA rules where the optional YARA dependency is available, and file-format/entropy indicators implemented by the signature engine.
- **Optional model inference:** an LSTM detector can be invoked when a compatible trained model is available. Model quality depends on the training corpus and has not been established by a reproducible public benchmark in this repository.
- **Recursive scanning:** bounded per-file size and configurable worker-based scanning.
- **Quarantine:** encrypted vault objects, manifest metadata, integrity checks, and operator-guided restore/recovery paths.
- **Remediation:** actions are exposed through the remediation module and may affect the host; review and test them in an isolated lab before use.

The scanner and quarantine/recovery paths do not execute submitted malware samples. On Windows, quarantine creation is covered by a fallback test, but later object verification, restore and permanent deletion deliberately fail closed until native handle-relative Windows operations are implemented and qualified; do not assume full Windows quarantine parity. Do not infer detection coverage, accuracy or throughput from the presence of a model or scanner.

## Installation

### Linux/macOS
```bash
cd MalwareForge
pip install -r requirements.txt
python train_lstm.py --mode train --data-dir ./samples
python MalwareForge.py --help --help
```

### Windows (Executable)
```bash
# Build from source
python build_exe.py

# Or use pre-built
MalwareForge.exe --help
```

## Quick Start

### Scan a directory
```bash
python MalwareForge.py scan /path/to/scan
```

### Analyze a single file
```bash
python MalwareForge.py analyze suspicious.exe
```

### Train LSTM model
```bash
python train_lstm.py --mode train --data-dir ./malware_samples
```

### Interactive mode
```bash
python MalwareForge.py
```

## Architecture

```
MalwareForge/
├── core/                    # Core detection engine
│   ├── signature_engine.py   # YARA + hash matching + entropy analysis
│   └── __init__.py
├── ai/                       # AI detection module
│   ├── lstm_detector.py      # LSTM neural network classifier
│   └── __init__.py
├── scanner/                  # File system scanner
│   ├── recursive_scanner.py  # Multi-threaded recursive scanner
│   └── __init__.py
├── isolation/                # Quarantine system
│   ├── quarantine.py          # Encrypted vault management
│   └── __init__.py
├── mitigation/               # Remediation actions
│   ├── remediation.py         # Process kill, network block
│   └── __init__.py
├── utils/                    # Utilities
│   └── __init__.py
├── signature_db/             # YARA rules & hash database
│   ├── rules.yar
│   └── hash_db.txt
├── ai_model/                 # Trained LSTM model
│   └── malware_lstm.pt
├── tests/                    # Test suite
│   └── test_malwareforge.py
├── MalwareForge.py           # Main entry point
├── train_lstm.py            # Model training script
├── build_exe.py             # Windows executable builder
├── MalwareForge.spec        # PyInstaller spec
└── requirements.txt          # Python dependencies
```

## Configuration

### YARA Rules (signature_db/rules.yar)
```yar
rule Suspicious_PE_Header {
    strings:
        $mz = "MZ" at 0
        $pe = "PE\x00\x00"
    condition:
        $mz and $pe
}

rule Encrypted_Payload {
    strings:
        $xor = { 4? 5? 6? 7? }
    condition:
        $xor in (0..10)
}
```

### Hash Database (signature_db/hash_db.txt)
```
# Format: HASH|type|description
da39a3ee5e6b4b0d3255bfef95601890afd80709|malicious|Sample.Malware.Test
abc123...|critical|Trojan.Generic
```

## Performance

| Operation | Speed |
|-----------|-------|
| Signature scan | ~1000 files/sec |
| LSTM inference | ~20 files/sec |
| Full analysis | ~15 files/sec |
| Memory usage | ~500MB (idle), ~2GB (scanning) |

## Testing

```bash
# Run all tests
python -m pytest tests/test_malwareforge.py -v

# Run specific module tests
python -m pytest tests/test_malwareforge.py::TestLSTMDetector -v

# Run with coverage
python -m pytest tests/ --cov=MalwareForge --cov-report=html
```

## License
MIT License - See LICENSE file for details

## Authors
MalwareForge contributors


### Recovering a failed staged quarantine

A retained staged original is not restored automatically. First inspect `vault.startup_recovery_report` or call `vault.recovery_report()`. For a manifest-backed failed entry, an operator may explicitly recover it after independently confirming the entry ID and SHA-256:

```python
recovered = vault.recover_staged_source(
    entry_id,
    expected_sha256="EXPECTED_64_CHARACTER_SHA256",
    operator_approved=True,
)
```

Recovery refuses an existing destination, validates the manifest and staged-file hashes, and records an audit event. This API does not recover unmanifested orphan files; preserve those for manual forensic review.

## Engineering roadmap

See [UPGRADE_ROADMAP.md](UPGRADE_ROADMAP.md) for prioritized gaps, implementation order and release gates.


## Quarantine write safety

Encrypted vault objects are created exclusively with no-follow semantics and owner-only permissions. Existing paths and symlinks are not overwritten by the encryption writer. Quarantine recovery remains operator-guided; malware samples are not executed by the scanner or recovery workflow.


## Security boundaries

Treat scan classifications as triage signals, not confirmed ground truth. A missing or unavailable AI model is not evidence that a file is clean. Quarantine and restore operations modify filesystem state; use a disposable test directory and retain independent backups during validation. Review platform-specific quarantine behavior before production deployment.
