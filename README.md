# Cinder

Local malware analysis, file triage, and quarantine tooling.


## Overview
MalwareForge is a comprehensive malware analysis system combining **signature-based detection** with **LSTM neural networks** for AI-powered verification, isolation, and mitigation.

```
    ┌─────────────────────────────────────────────────────────────────┐
    │                     MalwareForge Pipeline                       │
    │                                                                 │
    │  Files ──► Scanner ──► Signature Engine ──► LSTM AI ──► Result │
    │                            │                      │              │
    │                            ▼                      ▼              │
    │                    ┌───────────────┐      ┌───────────────┐     │
    │                    │ YARA + Hash  │      │  LSTM Model   │     │
    │                    │  Detection   │      │  Verification │     │
    │                    └───────────────┘      └───────────────┘     │
    │                            │                      │              │
    │                            ▼                      ▼              │
    │                    ┌──────────────────────────────┐             │
    │                    │  Threat Classification       │             │
    │                    │  clean/suspicious/malicious │             │
    │                    └──────────────────────────────┘             │
    │                               │                                 │
    │                               ▼                                 │
    │                    ┌───────────────────────┐                    │
    │                    │ Quarantine + Remediation│                   │
    │                    └───────────────────────┘                   │
    └─────────────────────────────────────────────────────────────────┘
```

## Features

### 1. Signature Engine
- **YARA rule matching** for known malware patterns
- **Hash-based detection** (MD5, SHA1, SHA256)
- **Entropy analysis** for packed/encrypted files
- **PE header parsing** for executable analysis

### 2. LSTM AI Detector
- **Bidirectional LSTM** neural network
- **Byte-level n-gram features** (configurable 3-5 bytes)
- **Vocabulary size**: 4096 features
- **Sequence length**: 512 bytes (configurable)
- **Real-time inference**: ~50ms per file

### 3. Recursive Scanner
- **Multi-threaded** parallel scanning (default: 8 workers)
- **Smart exclusion** of system directories
- **Extension-based filtering** (executables, scripts, archives)
- **Progress tracking** with ETA estimation
- **Size limits** (default: 100MB per file)

### 4. Quarantine Vault
- **AES-256 encryption** for stored samples
- **Integrity verification** (SHA256 hash checking)
- **Export/backup** capabilities
- **Manifest tracking** with full audit log

### 5. Mitigation Engine
- **Process termination** with confirmation
- **Network blocking** (iptables/Windows Firewall)
- **Registry cleanup** (Windows-specific)
- **Scheduled remediation** actions

## Installation

### Linux/macOS
```bash
cd MalwareForge
pip install -r requirements.txt
python train_lstm.py --mode train --data-dir ./samples
python MalwareForge.py --help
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
python MalwareForge.py scan /path/to/scan --ai --quarantine
```

### Analyze a single file
```bash
python MalwareForge.py analyze malicious.exe --full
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
MalwareForge Development Teamtest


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
