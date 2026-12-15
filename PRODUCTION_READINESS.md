# Production Readiness Assessment

**Status: NOT TIER 4 QUALIFIED**  
**Assessment scope:** public repository, default branch `main`.

## What is established
- Quarantine integrity, manifest/path validation and platform-specific fallback handling have prior regression coverage.
- CLI help no longer initializes scanner/quarantine services. The legacy training command now fails explicitly because its model/trainer contracts do not match.
- The Docker image uses CPU-only PyTorch, runs unprivileged and excludes secrets, samples, local models and runtime state from the build context.
- CI validates dependencies, compiles sources, runs tests and builds/smoke-tests the image.
- Assessed source revision: `75692e56ac254c12a6f9645e725100b12aeca7e3`.

## Remaining Tier 4 gates
1. Qualify Windows native handle-relative operations, reparse-point defenses and ACL behavior; fail closed where those guarantees are unavailable.
2. Validate the detection model against independently sourced malware/benign corpora and implement a real, reproducible training/inference contract before advertising AI detection.
3. Pin and audit dependencies, produce an SBOM, sign releases and verify model/signature database provenance.
4. Add crash-recovery, concurrent quarantine/restore, disk-full, permission-loss and tamper tests across supported operating systems.
5. Document safe sample handling, incident response, retention, restore and rollback procedures.

## Release boundary
The tool must not be described as providing guaranteed malware detection. Unknown model output is not a benign verdict. The current model training command is intentionally disabled until the feature/model mismatch is resolved.
