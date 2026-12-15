# Production Readiness Assessment

**Status: NOT TIER 4 QUALIFIED**  
**Assessment scope:** public repository, default branch `main`.

## What is established
- Quarantine integrity, bounded manifest parsing, staged-source recovery, no-follow object access and platform-specific fallback behavior have regression coverage.
- Added a restart-boundary fault-injection test: simulate audit-log failure after the manifest commit, close the first vault instance, reopen persisted state, verify the staged-source hash, and require explicit operator approval before recovery. CI run `49652375756` passed on the revision containing the restart-recovery fault-injection test.
- Quarantine mutations are serialized by a process-local re-entrant lock; a six-way concurrent quarantine test verifies that manifest entries and encrypted objects are not lost under concurrent calls through one vault instance. Audit records are now appended through no-follow file opens, checked as regular files, constrained to 8 KiB, written as newline-delimited JSON with partial-write handling and fsynced; regression tests cover private permissions and symlink rejection. Exact-head CI run `49660905215` passed Linux security tests, Windows quarantine fallback, CPU-only container build and container CLI smoke test. This does not coordinate multiple processes or multiple vault instances.
- The Windows CI job validates the pathname fallback. On platforms without directory-relative no-follow support, integrity reads, restore and permanent deletion fail closed rather than claiming race-resistant behavior.
- CLI help no longer initializes scanner/quarantine services. The legacy training command now fails explicitly because its model/trainer contracts do not match.
- The Docker image uses CPU-only PyTorch, runs unprivileged and excludes secrets, samples, local models and runtime state from the build context.
- CI validates dependencies, compiles sources, runs tests and builds/smoke-tests the image.
- Assessed source revision: `1da499eba81fd656feae24fff228ca1e8b5d1d88`.

## Remaining Tier 4 gates
1. Qualify Windows native handle-relative operations, reparse-point defenses and ACL behavior; the current Windows fallback intentionally disables operations it cannot secure.
2. Validate the detection model against independently sourced malware/benign corpora and implement a real, reproducible training/inference contract before advertising AI detection.
3. Pin and audit dependencies, produce an SBOM, sign releases and verify model/signature database provenance.
4. Add multi-process coordination, crash-recovery, concurrent restore/delete, disk-full, permission-loss and tamper tests across supported operating systems.
5. Document safe sample handling, incident response, retention, restore and rollback procedures.

## Release boundary
The tool must not be described as providing guaranteed malware detection. Unknown model output is not a benign verdict. The current model training command is intentionally disabled until the feature/model mismatch is resolved.
