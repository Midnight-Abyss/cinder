# MalwareForge Upgrade Roadmap

## Objective
Evolve the current signature + ML scanner into a reproducible, evidence-led malware triage pipeline. Keep sample handling isolated and make every verdict explainable.

## Priority map (each tier ordered easiest → hardest)

### P0 — Safety and correctness
1. Stabilize deterministic scanner tests and platform-independent fixtures. **Done:** CI scanner tests now pass after host exclusion behavior was isolated in tests.
2. Validate file size, type, symlink handling and scan cancellation at every scanner entrypoint. **Partially mitigated:** default recursive scan skips file symlinks and rechecks before analysis, with regression tests for collection and direct scan paths. **Open TOCTOU gap:** callbacks still receive a pathname and downstream analysis/quarantine reopen it; complete remediation requires a pinned-file or immutable-snapshot contract plus file-identity validation before quarantine.
3. Harden quarantine atomicity, permissions, encryption-key lifecycle and restore verification.
4. Ensure no sample is executed outside an explicitly isolated analysis environment.

### P1 — Evidence quality
1. Normalize findings into a versioned schema with source, rule ID, file hash and timestamp.
2. Add YARA rule provenance, versioning and regression fixtures.
3. Separate static indicators from ML confidence; calibrate thresholds and record model version.
4. Add signed, reproducible JSON/SARIF reports and chain-of-custody events.

### P2 — Operational maturity
1. Add a bounded worker queue, backpressure and cancellation.
2. Add sandbox adapters behind an interface, with explicit opt-in and resource ceilings.
3. Add Windows/macOS collectors while keeping unsupported checks clearly marked.
4. Add SBOM, dependency audit and reproducible release packaging.

### P3 — Advanced capabilities
1. Calibrated model evaluation against a versioned corpus.
2. Differential analysis and family clustering.
3. Optional distributed analysis workers with signed evidence exchange.

## Non-linear implementation workflow
Take the smallest complete slice that unlocks the most value: implement → unit/integration tests → full regression → document → commit to `main`. Skip blocked integrations and continue independent evidence, safety or test work. Never weaken sample isolation to make a test pass.

## Exit criteria
A release is complete only when tests pass, findings are reproducible, quarantine operations are recoverable, and reports preserve evidence provenance.


## Implementation update — 2026-12-13

### Quarantine integrity
- Re-hash the source after encryption and immediately before removal. If source bytes change, preserve the source, clean up the failed encrypted snapshot, and do not report quarantine success.
- Added snapshot-based scanner callbacks: analysis receives a private read-only snapshot and its SHA-256, while the scanner verifies the pinned source inode and content did not change during analysis.
- Auto-quarantine requires the original file to match the analyzed snapshot hash and atomically stages/rechecks the source before deletion. Legacy pathname callbacks remain for compatibility; integrations should migrate to the snapshot callback contract.

This slice is committed to `main`. CI and regression-test status are tracked in the implementation batch report; unresolved higher-priority roadmap items remain open.


## Implementation update — 2026-12-13 (quarantine audit failure recovery)

- Audit-log failures after the quarantine manifest is committed no longer trigger an unsafe source rollback while leaving a manifest-backed encrypted copy behind.
- A failure before staged-source cleanup retains the staged original and marks the manifest entry `failed` for operator recovery; a failure after cleanup retains the verified encrypted copy and marks the entry `failed`.
- Exceptions after the manifest commit now preserve the manifest-backed state and avoid silently restoring the source over an already committed quarantine record.
- Added regression coverage for staged and final audit-log failures. `FAILED` means operator review is required, not that the encrypted sample is corrupt.


## Implementation update — 2026-12-13 (read-only quarantine recovery inspection)

- Added `QuarantineVault.recovery_report()` to inspect manifest-backed quarantine entries without modifying samples.
- The report checks whether a staged original remains, whether its bytes match the manifest SHA-256, and whether the encrypted object is still a regular file contained in the vault.
- The report omits filesystem paths and marks failed, staged, or incomplete entries for operator review. It never restores, deletes, or decrypts samples.
- Added regression assertions for both staged-source and post-cleanup audit failures. Cinder CI run 48 passed.


## Implementation update — 2026-12-13 (orphan staging discovery)

- Extended the read-only recovery report to scan source directories referenced by manifest entries for regular quarantine staging files with no manifest reference.
- Orphaned staging files are reported for operator review. Discovery never restores, deletes, decrypts, renames, or otherwise mutates samples.
- Added regression coverage proving orphan discovery preserves staged bytes and the original source.


## Implementation update — 2026-12-13 (startup recovery visibility)

- QuarantineVault now captures a read-only recovery report immediately after loading its manifest and initializing encryption.
- Startup discovery includes unmanifested staging files in source-parent directories referenced by the manifest.
- Added a regression test proving startup detection preserves both the orphaned staged bytes and the original path contents.
- This is detection and operator visibility only: no startup restore, delete, decrypt, or automatic reconciliation is performed.


## Implementation update — 2026-12-13 (operator-approved staged-source recovery)

- Added `QuarantineVault.recover_staged_source` for manifest-bound failed entries with a retained staging file.
- Recovery requires an explicit `operator_approved=True` and a caller-supplied SHA-256 matching both the manifest and staged bytes.
- The staging path must be a regular `.quarantine-stage-*` file in the original parent directory. Recovery uses an atomic no-overwrite hard link and verifies the destination hash.
- The manifest is marked `restored` and the audit event is persisted before the extra staging link is removed. If audit persistence fails, both staged and restored copies remain; read-only orphan discovery can surface leftover staging files.
- No automatic startup recovery was introduced. Orphaned staging files without a manifest-bound entry remain inspection-only and require separate operator handling.

## Implementation update — 2026-12-14 (quarantine object creation)

- Encrypted quarantine objects are now created with exclusive, no-follow file creation and owner-only permissions, then flushed before the caller can persist a manifest reference.
- A pre-existing path or symlink cannot be truncated or followed by the encryption writer. Regression coverage verifies a symlink target remains unchanged.


## Cloud experimentation plan — 2026-12-14

A project-specific alternatives matrix and prioritized, non-linear implementation path is maintained in [docs/EXPERIMENTAL_ALTERNATIVES.md](docs/EXPERIMENTAL_ALTERNATIVES.md). The plan separates low-risk local contract work, opt-in cloud prototypes, and production-only validation. No paid AWS resources or external provider accounts were provisioned as part of this planning commit. Local/offline behavior remains the baseline; provider migrations require parity tests and explicit operational approval.


## Cloud experiment implementation — 2026-12-14

- Added an opt-in S3 ciphertext archive adapter with SHA-256 metadata verification, private-object encryption settings (AES256 by default or caller-supplied KMS key), and relative-key validation. It accepts already-encrypted payload bytes only; no AWS calls occur unless a caller injects a client.


## Implementation update — 2026-12-14 (scanner exclusion precision)

- Replaced substring-based path exclusions with path-ancestor checks for absolute exclusions and exact path-component matching for relative exclusions.
- This prevents sibling paths such as `/tmpdir` from being silently excluded by a `/tmp` rule, and avoids suppressing `node_modules_backup` or `.gitconfig` because they contain an exclusion token.
- Custom glob exclusions remain supported.
- Added regression coverage for absolute-prefix siblings, exact directory components and custom patterns.
- Validation: Cinder CI passed on commit `c26085f9`.


## Implementation update — 2026-12-14 (AI diagnostic redaction)

- AI inference failures now expose only the exception class and an explicit `unavailable` status; raw exception messages are not serialized into analysis results because they can disclose host paths or sample metadata.
- Added a regression test asserting both exception text and the analyzed source path are absent from the returned result.
- This is diagnostic-data minimization only. AI-unavailable verdict semantics and the remaining scanner snapshot/TOCTOU boundary remain separate release gates.
- Validation: CI run pending for commit `270f72edb84370d762715b2b87ef8b9f6fe0a286`.


## Implementation update — 2026-12-14 (AI-unavailable verdict integrity)

- An enabled AI stage that fails now produces an explicit `INCONCLUSIVE` verdict when signature evidence is absent; it can no longer silently become `CLEAN` because the AI score defaulted to zero.
- A known-malware hash remains `MALICIOUS` even if AI is unavailable. Independent YARA/signature evidence remains `SUSPICIOUS`.
- Directory scan callbacks now preserve the analysis verdict, and scanner statistics track inconclusive results separately rather than counting them as clean.
- Explicit signature-only mode (`use_ai=False`) retains its existing signature-based semantics.
- Regression tests cover unavailable inference, independent hash evidence, and signature-only mode. This is verdict-integrity hardening, not a claim of model accuracy or full sample-isolation completion.


## Implementation update — 2026-12-14 (manifest-backed quarantine path validation)

- Added a shared manifest-path validator for quarantine objects. Restore, permanent deletion, integrity verification and evidence export now require a regular file directly inside the vault files directory; symlinks and paths outside the vault are rejected.
- Evidence export also validates the entry identifier before constructing metadata/archive paths.
- Added regression tests for a tampered manifest pointing outside the vault and for a symlink to an external file. Cinder CI passed on commit `102a9957db2ed49377d3eeafd1d147e5dcf2128e` (run 49346271786).
- This closes manifest path traversal and symlink-target cases covered by the tests, but does not prove race-free path use: a replacement can still occur between validation and a later pathname operation. Descriptor-anchored no-follow file operations and end-to-end scanner-to-quarantine identity binding remain release gates.


## Implementation update — 2026-12-14 (descriptor-bound quarantine reads)

- Added a directory-relative, no-follow file-open boundary for quarantine objects. The object is validated as a regular file through its opened descriptor, and subsequent reads remain bound to that inode if the pathname is replaced.
- Restore, integrity verification and evidence export now consume the opened object rather than reopening a validated pathname. Evidence export also verifies the decrypted payload against the manifest hash before packaging it.
- Added a regression that replaces a manifest-backed object with a symlink after path validation and confirms the read-side operation fails without touching the external target.
- Residual destructive-operation gate: pathname-based unlink in permanent deletion is not yet an atomic unlink-by-inode operation. Cross-process directory mutation and full scanner-to-quarantine identity binding remain release gates; this change does not claim to eliminate every filesystem TOCTOU race.


## Implementation update — 2026-12-14 (evidence export path safety)

- Evidence archives are now created with exclusive, no-follow file creation and restrictive owner-only permissions.
- Existing files and symlinks are rejected rather than truncated or followed. Failed partial exports are cleaned up only when the path still identifies the inode created by this operation.
- The archive is flushed and fsynced before success is returned; export tests verify symlink-target preservation, permissions, archive payload integrity and no-overwrite behavior.
- This hardens the export destination boundary. It does not claim to eliminate same-UID concurrent mutation of a user-controlled parent directory.


## Implementation update — 2026-12-14 (descriptor-anchored permanent deletion)

- Permanent quarantine deletion now opens the vault directory with directory/no-follow flags, opens the target object relative to that pinned directory descriptor without following symlinks, checks regular-file type and device/inode identity, then unlinks relative to the same directory descriptor and fsyncs the directory.
- Platforms without descriptor-relative open support fail closed rather than falling back to an unanchored pathname deletion.
- Added regression coverage for symlink replacement preserving an external sentinel and for successful deletion of a regular vault object.
- Residual risk is explicit: a process with write access to the vault directory under the same UID may race the final stat/unlink pair. The vault directory must remain inaccessible to untrusted same-UID processes; this change narrows but does not eliminate all same-UID TOCTOU.


## Implementation update — 2026-12-14 (private vault directory boundary)

- Vault root, files, metadata and logs directories are now created/validated as real directories; final-component symlinks and non-directories are rejected.
- On POSIX, each directory must be owned by the service UID and is tightened to mode 0700 before vault access. Initialization fails closed if private permissions cannot be enforced.
- Added regression coverage for a symlinked files directory, verifying the external target is not modified.
- This protects against other local users but does not eliminate races by a malicious process running under the same service UID. Keep the service identity dedicated and the vault directory inaccessible to untrusted same-UID processes.


### Vault permission enforcement safety refinement

- Initialization no longer changes permissions on an existing directory. Newly created vault directories use mode 0700; existing directories must already be service-user-owned and private or initialization fails.
- This avoids surprising permission changes to arbitrary paths if an operator supplies an unsafe vault location. Provision the dedicated vault path explicitly before starting the service.


## Implementation update — 2026-12-15 (pinned quarantine metadata directory)

- On POSIX systems with dir_fd support, initialization opens and retains the metadata directory descriptor with directory/no-follow flags and verifies its device/inode against the directory entry.
- Manifest reads reject symlinked manifest files and are opened relative to the pinned directory descriptor. Manifest writes create an exclusive 0600 temporary file, atomically replace the manifest relative to that same descriptor, and fsync the pinned directory.
- Added a regression that renames the metadata directory and replaces its original pathname with a symlink; the manifest write remains anchored to the originally opened directory and does not write into the attacker-controlled target.
- Windows retains the pathname-based fallback; this change does not claim Windows handle-relative equivalence or eliminate all same-UID mutation risks elsewhere in the vault. Source-file scanner-to-quarantine identity binding remains a separate release gate.


## Implementation update — 2026-12-15 (quarantine descriptor lifecycle)

- Added an explicit, idempotent `close()` method and context-manager support for the POSIX pinned metadata-directory descriptor.
- Registered a weak-reference finalizer so abandoned vault instances release the descriptor when collected; explicit context management remains preferred for deterministic cleanup.
- Added a regression that verifies the descriptor is usable inside the context, closed on exit, and remains closed after a repeated `close()` call. Writes through a closed vault now fail closed instead of silently falling back to pathname-based manifest updates.
- This addresses descriptor lifetime only. It does not change the Windows pathname fallback or claim that every vault directory operation is descriptor-relative.


## Implementation update — 2026-12-15 (bounded quarantine manifest parsing)

- Quarantine manifest reads now stop at 4 MiB + 1 byte and reject oversized input before JSON parsing.
- Parsed manifests are limited to 10,000 dictionary entries; malformed or oversized state fails closed rather than silently initializing an empty manifest.
- Added regressions for both byte-size and entry-count limits.
- Boundary: this bounds manifest input, not the size or count of quarantined payload files. Vault directory and source-file identity binding remain separate hardening work.


## Implementation update — 2026-12-15 (bounded quarantine file processing)

- Added a 256 MiB per-file plaintext ceiling before quarantine staging, preventing a rejected oversized file from being moved out of its source location.
- Encryption and decryption now open source objects without following symlinks, require regular files, check file size, and read at most the configured bound plus one byte to detect concurrent growth.
- Decrypted content is size-checked before writing. This bounds application-level buffering for the Fernet whole-message API; it does not provide streaming encryption or a total vault I/O budget.
- Added regression tests for oversized-source preservation and direct encrypt/decrypt bounds. OS-level allocation and filesystem race guarantees remain dependent on the host platform.


## Implementation update — 2026-12-15 (bounded quarantine manifest persistence)

- Quarantine metadata is now copied through a bounded JSON-compatible validator before source staging: maximum depth, node count, object/array sizes, string lengths and 64 KiB serialized metadata per entry.
- Malware classification strings and AI scores are validated; non-finite or out-of-range scores are rejected before touching the source file.
- Manifest writes now enforce the same 4 MiB and 10,000-entry limits as manifest reads, serialize incrementally within the byte ceiling, and preserve the previous manifest on rejection.
- Added regression tests for metadata rejection before staging, invalid scores, oversized manifest writes and entry-count overflow. These checks prevent the application from writing state it would later refuse to load; they do not make the manifest cryptographically authenticated.


## Manifest byte-accounting correction — 2026-12-15

- Manifest loading now reads at most 4 MiB plus one byte in binary mode and only then performs strict UTF-8 decoding and JSON parsing.
- This corrects a character-count versus byte-count mismatch that could allow multibyte UTF-8 manifests to exceed the intended read ceiling.
- Added a regression where the character count is within the limit but the UTF-8 byte count exceeds it. This validates the parser's application-level bound, not kernel page-cache allocation.


## Implementation update — 2026-12-15 (staged-source inode binding)

- The quarantine flow now captures the staged source's device/inode identity and passes it into the encryption routine.
- Encryption opens the staged path with no-follow semantics, verifies the opened descriptor is the exact captured inode, and only then reads/encrypts it. A pathname replacement between staging/hash and encryption is rejected rather than encrypting a different object.
- Added a regression test that replaces the staged pathname with a different inode and verifies encryption fails without creating a vault object or altering the replacement.
- The existing post-encryption content hash check remains in place. This narrows the scanner-to-quarantine TOCTOU window but does not make arbitrary same-user concurrent writes impossible; stronger isolation requires a descriptor-based staging/encryption pipeline and directory-handle pinning for all vault objects.


## Implementation update — 2026-12-15 (vault size accounting does not follow symlinks)

- Vault capacity accounting now uses no-follow file metadata and counts only regular files. A symlink inside the vault can no longer make an external target's size count toward the vault quota.
- Added regression coverage with a regular vault object and a symlink to a larger external file.
- This prevents external-target size influence; it does not replace descriptor-relative operations for all vault writes or provide a global filesystem quota.

## Audit finding — 2026-12-15 (vault files-directory handle anchoring)

- Review confirms the metadata directory is pinned by a directory descriptor on supported POSIX systems, but the `files/` directory is still reopened by pathname in encrypted-object read/delete paths. Final-component `O_NOFOLLOW` checks and inode validation narrow symlink/replacement risk, but do not anchor all operations to one directory handle across the vault lifecycle.
- Follow-up: pin and lifecycle-manage a `files/` directory descriptor, then route encrypted-object creation, open, unlink, size accounting and integrity verification through `dir_fd` operations. Preserve the Windows fallback as an explicitly weaker platform boundary and add directory-rename/replacement regression tests.
- No code change is claimed in this audit note; same-UID directory mutation remains an open TOCTOU boundary until descriptor anchoring is implemented and tested.


## Implementation update — 2026-12-15 (pinned encrypted-object directory)

- Pinned the vault `files/` directory descriptor during POSIX initialization and registered deterministic cleanup alongside the metadata descriptor.
- Encrypted-object creation, opening, integrity reads, permanent deletion, and vault-size accounting now use descriptor-relative operations where supported. The directory pathname is checked against the pinned device/inode identity and operations fail closed if it is moved or replaced.
- Added regression coverage that renames the pinned directory, installs a replacement at the original pathname, and verifies integrity/deletion cannot follow the replacement or remove attacker-controlled bytes.
- Platforms without the required directory-descriptor APIs retain the pathname-based fallback; this is not claimed to provide equivalent directory-replacement resistance. Same-UID concurrent mutation within the pinned directory remains a separate race boundary.


## Implementation update — 2026-12-15 (partial vault initialization cleanup)

- Directory-descriptor initialization now closes every descriptor acquired if a later directory open or identity check fails, before constructor finalizers have been registered.
- Added a regression that forces the files directory descriptor open to fail after metadata has been pinned and verifies the earlier descriptor is closed.
- This is resource-lifecycle hardening; it does not change the documented Windows pathname fallback or same-UID mutation limitations.


## Implementation update — 2026-12-15 (recovery report uses pinned object access)

- Recovery reporting no longer uses a pathname-only stat to decide whether a manifest-backed encrypted object exists.
- It now opens the object through the same pinned-directory, no-follow, inode-validated helper used by integrity and restore operations, and rejects ciphertext beyond the configured bound.
- Extended the directory-replacement regression to assert the recovery report marks the encrypted object missing and requires operator review instead of trusting a replacement directory entry.
- The report remains read-only; source staging discovery remains pathname-based in the original source directory and is not claimed to be protected by the vault directory descriptor.


## Implementation update — 2026-12-15 (native Windows quarantine fallback tests)

- Added a focused `windows-latest` CI job that installs only pytest and cryptography, then exercises the pathname-based quarantine fallback without the full ML dependency set.
- Native Windows tests cover a quarantine/integrity/restore round trip and rejection of a static symlink/reparse-point alias where the runner permits symlink creation.
- This is functional fallback qualification and static-link rejection coverage. It does not eliminate pathname replacement races, prove descriptor-equivalent isolation, or qualify every Windows filesystem/reparse-point type. The POSIX directory-descriptor path remains the stronger boundary.

- Follow-up: the Windows pathname fallback now records the initialized `files/` directory device/inode identity and revalidates it before vault object operations. A native Windows regression renames the initialized directory, installs a replacement at the original path and verifies the fallback fails closed. This detects persistent directory replacement but does not remove the check-to-open race inherent in pathname-based operations.


## Implementation update — 2026-12-15 (Windows vault-directory symlink replacement)

- Added a Windows-only regression that replaces the initialized quarantine `files/` directory with a directory symlink and verifies the pathname fallback rejects it before opening vault objects.
- This complements the existing regular-directory replacement and static file-symlink tests.
- Residual limitation remains unchanged: pathname identity checks detect persistent replacement but cannot remove the check-to-open race without handle-relative operations or a stronger Windows-native handle design.

## Implementation update — 2026-12-15 (bounded quarantine restore)

- Quarantine restore now reads at most the configured ciphertext ceiling plus one byte, rejecting oversized objects before decryption or destination creation.
- Added a focused regression test with a reduced test limit to prove oversized ciphertext is rejected without allocating a large fixture.
- This bounds ciphertext buffering; it does not remove the documented Windows pathname check-to-open race.


## Security boundary clarification — 2026-12-15 (Windows quarantine pathname fallback)

- The Windows fallback records and rechecks the files-directory identity, rejects static symlinks, and verifies the opened object against the current pathname. These checks detect persistent replacement and many static path attacks.
- They do **not** eliminate the check-to-open race between directory validation and pathname-based file operations. A concurrent local actor able to mutate the vault directory may still race a later open, replace, rename, or unlink.
- Do not describe Windows quarantine storage as race-free or equivalent to the POSIX pinned-directory-descriptor path. Full remediation requires handle-relative Windows file operations (or another demonstrably race-free object-handle design) plus native Windows race-injection tests.
- Until that implementation is available, Windows deployments must treat the vault directory and its parent as trusted, access-controlled service state and must not grant untrusted local principals write/rename/delete rights. This operational restriction reduces exposure but is not a code-level TOCTOU fix.


## Implementation update — 2026-12-15 (restore integrity before destination creation)

- Restore now verifies the authenticated plaintext against the manifest SHA-256 before creating the destination file. It also enforces the plaintext size ceiling and creates the output with exclusive, no-follow flags.
- Removed the prior failure path that re-opened a destination pathname for hashing and could then unlink a different object if the pathname was replaced between verification and cleanup.
- Added a regression proving a manifest-hash mismatch leaves the restore destination absent.
- Boundary: destination-parent directory replacement and Windows pathname-based vault operations remain separate handle-relative hardening work; this change does not claim to eliminate all restore TOCTOU races.


## Implementation update — 2026-12-15 (extreme quarantine confidence values)

- Quarantine confidence validation now catches integer-to-float overflow during finite-number checks and rejects extreme integer scores before source staging.
- Added a regression using a 10,001-digit integer and verified the source remains unchanged with no staging artifact.
- This hardens input validation only; it does not alter the vault's encryption or restore trust model.


## Implementation update — 2026-12-15 (Windows quarantine fail-closed boundary)

- Quarantine-object reads and permanent deletion now require directory-relative no-follow operations. Platforms where the runtime cannot provide a pinned vault-directory descriptor no longer fall back to pathname-based open/stat/unlink sequences that could race a reparse-point or path replacement.
- Added a platform-capability simulation test proving integrity verification, restore and permanent deletion fail closed while the encrypted object remains unchanged.
- This deliberately reduces Windows quarantine restore/delete availability until a native handle-relative Windows adapter is implemented and tested. It is a security-preserving compatibility restriction, not a claim that Windows handle-relative support is complete.


## Implementation refinement — Windows quarantine creation verification

- Encrypted quarantine output is now verified by decrypting and hashing bytes through the same exclusive read/write file handle used to create the object. This avoids reopening a just-created pathname during the quarantine commit path and preserves safe quarantine creation on Windows.
- Windows continues to fail closed for later object reads/restores and permanent deletion until a native handle-relative no-follow adapter is implemented. Tests now explicitly verify this reduced capability and preservation of ciphertext rather than claiming a secure Windows restore round trip.


## Implementation update — 2026-12-15 (quarantine manifest parser exhaustion)

- The bounded quarantine manifest reader now normalizes JSON parser recursion exhaustion into the same fail-closed initialization error used for malformed or unreadable manifests.
- Added a deeply nested, size-bounded manifest regression. This prevents a crafted manifest from escaping the vault's controlled error boundary as an uncaught `RecursionError`.
- The 4 MiB byte limit and 10,000-entry limit remain in force; this change does not add a separate semantic nesting-depth limit for valid JSON structures.


## Security update — 2026-12-15 (quarantine manifest special-file handling)

- Manifest loading now opens with nonblocking semantics where available and validates the opened descriptor as a regular file before reading.
- This prevents a FIFO substituted for `manifest.json` from blocking vault initialization before the parser's size and structure limits can run.
- Added a POSIX FIFO regression test. Symlink rejection, pinned-directory handling, and bounded manifest parsing remain in place.
