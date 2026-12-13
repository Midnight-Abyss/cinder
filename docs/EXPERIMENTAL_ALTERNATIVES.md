# Cloud experiment map

## P0 — Security and cost guardrails
- Easy: define a storage-provider contract; keep the filesystem vault as default.
- Easy: fake-client contract tests for identity, checksum, idempotency and failure cleanup.
- Medium: opt-in S3-compatible ciphertext archive; upload only already-encrypted bytes; require TLS and private access.
- Hard: interrupted multipart, versioning, restore and cross-region failure tests.

## P1 — Scan scale
- Easy: durable scan manifest and queue envelope.
- Medium: SQS + Lambda worker with idempotency and DLQ.
- Hard: AWS Batch/ECS for heavy scans in disposable isolated compute.

## P2 — Alternatives
S3 vs Cloudflare R2 vs Backblaze B2; SQS/Lambda vs Cloudflare Queues/Workers; keep offline local mode.

## Non-absolute path
Do P0 first; then choose archive or queue based on measured need. Defer Batch until scan duration/concurrency justify it. No live sample uploads or AWS resources in this phase.

## Acceptance
No plaintext cloud upload, checksum verification, retry-safe writes, explicit opt-in, bounded objects, secret redaction and offline tests.

## Mumbai-region AWS options

- **Lambda Durable Functions** are available in ap-south-1. They can checkpoint orchestration and wait/retry without holding compute during waits; use them for scan coordination, not long-running CPU-heavy malware analysis. Keep heavy workloads on an isolated Batch/ECS worker. Official availability: https://aws.amazon.com/about-aws/whats-new/2025/12/lambda-durable-functions-14-additional-regions/.
