# Security configuration

## Quarantine encryption

Quarantine encryption now requires an operator-supplied Fernet key. The key is never derived from a directory name and plaintext fallback is disabled.

Generate a key locally:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Provide it to the process through `MALWAREFORGE_QUARANTINE_FERNET_KEY` using your operating system's secret store or a managed secret manager. Do not commit the key or place it in a browser-exposed variable.

If the key is absent or invalid, the quarantine vault refuses to start. Existing vault data encrypted with the former predictable path-derived key may need a controlled migration; do not overwrite or delete it before preserving a verified backup.

## Model checkpoints

Model checkpoints are loaded with PyTorch `weights_only=True`. Invalid or unsupported checkpoints leave the detector in an explicit `UNKNOWN` state rather than producing predictions from randomly initialised weights. Do not disable safe deserialisation to load untrusted checkpoints.

## Handling samples

- Treat malware samples as inert data; do not execute them on the host.
- Keep quarantine storage outside shared or web-served directories.
- Verify file hashes before and after restore.
- Preserve chain-of-custody metadata and restrict access to the vault.
