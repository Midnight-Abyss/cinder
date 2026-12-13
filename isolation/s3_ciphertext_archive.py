"""Opt-in S3 archive for already-encrypted quarantine payloads.

This adapter never encrypts source files. Callers must pass ciphertext produced
by QuarantineVault; local quarantine remains the default and recovery source.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any


class S3ArchiveIntegrityError(RuntimeError):
    """Raised when an archived object does not match its recorded digest."""


class S3CiphertextArchive:
    def __init__(
        self,
        client: Any,
        bucket: str,
        prefix: str = "cinder/quarantine",
        kms_key_id: str | None = None,
    ) -> None:
        if not isinstance(bucket, str) or not bucket.strip():
            raise ValueError("An S3 bucket is required")
        if not isinstance(prefix, str) or prefix.startswith("/") or ".." in prefix.split("/"):
            raise ValueError("Archive prefix must be a relative object prefix")
        if kms_key_id is not None and (not isinstance(kms_key_id, str) or not kms_key_id.strip()):
            raise ValueError("KMS key ID must be a non-empty string")
        self.client = client
        self.bucket = bucket.strip()
        self.prefix = prefix.strip("/")
        self.kms_key_id = kms_key_id

    def _object_key(self, key: str) -> str:
        if not isinstance(key, str) or not key or key.startswith("/") or "\\" in key:
            raise ValueError("Object key must be a non-empty relative key")
        parts = key.split("/")
        if any(part in {"", ".", ".."} for part in parts):
            raise ValueError("Object key contains an unsafe path segment")
        if any(not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", part) for part in parts):
            raise ValueError("Object key contains unsupported characters")
        return "/".join(part for part in (self.prefix, key) if part)

    def put_ciphertext(self, key: str, ciphertext: bytes) -> dict[str, str | None]:
        """Store ciphertext only; caller owns application-level encryption."""
        if not isinstance(ciphertext, bytes) or not ciphertext:
            raise ValueError("Ciphertext must be non-empty bytes")
        digest = hashlib.sha256(ciphertext).hexdigest()
        params = {
            "Bucket": self.bucket,
            "Key": self._object_key(key),
            "Body": ciphertext,
            "Metadata": {"sha256": digest, "content-kind": "encrypted-quarantine"},
            "ServerSideEncryption": "aws:kms" if self.kms_key_id else "AES256",
        }
        if self.kms_key_id:
            params["SSEKMSKeyId"] = self.kms_key_id
        response = self.client.put_object(**params)
        return {"key": params["Key"], "sha256": digest, "version_id": response.get("VersionId")}

    def get_ciphertext(self, key: str) -> bytes:
        response = self.client.get_object(Bucket=self.bucket, Key=self._object_key(key))
        body = response["Body"].read()
        expected = response.get("Metadata", {}).get("sha256")
        actual = hashlib.sha256(body).hexdigest()
        if not expected or not re.fullmatch(r"[0-9a-f]{64}", expected) or actual != expected:
            raise S3ArchiveIntegrityError("Archived ciphertext failed SHA-256 verification")
        return body
