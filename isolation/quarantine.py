"""
Quarantine and Isolation System for malware containment.
"""

import os
import shutil
import hashlib
import hmac
import re
import json
import time
import tarfile
import tempfile
import stat
import io
import secrets
import math
import weakref
import threading
from functools import wraps
from contextlib import contextmanager
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime


try:
    from cryptography.fernet import Fernet
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False


# Manifest input is operator-controlled persistent state; keep parsing bounded.
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_MANIFEST_ENTRIES = 10000
MAX_QUARANTINE_FILE_BYTES = 256 * 1024 * 1024
MAX_QUARANTINE_CIPHERTEXT_BYTES = 4 * ((57 + 16 * ((MAX_QUARANTINE_FILE_BYTES // 16) + 1) + 2) // 3)
MAX_MANIFEST_ENTRY_METADATA_BYTES = 64 * 1024

def _synchronized_vault_operation(method):
    """Serialize manifest and vault mutations within one process-local instance."""
    @wraps(method)
    def synchronized(self, *args, **kwargs):
        with self._operation_lock:
            return method(self, *args, **kwargs)
    return synchronized



def _validated_metadata(value):
    """Copy JSON metadata into a bounded, serialization-safe structure."""
    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > 64:
        raise ValueError("Quarantine metadata must be an object with at most 64 keys")

    budget = [0]

    def normalize(item, depth=0):
        budget[0] += 1
        if budget[0] > 512 or depth > 8:
            raise ValueError("Quarantine metadata exceeds structural limits")
        if item is None or isinstance(item, bool):
            return item
        if isinstance(item, str):
            if len(item) > 4096:
                raise ValueError("Quarantine metadata strings are limited to 4096 characters")
            return item
        if isinstance(item, int) and not isinstance(item, bool):
            if abs(item) > 2**53:
                raise ValueError("Quarantine metadata integers exceed the safe range")
            return item
        if isinstance(item, float):
            if not math.isfinite(item):
                raise ValueError("Quarantine metadata numbers must be finite")
            return item
        if isinstance(item, list):
            if len(item) > 128:
                raise ValueError("Quarantine metadata arrays are limited to 128 items")
            return [normalize(child, depth + 1) for child in item]
        if isinstance(item, dict):
            if len(item) > 64:
                raise ValueError("Quarantine metadata objects are limited to 64 keys")
            normalized = {}
            for key, child in item.items():
                if not isinstance(key, str) or not key or len(key) > 128:
                    raise ValueError("Quarantine metadata keys must be non-empty strings of at most 128 characters")
                normalized[key] = normalize(child, depth + 1)
            return normalized
        raise ValueError("Quarantine metadata must contain only JSON-compatible values")

    normalized = normalize(value)
    encoded = json.dumps(normalized, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(encoded) > MAX_MANIFEST_ENTRY_METADATA_BYTES:
        raise ValueError("Quarantine metadata exceeds the 64 KiB per-entry limit")
    return normalized


class IsolationStatus(Enum):
    QUARANTINED = "quarantined"
    RESTORED = "restored"
    DELETED = "deleted"
    FAILED = "failed"


@dataclass
class QuarantineEntry:
    entry_id: str
    original_path: str
    quarantined_path: str
    file_hash: str
    timestamp: str
    malware_type: str
    ai_score: float
    status: IsolationStatus
    metadata: Dict = field(default_factory=dict)
    
    def to_dict(self) -> Dict:
        return {
            'entry_id': self.entry_id,
            'original_path': self.original_path,
            'quarantined_path': self.quarantined_path,
            'file_hash': self.file_hash,
            'timestamp': self.timestamp,
            'malware_type': self.malware_type,
            'ai_score': self.ai_score,
            'status': self.status.value,
            'metadata': self.metadata
        }


def _prepare_private_directory(path: str) -> None:
    """Create or validate a vault directory with owner-only access.

    Final-component symlinks, non-directories and directories owned by another
    POSIX user are rejected. Existing directory permissions are tightened to
    0700 before the vault reads or writes its contents.
    """
    os.makedirs(path, mode=0o700, exist_ok=True)
    metadata = os.lstat(path)
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise RuntimeError("Quarantine vault directories must be real directories, not symlinks")
    if hasattr(os, "geteuid") and metadata.st_uid != os.geteuid():
        raise RuntimeError("Quarantine vault directory must be owned by the service user")
    if os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
        # Do not chmod arbitrary existing paths (including system directories).
        # Operators must provision the dedicated vault directories as 0700.
        raise RuntimeError("Quarantine vault directories must already have private 0700 permissions")
    verified = os.lstat(path)
    if stat.S_ISLNK(verified.st_mode) or not stat.S_ISDIR(verified.st_mode):
        raise RuntimeError("Quarantine vault directory changed during initialization")
    if os.name != "nt" and stat.S_IMODE(verified.st_mode) & 0o077:
        raise RuntimeError("Quarantine vault directory is accessible by group or other users")


class QuarantineVault:
    """
    Secure quarantine vault for suspicious/malicious files.
    
    Features:
    - Encrypted storage (Fernet AES-128-CBC)
    - Integrity verification
    - Audit logging
    - Easy restoration
    - Automatic cleanup
    """
    
    def __init__(
        self,
        vault_path: str = "quarantine_vault/",
        encryption_enabled: bool = True,
        max_size_gb: int = 50
    ):
        self._operation_lock = threading.RLock()
        self.vault_path = os.path.abspath(vault_path)
        self.encryption_enabled = encryption_enabled
        if not encryption_enabled:
            raise RuntimeError("Plaintext quarantine is disabled; encryption is mandatory.")
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("cryptography is required for encrypted quarantine storage.")
        self.max_size_bytes = max_size_gb * 1024 * 1024 * 1024
        
        # Create vault directories
        self.files_path = os.path.join(self.vault_path, "files")
        self.metadata_path = os.path.join(self.vault_path, "metadata")
        self.logs_path = os.path.join(self.vault_path, "logs")
        
        _prepare_private_directory(self.vault_path)
        for path in [self.files_path, self.metadata_path, self.logs_path]:
            _prepare_private_directory(path)
        
        # Initialize metadata storage
        self.manifest_file = os.path.join(self.metadata_path, "manifest.json")
        self._metadata_dir_fd = None
        self._metadata_dir_finalizer = None
        self._metadata_dir_closed = False
        self._files_dir_fd = None
        self._files_dir_finalizer = None
        self._files_dir_closed = False
        self._files_dir_identity = None
        supports_directory_fds = (
            os.name != "nt" and hasattr(os, "supports_dir_fd")
            and os.open in os.supports_dir_fd and hasattr(os, "O_DIRECTORY")
        )
        if supports_directory_fds:
            directory_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
            opened_descriptors = []
            try:
                for directory_path, attribute in (
                    (self.metadata_path, "_metadata_dir_fd"),
                    (self.files_path, "_files_dir_fd"),
                ):
                    descriptor = os.open(directory_path, directory_flags)
                    opened_descriptors.append(descriptor)
                    opened = os.fstat(descriptor)
                    current = os.lstat(directory_path)
                    if not stat.S_ISDIR(opened.st_mode) or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
                        raise RuntimeError("Quarantine directory changed during initialization")
                    setattr(self, attribute, descriptor)
            except BaseException:
                # Construction has not registered finalizers yet. Release every
                # descriptor acquired so far before propagating initialization failure.
                for descriptor in opened_descriptors:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
                self._metadata_dir_fd = None
                self._files_dir_fd = None
                raise
        files_metadata = (
            os.fstat(self._files_dir_fd)
            if self._files_dir_fd is not None
            else os.lstat(self.files_path)
        )
        if not stat.S_ISDIR(files_metadata.st_mode):
            raise RuntimeError("Quarantine files path must identify a directory")
        self._files_dir_identity = (files_metadata.st_dev, files_metadata.st_ino)
        if self._metadata_dir_fd is not None:
            self._metadata_dir_finalizer = weakref.finalize(self, os.close, self._metadata_dir_fd)
        if self._files_dir_fd is not None:
            self._files_dir_finalizer = weakref.finalize(self, os.close, self._files_dir_fd)
        self.manifest = self._load_manifest()
        
        # Initialize encryption cipher
        self._cipher = self._init_cipher()
        # Surface interrupted quarantine work immediately after startup. This is
        # deliberately read-only; operators decide how to recover preserved bytes.
        self.startup_recovery_report = self.recovery_report()

    @_synchronized_vault_operation
    def close(self) -> None:
        """Release pinned vault directory descriptors."""
        for attribute in ("_files_dir_finalizer", "_metadata_dir_finalizer"):
            finalizer = getattr(self, attribute, None)
            if finalizer is not None and finalizer.alive:
                finalizer()
            setattr(self, attribute, None)
        self._files_dir_fd = None
        self._metadata_dir_fd = None
        self._files_dir_closed = True
        self._metadata_dir_closed = True

    def _assert_files_directory_current(self) -> None:
        """Fail closed if the pathname no longer identifies the initialized directory."""
        if self._files_dir_closed:
            raise RuntimeError("Quarantine vault is closed")
        try:
            current = os.lstat(self.files_path)
        except OSError as exc:
            raise RuntimeError("Quarantine files directory is unavailable") from exc
        if (
            not stat.S_ISDIR(current.st_mode)
            or self._files_dir_identity != (current.st_dev, current.st_ino)
        ):
            raise RuntimeError("Quarantine files directory was replaced or moved")
        if self._files_dir_fd is not None:
            opened = os.fstat(self._files_dir_fd)
            if self._files_dir_identity != (opened.st_dev, opened.st_ino):
                raise RuntimeError("Pinned quarantine files directory identity changed")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
    
    def _init_cipher(self):
        """Load a Fernet key supplied by the operator or an external secret manager."""
        key = os.environ.get("MALWAREFORGE_QUARANTINE_FERNET_KEY", "").strip()
        if not key:
            raise RuntimeError(
                "MALWAREFORGE_QUARANTINE_FERNET_KEY is required; refusing predictable vault encryption."
            )
        try:
            return Fernet(key.encode("ascii"))
        except Exception as exc:
            raise RuntimeError("Invalid MALWAREFORGE_QUARANTINE_FERNET_KEY") from exc

    def _load_manifest(self) -> List[Dict]:
        """Load the manifest without following a manifest symlink."""
        try:
            if self._metadata_dir_fd is not None:
                flags = (
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                )
                descriptor = os.open("manifest.json", flags, dir_fd=self._metadata_dir_fd)
                with os.fdopen(descriptor, "rb") as manifest_file:
                    if not stat.S_ISREG(os.fstat(manifest_file.fileno()).st_mode):
                        raise OSError("Quarantine manifest must be a regular file")
                    raw_manifest = manifest_file.read(MAX_MANIFEST_BYTES + 1)
                    if len(raw_manifest) > MAX_MANIFEST_BYTES:
                        raise RuntimeError("Quarantine manifest exceeds the 4 MiB limit")
                    manifest = json.loads(raw_manifest.decode("utf-8"))
            else:
                flags = (
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                )
                descriptor = os.open(self.manifest_file, flags)
                with os.fdopen(descriptor, "rb") as manifest_file:
                    if not stat.S_ISREG(os.fstat(manifest_file.fileno()).st_mode):
                        raise OSError("Quarantine manifest must be a regular file")
                    raw_manifest = manifest_file.read(MAX_MANIFEST_BYTES + 1)
                    if len(raw_manifest) > MAX_MANIFEST_BYTES:
                        raise RuntimeError("Quarantine manifest exceeds the 4 MiB limit")
                    manifest = json.loads(raw_manifest.decode("utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise RuntimeError(
                f"Quarantine manifest is unreadable; refusing to initialize an empty vault: {self.manifest_file}"
            ) from exc
        if (
            not isinstance(manifest, list)
            or len(manifest) > MAX_MANIFEST_ENTRIES
            or any(not isinstance(entry, dict) for entry in manifest)
        ):
            raise RuntimeError(
                f"Quarantine manifest has an invalid or oversized structure; refusing to initialize an empty vault: {self.manifest_file}"
            )
        return manifest

    @_synchronized_vault_operation
    def _save_manifest(self):
        """Atomically persist a bounded manifest relative to a pinned directory."""
        if self._metadata_dir_closed:
            raise RuntimeError("Quarantine vault is closed")
        if not isinstance(self.manifest, list) or len(self.manifest) > MAX_MANIFEST_ENTRIES:
            raise RuntimeError("Quarantine manifest exceeds the 10000-entry limit")

        encoder = json.JSONEncoder(indent=2, ensure_ascii=True, allow_nan=False)
        chunks = []
        total_bytes = 1
        for chunk in encoder.iterencode(self.manifest):
            encoded = chunk.encode("utf-8")
            total_bytes += len(encoded)
            if total_bytes > MAX_MANIFEST_BYTES:
                raise RuntimeError("Quarantine manifest exceeds the 4 MiB limit")
            chunks.append(encoded)
        payload = b"".join(chunks) + b"\n"

        if self._metadata_dir_fd is None:
            directory = os.path.dirname(self.manifest_file)
            fd, temporary_path = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=directory)
            try:
                with os.fdopen(fd, "wb") as manifest_file:
                    manifest_file.write(payload)
                    manifest_file.flush()
                    os.fsync(manifest_file.fileno())
                os.replace(temporary_path, self.manifest_file)
                temporary_path = ""
            finally:
                if temporary_path and os.path.exists(temporary_path):
                    os.unlink(temporary_path)
            return

        temporary_name = f".manifest-{os.getpid()}-{secrets.token_hex(12)}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(temporary_name, flags, 0o600, dir_fd=self._metadata_dir_fd)
        try:
            with os.fdopen(descriptor, "wb") as manifest_file:
                descriptor = -1
                manifest_file.write(payload)
                manifest_file.flush()
                os.fsync(manifest_file.fileno())
            os.replace(
                temporary_name,
                "manifest.json",
                src_dir_fd=self._metadata_dir_fd,
                dst_dir_fd=self._metadata_dir_fd,
            )
            os.fsync(self._metadata_dir_fd)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            try:
                os.unlink(temporary_name, dir_fd=self._metadata_dir_fd)
            except FileNotFoundError:
                pass

    def _calculate_hash(self, file_path: str) -> str:
        """Calculate SHA256 hash of a file."""
        sha256_hash = hashlib.sha256()
        with open(file_path, 'rb') as f:
            for byte_block in iter(lambda: f.read(65536), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    
    def _encrypt_file(self, source: str, destination: str, expected_identity=None) -> bool:
        """Encrypt a file using Fernet AES-128-CBC.

        When called for staged quarantine, require the opened source descriptor
        to refer to the exact inode captured during staging.
        """
        if not self._cipher:
            return False
        
        descriptor = None
        created_identity = None
        try:
            source_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            source_descriptor = os.open(source, source_flags)
            with os.fdopen(source_descriptor, "rb") as source_file:
                source_stat = os.fstat(source_file.fileno())
                if expected_identity is not None and (
                    source_stat.st_dev, source_stat.st_ino
                ) != expected_identity:
                    raise ValueError("Quarantine source identity changed after staging")
                if not stat.S_ISREG(source_stat.st_mode) or source_stat.st_size > MAX_QUARANTINE_FILE_BYTES:
                    raise ValueError("Quarantine source must be a regular file within the 256 MiB limit")
                data = source_file.read(MAX_QUARANTINE_FILE_BYTES + 1)
                if len(data) > MAX_QUARANTINE_FILE_BYTES:
                    raise ValueError("Quarantine source exceeds the 256 MiB limit")

            encrypted = self._cipher.encrypt(data)

            # Exclusive creation prevents following or truncating a pre-existing
            # vault path. Track the created inode so failure cleanup cannot unlink
            # a replacement installed by another process.
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            destination_parent = os.path.dirname(os.path.abspath(destination))
            destination_name = os.path.basename(destination)
            if self._files_dir_fd is not None and destination_parent == self.files_path:
                self._assert_files_directory_current()
                descriptor = os.open(destination_name, flags, 0o600, dir_fd=self._files_dir_fd)
            else:
                descriptor = os.open(destination, flags, 0o600)
            created_stat = os.fstat(descriptor)
            created_identity = (created_stat.st_dev, created_stat.st_ino)
            with os.fdopen(descriptor, "w+b") as encrypted_file:
                descriptor = None
                encrypted_file.write(encrypted)
                encrypted_file.flush()
                os.fsync(encrypted_file.fileno())
                encrypted_file.seek(0)
                persisted_ciphertext = encrypted_file.read(
                    MAX_QUARANTINE_CIPHERTEXT_BYTES + 1
                )
                if len(persisted_ciphertext) > MAX_QUARANTINE_CIPHERTEXT_BYTES:
                    raise ValueError("Persisted quarantine ciphertext exceeds the configured limit")
                persisted_plaintext = self._cipher.decrypt(persisted_ciphertext)
                if not hmac.compare_digest(
                    hashlib.sha256(persisted_plaintext).hexdigest(),
                    hashlib.sha256(data).hexdigest(),
                ):
                    raise ValueError("Persisted quarantine object failed in-handle integrity verification")
            return True
        except Exception as exc:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            if created_identity is not None:
                try:
                    destination_parent = os.path.dirname(os.path.abspath(destination))
                    destination_name = os.path.basename(destination)
                    if self._files_dir_fd is not None and destination_parent == self.files_path:
                        current = os.stat(destination_name, dir_fd=self._files_dir_fd, follow_symlinks=False)
                        if stat.S_ISREG(current.st_mode) and (current.st_dev, current.st_ino) == created_identity:
                            os.unlink(destination_name, dir_fd=self._files_dir_fd)
                    else:
                        current = os.stat(destination, follow_symlinks=False)
                        if stat.S_ISREG(current.st_mode) and (current.st_dev, current.st_ino) == created_identity:
                            os.unlink(destination)
                except OSError:
                    pass
            print(f"Encryption error: {type(exc).__name__}")
            return False
    
    def _decrypt_file(self, source: str, destination: str) -> bool:
        """Decrypt a quarantined file; never copy encrypted bytes as plaintext."""
        if not self._cipher:
            return False

        try:
            source_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            source_descriptor = os.open(source, source_flags)
            with os.fdopen(source_descriptor, "rb") as encrypted_file:
                encrypted_stat = os.fstat(encrypted_file.fileno())
                if (
                    not stat.S_ISREG(encrypted_stat.st_mode)
                    or encrypted_stat.st_size > MAX_QUARANTINE_CIPHERTEXT_BYTES
                ):
                    raise ValueError("Quarantine ciphertext exceeds the bounded input limit")
                encrypted = encrypted_file.read(MAX_QUARANTINE_CIPHERTEXT_BYTES + 1)
                if len(encrypted) > MAX_QUARANTINE_CIPHERTEXT_BYTES:
                    raise ValueError("Quarantine ciphertext exceeds the bounded input limit")
            decrypted = self._cipher.decrypt(encrypted)
            if len(decrypted) > MAX_QUARANTINE_FILE_BYTES:
                raise ValueError("Decrypted quarantine file exceeds the 256 MiB limit")
            with open(destination, "xb") as output_file:
                output_file.write(decrypted)
            return True
        except Exception as exc:
            print(f"Decryption error: {exc}")
            return False

    def _generate_entry_id(self, file_path: str) -> str:
        """Generate unique entry ID."""
        timestamp = str(time.time())
        material = f"{file_path}-{timestamp}".encode()
        return hashlib.sha256(material).hexdigest()[:16]
    
    @_synchronized_vault_operation
    def quarantine_file(
        self,
        file_path: str,
        malware_type: str = "unknown",
        ai_score: float = 0.0,
        metadata: Optional[Dict] = None,
        expected_sha256: Optional[str] = None
    ) -> Optional[QuarantineEntry]:
        """
        Quarantine a suspicious file.
        
        Args:
            file_path: Path to file to quarantine
            malware_type: Classification of malware
            ai_score: AI confidence score
            metadata: Additional metadata
        
        Returns:
            QuarantineEntry if successful, None otherwise
        """
        # Validate all caller-controlled manifest fields before moving source bytes.
        try:
            metadata = _validated_metadata(metadata)
        except (TypeError, ValueError) as exc:
            print(f"Invalid quarantine metadata: {type(exc).__name__}")
            return None
        if not isinstance(malware_type, str) or not malware_type.strip() or len(malware_type) > 128:
            print("Invalid quarantine malware classification")
            return None
        try:
            valid_ai_score = (
                isinstance(ai_score, (int, float))
                and not isinstance(ai_score, bool)
                and math.isfinite(ai_score)
                and 0.0 <= ai_score <= 1.0
            )
        except OverflowError:
            valid_ai_score = False
        if not valid_ai_score:
            print("Invalid quarantine AI score")
            return None

        # Resolve the source and reject symlinks/non-regular files.
        if os.path.islink(file_path):
            print("Refusing to quarantine a symbolic link")
            return None
        file_path = os.path.realpath(os.path.abspath(file_path))

        if not os.path.isfile(file_path):
            print(f"File not found: {file_path}")
            return None
        
        # Check vault size
        vault_size = self._get_vault_size()
        file_size = os.path.getsize(file_path)
        if file_size > MAX_QUARANTINE_FILE_BYTES:
            print("File exceeds the 256 MiB per-file quarantine limit")
            return None

        if vault_size + file_size > self.max_size_bytes:
            print("Vault size limit reached")
            return None
        
        # Generate entry
        entry_id = self._generate_entry_id(file_path)
        timestamp = datetime.now().isoformat()
        
        # Calculate file hash
        file_hash = self._calculate_hash(file_path)
        if expected_sha256 is not None:
            if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256):
                print("Invalid expected SHA-256; refusing quarantine")
                return None
            if not hmac.compare_digest(file_hash, expected_sha256.lower()):
                print("Source hash differs from analyzed snapshot; refusing quarantine")
                return None
        
        # Determine quarantine path
        ext = os.path.splitext(file_path)[1]
        quarantined_name = f"{entry_id}{ext}"
        quarantined_path = os.path.join(self.files_path, quarantined_name)
        
        # Atomically move the pathname into a same-directory staging slot before
        # encrypting or deleting anything. The rename captures one directory entry;
        # we then hash the staged inode and compare it with the analyzed snapshot.
        # A concurrent replacement at the original pathname is never unlinked.
        staging_fd = None
        staging_path = None
        source_staged = False
        manifest_persisted = False
        entry = None
        try:
            staging_fd, staging_path = tempfile.mkstemp(
                prefix=".quarantine-stage-",
                dir=os.path.dirname(file_path) or ".",
            )
            os.close(staging_fd)
            staging_fd = None
            os.replace(file_path, staging_path)
            source_staged = True

            staged_stat = os.stat(staging_path, follow_symlinks=False)
            if not stat.S_ISREG(staged_stat.st_mode):
                raise RuntimeError("Staged source is not a regular file")

            staged_hash = self._calculate_hash(staging_path)
            if not hmac.compare_digest(staged_hash, file_hash):
                # Do not overwrite a path that another process may have created.
                try:
                    os.link(staging_path, file_path, follow_symlinks=False)
                    os.unlink(staging_path)
                    staging_path = None
                    source_staged = False
                except FileExistsError:
                    # Preserve the captured bytes in the staging slot for operator recovery.
                    pass
                print("Source changed before atomic staging; no replacement path was removed")
                return None

            if expected_sha256 is not None and not hmac.compare_digest(staged_hash, expected_sha256.lower()):
                try:
                    os.link(staging_path, file_path, follow_symlinks=False)
                    os.unlink(staging_path)
                    staging_path = None
                except FileExistsError:
                    pass
                print("Staged source differs from analyzed snapshot; refusing quarantine")
                return None

            staged_identity = (staged_stat.st_dev, staged_stat.st_ino)
            if not self._encrypt_file(
                staging_path, quarantined_path, expected_identity=staged_identity
            ):
                raise RuntimeError("Source encryption failed")

            if not hmac.compare_digest(self._calculate_hash(staging_path), staged_hash):
                try:
                    os.remove(quarantined_path)
                except OSError:
                    pass
                try:
                    os.link(staging_path, file_path, follow_symlinks=False)
                    os.unlink(staging_path)
                    staging_path = None
                    source_staged = False
                except FileExistsError:
                    print(f"Recovery required: changed staged source retained at {staging_path}")
                raise RuntimeError("Staged source changed during encryption; source was preserved")

            # _encrypt_file verifies the persisted ciphertext through the same
            # exclusive creation handle. Do not reopen the pathname here: on
            # platforms without directory-relative no-follow support that would
            # reintroduce a path replacement race before the manifest commit.

            entry = QuarantineEntry(
                entry_id=entry_id,
                original_path=file_path,
                quarantined_path=quarantined_path,
                file_hash=staged_hash,
                timestamp=timestamp,
                malware_type=malware_type,
                ai_score=ai_score,
                status=IsolationStatus.QUARANTINED,
                metadata={**(metadata or {}), "staging_path": staging_path},
            )

            # Persist recovery information before removing the staged source.
            self.manifest.append(entry.to_dict())
            self._save_manifest()
            # This is the commit point: after it, recovery must preserve
            # the manifest-backed encrypted object and any remaining staged bytes.
            manifest_persisted = True
            try:
                self._log_action("QUARANTINE_STAGED", entry.to_dict())
            except Exception:
                # The manifest and encrypted copy are already durable. Keep the
                # captured source in its staging slot rather than rolling it back
                # while leaving a manifest entry that claims quarantine succeeded.
                entry.status = IsolationStatus.FAILED
                self._update_entry(entry.to_dict())
                print("Quarantine is recoverable, but staged audit logging failed; source retained for operator recovery")
                return entry

            try:
                os.unlink(staging_path)
                staging_path = None
                source_staged = False
                entry.metadata["staging_path"] = None
                self._update_entry(entry.to_dict())
            except OSError:
                entry.status = IsolationStatus.FAILED
                self._update_entry(entry.to_dict())
                print("Encrypted snapshot is valid, but staged source cleanup failed; recovery is required")
                return entry

            try:
                self._log_action("QUARANTINE", entry.to_dict())
            except Exception:
                entry.status = IsolationStatus.FAILED
                self._update_entry(entry.to_dict())
                print("Encrypted snapshot is valid, but final audit logging failed; operator review is required")
                return entry

            return entry

        except Exception as e:
            if staging_fd is not None:
                try:
                    os.close(staging_fd)
                except OSError:
                    pass
            if manifest_persisted:
                # Once the manifest references the encrypted object, never
                # silently roll the source back. Preserve any staged bytes and
                # mark the in-memory entry failed for operator reconciliation.
                if entry is not None:
                    entry.status = IsolationStatus.FAILED
                    try:
                        self._update_entry(entry.to_dict())
                    except Exception:
                        pass
                if staging_path and os.path.lexists(staging_path):
                    print(f"Recovery required: manifest-backed staged source retained at {staging_path}")
                print(f"Quarantine requires operator recovery: {e}")
                return entry

            if staging_path and os.path.lexists(staging_path):
                if not source_staged:
                    try:
                        os.unlink(staging_path)
                    except OSError:
                        pass
                else:
                    try:
                        # Restore without replacing a path another process created.
                        os.link(staging_path, file_path, follow_symlinks=False)
                        os.unlink(staging_path)
                    except FileExistsError:
                        print(f"Recovery required: staged source retained at {staging_path}")
                    except OSError as recovery_error:
                        print(f"Recovery required: staged source retained at {staging_path}: {recovery_error}")
            print(f"Quarantine error: {e}")
            return None
    
    @_synchronized_vault_operation
    def recovery_report(self) -> List[Dict]:
        """Inspect manifest-backed quarantine recovery state without changing files.

        The report intentionally omits filesystem paths. It never restores,
        deletes, decrypts, or otherwise mutates a sample; operators must review
        every entry marked as requiring recovery.
        """
        report = []
        for entry in self.manifest:
            status = entry.get("status")
            if status not in {IsolationStatus.QUARANTINED.value, IsolationStatus.FAILED.value}:
                continue

            metadata = entry.get("metadata")
            metadata = metadata if isinstance(metadata, dict) else {}
            original_path = entry.get("original_path")
            staging_path = metadata.get("staging_path")
            expected_hash = entry.get("file_hash", "")
            staging_present = False
            staging_matches_manifest = False

            if isinstance(staging_path, str) and staging_path and isinstance(original_path, str):
                try:
                    original_parent = os.path.dirname(os.path.abspath(original_path))
                    staging_absolute = os.path.abspath(staging_path)
                    staging_is_expected = (
                        os.path.dirname(staging_absolute) == original_parent
                        and os.path.basename(staging_absolute).startswith(".quarantine-stage-")
                    )
                    if staging_is_expected and os.path.lexists(staging_absolute):
                        staged_stat = os.stat(staging_absolute, follow_symlinks=False)
                        staging_present = stat.S_ISREG(staged_stat.st_mode)
                        if staging_present and re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash):
                            staging_matches_manifest = hmac.compare_digest(
                                self._calculate_hash(staging_absolute), expected_hash.lower()
                            )
                except OSError:
                    staging_present = False
                    staging_matches_manifest = False

            encrypted_present = False
            try:
                # Use the same pinned-directory/no-follow open path as integrity
                # verification. A pathname-only stat could report a replacement
                # directory's attacker-controlled object as a valid vault object.
                with self._open_quarantine_object(entry) as (_encrypted_file, encrypted_stat):
                    encrypted_present = (
                        stat.S_ISREG(encrypted_stat.st_mode)
                        and encrypted_stat.st_size <= MAX_QUARANTINE_CIPHERTEXT_BYTES
                    )
            except (OSError, RuntimeError, ValueError):
                encrypted_present = False

            needs_review = (
                status == IsolationStatus.FAILED.value
                or staging_present
                or not encrypted_present
            )
            report.append({
                "entry_id": entry.get("entry_id"),
                "status": status,
                "staging_present": staging_present,
                "staging_matches_manifest": staging_matches_manifest,
                "encrypted_present": encrypted_present,
                "needs_operator_review": needs_review,
            })
        # Discover staging files left behind before a manifest commit. This is
        # read-only: no sample is moved, deleted, decrypted, or restored.
        known_staging = {
            os.path.abspath(item["metadata"]["staging_path"])
            for item in self.manifest
            if isinstance(item.get("metadata"), dict)
            and isinstance(item["metadata"].get("staging_path"), str)
            and item["metadata"].get("staging_path")
        }
        inspected_parents = set()
        for item in self.manifest:
            original_path = item.get("original_path")
            if not isinstance(original_path, str) or not original_path:
                continue
            parent = os.path.dirname(os.path.abspath(original_path)) or os.curdir
            if parent in inspected_parents:
                continue
            inspected_parents.add(parent)
            try:
                with os.scandir(parent) as children:
                    for child in children:
                        if child.name.startswith(".quarantine-stage-") and child.is_file(follow_symlinks=False):
                            staged_path = os.path.abspath(child.path)
                            if staged_path not in known_staging:
                                report.append({
                                    "entry_id": None,
                                    "status": "orphaned_staging",
                                    "staging_present": True,
                                    "staging_matches_manifest": False,
                                    "encrypted_present": False,
                                    "needs_operator_review": True,
                                })
            except OSError:
                continue
        return report

    @_synchronized_vault_operation
    def recover_staged_source(
        self,
        entry_id: str,
        *,
        expected_sha256: str,
        operator_approved: bool = False,
    ) -> bool:
        """Restore a manifest-bound staged original after explicit operator approval.

        This method never overwrites an existing destination. It requires the
        caller to repeat the expected SHA-256 and explicitly approve recovery.
        The staged file is hard-linked to the original path first, preserving
        the staged copy until the manifest and audit record have been saved.
        """
        if operator_approved is not True:
            print("Staged-source recovery requires explicit operator approval")
            return False
        if not isinstance(expected_sha256, str) or not re.fullmatch(
            r"[0-9a-fA-F]{64}", expected_sha256
        ):
            print("A valid expected SHA-256 is required")
            return False

        entry = self._get_entry(entry_id)
        if not isinstance(entry, dict) or entry.get("status") != IsolationStatus.FAILED.value:
            print("Only failed quarantine entries can use staged-source recovery")
            return False
        if not hmac.compare_digest(str(entry.get("file_hash", "")).lower(), expected_sha256.lower()):
            print("Operator-supplied SHA-256 does not match the manifest")
            return False

        metadata = entry.get("metadata")
        metadata = metadata if isinstance(metadata, dict) else {}
        staging_path = metadata.get("staging_path")
        original_path = entry.get("original_path")
        if not isinstance(staging_path, str) or not staging_path or not isinstance(original_path, str) or not original_path:
            print("Manifest does not identify a staged source and original path")
            return False

        original_absolute = os.path.abspath(original_path)
        staging_absolute = os.path.abspath(staging_path)
        original_parent = os.path.dirname(original_absolute)
        if (
            os.path.dirname(staging_absolute) != original_parent
            or not os.path.basename(staging_absolute).startswith(".quarantine-stage-")
        ):
            print("Staging path is outside the expected original directory")
            return False

        try:
            if os.path.lexists(original_absolute):
                print("Recovery destination already exists; refusing to overwrite")
                return False
            staged_stat = os.stat(staging_absolute, follow_symlinks=False)
            if not stat.S_ISREG(staged_stat.st_mode):
                print("Staged source is not a regular file")
                return False
            staged_hash = self._calculate_hash(staging_absolute)
            if not hmac.compare_digest(staged_hash, expected_sha256.lower()):
                print("Staged source hash does not match the approved manifest hash")
                return False

            # link() is atomic and fails if the destination already exists.
            os.link(staging_absolute, original_absolute, follow_symlinks=False)
            if not hmac.compare_digest(self._calculate_hash(original_absolute), expected_sha256.lower()):
                print("Recovered source failed post-link integrity verification")
                return False

            entry["status"] = IsolationStatus.RESTORED.value
            entry["metadata"] = {
                **metadata,
                "staging_path": None,
                "staged_source_recovered": True,
            }
            self._update_entry(entry)
            self._log_action("RECOVER_STAGED_SOURCE", entry)

            # Remove the extra staging link only after durable manifest and audit
            # updates. If cleanup fails, read-only orphan discovery reports it.
            os.unlink(staging_absolute)
            return True
        except FileExistsError:
            print("Recovery destination appeared concurrently; refusing to overwrite")
            return False
        except OSError as exc:
            print(f"Staged-source recovery failed; preserved bytes remain available: {exc}")
            return False

    def _validated_quarantine_path(self, entry_data: Dict) -> str:
        """Resolve only regular quarantine objects directly inside the vault.

        Manifest contents are mutable local data, not trusted filesystem paths.
        Requiring a direct child and rejecting symlinks prevents manifest path
        traversal into arbitrary host files.
        """
        raw_path = entry_data.get("quarantined_path")
        if not isinstance(raw_path, str) or not raw_path:
            raise ValueError("Quarantine manifest entry has no valid object path")
        candidate = os.path.abspath(raw_path)
        if os.path.dirname(candidate) != self.files_path:
            raise ValueError("Quarantine object is outside the vault files directory")
        name = os.path.basename(candidate)
        try:
            self._assert_files_directory_current()
            metadata = os.stat(name, dir_fd=self._files_dir_fd, follow_symlinks=False) if self._files_dir_fd is not None else os.lstat(candidate)
        except (OSError, RuntimeError) as exc:
            raise ValueError("Quarantine object is unavailable") from exc
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("Quarantine object must be a regular file")
        return candidate

    @contextmanager
    def _open_quarantine_object(self, entry_data: Dict):
        """Open a manifest object by directory-relative descriptor, never by a re-used path.

        O_NOFOLLOW rejects a symlink at the final component. Where dir_fd is
        supported, the vault directory is opened once and the object is opened
        relative to that stable directory descriptor. The yielded descriptor
        remains bound to the opened inode if its pathname is later replaced.
        """
        path = self._validated_quarantine_path(entry_data)
        name = os.path.basename(path)
        directory_fd = None
        object_fd = None
        try:
            nofollow = getattr(os, "O_NOFOLLOW", 0)
            if self._files_dir_fd is None:
                # Windows and other platforms without dir_fd support cannot
                # provide the same directory-anchored no-follow guarantee via
                # this pathname fallback. Fail closed rather than claim race
                # resistance that the platform adapter does not implement.
                raise RuntimeError(
                    "Quarantine object reads require directory-relative no-follow support"
                )
            self._assert_files_directory_current()
            object_fd = os.open(name, os.O_RDONLY | nofollow, dir_fd=self._files_dir_fd)
            current = os.stat(name, dir_fd=self._files_dir_fd, follow_symlinks=False)

            opened = os.fstat(object_fd)
            if not stat.S_ISREG(opened.st_mode):
                raise ValueError("Quarantine object must be a regular file")
            if not stat.S_ISREG(current.st_mode) or (
                opened.st_dev, opened.st_ino
            ) != (current.st_dev, current.st_ino):
                raise ValueError("Quarantine object changed while it was being opened")

            file_object = os.fdopen(object_fd, "rb")
            object_fd = None
            try:
                yield file_object, opened
            finally:
                file_object.close()
        finally:
            if object_fd is not None:
                os.close(object_fd)
            if directory_fd is not None:
                os.close(directory_fd)

    def _decrypt_quarantine_object(
        self, entry_data: Dict, destination: str, expected_sha256: Optional[str] = None
    ) -> bool:
        """Verify decrypted bytes before creating an exclusive restore destination."""
        try:
            with self._open_quarantine_object(entry_data) as (encrypted_file, _metadata):
                encrypted = encrypted_file.read(MAX_QUARANTINE_CIPHERTEXT_BYTES + 1)
            if len(encrypted) > MAX_QUARANTINE_CIPHERTEXT_BYTES:
                raise ValueError("Quarantine ciphertext exceeds the configured size limit")
            decrypted = self._cipher.decrypt(encrypted)
            if len(decrypted) > MAX_QUARANTINE_FILE_BYTES:
                raise ValueError("Decrypted quarantine file exceeds the 256 MiB limit")
            if expected_sha256 is not None:
                if not isinstance(expected_sha256, str) or re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256) is None:
                    raise ValueError("Invalid expected restore SHA-256")
                actual_sha256 = hashlib.sha256(decrypted).hexdigest()
                if not hmac.compare_digest(actual_sha256, expected_sha256.lower()):
                    raise ValueError("Decrypted quarantine content does not match the manifest hash")

            # Authenticate and hash the complete plaintext before creating any
            # destination. A failed integrity check therefore cannot trigger
            # cleanup against a pathname that an attacker may have replaced.
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(destination, flags, 0o600)
            with os.fdopen(descriptor, "wb") as output_file:
                output_file.write(decrypted)
                output_file.flush()
                os.fsync(output_file.fileno())
            return True
        except Exception as exc:
            print(f"Decryption error: {type(exc).__name__}")
            return False

    @_synchronized_vault_operation
    def restore_file(self, entry_id: str, target_path: Optional[str] = None) -> bool:
        """
        Restore a quarantined file.
        
        Args:
            entry_id: Quarantine entry ID
            target_path: Optional specific restore location
        
        Returns:
            True if successful
        """
        entry_data = self._get_entry(entry_id)
        if not entry_data:
            print(f"Entry not found: {entry_id}")
            return False
        
        try:
            if target_path is None:
                target_path = entry_data['original_path']
            
            target_path = os.path.abspath(target_path)
            if os.path.exists(target_path):
                print("Restore target already exists; refusing to overwrite")
                return False

            # Decrypt through an opened, no-follow descriptor rather than reopening
            # a pathname after validation.
            os.makedirs(os.path.dirname(target_path), exist_ok=True)
            if not self._decrypt_quarantine_object(
                entry_data, target_path, expected_sha256=entry_data.get("file_hash")
            ):
                return False
            
            # Update manifest
            entry_data['status'] = IsolationStatus.RESTORED.value
            self._update_entry(entry_data)
            
            # Log action
            self._log_action("RESTORE", entry_data)
            
            return True
            
        except Exception as e:
            print(f"Restore error: {e}")
            return False
    
    def _unlink_quarantine_object(self, entry_data: Dict) -> None:
        """Unlink a validated vault object relative to the pinned files directory."""
        path = self._validated_quarantine_path(entry_data)
        name = os.path.basename(path)
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        self._assert_files_directory_current()
        directory_fd = self._files_dir_fd
        object_fd = None
        try:
            if directory_fd is None:
                raise RuntimeError(
                    "Permanent quarantine deletion requires directory-relative no-follow support"
                )
            object_fd = os.open(name, os.O_RDONLY | nofollow, dir_fd=directory_fd)
            opened = os.fstat(object_fd)
            current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if not stat.S_ISREG(opened.st_mode) or not stat.S_ISREG(current.st_mode):
                raise ValueError("Quarantine object must be a regular file")
            if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
                raise ValueError("Quarantine object changed while deletion was being prepared")
            if directory_fd is not None:
                os.unlink(name, dir_fd=directory_fd)
                os.fsync(directory_fd)
            else:
                os.unlink(path)
        finally:
            if object_fd is not None:
                os.close(object_fd)

    @_synchronized_vault_operation
    def delete_file(self, entry_id: str, permanent: bool = False) -> bool:
        """
        Delete a quarantined file.
        
        Args:
            entry_id: Quarantine entry ID
            permanent: If True, delete permanently; otherwise just remove from vault
        
        Returns:
            True if successful
        """
        entry_data = self._get_entry(entry_id)
        if not entry_data:
            return False
        
        try:
            if permanent:
                # Permanently delete the file
                self._unlink_quarantine_object(entry_data)
            
            # Update manifest
            entry_data['status'] = IsolationStatus.DELETED.value
            self._update_entry(entry_data)
            
            # Log action
            self._log_action("DELETE", entry_data)
            
            return True
            
        except Exception as e:
            print(f"Delete error: {e}")
            return False
    
    @_synchronized_vault_operation
    def _get_entry(self, entry_id: str) -> Optional[Dict]:
        """Get entry from manifest."""
        for entry in self.manifest:
            if entry['entry_id'] == entry_id:
                return entry
        return None
    
    @_synchronized_vault_operation
    def _update_entry(self, entry_data: Dict):
        """Update entry in manifest."""
        for i, entry in enumerate(self.manifest):
            if entry['entry_id'] == entry_data['entry_id']:
                self.manifest[i] = entry_data
                break
        self._save_manifest()
    
    def _get_vault_size(self) -> int:
        """Get current vault size in bytes."""
        total = 0
        self._assert_files_directory_current()
        if self._files_dir_fd is not None:
            for name in os.listdir(self._files_dir_fd):
                try:
                    metadata = os.stat(name, dir_fd=self._files_dir_fd, follow_symlinks=False)
                    if stat.S_ISREG(metadata.st_mode):
                        total += metadata.st_size
                except OSError:
                    continue
            return total
        for name in os.listdir(self.files_path):
            try:
                metadata = os.stat(os.path.join(self.files_path, name), follow_symlinks=False)
                if stat.S_ISREG(metadata.st_mode):
                    total += metadata.st_size
            except OSError:
                continue
        return total
    
    @_synchronized_vault_operation
    def _log_action(self, action: str, entry: Dict):
        """Append one bounded, no-follow, durable audit record."""
        if not isinstance(action, str) or not action or len(action) > 64:
            raise ValueError("Invalid quarantine audit action")
        entry_id = entry.get("entry_id")
        original_path = entry.get("original_path")
        file_hash = entry.get("file_hash")
        if (
            not isinstance(entry_id, str) or len(entry_id) > 128
            or not isinstance(original_path, str) or len(original_path) > 4096
            or not isinstance(file_hash, str) or re.fullmatch(r"[0-9a-f]{64}", file_hash) is None
        ):
            raise ValueError("Invalid quarantine audit fields")
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "action": action,
            "entry_id": entry_id,
            "original_path": original_path,
            "file_hash": file_hash,
        }
        payload = (json.dumps(log_entry, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        if len(payload) > 8192:
            raise ValueError("Quarantine audit record exceeds the 8 KiB limit")
        log_file = os.path.join(
            self.logs_path, f"quarantine_{datetime.now().strftime('%Y%m%d')}.log"
        )
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(log_file, flags, 0o600)
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise RuntimeError("Quarantine audit log must be a regular file")
            if os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
                os.fchmod(descriptor, 0o600)
            remaining = memoryview(payload)
            while remaining:
                written = os.write(descriptor, remaining)
                if written <= 0:
                    raise OSError("Quarantine audit log write made no progress")
                remaining = remaining[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    
    def list_quarantined(self) -> List[Dict]:
        """List all quarantined files."""
        return [e for e in self.manifest if e['status'] == IsolationStatus.QUARANTINED.value]
    
    @_synchronized_vault_operation
    def verify_integrity(self, entry_id: str) -> bool:
        """Verify integrity of a quarantined file."""
        entry_data = self._get_entry(entry_id)
        if not entry_data:
            return False
        
        try:
            # Read and decrypt from the opened inode. A pathname replacement
            # after open cannot redirect this integrity check to another file.
            with self._open_quarantine_object(entry_data) as (encrypted_file, _metadata):
                plaintext = self._cipher.decrypt(encrypted_file.read())
            current_hash = hashlib.sha256(plaintext).hexdigest()
            return hmac.compare_digest(current_hash, entry_data['file_hash'])
        except Exception:
            return False
    
    def export_evidence(self, entry_id: str, export_path: str) -> bool:
        """Export quarantined file as evidence archive."""
        entry_data = self._get_entry(entry_id)
        if not entry_data:
            return False
        
        try:
            if not isinstance(entry_id, str) or re.fullmatch(r"[A-Za-z0-9_-]{1,64}", entry_id) is None:
                raise ValueError("Invalid quarantine entry ID")
            with self._open_quarantine_object(entry_data) as (sample_file, metadata):
                encrypted_payload = sample_file.read()
                plaintext = self._cipher.decrypt(encrypted_payload)
                if not hmac.compare_digest(
                    hashlib.sha256(plaintext).hexdigest(), entry_data['file_hash']
                ):
                    raise ValueError("Quarantine object does not match the manifest hash")
                sample_file.seek(0)

                metadata_payload = json.dumps(entry_data, indent=2).encode("utf-8")
                # Evidence exports must never truncate or follow an existing path.
                # Exclusive creation also makes retries explicit instead of
                # silently replacing previously collected evidence.
                export_fd = os.open(
                    export_path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                export_stat = os.fstat(export_fd)
                try:
                    with os.fdopen(export_fd, "wb") as export_file:
                        export_fd = -1
                        with tarfile.open(fileobj=export_file, mode="w:gz") as tar:
                            metadata_info = tarfile.TarInfo(f"{entry_id}/metadata.json")
                            metadata_info.size = len(metadata_payload)
                            tar.addfile(metadata_info, io.BytesIO(metadata_payload))

                            sample_info = tarfile.TarInfo(f"{entry_id}/sample")
                            sample_info.size = metadata.st_size
                            tar.addfile(sample_info, sample_file)
                        export_file.flush()
                        os.fsync(export_file.fileno())
                except Exception:
                    try:
                        current = os.stat(export_path, follow_symlinks=False)
                        if (
                            stat.S_ISREG(current.st_mode)
                            and (current.st_dev, current.st_ino) == (export_stat.st_dev, export_stat.st_ino)
                        ):
                            os.unlink(export_path)
                    except OSError:
                        pass
                    raise
                finally:
                    if export_fd >= 0:
                        os.close(export_fd)

            return True
        except Exception as e:
            print(f"Export error: {type(e).__name__}")
            return False


if __name__ == "__main__":
    # Demo usage
    vault = QuarantineVault(vault_path="/tmp/test_vault")
    
    # Quarantine a file (would need real file in practice)
    print("Quarantine system initialized")
    print(f"Vault path: {vault.vault_path}")
    print(f"Manifest entries: {len(vault.manifest)}")
