"""
Recursive file system scanner with parallel processing.
"""

import os
import time
from typing import List, Set, Optional, Callable
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor, as_completed
from enum import Enum
import hashlib
import math
import stat
import tempfile


class ScanPriority(Enum):
    LOW = 1
    NORMAL = 2
    HIGH = 3


@dataclass
class ScanResult:
    file_path: str
    size: int
    extension: str
    scan_time: float
    status: str = "pending"
    signatures: List[dict] = field(default_factory=list)
    ai_score: float = 0.0
    ai_classification: str = "unknown"
    error: Optional[str] = None
    sha256: Optional[str] = None


@dataclass
class ScanStats:
    total_files: int = 0
    scanned_files: int = 0
    malicious: int = 0
    suspicious: int = 0
    inconclusive: int = 0
    clean: int = 0
    errors: int = 0
    start_time: float = 0.0
    end_time: float = 0.0
    
    @property
    def duration(self) -> float:
        return self.end_time - self.start_time
    
    @property
    def files_per_second(self) -> float:
        if self.duration > 0:
            return self.scanned_files / self.duration
        return 0.0


class ExclusionManager:
    """Manages path exclusions for scanning."""
    
    def __init__(self):
        self.exclusions: Set[str] = set()
        self.exclusion_patterns: List[str] = []
        self._load_defaults()
    
    def _load_defaults(self):
        """Load default system exclusions."""
        default_exclusions = {
            # System directories
            '/System',
            '/proc',
            '/sys',
            '/dev',
            '/run',
            '/tmp',
            # Windows specific
            'C:\\Windows\\System32\\config',
            'C:\\Windows\\System32\\Drivers',
            'C:\\Windows\\System32\\wine',
            # macOS
            '/System/Library',
            '/Library/Caches',
            # Common temp/cache paths
            'node_modules',
            '.git',
            '__pycache__',
            '.cache',
            'Thumbs.db',
            'desktop.ini'
        }
        self.exclusions.update(default_exclusions)
    
    def add_exclusion(self, path: str):
        """Add a path or pattern to exclusions."""
        if '*' in path or '?' in path:
            self.exclusion_patterns.append(path)
        else:
            self.exclusions.add(os.path.normpath(path))
    
    def remove_exclusion(self, path: str):
        """Remove an exclusion."""
        normalized = os.path.normpath(path)
        self.exclusions.discard(normalized)
        self.exclusion_patterns = [p for p in self.exclusion_patterns if p != path]
    
    def should_exclude(self, path: str) -> bool:
        """Match exclusions by path ancestry or exact component, never substring."""
        normalized = os.path.normpath(path)
        candidate = os.path.abspath(normalized)
        components = {
            os.path.normcase(part)
            for part in normalized.replace("\\", os.sep).split(os.sep)
            if part
        }

        for exclusion in self.exclusions:
            excluded = os.path.normpath(exclusion)
            if os.path.isabs(excluded):
                try:
                    excluded_absolute = os.path.abspath(excluded)
                    common = os.path.commonpath((candidate, excluded_absolute))
                    if os.path.normcase(common) == os.path.normcase(excluded_absolute):
                        return True
                except ValueError:
                    # Different Windows drives cannot share a common path.
                    continue
            elif os.path.normcase(excluded) in components:
                return True

        import fnmatch
        for pattern in self.exclusion_patterns:
            if fnmatch.fnmatch(normalized, pattern) or fnmatch.fnmatch(os.path.basename(normalized), pattern):
                return True

        return False


class RecursiveScanner:
    """
    High-performance recursive file system scanner.
    
    Features:
    - Parallel file processing
    - Progress tracking
    - Exclusion management
    - File type filtering
    - Size limits
    """
    
    def __init__(
        self,
        max_workers: int = 8,
        max_file_size: int = 100 * 1024 * 1024,  # 100MB
        follow_symlinks: bool = False,
        timeout_per_file: float = 30.0
    ):
        if not isinstance(max_workers, int) or isinstance(max_workers, bool) or max_workers < 1:
            raise ValueError("max_workers must be a positive integer")
        if not isinstance(max_file_size, int) or isinstance(max_file_size, bool) or max_file_size < 1:
            raise ValueError("max_file_size must be a positive integer")
        if (
            not isinstance(timeout_per_file, (int, float))
            or isinstance(timeout_per_file, bool)
            or not math.isfinite(timeout_per_file)
            or timeout_per_file <= 0
        ):
            raise ValueError("timeout_per_file must be a positive finite number")

        self.max_workers = max_workers
        self.max_file_size = max_file_size
        self.follow_symlinks = follow_symlinks
        self.timeout_per_file = float(timeout_per_file)
        self.exclusion_manager = ExclusionManager()
        
        # Default extensions to scan
        self.target_extensions = {
            '.exe', '.dll', '.sys', '.ocx', '.scr', '.pif', '.com',
            '.msi', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jse',
            '.vbe', '.wsf', '.wsh', '.jar', '.app', '.dmg', '.pkg',
            '.deb', '.rpm', '.apk', '.ipa', '.xap', '.doc', '.docx',
            '.xls', '.xlsx', '.ppt', '.pptx', '.pdf', '.rtf', '.odt',
            '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.xz',
            '.iso', '.img', '.dmg', '.vmdk', '.vhd', '.vhdx'
        }
        
        self.scan_extensions = True
        self.stats = ScanStats()
        self._cancel_requested = False
        self._progress_callback: Optional[Callable] = None
    
    def set_progress_callback(self, callback: Callable[[ScanStats], None]):
        """Set callback for progress updates."""
        self._progress_callback = callback
    
    def request_cancel(self):
        """Request scan cancellation."""
        self._cancel_requested = True
    
    def add_exclusion(self, path: str):
        """Add exclusion path."""
        self.exclusion_manager.add_exclusion(path)
    
    def remove_exclusion(self, path: str):
        """Remove exclusion path."""
        self.exclusion_manager.remove_exclusion(path)
    
    def scan_directory(
        self,
        root_path: str,
        scan_callback: Optional[Callable[[str], dict]] = None,
        scan_snapshot_callback: Optional[Callable[[str, str, str], dict]] = None
    ) -> List[ScanResult]:
        """
        Scan a directory recursively.
        
        Args:
            root_path: Starting directory
            scan_callback: Function to analyze each file
        
        Returns:
            List of ScanResult objects
        """
        if scan_callback is not None and scan_snapshot_callback is not None:
            raise ValueError("Use either scan_callback or scan_snapshot_callback, not both")
        self._cancel_requested = False
        self.stats = ScanStats(start_time=time.time())
        
        # Collect all files to scan
        files_to_scan = self._collect_files(root_path)
        self.stats.total_files = len(files_to_scan)
        
        results = []
        
        if self.max_workers <= 1:
            # Single-threaded
            for file_path in files_to_scan:
                if self._cancel_requested:
                    break
                result = self._scan_single_file(file_path, scan_callback, scan_snapshot_callback)
                results.append(result)
                self._update_stats(result)
                self._report_progress()
        else:
            # Multi-threaded parallel scanning
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                futures = {
                    executor.submit(self._scan_single_file, fp, scan_callback, scan_snapshot_callback): fp
                    for fp in files_to_scan
                }
                
                for future in as_completed(futures):
                    if self._cancel_requested:
                        executor.shutdown(wait=False)
                        break
                    
                    try:
                        result = future.result(timeout=self.timeout_per_file)
                        results.append(result)
                        self._update_stats(result)
                        self._report_progress()
                    except Exception as e:
                        file_path = futures[future]
                        result = ScanResult(
                            file_path=file_path,
                            size=0,
                            extension=os.path.splitext(file_path)[1],
                            scan_time=0,
                            status="error",
                            error=str(e)
                        )
                        results.append(result)
                        self.stats.errors += 1
        
        self.stats.end_time = time.time()
        return results
    
    def _collect_files(self, root_path: str) -> List[str]:
        """Collect all files that match scan criteria."""
        files = []
        
        for dirpath, dirnames, filenames in os.walk(root_path, followlinks=self.follow_symlinks):
            # Filter directories
            dirnames[:] = [
                d for d in dirnames
                if not self.exclusion_manager.should_exclude(os.path.join(dirpath, d))
            ]
            
            for filename in filenames:
                file_path = os.path.join(dirpath, filename)
                
                # Never follow file symlinks unless the operator explicitly opts in.
                if not self.follow_symlinks and os.path.islink(file_path):
                    continue

                # Check exclusions
                if self.exclusion_manager.should_exclude(file_path):
                    continue
                
                # Check file size
                try:
                    file_size = os.path.getsize(file_path)
                    if file_size > self.max_file_size:
                        continue
                except OSError:
                    continue
                
                # Check extension
                if self.scan_extensions:
                    _, ext = os.path.splitext(filename)
                    if ext.lower() not in self.target_extensions:
                        continue
                
                files.append(file_path)
        
        return files
    
    def _scan_single_file(
        self,
        file_path: str,
        scan_callback: Optional[Callable[[str], dict]],
        scan_snapshot_callback: Optional[Callable[[str, str, str], dict]] = None
    ) -> ScanResult:
        """Scan one pinned file identity; snapshot callbacks analyze immutable bytes."""
        start_time = time.time()
        snapshot_path = None
        try:
            if not self.follow_symlinks and os.path.islink(file_path):
                raise OSError("Symbolic link scanning is disabled")
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(file_path, flags)
            with os.fdopen(descriptor, "rb", closefd=True) as source:
                before = os.fstat(source.fileno())
                if not stat.S_ISREG(before.st_mode):
                    raise OSError("Only regular files can be scanned")
                if before.st_size > self.max_file_size:
                    raise OSError("File exceeds configured scan size limit")
                payload = source.read(self.max_file_size + 1)
                if len(payload) > self.max_file_size:
                    raise OSError("File exceeds configured scan size limit")
                digest = hashlib.sha256(payload).hexdigest()
                _, extension = os.path.splitext(file_path)
                result = ScanResult(
                    file_path=file_path,
                    size=len(payload),
                    extension=extension.lower(),
                    scan_time=0,
                    status="completed",
                    sha256=digest,
                )

                if scan_snapshot_callback is not None:
                    fd, snapshot_path = tempfile.mkstemp(prefix="cinder-scan-", suffix=extension)
                    try:
                        with os.fdopen(fd, "wb") as snapshot:
                            snapshot.write(payload)
                            snapshot.flush()
                            os.fsync(snapshot.fileno())
                        os.chmod(snapshot_path, 0o400)
                        scan_data = scan_snapshot_callback(file_path, snapshot_path, digest)
                        with open(snapshot_path, "rb") as snapshot:
                            if hashlib.sha256(snapshot.read()).hexdigest() != digest:
                                raise OSError("Analysis snapshot changed during callback")
                    finally:
                        if snapshot_path and os.path.exists(snapshot_path):
                            os.chmod(snapshot_path, 0o600)
                            os.unlink(snapshot_path)
                        snapshot_path = None
                elif scan_callback is not None:
                    # Compatibility path: new integrations should use the snapshot callback.
                    scan_data = scan_callback(file_path)
                else:
                    scan_data = {}

                source.seek(0)
                current_hash = hashlib.sha256()
                for chunk in iter(lambda: source.read(65536), b""):
                    current_hash.update(chunk)
                after = os.fstat(source.fileno())
                try:
                    path_stat = os.stat(file_path, follow_symlinks=False)
                except OSError as exc:
                    raise OSError("Source path changed or disappeared during analysis") from exc
                if (
                    (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
                    or (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns)
                    or (before.st_dev, before.st_ino) != (path_stat.st_dev, path_stat.st_ino)
                    or current_hash.hexdigest() != digest
                ):
                    raise OSError("Source file changed during analysis")

                result.signatures = scan_data.get("signatures", [])
                result.ai_score = scan_data.get("ai_score", 0.0)
                result.ai_classification = scan_data.get("ai_classification", "unknown")
                result.status = scan_data.get("status", result.status)
        except Exception as exc:
            result = ScanResult(
                file_path=file_path,
                size=0,
                extension=os.path.splitext(file_path)[1],
                scan_time=0,
                status="error",
                error=str(exc),
            )
        finally:
            if snapshot_path and os.path.exists(snapshot_path):
                try:
                    os.chmod(snapshot_path, 0o600)
                    os.unlink(snapshot_path)
                except OSError:
                    pass

        result.scan_time = time.time() - start_time
        return result

    def _update_stats(self, result: ScanResult):
        """Update scan statistics."""
        self.stats.scanned_files += 1
        
        if result.status == "error":
            self.stats.errors += 1
        elif result.ai_classification == "MALICIOUS":
            self.stats.malicious += 1
        elif result.ai_classification == "SUSPICIOUS":
            self.stats.suspicious += 1
        elif result.ai_classification == "INCONCLUSIVE":
            self.stats.inconclusive += 1
        elif result.ai_classification == "CLEAN":
            self.stats.clean += 1
        elif result.ai_classification == "UNKNOWN":
            self.stats.errors += 1
        else:
            self.stats.clean += 1
    
    def _report_progress(self):
        """Report scan progress."""
        if self._progress_callback:
            self._progress_callback(self.stats)


def quick_scan_file(file_path: str) -> dict:
    """
    Quick single-file scan without full scanner.
    """
    from core.signature_engine import SignatureEngine
    
    engine = SignatureEngine()
    result = engine.full_signature_analysis(file_path)
    
    return {
        'file': file_path,
        'status': 'completed',
        'signatures': result.get('yara_matches', []),
        'hash_match': result.get('hash_match'),
        'entropy': result.get('entropy', 0),
        'is_packed': result.get('is_packed', False)
    }


if __name__ == "__main__":
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python recursive_scanner.py <directory>")
        sys.exit(1)
    
    scanner = RecursiveScanner(max_workers=4)
    
    def progress(stats: ScanStats):
        pct = (stats.scanned_files / stats.total_files * 100) if stats.total_files > 0 else 0
        print(f"\rProgress: {stats.scanned_files}/{stats.total_files} ({pct:.1f}%) | "
              f"Malicious: {stats.malicious} | Suspicious: {stats.suspicious} | "
              f"Clean: {stats.clean} | {stats.files_per_second:.1f} files/sec", end='')
    
    scanner.set_progress_callback(progress)
    results = scanner.scan_directory(sys.argv[1], quick_scan_file)
    
    print(f"\n\nScan complete!")
    print(f"Total: {len(results)} files")
    print(f"Malicious: {sum(1 for r in results if r.ai_classification == 'MALICIOUS')}")
    print(f"Suspicious: {sum(1 for r in results if r.ai_classification == 'SUSPICIOUS')}")
    print(f"Clean: {sum(1 for r in results if r.ai_classification == 'BENIGN')}")
