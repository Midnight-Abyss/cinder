"""
Mitigation and Remediation Engine for automatic malware response.
"""

import os
import sys
import time
import subprocess
import logging
from typing import Dict, List, Optional
from dataclasses import dataclass
from enum import Enum


class MitigationAction(Enum):
    KILL_PROCESS = "kill_process"
    BLOCK_NETWORK = "block_network"
    REMOVE_REGISTRY = "remove_registry"
    DELETE_FILE = "delete_file"
    DISABLE_SCHEDULED_TASK = "disable_task"
    STOP_SERVICE = "stop_service"
    ISOLATE = "isolate"


@dataclass
class MitigationResult:
    action: MitigationAction
    target: str
    success: bool
    message: str
    timestamp: str


class ProcessKiller:
    """Advanced process termination for malicious processes."""
    
    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run
        self.logger = logging.getLogger(__name__)
        self._killed_processes = []
    
    def find_malicious_processes(self, malware_hashes: List[str]) -> List[Dict]:
        """Find processes associated with malware by hash."""
        found = []
        if sys.platform == 'win32':
            found = self._find_windows_processes(malware_hashes)
        else:
            found = self._find_linux_processes(malware_hashes)
        return found
    
    def _find_windows_processes(self, malware_hashes: List[str]) -> List[Dict]:
        found = []
        try:
            result = subprocess.run(
                ['wmic', 'process', 'get', 'ProcessId,ExecutablePath'],
                capture_output=True, text=True
            )
            for line in result.stdout.strip().split('\n')[1:]:
                parts = line.strip().split()
                if len(parts) >= 2:
                    path = ' '.join(parts[:-1])
                    pid = parts[-1]
                    if path and os.path.exists(path):
                        file_hash = self._calculate_hash(path)
                        if file_hash in malware_hashes:
                            found.append({
                                'pid': int(pid), 'path': path, 'hash': file_hash,
                                'name': os.path.basename(path)
                            })
        except Exception as e:
            self.logger.error(f"Error finding processes: {e}")
        return found
    
    def _find_linux_processes(self, malware_hashes: List[str]) -> List[Dict]:
        found = []
        try:
            for pid_dir in os.listdir('/proc'):
                if not pid_dir.isdigit():
                    continue
                try:
                    exe_link = f'/proc/{pid_dir}/exe'
                    exe_path = os.readlink(exe_link) if os.path.exists(exe_link) else None
                    if exe_path and os.path.exists(exe_path) and '(deleted)' not in exe_path:
                        file_hash = self._calculate_hash(exe_path)
                        if file_hash in malware_hashes:
                            found.append({
                                'pid': int(pid_dir), 'path': exe_path, 'hash': file_hash
                            })
                except (PermissionError, ProcessLookupError, FileNotFoundError):
                    continue
        except Exception as e:
            self.logger.error(f"Error finding Linux processes: {e}")
        return found
    
    def kill_process(self, pid: int, force: bool = False) -> MitigationResult:
        """Terminate a process by PID."""
        import datetime
        timestamp = datetime.datetime.now().isoformat()
        action = MitigationAction.KILL_PROCESS
        
        if self.dry_run:
            return MitigationResult(action, str(pid), True,
                f"[DRY RUN] Would kill process {pid}", timestamp)
        
        try:
            if sys.platform == 'win32':
                return self._kill_windows_process(pid, force, timestamp)
            else:
                return self._kill_linux_process(pid, force, timestamp)
        except Exception as e:
            return MitigationResult(action, str(pid), False, f"Error: {e}", timestamp)
    
    def _kill_windows_process(self, pid: int, force: bool, timestamp: str) -> MitigationResult:
        try:
            cmd = ['taskkill', '/PID', str(pid)]
            if force:
                cmd.append('/F')
            cmd.append('/T')
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode == 0:
                self._killed_processes.append(pid)
                return MitigationResult(
                    MitigationAction.KILL_PROCESS, str(pid), True,
                    f"Killed process {pid}" + (" (forced)" if force else ""), timestamp
                )
            return MitigationResult(
                MitigationAction.KILL_PROCESS, str(pid), False,
                f"Failed: {result.stderr}", timestamp
            )
        except Exception as e:
            return MitigationResult(
                MitigationAction.KILL_PROCESS, str(pid), False, f"Error: {e}", timestamp
            )
    
    def _kill_linux_process(self, pid: int, force: bool, timestamp: str) -> MitigationResult:
        import signal
        sig = signal.SIGKILL if force else signal.SIGTERM
        try:
            os.kill(pid, sig)
            self._killed_processes.append(pid)
            try:
                pgid = os.getpgid(pid)
                if pgid != os.getpgid(os.getpid()):
                    os.killpg(pgid, sig)
            except (ProcessLookupError, PermissionError):
                pass
            return MitigationResult(
                MitigationAction.KILL_PROCESS, str(pid), True,
                f"Killed process {pid}" + (" (forced)" if force else ""), timestamp
            )
        except ProcessLookupError:
            return MitigationResult(
                MitigationAction.KILL_PROCESS, str(pid), True,
                f"Process {pid} already dead", timestamp
            )
        except PermissionError:
            return MitigationResult(
                MitigationAction.KILL_PROCESS, str(pid), False,
                f"Permission denied to kill process {pid}", timestamp
            )
        except Exception as e:
            return MitigationResult(
                MitigationAction.KILL_PROCESS, str(pid), False, f"Error: {e}", timestamp
            )
    
    def kill_process_tree(self, pid: int, force: bool = False) -> List[MitigationResult]:
        """Kill a process and all its children."""
        results = [self.kill_process(pid, force)]
        children = self._find_child_processes(pid)
        for child in children:
            results.append(self.kill_process(child, force))
        return results
    
    def _find_child_processes(self, pid: int) -> List[int]:
        children = []
        try:
            if sys.platform == 'win32':
                result = subprocess.run(
                    ['wmic', 'process', 'where', f'ParentProcessId={pid}', 'get', 'ProcessId'],
                    capture_output=True, text=True
                )
                for line in result.stdout.strip().split('\n')[1:]:
                    if line.strip().isdigit():
                        children.append(int(line.strip()))
            else:
                for proc_dir in os.listdir('/proc'):
                    if not proc_dir.isdigit():
                        continue
                    try:
                        with open(f'/proc/{proc_dir}/status') as f:
                            for line in f:
                                if line.startswith('PPid:'):
                                    if int(line.split()[1]) == pid:
                                        children.append(int(proc_dir))
                                    break
                    except (PermissionError, FileNotFoundError, ValueError):
                        continue
        except Exception:
            pass
        return children
    
    def _calculate_hash(self, file_path: str) -> str:
        import hashlib
        try:
            with open(file_path, 'rb') as f:
                return hashlib.sha256(f.read()).hexdigest()
        except Exception:
            return ""


class NetworkBlocker:
    """Network-based mitigation for blocking malware C2 communication."""
    
    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run
        self.logger = logging.getLogger(__name__)
        self.blocked_domains = []
        self.blocked_ips = []
    
    def block_domain(self, domain: str) -> MitigationResult:
        """Block a domain via hosts file."""
        import datetime
        timestamp = datetime.datetime.now().isoformat()
        
        if self.dry_run:
            return MitigationResult(MitigationAction.BLOCK_NETWORK, domain, True,
                f"[DRY RUN] Would block domain {domain}", timestamp)
        
        if sys.platform == 'win32':
            return self._block_domain_windows(domain, timestamp)
        else:
            return self._block_domain_linux(domain, timestamp)
    
    def _block_domain_windows(self, domain: str, timestamp: str) -> MitigationResult:
        hosts_path = r'C:\Windows\System32\drivers\etc\hosts'
        redirect_ip = '127.0.0.1'
        try:
            with open(hosts_path, 'r') as f:
                content = f.read()
            if domain in content:
                return MitigationResult(MitigationAction.BLOCK_NETWORK, domain, True,
                    f"Domain {domain} already blocked", timestamp)
            with open(hosts_path, 'a') as f:
                f.write(f'\n{redirect_ip} {domain}\n')
                f.write(f'{redirect_ip} www.{domain}\n')
            self.blocked_domains.append(domain)
            return MitigationResult(MitigationAction.BLOCK_NETWORK, domain, True,
                f"Blocked domain {domain}", timestamp)
        except PermissionError:
            return MitigationResult(MitigationAction.BLOCK_NETWORK, domain, False,
                "Permission denied - run as Administrator", timestamp)
        except Exception as e:
            return MitigationResult(MitigationAction.BLOCK_NETWORK, domain, False,
                f"Error: {e}", timestamp)
    
    def _block_domain_linux(self, domain: str, timestamp: str) -> MitigationResult:
        hosts_path = '/etc/hosts'
        redirect_ip = '127.0.0.1'
        try:
            with open(hosts_path, 'r') as f:
                content = f.read()
            if domain in content:
                return MitigationResult(MitigationAction.BLOCK_NETWORK, domain, True,
                    f"Domain {domain} already blocked", timestamp)
            with open(hosts_path, 'a') as f:
                f.write(f'\n{redirect_ip} {domain}\n')
                f.write(f'{redirect_ip} www.{domain}\n')
            self.blocked_domains.append(domain)
            return MitigationResult(MitigationAction.BLOCK_NETWORK, domain, True,
                f"Blocked domain {domain}", timestamp)
        except PermissionError:
            return MitigationResult(MitigationAction.BLOCK_NETWORK, domain, False,
                "Permission denied - run as root", timestamp)
        except Exception as e:
            return MitigationResult(MitigationAction.BLOCK_NETWORK, domain, False,
                f"Error: {e}", timestamp)
    
    def block_ip(self, ip: str) -> MitigationResult:
        """Block an IP address via firewall."""
        import datetime
        timestamp = datetime.datetime.now().isoformat()
        
        if self.dry_run:
            return MitigationResult(MitigationAction.BLOCK_NETWORK, ip, True,
                f"[DRY RUN] Would block IP {ip}", timestamp)
        
        if sys.platform == 'win32':
            return self._block_ip_windows(ip, timestamp)
        else:
            return self._block_ip_linux(ip, timestamp)
    
    def _block_ip_windows(self, ip: str, timestamp: str) -> MitigationResult:
        try:
            subprocess.run([
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                'name=MalwareForge_Block', 'dir=in', 'action=block', f'remoteip={ip}'
            ], check=True, capture_output=True)
            subprocess.run([
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                'name=MalwareForge_Block_Out', 'dir=out', 'action=block', f'remoteip={ip}'
            ], check=True, capture_output=True)
            self.blocked_ips.append(ip)
            return MitigationResult(MitigationAction.BLOCK_NETWORK, ip, True,
                f"Blocked IP {ip} via firewall", timestamp)
        except subprocess.CalledProcessError as e:
            return MitigationResult(MitigationAction.BLOCK_NETWORK, ip, False,
                f"Firewall error: {e.stderr}", timestamp)
        except Exception as e:
            return MitigationResult(MitigationAction.BLOCK_NETWORK, ip, False,
                f"Error: {e}", timestamp)
    
    def _block_ip_linux(self, ip: str, timestamp: str) -> MitigationResult:
        try:
            subprocess.run(['iptables', '-I', 'INPUT', '-s', ip, '-j', 'DROP'],
                check=True, capture_output=True)
            subprocess.run(['iptables', '-I', 'OUTPUT', '-d', ip, '-j', 'DROP'],
                check=True, capture_output=True)
            self.blocked_ips.append(ip)
            return MitigationResult(MitigationAction.BLOCK_NETWORK, ip, True,
                f"Blocked IP {ip} via iptables", timestamp)
        except subprocess.CalledProcessError as e:
            return MitigationResult(MitigationAction.BLOCK_NETWORK, ip, False,
                f"iptables error: {e.stderr}", timestamp)
        except Exception as e:
            return MitigationResult(MitigationAction.BLOCK_NETWORK, ip, False,
                f"Error: {e}", timestamp)


class RemediationEngine:
    """Main remediation engine coordinating all mitigation actions."""
    
    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run
        self.process_killer = ProcessKiller(dry_run=dry_run)
        self.network_blocker = NetworkBlocker(dry_run=dry_run)
        self.logger = logging.getLogger(__name__)
        self.action_history = []
    
    def remediate(self, threat_data: Dict) -> List[MitigationResult]:
        """
        Execute remediation based on threat intelligence.
        
        Args:
            threat_data: Dict containing 'type', 'path', 'hash', 'domain', 'pid', etc.
        
        Returns:
            List of MitigationResult objects
        """
        results = []
        
        # Kill malicious processes
        if 'pids' in threat_data:
            for pid in threat_data['pids']:
                results.append(self.process_killer.kill_process(pid, force=True))
        
        if 'hashes' in threat_data:
            processes = self.process_killer.find_malicious_processes(threat_data['hashes'])
            for proc in processes:
                results.append(self.process_killer.kill_process(proc['pid'], force=True))
        
        # Block network indicators
        if 'domains' in threat_data:
            for domain in threat_data['domains']:
                results.append(self.network_blocker.block_domain(domain))
        
        if 'ips' in threat_data:
            for ip in threat_data['ips']:
                results.append(self.network_blocker.block_ip(ip))
        
        # Quarantine/delete files
        if 'file_paths' in threat_data:
            for path in threat_data['file_paths']:
                results.append(self._delete_file(path))
        
        self.action_history.extend(results)
        return results
    
    def _delete_file(self, file_path: str) -> MitigationResult:
        """Delete a malicious file."""
        import datetime
        timestamp = datetime.datetime.now().isoformat()
        
        if self.dry_run:
            return MitigationResult(MitigationAction.DELETE_FILE, file_path, True,
                f"[DRY RUN] Would delete {file_path}", timestamp)
        
        try:
            if os.path.exists(file_path):
                os.remove(file_path)
                return MitigationResult(MitigationAction.DELETE_FILE, file_path, True,
                    f"Deleted {file_path}", timestamp)
            return MitigationResult(MitigationAction.DELETE_FILE, file_path, True,
                f"File not found: {file_path}", timestamp)
        except Exception as e:
            return MitigationResult(MitigationAction.DELETE_FILE, file_path, False,
                f"Error deleting: {e}", timestamp)
    
    def get_action_history(self) -> List[Dict]:
        """Get remediation action history."""
        return [
            {
                'action': r.action.value,
                'target': r.target,
                'success': r.success,
                'message': r.message,
                'timestamp': r.timestamp
            }
            for r in self.action_history
        ]


if __name__ == "__main__":
    print("Remediation Engine initialized")
    engine = RemediationEngine(dry_run=True)
    print(f"Dry run mode: {engine.dry_run}")
