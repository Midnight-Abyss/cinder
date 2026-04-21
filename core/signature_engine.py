"""
Signature-based malware detection engine using YARA and hash matching.
"""

import os
import hashlib
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False


class ThreatLevel(Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    CRITICAL = "critical"


@dataclass
class SignatureMatch:
    rule_name: str
    threat_level: ThreatLevel
    matched_strings: List[str]
    description: str
    severity_score: int


@dataclass
class HashMatch:
    malware_family: str
    threat_level: ThreatLevel
    description: str
    severity_score: int


class SignatureDatabase:
    """Manages malware signatures and hash database."""
    
    def __init__(self, db_path: str = "signature_db/"):
        self.db_path = db_path
        self.yara_rules = None
        self.hash_db: Dict[str, dict] = {}
        self._load_signatures()
    
    def _load_signatures(self):
        """Load YARA rules and hash database."""
        # Load YARA rules
        yara_path = os.path.join(self.db_path, "rules.yar")
        if os.path.exists(yara_path) and YARA_AVAILABLE:
            try:
                self.yara_rules = yara.compile(filepath=yara_path)
            except Exception as e:
                print(f"Warning: Could not compile YARA rules: {e}")
        
        # Load hash database
        hash_file = os.path.join(self.db_path, "hash_db.txt")
        if os.path.exists(hash_file):
            with open(hash_file, 'r') as f:
                for line in f:
                    if line.strip() and not line.startswith('#'):
                        parts = line.strip().split('|')
                        if len(parts) >= 3:
                            hash_val, threat, desc = parts[0], parts[1], parts[2]
                            self.hash_db[hash_val.lower()] = {
                                'threat': threat,
                                'description': desc
                            }
    
    def get_yara_rules(self):
        return self.yara_rules


class SignatureEngine:
    """Core signature-based detection engine."""
    
    def __init__(self, db_path: str = "signature_db/"):
        self.db = SignatureDatabase(db_path)
        self.entropy_threshold = 7.0  # High entropy indicates packed/encrypted
        self.known_extensions = [
            '.exe', '.dll', '.sys', '.ocx', '.scr', '.pif', '.com', '.bat', 
            '.cmd', '.msi', '.jar', '.app', '.dmg', '.pkg', '.deb', '.rpm',
            '.ps1', '.vbs', '.js', '.jse', '.vbe', '.wsf', '.wsh', '.scf',
            '.lnk', '.inf', '.reg', '.docm', '.xlsm', '.pptm', '.xls', '.doc'
        ]
    
    def calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data."""
        if not data:
            return 0.0
        
        import math
        byte_counts = [0] * 256
        for byte in data:
            byte_counts[byte] += 1
        
        entropy = 0.0
        data_len = len(data)
        for count in byte_counts:
            if count == 0:
                continue
            probability = count / data_len
            entropy -= probability * math.log2(probability)
        
        return entropy
    
    def calculate_hashes(self, file_path: str) -> Dict[str, str]:
        """Calculate multiple hash values for a file."""
        hashes = {'md5': '', 'sha1': '', 'sha256': ''}
        
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
                hashes['md5'] = hashlib.md5(data).hexdigest()
                hashes['sha1'] = hashlib.sha1(data).hexdigest()
                hashes['sha256'] = hashlib.sha256(data).hexdigest()
        except Exception as e:
            print(f"Error hashing {file_path}: {e}")
        
        return hashes
    
    def check_hash_match(self, file_path: str) -> Optional[HashMatch]:
        """Check if file hash matches known malware."""
        hashes = self.calculate_hashes(file_path)
        
        for hash_type, hash_val in hashes.items():
            if hash_val.lower() in self.db.hash_db:
                db_entry = self.db.hash_db[hash_val.lower()]
                threat_map = {
                    'critical': ThreatLevel.CRITICAL,
                    'malicious': ThreatLevel.MALICIOUS,
                    'suspicious': ThreatLevel.SUSPICIOUS
                }
                return HashMatch(
                    malware_family=db_entry['description'],
                    threat_level=threat_map.get(db_entry['threat'], ThreatLevel.SUSPICIOUS),
                    description=db_entry['description'],
                    severity_score=10 if db_entry['threat'] == 'critical' else 7
                )
        
        return None
    
    def scan_file_signature(self, file_path: str) -> List[SignatureMatch]:
        """Scan file with YARA rules."""
        matches = []
        
        if not YARA_AVAILABLE or self.db.get_yara_rules() is None:
            return matches
        
        try:
            yara_matches = self.db.get_yara_rules().match(file_path)
            
            for match in yara_matches:
                severity = 5
                threat_level = ThreatLevel.SUSPICIOUS
                
                if 'critical' in match.meta:
                    severity = 10
                    threat_level = ThreatLevel.CRITICAL
                elif 'malicious' in match.meta:
                    severity = 8
                    threat_level = ThreatLevel.MALICIOUS
                
                matches.append(SignatureMatch(
                    rule_name=match.rule,
                    threat_level=threat_level,
                    matched_strings=[str(s) for s in match.strings],
                    description=str(match.meta.get('description', '')),
                    severity_score=severity
                ))
        except Exception:
            pass
        
        return matches
    
    def analyze_file_entropy(self, file_path: str, sample_size: int = 65536) -> float:
        """Analyze file entropy to detect packed/encrypted malware."""
        try:
            with open(file_path, 'rb') as f:
                data = f.read(sample_size)
                return self.calculate_entropy(data)
        except Exception:
            return 0.0
    
    def is_significant_extension(self, file_path: str) -> bool:
        """Check if file has significant extension for malware analysis."""
        _, ext = os.path.splitext(file_path)
        return ext.lower() in self.known_extensions
    
    def full_signature_analysis(self, file_path: str) -> Dict:
        """Complete signature-based analysis of a file."""
        result = {
            'file_path': file_path,
            'hashes': {},
            'hash_match': None,
            'yara_matches': [],
            'entropy': 0.0,
            'is_packed': False,
            'threat_level': ThreatLevel.CLEAN,
            'severity_score': 0,
            'details': []
        }
        
        # Calculate hashes
        result['hashes'] = self.calculate_hashes(file_path)
        
        # Check hash database
        hash_match = self.check_hash_match(file_path)
        if hash_match:
            result['hash_match'] = {
                'family': hash_match.malware_family,
                'description': hash_match.description
            }
            result['threat_level'] = hash_match.threat_level
            result['severity_score'] = hash_match.severity_score
            result['details'].append(f"Known malware: {hash_match.description}")
        
        # YARA scanning
        yara_matches = self.scan_file_signature(file_path)
        if yara_matches:
            result['yara_matches'] = [
                {'rule': m.rule_name, 'description': m.description}
                for m in yara_matches
            ]
            max_severity = max(m.severity_score for m in yara_matches)
            if max_severity > result['severity_score']:
                result['severity_score'] = max_severity
                result['threat_level'] = max(yara_matches, key=lambda x: x.severity_score).threat_level
            result['details'].append(f"YARA matched {len(yara_matches)} rules")
        
        # Entropy analysis
        entropy = self.analyze_file_entropy(file_path)
        result['entropy'] = entropy
        if entropy >= self.entropy_threshold:
            result['is_packed'] = True
            result['details'].append(f"High entropy detected: {entropy:.2f}")
        
        return result


def create_default_rules(output_path: str = "signature_db/rules.yar"):
    """Create default YARA rules for common malware patterns."""
    rules_content = '''
/*
 * MalwareForge Default Detection Rules
 */

rule Encrypted_Packed_Binary {
    meta:
        description = "Possibly packed or encrypted binary"
        severity = "medium"
    strings:
        $mz = "MZ"
        $pe = "PE"
    condition:
        $mz at 0 and $pe in (0x40..0x1000)
}

rule Suspicious_PE_Header {
    meta:
        description = "Suspicious PE header modifications"
        severity = "high"
    strings:
        $mz = "MZ"
    condition:
        $mz at 0 and filesize > 10KB
}

rule Embedded_Payload {
    meta:
        description = "Embedded executable content"
        severity = "high"
    strings:
        $exe_magic = { 4D 5A }
        $shellcode_pattern = { 90 90 90 90 90 90 }
    condition:
        $exe_magic and $shellcode_pattern
}

rule Network_Malicious_Indicator {
    meta:
        description = "Malicious network activity indicator"
        severity = "medium"
    strings:
        $dns_query = "http://" ascii
        $suspicious_domain = ".onion" ascii
    condition:
        any of them
}

rule Suspicious_API_Calls {
    meta:
        description = "Suspicious Windows API usage"
        severity = "medium"
    strings:
        $virtualalloc = "VirtualAlloc" ascii
        $createremotethread = "CreateRemoteThread" ascii
        $writeprocessmemory = "WriteProcessMemory" ascii
    condition:
        2 of them
}

rule PowerShell_Malicious {
    meta:
        description = "Suspicious PowerShell script"
        severity = "high"
    strings:
        $ps1 = "powershell" nocase
        $encoded = "-EncodedCommand" nocase
        $download = "DownloadString" nocase
        $invoke = "Invoke-Expression" nocase
    condition:
        $ps1 and ($encoded or $invoke) and $download
}

rule VBS_Malicious {
    meta:
        description = "Suspicious VBScript"
        severity = "medium"
    strings:
        $wscript = "WScript.Shell" nocase
        $shell = "Shell.Application" nocase
        $regwrite = "RegWrite" nocase
    condition:
        2 of them
}
'''
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, 'w') as f:
        f.write(rules_content)
    print(f"Created default YARA rules at {output_path}")


def create_hash_database(output_path: str = "signature_db/hash_db.txt"):
    """Create sample hash database."""
    content = '''# MalwareForge Hash Database
# Format: HASH|type|description
# Type: critical, malicious, suspicious
#
# Sample entries (replace with actual malware hashes)
# da39a3ee5e6b4b0d3255bfef95601890afd80709|malicious|Sample.Malware.Test
'''
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, 'w') as f:
        f.write(content)
    print(f"Created hash database template at {output_path}")


if __name__ == "__main__":
    create_default_rules()
    create_hash_database()
