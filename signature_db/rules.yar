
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
