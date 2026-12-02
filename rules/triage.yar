rule Packer_UPX_Markers {
    meta:
        description = "Detects standard UPX packer section names and magic header markers"
        severity = "MEDIUM"
        category = "Packer"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_magic = "UPX!" ascii
    condition:
        any of them
}

rule AntiDebug_API_Strings {
    meta:
        description = "Detects Windows anti-debugging API symbols embedded in binary"
        severity = "HIGH"
        category = "Anti-Debug"
    strings:
        $api1 = "IsDebuggerPresent" ascii wide
        $api2 = "CheckRemoteDebuggerPresent" ascii wide
        $api3 = "NtQueryInformationProcess" ascii wide
    condition:
        any of them
}

rule Process_Injection_APIs {
    meta:
        description = "Detects classic process injection or remote memory manipulation API combinations"
        severity = "HIGH"
        category = "Process Injection"
    strings:
        $inj1 = "VirtualAllocEx" ascii wide
        $inj2 = "WriteProcessMemory" ascii wide
        $inj3 = "CreateRemoteThread" ascii wide
        $inj4 = "NtUnmapViewOfSection" ascii wide
    condition:
        2 of them
}

rule Dynamic_API_Resolution {
    meta:
        description = "Detects dynamic library loading combined with runtime symbol resolution"
        severity = "MEDIUM"
        category = "Dynamic Resolution"
    strings:
        $load = "LoadLibrary" ascii wide
        $proc = "GetProcAddress" ascii wide
    condition:
        $load and $proc
}

rule Suspicious_Network_Indicators {
    meta:
        description = "Detects embedded HTTP/HTTPS URIs, user-agent strings, or download APIs"
        severity = "MEDIUM"
        category = "Networking"
    strings:
        $http = "http://" ascii wide nocase
        $https = "https://" ascii wide nocase
        $ua = "Mozilla/5.0" ascii wide
        $dl = "URLDownloadToFile" ascii wide
    condition:
        any of them
}

rule Obfuscation_XOR_Or_Shellcode_Hints {
    meta:
        description = "Detects direct x86/x64 PEB access opcodes or explicit XOR obfuscation markers"
        severity = "HIGH"
        category = "Obfuscation"
    strings:
        $peb_x86 = { 64 A1 30 00 00 00 }
        $peb_x64 = { 65 48 8B 04 25 60 00 00 00 }
        $demo_xor = "EXRAY_DEMO_XOR_DECODE" ascii wide
    condition:
        any of them
}
