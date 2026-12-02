"""Import Address Table (IAT) extraction and two-tier capability threat classifier."""

from __future__ import annotations

from typing import Any

import pefile

# High-confidence threat capability catalog (each triggered category adds risk points)
_THREAT_CAPABILITY_SPEC: dict[str, tuple[str, tuple[str, ...]]] = {
    "Anti-Debug / Evasion": (
        "Detects debugger presence, timing anomalies, or thread hiding to evade analysis.",
        (
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "OutputDebugString",
            "GetTickCount",
            "QueryPerformanceCounter",
            "NtSetInformationThread",
        ),
    ),
    "Process Injection": (
        "Allocates or writes across process boundaries, or pairs VirtualAlloc with dynamic loading/protection.",
        (
            "VirtualAllocEx",
            "VirtualProtectEx",
            "WriteProcessMemory",
            "ReadProcessMemory",
            "CreateRemoteThread",
            "NtUnmapViewOfSection",
            "QueueUserAPC",
            "SetThreadContext",
        ),
    ),
    "Dynamic Resolution / Loading": (
        "Resolves DLLs and function pointers dynamically at runtime to conceal true imports.",
        (
            "LoadLibrary",
            "LoadLibraryEx",
            "GetProcAddress",
            "LdrLoadDll",
        ),
    ),
    "Networking / C2": (
        "Establishes outbound HTTP/socket communications or downloads remote payloads.",
        (
            "InternetOpen",
            "InternetOpenUrl",
            "InternetConnect",
            "HttpSendRequest",
            "URLDownloadToFile",
            "WSAStartup",
            "connect",
            "send",
            "recv",
            "WinHttpOpen",
        ),
    ),
    "Persistence / Registry": (
        "Modifies Windows Registry keys or installs services for system persistence.",
        (
            "RegOpenKeyEx",
            "RegSetValueEx",
            "RegCreateKeyEx",
            "CreateService",
            "StartService",
        ),
    ),
    "Execution / Shell": (
        "Spawns external child processes, shell commands, or secondary payloads.",
        (
            "ShellExecute",
            "WinExec",
            "CreateProcess",
        ),
    ),
}

_REMOTE_INJECTION_APIS = {
    "virtualallocex",
    "virtualprotectex",
    "writeprocessmemory",
    "readprocessmemory",
    "createremotethread",
    "ntunmapviewofsection",
    "queueuserapc",
    "setthreadcontext",
}

_CRT_OR_LOCAL_MEM_APIS = {
    "virtualalloc",
    "virtualprotect",
    "virtualquery",
}

_API_LOOKUP: dict[str, tuple[str, str]] = {}
for _category, (_reason, _apis) in _THREAT_CAPABILITY_SPEC.items():
    for _api in _apis:
        _API_LOOKUP[_api.lower()] = (_category, _reason)


def _normalize_api(func_name: str) -> str:
    """Normalize API name to lowercase and strip optional trailing A/W suffix for known bases."""
    low = func_name.lower()
    if low in _API_LOOKUP or low in _CRT_OR_LOCAL_MEM_APIS:
        return low
    if len(low) > 2 and low[-1] in ("a", "w"):
        base = low[:-1]
        if base in _API_LOOKUP or base in _CRT_OR_LOCAL_MEM_APIS:
            return base
    return low


def analyze_imports(pe: pefile.PE) -> dict[str, Any]:
    """Extract all IAT DLLs/symbols and classify threat vs. benign CRT memory APIs."""
    dll_map: dict[str, list[str]] = {}
    all_imports: list[tuple[str, str, str]] = []  # (dll_name, raw_func_name, normalized_name)
    total_functions = 0

    import_entries = getattr(pe, "DIRECTORY_ENTRY_IMPORT", None)
    if not import_entries:
        return {
            "dll_count": 0,
            "function_count": 0,
            "zero_imports_anomaly": True,
            "imphash": "N/A (no imports)",
            "dll_map": {},
            "flagged_categories": {},
            "informational_categories": {},
            "flagged_api_count": 0,
        }

    for entry in import_entries:
        raw_dll = entry.dll.decode("utf-8", errors="replace") if entry.dll else "<unknown.dll>"
        funcs: list[str] = []
        for imp in entry.imports:
            if imp.name:
                fn_name = imp.name.decode("utf-8", errors="replace")
            elif imp.ordinal is not None:
                fn_name = f"Ordinal#{imp.ordinal}"
            else:
                fn_name = "<unnamed>"
            funcs.append(fn_name)
            all_imports.append((raw_dll, fn_name, _normalize_api(fn_name)))
            total_functions += 1

        if raw_dll in dll_map:
            dll_map[raw_dll].extend(funcs)
        else:
            dll_map[raw_dll] = funcs

    norm_set = {norm for _, _, norm in all_imports}

    # Determine whether local VirtualAlloc/VirtualProtect qualifies as high-confidence Process Injection
    has_remote_injection = bool(norm_set & _REMOTE_INJECTION_APIS)
    has_dynamic_loader_pair = (
        ("loadlibrary" in norm_set or "loadlibraryex" in norm_set)
        and "getprocaddress" in norm_set
    )
    virtual_alloc_escalated = "virtualalloc" in norm_set and (
        "virtualprotect" in norm_set or has_dynamic_loader_pair or has_remote_injection
    )

    flagged_grouped: dict[str, dict[str, Any]] = {}
    info_grouped: dict[str, dict[str, Any]] = {}
    flagged_count = 0

    for dll_name, fn_name, norm in all_imports:
        if norm in _CRT_OR_LOCAL_MEM_APIS:
            if virtual_alloc_escalated and norm in ("virtualalloc", "virtualprotect"):
                category = "Process Injection"
                explanation = _THREAT_CAPABILITY_SPEC[category][0]
                bucket = flagged_grouped.setdefault(
                    category,
                    {"explanation": explanation, "hits": []},
                )
                bucket["hits"].append({"dll": dll_name, "api": fn_name})
                flagged_count += 1
            else:
                info_cat = "Benign / CRT Memory (Informational)"
                info_reason = (
                    "Standard runtime pseudo-relocation or local memory query without "
                    "remote-process injection or dynamic allocation pairing (0 risk points)."
                )
                bucket = info_grouped.setdefault(
                    info_cat,
                    {"explanation": info_reason, "hits": []},
                )
                bucket["hits"].append({"dll": dll_name, "api": fn_name})
            continue

        lookup = _API_LOOKUP.get(norm)
        if lookup is not None:
            category, explanation = lookup
            bucket = flagged_grouped.setdefault(
                category,
                {"explanation": explanation, "hits": []},
            )
            bucket["hits"].append({"dll": dll_name, "api": fn_name})
            flagged_count += 1

    try:
        imphash = pe.get_imphash() or "N/A (no imports)"
    except Exception:
        imphash = "N/A (no imports)"

    return {
        "dll_count": len(dll_map),
        "function_count": total_functions,
        "zero_imports_anomaly": total_functions == 0,
        "imphash": imphash,
        "dll_map": dll_map,
        "flagged_categories": flagged_grouped,
        "informational_categories": info_grouped,
        "flagged_api_count": flagged_count,
    }
