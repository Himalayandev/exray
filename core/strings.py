"""ASCII and UTF-16LE string extraction and IOC categorization."""

from __future__ import annotations

import re
from typing import Any

_MIN_LEN = 6
_MAX_GENERAL_STRINGS = 500

_ASCII_RE = re.compile(rb"[\x20-\x7e]{%d,}" % _MIN_LEN)
_WIDE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % _MIN_LEN)

_URL_RE = re.compile(r"(?:https?|ftp)://[^\s'\"<>]{4,}", re.IGNORECASE)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_REG_OR_PATH_RE = re.compile(
    r"(?:HKEY_[A-Z_]+\\[^\s'\"]+|HK(?:LM|CU|CR|U|CC)\\[^\s'\"]+|[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]*)",
    re.IGNORECASE,
)
_SUSPICIOUS_KW_RE = re.compile(
    r"\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|"
    r"VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|"
    r"LoadLibrary|GetProcAddress|URLDownloadToFile|WinExec|ShellExecute|"
    r"cmd\.exe|powershell|wscript|cscript|rundll32|regsvr32|schtasks|"
    r"UPX0|UPX1|EXRAY_DEMO_XOR_DECODE)\b",
    re.IGNORECASE,
)


def extract_strings(file_bytes: bytes, max_general: int = _MAX_GENERAL_STRINGS) -> dict[str, Any]:
    """Extract unique ASCII and UTF-16LE strings and categorize high-signal IOCs."""
    seen: set[str] = set()
    ordered_strings: list[str] = []

    ascii_count = 0
    for match in _ASCII_RE.finditer(file_bytes):
        s = match.group().decode("ascii", errors="ignore").strip()
        if len(s) >= _MIN_LEN and s not in seen:
            seen.add(s)
            ordered_strings.append(s)
            ascii_count += 1

    wide_count = 0
    for match in _WIDE_RE.finditer(file_bytes):
        s = match.group().decode("utf-16-le", errors="ignore").strip()
        if len(s) >= _MIN_LEN and s not in seen:
            seen.add(s)
            ordered_strings.append(s)
            wide_count += 1

    urls: list[str] = []
    ipv4s: list[str] = []
    paths_registry: list[str] = []
    suspicious_keywords: list[str] = []

    seen_urls: set[str] = set()
    seen_ips: set[str] = set()
    seen_paths: set[str] = set()
    seen_kws: set[str] = set()

    for s in ordered_strings:
        for u in _URL_RE.findall(s):
            if u not in seen_urls:
                seen_urls.add(u)
                urls.append(u)
        for ip in _IPV4_RE.findall(s):
            if ip not in seen_ips and ip not in {"0.0.0.0", "127.0.0.1", "255.255.255.255"}:
                seen_ips.add(ip)
                ipv4s.append(ip)
        for p in _REG_OR_PATH_RE.findall(s):
            if p not in seen_paths:
                seen_paths.add(p)
                paths_registry.append(p)
        if _SUSPICIOUS_KW_RE.search(s) and s not in seen_kws:
            seen_kws.add(s)
            suspicious_keywords.append(s)

    return {
        "total_unique": len(ordered_strings),
        "ascii_count": ascii_count,
        "wide_count": wide_count,
        "iocs": {
            "urls": urls[:100],
            "ipv4": ipv4s[:100],
            "paths_registry": paths_registry[:100],
            "suspicious_keywords": suspicious_keywords[:100],
        },
        "strings": ordered_strings[:max_general],
        "truncated": len(ordered_strings) > max_general,
    }
