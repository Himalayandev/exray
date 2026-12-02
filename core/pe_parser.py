"""Defensive Windows PE header, mitigation, overlay, and section parser."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

import pefile

from core.entropy import byte_distribution_summary, calculate_shannon_entropy, classify_entropy

_SUBSYSTEM_NAMES: dict[int, str] = {
    0: "Unknown",
    1: "Native",
    2: "Windows GUI",
    3: "Windows Console (CUI)",
    5: "OS/2 Console",
    7: "POSIX Console",
    9: "Windows CE GUI",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Windows Boot Application",
}

_MACHINE_NAMES: dict[int, str] = {
    0x014C: "x86 (IMAGE_FILE_MACHINE_I386)",
    0x8664: "x64 (IMAGE_FILE_MACHINE_AMD64)",
    0x01C4: "ARMv7 (IMAGE_FILE_MACHINE_ARMNT)",
    0xAA64: "ARM64 (IMAGE_FILE_MACHINE_ARM64)",
}

# DllCharacteristics bitmasks
_CHAR_HIGH_ENTROPY_VA = 0x0020
_CHAR_DYNAMIC_BASE = 0x0040
_CHAR_NX_COMPAT = 0x0100
_CHAR_NO_SEH = 0x0400
_CHAR_GUARD_CF = 0x4000

# Section characteristics bitmasks
_SEC_CNT_CODE = 0x00000020
_SEC_CNT_UNINIT_DATA = 0x00000080
_SEC_MEM_EXECUTE = 0x20000000
_SEC_MEM_READ = 0x40000000
_SEC_MEM_WRITE = 0x80000000


def _decode_section_name(raw_name: bytes) -> str:
    """Strip trailing nulls and replace non-printable bytes cleanly."""
    stripped = raw_name.split(b"\x00", 1)[0]
    text = stripped.decode("utf-8", errors="replace")
    cleaned = "".join(ch if 0x20 <= ord(ch) <= 0x7E else "?" for ch in text)
    return cleaned or "<unnamed>"


def _analyze_timestamp(timestamp: int) -> dict[str, Any]:
    """Decode COFF TimeDateStamp to UTC ISO-8601 and flag timestomping anomalies."""
    now_ts = int(datetime.now(timezone.utc).timestamp())
    if timestamp == 0:
        return {
            "raw": 0,
            "utc_iso": "1970-01-01T00:00:00Z (Zeroed)",
            "is_anomalous": True,
            "anomaly_reason": "Zeroed compile timestamp (common in stripped or timestomped builds)",
        }

    dt = datetime.fromtimestamp(timestamp, tz=timezone.utc)
    iso_str = dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    if dt.year < 1995:
        return {
            "raw": timestamp,
            "utc_iso": iso_str,
            "is_anomalous": True,
            "anomaly_reason": f"Pre-1995 compile year ({dt.year}) indicates likely timestomping",
        }

    if timestamp > now_ts + 86400:
        return {
            "raw": timestamp,
            "utc_iso": iso_str,
            "is_anomalous": True,
            "anomaly_reason": "Compile timestamp is in the future (timestomping indicator)",
        }

    return {
        "raw": timestamp,
        "utc_iso": iso_str,
        "is_anomalous": False,
        "anomaly_reason": None,
    }


def _find_ep_section(pe: pefile.PE, ep_rva: int) -> str:
    """Locate the section name containing AddressOfEntryPoint, if mapped."""
    if ep_rva == 0:
        return "<none (EP=0)>"
    section = pe.get_section_by_rva(ep_rva)
    if section is None:
        return "<unmapped>"
    return _decode_section_name(section.Name)


def parse_pe_bytes(file_bytes: bytes, pe: pefile.PE | None = None) -> dict[str, Any]:
    """Parse PE headers, mitigations, overlay, and sections safely.

    Returns a structured dict. On invalid/non-PE input, returns {"error": ...}.
    """
    if not file_bytes:
        return {"error": "Empty input buffer (0 bytes)."}

    owns_pe = pe is None
    try:
        if pe is None:
            pe = pefile.PE(data=file_bytes, fast_load=False)

        optional = pe.OPTIONAL_HEADER
        file_hdr = pe.FILE_HEADER

        magic = optional.Magic
        if magic == 0x20B:
            arch = "x64 (PE32+)"
            is_64bit = True
        elif magic == 0x10B:
            arch = "x86 (PE32)"
            is_64bit = False
        else:
            arch = f"Unknown (Magic 0x{magic:04x})"
            is_64bit = False

        machine = file_hdr.Machine
        machine_label = _MACHINE_NAMES.get(machine, f"0x{machine:04x}")
        subsystem_val = optional.Subsystem
        subsystem_label = _SUBSYSTEM_NAMES.get(subsystem_val, f"Subsystem 0x{subsystem_val:04x}")

        ep_rva = int(optional.AddressOfEntryPoint)
        image_base = int(optional.ImageBase)
        ep_section = _find_ep_section(pe, ep_rva)

        timestamp_info = _analyze_timestamp(int(file_hdr.TimeDateStamp))

        dll_chars = int(optional.DllCharacteristics)
        mitigations = {
            "ASLR": bool(dll_chars & _CHAR_DYNAMIC_BASE),
            "DEP / NX": bool(dll_chars & _CHAR_NX_COMPAT),
            "No-SEH": bool(dll_chars & _CHAR_NO_SEH),
            "CFG": bool(dll_chars & _CHAR_GUARD_CF),
            "High-Entropy VA": bool(dll_chars & _CHAR_HIGH_ENTROPY_VA) if is_64bit else None,
        }

        overlay_offset = pe.get_overlay_data_start_offset()
        if overlay_offset is not None and 0 <= overlay_offset < len(file_bytes):
            overlay_bytes = file_bytes[overlay_offset:]
            overlay_entropy = calculate_shannon_entropy(overlay_bytes)
            overlay_info = {
                "present": True,
                "offset": hex(overlay_offset),
                "size_bytes": len(overlay_bytes),
                "entropy": overlay_entropy,
                "is_high_entropy": overlay_entropy >= 7.0,
            }
        else:
            overlay_info = {
                "present": False,
                "offset": None,
                "size_bytes": 0,
                "entropy": 0.0,
                "is_high_entropy": False,
            }

        sections: list[dict[str, Any]] = []
        for sec in pe.sections:
            sec_name = _decode_section_name(sec.Name)
            va = int(sec.VirtualAddress)
            vsize = int(sec.Misc_VirtualSize)
            rsize = int(sec.SizeOfRawData)
            chars = int(sec.Characteristics)

            can_read = bool(chars & _SEC_MEM_READ)
            can_write = bool(chars & _SEC_MEM_WRITE)
            can_exec = bool(chars & _SEC_MEM_EXECUTE)
            perm_str = (
                ("R" if can_read else "-")
                + ("W" if can_write else "-")
                + ("X" if can_exec else "-")
            )
            is_rwx = can_write and can_exec

            raw_data = sec.get_data() or b""
            sec_entropy = calculate_shannon_entropy(raw_data)
            is_pure_bss = bool(chars & _SEC_CNT_UNINIT_DATA) and not bool(
                chars & (_SEC_CNT_CODE | _SEC_MEM_EXECUTE)
            )
            size_anomaly = (not is_pure_bss and vsize > 0 and rsize == 0) or (
                rsize > 0 and vsize > rsize * 3
            )

            sections.append(
                {
                    "name": sec_name,
                    "virtual_address": f"0x{va:08x}",
                    "virtual_size": vsize,
                    "raw_size": rsize,
                    "size_anomaly": size_anomaly,
                    "permissions": perm_str,
                    "is_rwx": is_rwx,
                    "entropy": sec_entropy,
                    "entropy_class": classify_entropy(sec_entropy),
                    "is_high_entropy": sec_entropy >= 7.0,
                }
            )

        imphash = ""
        try:
            imphash = pe.get_imphash() or ""
        except Exception:
            imphash = ""

        whole_entropy = calculate_shannon_entropy(file_bytes)
        max_sec_entropy = max((s["entropy"] for s in sections), default=0.0)

        return {
            "file_metadata": {
                "size_bytes": len(file_bytes),
                "size_kb": round(len(file_bytes) / 1024.0, 2),
                "md5": hashlib.md5(file_bytes).hexdigest(),
                "sha1": hashlib.sha1(file_bytes).hexdigest(),
                "sha256": hashlib.sha256(file_bytes).hexdigest(),
                "imphash": imphash or "N/A (no imports)",
                "whole_file_entropy": whole_entropy,
                "whole_file_entropy_class": classify_entropy(whole_entropy),
                "byte_distribution": byte_distribution_summary(file_bytes),
            },
            "headers": {
                "architecture": arch,
                "is_64bit": is_64bit,
                "machine": f"0x{machine:04x}",
                "machine_label": machine_label,
                "subsystem": subsystem_label,
                "compile_timestamp": timestamp_info,
                "image_base": f"0x{image_base:016x}" if is_64bit else f"0x{image_base:08x}",
                "image_base_int": image_base,
                "entry_point_rva": f"0x{ep_rva:08x}",
                "entry_point_rva_int": ep_rva,
                "entry_point_section": ep_section,
                "section_count": len(sections),
                "max_section_entropy": max_sec_entropy,
            },
            "mitigations": mitigations,
            "overlay": overlay_info,
            "sections": sections,
        }

    except pefile.PEFormatError as exc:
        return {"error": f"Invalid PE format: {exc}"}
    except Exception as exc:
        return {"error": f"Unexpected PE parsing failure: {exc}"}
    finally:
        if owns_pe and pe is not None:
            pe.close()
