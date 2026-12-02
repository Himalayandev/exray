"""End-to-end automated verification suite for exray."""

from __future__ import annotations

import hashlib
import json
import struct
import unittest
from pathlib import Path

import yara_x

from core.analyzer import analyze_bytes, analyze_file
from core.exporter import export_json, export_markdown
from core.yara_engine import DEFAULT_RULES_PATH

BASE_DIR = Path(__file__).resolve().parent.parent
CLEAN_EXE = BASE_DIR / "samples" / "clean_app.exe"
PROTECTED_EXE = BASE_DIR / "samples" / "protected_mock.exe"


def _build_minimal_pe_bytes(
    *,
    ep_rva: int = 0x1000,
    code_bytes: bytes = b"\xC3",
    section_chars: int = 0x60000020,
    dll_chars: int = 0x0140,
) -> bytes:
    """Construct a valid minimal 64-bit PE32+ executable buffer with zero imports."""
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    # Machine=AMD64, NumberOfSections=1, TimeDateStamp=1700000000, SizeOfOptionalHeader=0xF0, Characteristics=0x22
    coff_header = struct.pack("<HHIIIHH", 0x8664, 1, 1700000000, 0, 0, 0xF0, 0x0022)

    opt_header = bytearray(0xF0)
    struct.pack_into("<H", opt_header, 0, 0x20B)  # PE32+
    struct.pack_into("<I", opt_header, 16, ep_rva)  # AddressOfEntryPoint
    struct.pack_into("<Q", opt_header, 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", opt_header, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", opt_header, 36, 0x200)  # FileAlignment
    struct.pack_into("<H", opt_header, 40, 6)  # MajorOSVersion
    struct.pack_into("<H", opt_header, 48, 6)  # MajorSubsystemVersion
    struct.pack_into("<I", opt_header, 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", opt_header, 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<H", opt_header, 68, 3)  # Subsystem CUI
    struct.pack_into("<H", opt_header, 70, dll_chars)
    struct.pack_into("<I", opt_header, 108, 16)  # NumberOfRvaAndSizes

    sec_header = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        max(len(code_bytes), 16),
        0x1000,
        0x200,
        0x200,
        0,
        0,
        0,
        0,
        section_chars,
    )

    headers = bytes(dos_header) + pe_sig + coff_header + bytes(opt_header) + sec_header
    headers_padded = headers.ljust(0x200, b"\x00")
    text_section = code_bytes.ljust(0x200, b"\x90")
    return headers_padded + text_section


class TestExrayStaticWorkbench(unittest.TestCase):
    def test_yara_rules_compile_cleanly(self) -> None:
        source = DEFAULT_RULES_PATH.read_text(encoding="utf-8")
        compiled = yara_x.compile(source)
        self.assertIsNotNone(compiled)

    def test_clean_binary_scores_low_risk(self) -> None:
        if CLEAN_EXE.exists():
            report = analyze_file(CLEAN_EXE)
            self.assertNotIn("error", report)
            self.assertTrue(report["is_pe"])
            self.assertEqual(report["risk"]["verdict"], "LOW RISK")
            self.assertEqual(report["risk"]["score"], 0)
            self.assertEqual(report["imports"]["flagged_api_count"], 0)
            self.assertIn(
                "Benign / CRT Memory (Informational)",
                report["imports"]["informational_categories"],
            )
            self.assertTrue(report["disassembly"]["available"])
        else:
            buf = _build_minimal_pe_bytes(code_bytes=b"\x48\x31\xC0\xC3")
            report = analyze_bytes(buf, filename="synthetic_clean.exe")
            self.assertNotIn("error", report)
            self.assertEqual(report["risk"]["verdict"], "LOW RISK")
            self.assertEqual(report["risk"]["score"], 0)

    def test_protected_mock_triggers_antidebug_yara_entropy_high_risk(self) -> None:
        self.assertTrue(
            PROTECTED_EXE.exists(),
            "Expected compiled samples/protected_mock.exe to exist for verification",
        )
        report = analyze_file(PROTECTED_EXE)
        self.assertNotIn("error", report)

        flagged_cats = report["imports"]["flagged_categories"]
        self.assertIn("Anti-Debug / Evasion", flagged_cats)
        self.assertIn("Process Injection", flagged_cats)
        self.assertGreaterEqual(report["yara"]["match_count"], 1)
        self.assertGreaterEqual(report["headers"]["max_section_entropy"], 7.0)
        self.assertEqual(report["risk"]["verdict"], "HIGH RISK")
        self.assertGreaterEqual(report["risk"]["score"], 65)

    def test_non_pe_bytes_return_clean_error(self) -> None:
        report = analyze_bytes(b"Plain ASCII text file, definitely not a PE.", filename="notes.txt")
        self.assertIn("error", report)
        self.assertIsInstance(report["error"], str)

    def test_unmapped_entry_point_and_zero_imports_do_not_crash(self) -> None:
        buf = _build_minimal_pe_bytes(ep_rva=0x9000)
        report = analyze_bytes(buf, filename="unmapped_ep.exe")
        self.assertNotIn("error", report)
        self.assertTrue(report["imports"]["zero_imports_anomaly"])
        self.assertFalse(report["disassembly"]["available"])
        self.assertIn("unmapped", report["disassembly"]["reason"].lower())

    def test_watchlist_match_returns_known_malware_100(self) -> None:
        eicar_bytes = (
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        )
        self.assertEqual(
            hashlib.sha256(eicar_bytes).hexdigest(),
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        )
        report = analyze_bytes(eicar_bytes, filename="eicar.bin")
        self.assertEqual(report["risk"]["score"], 100)
        self.assertEqual(report["risk"]["verdict"], "KNOWN MALWARE")
        self.assertEqual(report["risk"]["watchlist_match"], "TEST_EICAR_REFERENCE")

    def test_exporters_produce_valid_outputs(self) -> None:
        target = CLEAN_EXE if CLEAN_EXE.exists() else None
        if target is not None:
            report = analyze_file(target)
        else:
            report = analyze_bytes(_build_minimal_pe_bytes(), filename="sample.exe")

        json_out = export_json(report)
        parsed = json.loads(json_out)
        self.assertEqual(parsed["filename"], report["filename"])

        md_out = export_markdown(report)
        self.assertIn("# exray // Static PE Triage Report", md_out)
        self.assertIn("## Executive Verdict", md_out)
        self.assertIn("## Sections & Entropy", md_out)


if __name__ == "__main__":
    unittest.main()
