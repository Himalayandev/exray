"""Main static analysis orchestrator and standalone CLI for exray."""

from __future__ import annotations

import argparse
import hashlib
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pefile

from core.disasm import disassemble_entry_point
from core.exporter import export_json, export_markdown
from core.imports import analyze_imports
from core.pe_parser import parse_pe_bytes
from core.scoring import DEFAULT_WATCHLIST_PATH, evaluate_risk, load_known_hashes
from core.strings import extract_strings
from core.yara_engine import DEFAULT_RULES_PATH, scan_bytes_with_yara


def analyze_bytes(
    file_bytes: bytes,
    filename: str = "target.bin",
    rules_path: Path | str = DEFAULT_RULES_PATH,
    watchlist_path: Path | str = DEFAULT_WATCHLIST_PATH,
) -> dict[str, Any]:
    """Run all offline PE static triage stages on raw file bytes."""
    analyzed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if not file_bytes:
        return {
            "filename": filename,
            "analyzed_at_utc": analyzed_at,
            "error": "Target buffer is empty (0 bytes).",
        }

    sha256_hex = hashlib.sha256(file_bytes).hexdigest()
    known_hashes = load_known_hashes(watchlist_path)

    pe: pefile.PE | None = None
    try:
        pe = pefile.PE(data=file_bytes, fast_load=False)
    except pefile.PEFormatError as exc:
        if sha256_hex in known_hashes:
            matched_label = known_hashes[sha256_hex]
            return {
                "filename": filename,
                "analyzed_at_utc": analyzed_at,
                "is_pe": False,
                "file_metadata": {
                    "size_bytes": len(file_bytes),
                    "size_kb": round(len(file_bytes) / 1024.0, 2),
                    "md5": hashlib.md5(file_bytes).hexdigest(),
                    "sha1": hashlib.sha1(file_bytes).hexdigest(),
                    "sha256": sha256_hex,
                },
                "risk": {
                    "score": 100,
                    "verdict": "KNOWN MALWARE",
                    "glyph": "■",
                    "severity_level": "high",
                    "watchlist_match": matched_label,
                    "watchlist_size": len(known_hashes),
                    "score_breakdown": [
                        {
                            "points": 100,
                            "category": "Watchlist",
                            "detail": f"Exact SHA-256 watchlist match: {matched_label}",
                        }
                    ],
                },
                "note": f"Non-PE buffer matched SHA-256 watchlist ({exc}).",
            }
        return {
            "filename": filename,
            "analyzed_at_utc": analyzed_at,
            "error": f"Not a valid Windows PE binary: {exc}",
        }
    except Exception as exc:
        return {
            "filename": filename,
            "analyzed_at_utc": analyzed_at,
            "error": f"Failed to initialize PE parser: {exc}",
        }

    try:
        pe_info = parse_pe_bytes(file_bytes, pe=pe)
        if "error" in pe_info:
            return {
                "filename": filename,
                "analyzed_at_utc": analyzed_at,
                "error": pe_info["error"],
            }

        imports_info = analyze_imports(pe)
        yara_info = scan_bytes_with_yara(file_bytes, rules_path=rules_path)
        disasm_info = disassemble_entry_point(pe, file_bytes)
        strings_info = extract_strings(file_bytes)
        risk_info = evaluate_risk(
            pe_info=pe_info,
            imports_info=imports_info,
            yara_info=yara_info,
            watchlist_path=watchlist_path,
        )

        return {
            "filename": filename,
            "analyzed_at_utc": analyzed_at,
            "is_pe": True,
            "file_metadata": pe_info["file_metadata"],
            "headers": pe_info["headers"],
            "mitigations": pe_info["mitigations"],
            "overlay": pe_info["overlay"],
            "sections": pe_info["sections"],
            "imports": imports_info,
            "yara": yara_info,
            "disassembly": disasm_info,
            "strings": strings_info,
            "risk": risk_info,
        }
    finally:
        pe.close()


def analyze_file(
    target_path: Path | str,
    rules_path: Path | str = DEFAULT_RULES_PATH,
    watchlist_path: Path | str = DEFAULT_WATCHLIST_PATH,
) -> dict[str, Any]:
    """Read a file from disk and execute full static PE triage."""
    path = Path(target_path)
    if not path.exists() or not path.is_file():
        return {
            "filename": path.name,
            "analyzed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "error": f"Target file not found: {path}",
        }

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        return {
            "filename": path.name,
            "analyzed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "error": f"Unable to read target file: {exc}",
        }

    return analyze_bytes(
        raw_bytes,
        filename=path.name,
        rules_path=rules_path,
        watchlist_path=watchlist_path,
    )


def _format_cli_summary(report: dict[str, Any]) -> str:
    """Format a compact monospace workstation CLI report."""
    if "error" in report:
        return f"[exray] ERROR ({report.get('filename', 'target')}): {report['error']}"

    risk = report.get("risk", {})
    meta = report.get("file_metadata", {})
    headers = report.get("headers", {})
    imports = report.get("imports", {})
    yara = report.get("yara", {})

    lines = [
        f"◆ exray // static pe triage :: {report.get('filename', '')}",
        "-" * 72,
        f"VERDICT   : {risk.get('glyph', '')} {risk.get('verdict', '')} (SCORE: {risk.get('score', 0)} / 100)",
        f"SHA-256   : {meta.get('sha256', '')}",
    ]

    if report.get("is_pe", True):
        lines.extend(
            [
                f"ARCH      : {headers.get('architecture', '')} | SUBSYSTEM: {headers.get('subsystem', '')}",
                f"SIZE      : {meta.get('size_bytes', 0)} bytes ({meta.get('size_kb', 0)} KB) | ENTROPY: {meta.get('whole_file_entropy', 0.0):.3f}",
                f"SECTIONS  : {headers.get('section_count', 0)} (MAX ENTROPY: {headers.get('max_section_entropy', 0.0):.3f})",
                f"IMPORTS   : {imports.get('dll_count', 0)} DLLs, {imports.get('function_count', 0)} funcs ({imports.get('flagged_api_count', 0)} flagged)",
                f"YARA-X    : {yara.get('match_count', 0)} match(es) across {yara.get('rule_count', 0)} rules",
            ]
        )

    lines.append("LEDGER    :")
    breakdown = risk.get("score_breakdown", [])
    if breakdown:
        for item in breakdown:
            lines.append(f"  +{item['points']:<3} [{item['category']}] {item['detail']}")
    else:
        lines.append("  +0   [Clean] No heuristic anomalies detected.")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entry point (`python -m core.analyzer <target.exe>`)."""
    parser = argparse.ArgumentParser(
        prog="exray",
        description="Offline deterministic Windows PE static triage workbench CLI",
    )
    parser.add_argument("target", help="Path to target PE binary (.exe, .dll, .sys, .bin)")
    parser.add_argument("--json", action="store_true", help="Output full JSON report")
    parser.add_argument("--md", action="store_true", help="Output Markdown triage report")
    args = parser.parse_args(argv)

    report = analyze_file(args.target)
    if args.json:
        print(export_json(report))
    elif args.md:
        print(export_markdown(report))
    else:
        print(_format_cli_summary(report))

    return 1 if "error" in report else 0


if __name__ == "__main__":
    sys.exit(main())
