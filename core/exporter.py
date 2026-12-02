"""Structured JSON and analyst Markdown triage report builders."""

from __future__ import annotations

import json
from typing import Any


def export_json(report: dict[str, Any]) -> str:
    """Serialize full static triage report dictionary to formatted JSON."""
    return json.dumps(report, indent=2, sort_keys=False)


def export_markdown(report: dict[str, Any]) -> str:
    """Render a structured Markdown static triage report for analyst handoff."""
    if "error" in report:
        return (
            f"# exray Static Triage Report\n\n"
            f"- **Target:** `{report.get('filename', 'unknown')}`\n"
            f"- **Status:** Error\n"
            f"- **Detail:** {report['error']}\n"
        )

    filename = report.get("filename", "unknown")
    meta = report.get("file_metadata", {})
    headers = report.get("headers", {})
    mitigations = report.get("mitigations", {})
    overlay = report.get("overlay", {})
    sections = report.get("sections", [])
    imports = report.get("imports", {})
    yara = report.get("yara", {})
    disasm = report.get("disassembly", {})
    strings = report.get("strings", {})
    risk = report.get("risk", {})

    lines: list[str] = [
        f"# exray // Static PE Triage Report — `{filename}`",
        "",
        "## Executive Verdict",
        f"- **Verdict:** {risk.get('glyph', '')} **{risk.get('verdict', 'UNKNOWN')}**",
        f"- **Risk Score:** `{risk.get('score', 0)} / 100`",
        f"- **Analysis Timestamp (UTC):** `{report.get('analyzed_at_utc', '')}`",
        "",
        "### Risk Scoring Ledger",
    ]

    breakdown = risk.get("score_breakdown", [])
    if breakdown:
        for item in breakdown:
            lines.append(
                f"- `+{item['points']}` **[{item['category']}]** {item['detail']}"
            )
    else:
        lines.append("- `+0` No heuristic anomalies detected.")

    lines.extend(
        [
            "",
            "## File Metadata & Hashes",
            "| Field | Value |",
            "| --- | --- |",
            f"| Filename | `{filename}` |",
            f"| Size | `{meta.get('size_bytes', 0)} bytes ({meta.get('size_kb', 0)} KB)` |",
            f"| MD5 | `{meta.get('md5', '')}` |",
            f"| SHA-1 | `{meta.get('sha1', '')}` |",
            f"| SHA-256 | `{meta.get('sha256', '')}` |",
            f"| Imphash | `{meta.get('imphash', '')}` |",
            f"| Whole-File Entropy | `{meta.get('whole_file_entropy', 0.0):.3f}` ({meta.get('whole_file_entropy_class', '')}) |",
            "",
            "## PE Header & Security Mitigations",
            "| Attribute | Value |",
            "| --- | --- |",
            f"| Architecture | `{headers.get('architecture', '')}` |",
            f"| Machine | `{headers.get('machine_label', '')}` |",
            f"| Subsystem | `{headers.get('subsystem', '')}` |",
            f"| Compile Timestamp | `{headers.get('compile_timestamp', {}).get('utc_iso', '')}` |",
            f"| ImageBase | `{headers.get('image_base', '')}` |",
            f"| Entry Point RVA | `{headers.get('entry_point_rva', '')}` (Section `{headers.get('entry_point_section', '')}`) |",
            f"| Overlay | `{'Present (' + str(overlay.get('size_bytes', 0)) + ' bytes, entropy ' + str(overlay.get('entropy', 0.0)) + ')' if overlay.get('present') else 'None'}` |",
            "",
            "**Mitigations:** "
            + ", ".join(
                f"`{k}: {'ACTIVE' if v else 'OFF'}`"
                for k, v in mitigations.items()
                if v is not None
            ),
            "",
            "## Sections & Entropy",
            "| Name | Virtual Addr | Virtual Size | Raw Size | Perms | Entropy | Flags |",
            "| --- | --- | ---: | ---: | --- | ---: | --- |",
        ]
    )

    for sec in sections:
        flags: list[str] = []
        if sec.get("is_rwx"):
            flags.append("RWX")
        if sec.get("is_high_entropy"):
            flags.append("HIGH_ENTROPY")
        if sec.get("size_anomaly"):
            flags.append("SIZE_ANOMALY")
        flag_str = ", ".join(flags) if flags else "-"
        lines.append(
            f"| `{sec['name']}` | `{sec['virtual_address']}` | {sec['virtual_size']} | "
            f"{sec['raw_size']} | `{sec['permissions']}` | `{sec['entropy']:.3f}` | `{flag_str}` |"
        )

    lines.extend(["", "## Flagged Import Capabilities"])
    flagged_cats = imports.get("flagged_categories", {})
    if flagged_cats:
        for cat, info in flagged_cats.items():
            apis = ", ".join(f"`{h['api']}` ({h['dll']})" for h in info.get("hits", []))
            lines.append(f"- **{cat}** — {info.get('explanation', '')}")
            lines.append(f"  - Hits: {apis}")
    else:
        lines.append("- No categorized suspicious APIs detected.")

    info_cats = imports.get("informational_categories", {})
    if info_cats:
        lines.extend(["", "### Informational / CRT Memory Imports (0 Risk Points)"])
        for cat, info in info_cats.items():
            apis = ", ".join(f"`{h['api']}` ({h['dll']})" for h in info.get("hits", []))
            lines.append(f"- **{cat}** — {info.get('explanation', '')}")
            lines.append(f"  - Hits: {apis}")

    lines.extend(["", "## YARA-X Signature Matches"])
    yara_matches = yara.get("matches", [])
    if yara_matches:
        for m in yara_matches:
            lines.append(
                f"- `{m['rule']}` (`{m['severity']}` / {m['category']}) — "
                f"{m['description']} (first offset: `{m.get('first_offset', 'N/A')}`)"
            )
    else:
        lines.append("- No YARA-X rules matched.")

    lines.extend(["", "## Entry-Point Disassembly"])
    if disasm.get("available"):
        lines.append(
            f"Mode: `{disasm.get('mode', '')}` | EP VA: `{disasm.get('ep_va', '')}`"
        )
        lines.append("")
        lines.append("```nasm")
        for insn in disasm.get("instructions", []):
            tag_suffix = f"  ; [{insn['tag']}]" if insn.get("tag") else ""
            lines.append(
                f"{insn['address']}  {insn['bytes']:<24}  {insn['mnemonic']:<8} {insn['op_str']}{tag_suffix}"
            )
        lines.append("```")
    else:
        lines.append(f"- Disassembly unavailable: {disasm.get('reason', 'N/A')}")

    iocs = strings.get("iocs", {})
    lines.extend(
        [
            "",
            "## Extracted String IOCs",
            f"- Unique strings extracted: `{strings.get('total_unique', 0)}` "
            f"(ASCII: `{strings.get('ascii_count', 0)}`, UTF-16LE: `{strings.get('wide_count', 0)}`)",
            f"- URLs: `{len(iocs.get('urls', []))}` | IPv4: `{len(iocs.get('ipv4', []))}` | "
            f"Paths/Registry: `{len(iocs.get('paths_registry', []))}` | "
            f"Suspicious Keywords: `{len(iocs.get('suspicious_keywords', []))}`",
        ]
    )

    return "\n".join(lines) + "\n"
