"""exray — Offline PE Static Triage & Anti-Debug Workbench (Streamlit UI)."""

from __future__ import annotations

import base64
import html
import re
from pathlib import Path
from typing import Any

import altair as alt
import pandas as pd
import streamlit as st

from core.analyzer import analyze_bytes
from core.exporter import export_json, export_markdown
from core.scoring import DEFAULT_WATCHLIST_PATH, load_known_hashes
from core.yara_engine import DEFAULT_RULES_PATH, get_compiled_rules

BASE_DIR = Path(__file__).resolve().parent
STYLE_PATH = BASE_DIR / "assets" / "style.css"
LOGO_PATH = BASE_DIR / "assets" / "exray_logo.svg"
SAMPLES_DIR = BASE_DIR / "samples"

st.set_page_config(
    page_title="exray — Static PE Triage",
    page_icon=str(LOGO_PATH) if LOGO_PATH.exists() else None,
    layout="wide",
    initial_sidebar_state="expanded",
)

# Monochrome 14px Lucide-style SVG paths rendered via data-URI <img> tags (immune to DOMPurify SVG stripping)
_ICON_PATHS: dict[str, str] = {
    "file": '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>',
    "check_circle": '<circle cx="12" cy="12" r="9"/><path d="m9 12 2 2 4-4"/>',
    "alert_triangle": '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
    "shield_alert": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
    "shield_check": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
    "minus_circle": '<circle cx="12" cy="12" r="9"/><path d="M8 12h8"/>',
    "layers": '<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>',
    "fingerprint": '<path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/>',
    "cpu": '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M15 2v2"/><path d="M15 20v2"/><path d="M2 15h2"/><path d="M2 9h2"/><path d="M20 15h2"/><path d="M20 9h2"/><path d="M9 2v2"/><path d="M9 20v2"/>',
    "terminal": '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
    "chevron_right": '<polyline points="9 18 15 12 9 6"/>',
    "lock": '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    "search": '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    "x_circle": '<circle cx="12" cy="12" r="9"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/>',
    "radar": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 3v4"/><path d="M12 17v4"/><path d="M3 12h4"/><path d="M17 12h4"/>',
}

_CONTROL_FLOW_MNEMONICS = {
    "call", "jmp", "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe",
    "jg", "jge", "jl", "jle", "jo", "jno", "js", "jns", "jp", "jnp",
    "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne",
    "ret", "retn", "retf", "iret", "iretd", "iretq",
    "int", "int3", "int1", "into", "ud2", "syscall", "sysenter",
}

_ASM_TOKEN_RE = re.compile(
    r"(?P<ptr>\b(?:xmmword|ymmword|zmmword|qword|dword|word|byte)\s+ptr\b)"
    r"|(?P<imm>\b0x[0-9a-fA-F]+\b)"
    r"|(?P<reg>\b(?:r(?:1[0-5]|[89])[dwb]?|r(?:ax|bx|cx|dx|si|di|sp|bp|ip)|"
    r"e(?:ax|bx|cx|dx|si|di|sp|bp|ip)|(?:ax|bx|cx|dx|si|di|sp|bp)|"
    r"(?:[abcd][lh]|[sd]il|[sb]pl)|(?:xmm|ymm|zmm)(?:1[0-5]|[0-9])|[cdefgs]s)\b)",
    re.IGNORECASE,
)


def _esc(value: Any) -> str:
    """HTML-escape dynamic values before rendering markup."""
    return html.escape(str(value), quote=True)


def _icon_img(name: str, color: str = "#8E8E93", size: int = 14) -> str:
    """Render a crisp monochrome Lucide SVG as a base64 <img> tag."""
    body = _ICON_PATHS[name]
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" '
        f'viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="1.65" '
        f'stroke-linecap="round" stroke-linejoin="round">{body}</svg>'
    )
    b64 = base64.b64encode(svg.encode("utf-8")).decode("ascii")
    return (
        f'<img src="data:image/svg+xml;base64,{b64}" width="{size}" height="{size}" '
        f'alt="" style="display:block;flex-shrink:0;" />'
    )


def _logo_data_uri() -> str:
    """Load assets/exray_logo.svg as a base64 data URI."""
    if LOGO_PATH.exists():
        raw = LOGO_PATH.read_bytes()
        b64 = base64.b64encode(raw).decode("ascii")
        return f"data:image/svg+xml;base64,{b64}"
    return ""


def _load_css() -> None:
    """Inject Apple Pro Obsidian workstation stylesheet."""
    if STYLE_PATH.exists():
        css = STYLE_PATH.read_text(encoding="utf-8")
        st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)


def _engine_status() -> tuple[int, int]:
    """Read loaded YARA-X rule count and SHA-256 watchlist entry count."""
    try:
        _, rule_count = get_compiled_rules(DEFAULT_RULES_PATH)
    except Exception:
        rule_count = 0
    watchlist_count = len(load_known_hashes(DEFAULT_WATCHLIST_PATH))
    return rule_count, watchlist_count


def _discover_samples() -> list[tuple[str, Path, str]]:
    """Return compiled sample binaries with Material icon tags."""
    candidates = [
        ("clean_app.exe", SAMPLES_DIR / "clean_app.exe", ":material/terminal:"),
        ("protected_mock.exe", SAMPLES_DIR / "protected_mock.exe", ":material/shield:"),
    ]
    return [(label, p, icon) for label, p, icon in candidates if p.exists() and p.is_file()]


def _format_asm_instruction(mnemonic: str, op_str: str) -> str:
    """Apply multi-token Xcode Dark syntax highlighting to an x86/x64 instruction."""
    mnem_cls = "asm-cf" if mnemonic.lower() in _CONTROL_FLOW_MNEMONICS else "asm-op"
    mnem_html = f"<span class='{mnem_cls}'>{_esc(mnemonic)}</span>"

    if not op_str:
        return mnem_html

    parts: list[str] = []
    last_idx = 0
    for match in _ASM_TOKEN_RE.finditer(op_str):
        start, end = match.span()
        if start > last_idx:
            parts.append(_esc(op_str[last_idx:start]))
        if match.group("ptr"):
            parts.append(f"<span class='asm-ptr'>{_esc(match.group(0))}</span>")
        elif match.group("imm"):
            parts.append(f"<span class='asm-imm'>{_esc(match.group(0))}</span>")
        elif match.group("reg"):
            parts.append(f"<span class='asm-reg'>{_esc(match.group(0))}</span>")
        last_idx = end

    if last_idx < len(op_str):
        parts.append(_esc(op_str[last_idx:]))

    return f"{mnem_html} {''.join(parts)}"


def _render_header(report: dict[str, Any] | None = None, active_filename: str | None = None) -> None:
    logo_uri = _logo_data_uri()
    logo_html = (
        f'<img src="{logo_uri}" class="exray-logo-img" width="28" height="28" alt="exray" />'
        if logo_uri
        else _icon_img("radar", "#0A84FF", 22)
    )

    if active_filename:
        if report and "error" not in report:
            size_kb = report.get("file_metadata", {}).get("size_kb", 0)
            is_pe = report.get("is_pe", False)
            arch_chip = (
                report.get("headers", {}).get("architecture", "PE").split(" ")[0]
                if is_pe
                else "NON-PE"
            )
            right_html = (
                f"<div class='exray-active-pill'>"
                f"{_icon_img('file', '#8E8E93', 13)}"
                f"<span style='font-weight:500;'>{_esc(active_filename)}</span>"
                f"<span class='exray-mono' style='color:#8E8E93;font-size:0.74rem;'>{size_kb} KB</span>"
                f"<span class='exray-arch-chip'>{_esc(arch_chip)}</span>"
                f"</div>"
            )
        else:
            right_html = (
                f"<div class='exray-active-pill'>"
                f"{_icon_img('file', '#8E8E93', 13)}"
                f"<span>{_esc(active_filename)}</span>"
                f"</div>"
            )
    else:
        right_html = "<span class='exray-subtitle'>Zero external APIs &middot; Deterministic static engine</span>"

    st.html(
        f"""
        <div class="exray-topbar">
            <div class="exray-brand-group">
                {logo_html}
                <span class="exray-wordmark">exray</span>
                <span class="exray-header-divider"></span>
                <span class="exray-subtitle">Static PE Triage Workbench</span>
            </div>
            <div>{right_html}</div>
        </div>
        """
    )


def _activate_upload(uploaded: Any, token_key: str) -> None:
    """Load an uploaded file into session state if it differs from the previous token."""
    if uploaded is None:
        return
    token = f"{uploaded.name}:{uploaded.size}"
    if token != st.session_state.get(token_key):
        st.session_state[token_key] = token
        st.session_state["active_bytes"] = uploaded.getvalue()
        st.session_state["active_name"] = uploaded.name
        st.rerun()


def _render_empty_state(samples: list[tuple[str, Path, str]]) -> None:
    left_spacer, center_col, right_spacer = st.columns([1, 5, 1])
    with center_col:
        st.html(
            f"""
            <div class="exray-card" style="margin-top:0.85rem;margin-bottom:0.9rem;padding:1.3rem 1.5rem;">
                <div class="exray-card-title" style="margin-bottom:0.35rem;">
                    {_icon_img('radar', '#0A84FF', 15)}<span>Select Target Binary to Begin Static Triage</span>
                </div>
                <p style="color:#A1A1AA;font-size:0.85rem;margin:0;line-height:1.5;">
                    Drop a Windows PE file (.exe, .dll, .sys, .bin) below or load one of the compiled local demo samples.
                </p>
            </div>
            """
        )

        uploaded_main = st.file_uploader(
            "Upload Windows PE binary",
            type=["exe", "dll", "sys", "bin"],
            key="main_file_uploader",
            label_visibility="collapsed",
            help="Analyzed strictly in memory with zero external network calls.",
        )
        _activate_upload(uploaded_main, "last_main_upload_token")

        if samples:
            btn_cols = st.columns(len(samples))
            for idx, (label, sample_path, mat_icon) in enumerate(samples):
                with btn_cols[idx]:
                    if st.button(
                        f"Load {label}",
                        key=f"main_sample_{label}",
                        icon=mat_icon,
                        type="primary" if idx == 1 else "secondary",
                        use_container_width=True,
                    ):
                        st.session_state["active_bytes"] = sample_path.read_bytes()
                        st.session_state["active_name"] = label
                        st.rerun()

        st.html(
            f"""
            <div class="exray-card" style="margin-top:0.9rem;padding:1.25rem 1.5rem;">
                <div class="exray-card-title">{_icon_img('layers', '#8E8E93', 14)}<span>Six-Stage Offline Inspection Pipeline</span></div>
                <table class="exray-data-table">
                    <thead>
                        <tr>
                            <th style="width:68px;">Stage</th>
                            <th style="width:195px;">Engine Module</th>
                            <th>Static Inspection Scope</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td>01</td>
                            <td>core/pe_parser.py</td>
                            <td style="font-family:var(--font-sans);">DOS/NT headers, DllCharacteristics mitigations, overlay, and section anomalies</td>
                        </tr>
                        <tr>
                            <td>02</td>
                            <td>core/entropy.py</td>
                            <td style="font-family:var(--font-sans);">Exact Shannon entropy H(X) per section and whole-file byte distribution</td>
                        </tr>
                        <tr>
                            <td>03</td>
                            <td>core/imports.py</td>
                            <td style="font-family:var(--font-sans);">IAT extraction, imphash, and two-tier capability vs. CRT memory classification</td>
                        </tr>
                        <tr>
                            <td>04</td>
                            <td>core/yara_engine.py</td>
                            <td style="font-family:var(--font-sans);">In-memory cached YARA-X static signature scanning with first-hit offsets</td>
                        </tr>
                        <tr>
                            <td>05</td>
                            <td>core/disasm.py</td>
                            <td style="font-family:var(--font-sans);">Capstone x86/x64 entry-point instruction stream with control-flow tagging</td>
                        </tr>
                        <tr>
                            <td>06</td>
                            <td>core/scoring.py</td>
                            <td style="font-family:var(--font-sans);">Local SHA-256 watchlist lookup and itemized 0–100 additive risk ledger</td>
                        </tr>
                    </tbody>
                </table>
            </div>
            """
        )


def _build_css_score_ring(score: int, severity: str) -> str:
    """Build an unbreakable pure CSS conic-gradient radial score ring (76x76)."""
    color = {
        "low": "#30D158",
        "medium": "#FF9F0A",
        "high": "#FF453A",
    }.get(severity, "#0A84FF")

    clamped = max(0, min(100, int(score)))
    if clamped == 0:
        ring_bg = "conic-gradient(rgba(48, 209, 88, 0.55) 0deg 360deg)"
    else:
        angle = clamped * 3.6
        ring_bg = f"conic-gradient({color} 0deg {angle:.1f}deg, #1F1F24 {angle:.1f}deg 360deg)"

    return (
        f'<div class="exray-ring-outer" style="background:{ring_bg};">'
        f'  <div class="exray-ring-inner">'
        f'    <span class="exray-ring-score">{clamped}</span>'
        f'    <span class="exray-ring-denom">/100</span>'
        f'  </div>'
        f'</div>'
    )


def _render_verdict_strip(report: dict[str, Any]) -> None:
    risk = report["risk"]
    sev = risk.get("severity_level", "low")
    score = int(risk.get("score", 0))
    verdict = risk.get("verdict", "UNKNOWN")

    badge_cls, badge_color, icon_name = {
        "low": ("exray-badge-low", "#30D158", "check_circle"),
        "medium": ("exray-badge-medium", "#FF9F0A", "alert_triangle"),
        "high": ("exray-badge-high", "#FF453A", "shield_alert"),
    }.get(sev, ("exray-badge-muted", "#8E8E93", "minus_circle"))

    is_pe = report.get("is_pe", True)
    headers = report.get("headers", {})
    imports = report.get("imports", {})
    yara = report.get("yara", {})

    arch_short = headers.get("architecture", "Non-PE").split(" ")[0] if is_pe else "Non-PE"
    sec_count = headers.get("section_count", 0) if is_pe else "-"
    max_ent = f"{headers.get('max_section_entropy', 0.0):.3f}" if is_pe else "-"
    flagged_apis = imports.get("flagged_api_count", 0) if is_pe else "-"
    yara_hits = yara.get("match_count", 0) if is_pe else "-"

    breakdown = risk.get("score_breakdown", [])
    if breakdown:
        ledger_items = []
        for item in breakdown:
            pts_cls = "exray-ledger-pts-crit" if item["points"] >= 30 else "exray-ledger-pts"
            ledger_items.append(
                f"<div class='exray-ledger-item'>"
                f"<span class='{pts_cls}'>+{item['points']}</span>"
                f"<span><strong>{_esc(item['category'])}:</strong> {_esc(item['detail'])}</span>"
                f"</div>"
            )
        ledger_html = "".join(ledger_items)
    else:
        ledger_html = (
            f"<div class='exray-ledger-item' style='color:#30D158;'>"
            f"{_icon_img('check_circle', '#30D158', 13)}<span>No heuristic anomalies detected</span>"
            f"</div>"
        )

    ring_html = _build_css_score_ring(score, sev)

    st.html(
        f"""
        <div class="exray-verdict-strip">
            <div class="exray-gauge-cluster">
                {ring_html}
                <span class="exray-badge {badge_cls}">
                    {_icon_img(icon_name, badge_color, 13)}
                    <span>{_esc(verdict)}</span>
                </span>
            </div>
            <div class="exray-stat-strip">
                <div class="exray-stat-cell">
                    <div class="exray-stat-label">Arch</div>
                    <div class="exray-stat-val">{_esc(arch_short)}</div>
                </div>
                <div class="exray-stat-cell">
                    <div class="exray-stat-label">Sections</div>
                    <div class="exray-stat-val">{_esc(sec_count)}</div>
                </div>
                <div class="exray-stat-cell">
                    <div class="exray-stat-label">Max Entropy</div>
                    <div class="exray-stat-val">{_esc(max_ent)}</div>
                </div>
                <div class="exray-stat-cell">
                    <div class="exray-stat-label">Flagged APIs</div>
                    <div class="exray-stat-val">{_esc(flagged_apis)}</div>
                </div>
                <div class="exray-stat-cell">
                    <div class="exray-stat-label">YARA Hits</div>
                    <div class="exray-stat-val">{_esc(yara_hits)}</div>
                </div>
            </div>
            <div class="exray-ledger-col">
                <div class="exray-eyebrow" style="margin-bottom:0.42rem;">Risk Ledger</div>
                {ledger_html}
            </div>
        </div>
        """
    )


def _render_section_layout_strip(sections: list[dict[str, Any]]) -> None:
    """Render proportional binary section map via pure CSS flexbox."""
    if not sections:
        return

    total_raw = sum(max(0, int(s.get("raw_size", 0))) for s in sections)
    slate_palette = ["#2C3544", "#3B475C", "#232A36", "#46556E", "#1C222D", "#52637E"]

    segments_html: list[str] = []
    legend_html: list[str] = []
    for idx, sec in enumerate(sections):
        raw_size = max(0, int(sec.get("raw_size", 0)))
        is_flagged = bool(sec.get("is_high_entropy") or sec.get("is_rwx"))
        color = "#FF453A" if is_flagged else slate_palette[idx % len(slate_palette)]

        if total_raw > 0 and raw_size > 0:
            pct = (raw_size / total_raw) * 100.0
            segments_html.append(
                f"<div title='{_esc(sec['name'])}: {pct:.1f}% ({raw_size:,} B, H={sec['entropy']:.3f})' "
                f"style='width:{pct:.4f}%;min-width:3px;height:100%;background-color:{color};'></div>"
            )
            pct_label = f"{pct:.1f}%"
        else:
            pct_label = "0.0% (uninit)"

        ent_color = "#FF453A" if sec.get("is_high_entropy") else "#8E8E93"
        legend_html.append(
            f"<div class='exray-binmap-item'>"
            f"<span class='exray-binmap-swatch' style='background-color:{color};'></span>"
            f"<span class='exray-mono' style='color:#F4F4F5;font-weight:500;'>{_esc(sec['name'])}</span>"
            f"<span class='exray-mono'>{pct_label}</span>"
            f"<span class='exray-mono' style='color:{ent_color};'>H={sec['entropy']:.2f}</span>"
            f"</div>"
        )

    st.html(
        f"""
        <div class="exray-card">
            <div class="exray-card-title">{_icon_img('layers', '#8E8E93', 14)}<span>Binary Section Layout</span></div>
            <div class="exray-binmap-bar">{"".join(segments_html)}</div>
            <div class="exray-binmap-legend">{"".join(legend_html)}</div>
        </div>
        """
    )


def _render_overview_tab(report: dict[str, Any]) -> None:
    meta = report["file_metadata"]
    headers = report["headers"]
    mitigations = report["mitigations"]
    overlay = report["overlay"]
    ts_info = headers["compile_timestamp"]

    _render_section_layout_strip(report.get("sections", []))

    col_left, col_right = st.columns(2)
    with col_left:
        ts_badge = (
            f" <span class='exray-badge exray-badge-medium' style='margin-left:0.45rem;'>"
            f"{_icon_img('alert_triangle', '#FF9F0A', 12)}<span>Timestomp suspect</span></span>"
            if ts_info.get("is_anomalous")
            else ""
        )
        st.html(
            f"""
            <div class="exray-card">
                <div class="exray-card-title">{_icon_img('cpu', '#8E8E93', 14)}<span>PE Header Telemetry</span></div>
                <div class="exray-kv-list">
                    <div class="exray-kv-row"><div class="exray-kv-key">Filename</div><div class="exray-kv-val">{_esc(report['filename'])}</div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">File size</div><div class="exray-kv-val">{meta['size_bytes']:,} bytes ({meta['size_kb']} KB)</div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">Architecture</div><div class="exray-kv-val">{_esc(headers['architecture'])}</div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">Machine</div><div class="exray-kv-val">{_esc(headers['machine_label'])}</div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">Subsystem</div><div class="exray-kv-val">{_esc(headers['subsystem'])}</div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">Compile time (UTC)</div><div class="exray-kv-val">{_esc(ts_info['utc_iso'])}{ts_badge}</div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">ImageBase</div><div class="exray-kv-val">{_esc(headers['image_base'])}</div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">Entry point RVA</div><div class="exray-kv-val">{_esc(headers['entry_point_rva'])} ({_esc(headers['entry_point_section'])})</div></div>
                </div>
            </div>
            """
        )

    with col_right:
        if overlay.get("present"):
            overlay_str = (
                f"Present at {overlay['offset']} · {overlay['size_bytes']:,} B · "
                f"entropy {overlay['entropy']:.3f}"
                + (" (high)" if overlay.get("is_high_entropy") else "")
            )
        else:
            overlay_str = "None detected"

        st.html(
            f"""
            <div class="exray-card">
                <div class="exray-card-title">{_icon_img('fingerprint', '#8E8E93', 14)}<span>Cryptographic Hashes &amp; Overlay</span></div>
                <div class="exray-kv-list">
                    <div class="exray-kv-row"><div class="exray-kv-key">MD5</div><div class="exray-kv-val"><div class="exray-hash-val">{_esc(meta['md5'])}</div></div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">SHA-1</div><div class="exray-kv-val"><div class="exray-hash-val">{_esc(meta['sha1'])}</div></div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">SHA-256</div><div class="exray-kv-val"><div class="exray-hash-val">{_esc(meta['sha256'])}</div></div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">Imphash</div><div class="exray-kv-val"><div class="exray-hash-val">{_esc(meta['imphash'])}</div></div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">Whole-file entropy</div><div class="exray-kv-val">{meta['whole_file_entropy']:.3f} ({_esc(meta['whole_file_entropy_class'])})</div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">Overlay data</div><div class="exray-kv-val">{_esc(overlay_str)}</div></div>
                </div>
            </div>
            """
        )

    mit_pills: list[str] = []
    for name, enabled in mitigations.items():
        if enabled is None:
            mit_pills.append(
                f"<div class='exray-mit-pill'>"
                f"{_icon_img('minus_circle', '#8E8E93', 13)}"
                f"<span class='exray-mit-name'>{_esc(name)}</span>"
                f"<span class='exray-mit-off'>N/A (32-BIT)</span>"
                f"</div>"
            )
        elif enabled:
            mit_pills.append(
                f"<div class='exray-mit-pill' style='border-color:rgba(48,209,88,0.32);'>"
                f"{_icon_img('shield_check', '#30D158', 13)}"
                f"<span class='exray-mit-name'>{_esc(name)}</span>"
                f"<span class='exray-mit-active'>ACTIVE</span>"
                f"</div>"
            )
        else:
            mit_pills.append(
                f"<div class='exray-mit-pill'>"
                f"{_icon_img('minus_circle', '#8E8E93', 13)}"
                f"<span class='exray-mit-name'>{_esc(name)}</span>"
                f"<span class='exray-mit-off'>OFF</span>"
                f"</div>"
            )

    st.html(
        f"""
        <div class="exray-card">
            <div class="exray-card-title">{_icon_img('lock', '#8E8E93', 14)}<span>Binary Security Mitigations (DllCharacteristics)</span></div>
            <div class="exray-mit-grid">{"".join(mit_pills)}</div>
        </div>
        """
    )


def _render_sections_tab(report: dict[str, Any]) -> None:
    sections = report.get("sections", [])
    ep_section = report.get("headers", {}).get("entry_point_section")

    if not sections:
        st.info("No PE sections present in header.")
        return

    rows_html: list[str] = []
    chart_records: list[dict[str, Any]] = []
    for sec in sections:
        flags: list[str] = []
        if sec.get("is_rwx"):
            flags.append(
                f"<span class='exray-badge exray-badge-high'>{_icon_img('x_circle', '#FF453A', 12)}<span>RWX</span></span>"
            )
        if sec.get("is_high_entropy"):
            flags.append(
                f"<span class='exray-badge exray-badge-high'>{_icon_img('alert_triangle', '#FF453A', 12)}<span>Entropy &ge; 7.0</span></span>"
            )
        if sec.get("size_anomaly"):
            flags.append(
                f"<span class='exray-badge exray-badge-medium'>{_icon_img('alert_triangle', '#FF9F0A', 12)}<span>Size anomaly</span></span>"
            )
        flag_cell = (
            " ".join(flags)
            if flags
            else f"<span style='color:#8E8E93;display:inline-flex;align-items:center;gap:0.32rem;font-family:var(--font-sans);'>{_icon_img('check_circle', '#30D158', 12)}<span>Normal</span></span>"
        )

        is_ep = sec["name"] == ep_section
        name_cell = (
            f"<span style='display:inline-flex;align-items:center;gap:0.25rem;color:#0A84FF;font-weight:600;'>"
            f"{_icon_img('chevron_right', '#0A84FF', 13)}<span>{_esc(sec['name'])}</span></span>"
            if is_ep
            else _esc(sec["name"])
        )
        row_cls = "exray-ep-row" if is_ep else ""

        rows_html.append(
            f"<tr class='{row_cls}'>"
            f"<td>{name_cell}</td>"
            f"<td>{_esc(sec['virtual_address'])}</td>"
            f"<td>{sec['virtual_size']:,}</td>"
            f"<td>{sec['raw_size']:,}</td>"
            f"<td>{_esc(sec['permissions'])}</td>"
            f"<td>{sec['entropy']:.3f}</td>"
            f"<td>{flag_cell}</td>"
            f"</tr>"
        )

        chart_records.append(
            {
                "Section": sec["name"],
                "Entropy": sec["entropy"],
                "Status": "High (>= 7.0)" if sec["is_high_entropy"] else "Baseline (< 7.0)",
            }
        )

    st.html(
        f"""
        <div class="exray-card">
            <div class="exray-card-title">{_icon_img('layers', '#8E8E93', 14)}<span>Section Header &amp; Permission Table</span></div>
            <table class="exray-data-table">
                <thead>
                    <tr>
                        <th>Section</th>
                        <th>Virtual Addr</th>
                        <th>Virtual Size</th>
                        <th>Raw Size</th>
                        <th>Perms</th>
                        <th>Entropy</th>
                        <th>Flags</th>
                    </tr>
                </thead>
                <tbody>
                    {"".join(rows_html)}
                </tbody>
            </table>
        </div>
        """
    )

    st.html(
        f"<div class='exray-card-title' style='margin:0.4rem 0 0.35rem 0;'>{_icon_img('layers', '#8E8E93', 14)}<span>Section Shannon Entropy Profile (0.0 – 8.0)</span></div>"
    )

    df = pd.DataFrame(chart_records)
    bars = (
        alt.Chart(df)
        .mark_bar(cornerRadiusTopLeft=3, cornerRadiusTopRight=3)
        .encode(
            x=alt.X("Section:N", sort=None, axis=alt.Axis(labelColor="#F4F4F5", titleColor="#8E8E93")),
            y=alt.Y(
                "Entropy:Q",
                scale=alt.Scale(domain=[0, 8]),
                axis=alt.Axis(labelColor="#8E8E93", titleColor="#8E8E93", gridColor="#1F1F24"),
            ),
            color=alt.Color(
                "Status:N",
                scale=alt.Scale(
                    domain=["Baseline (< 7.0)", "High (>= 7.0)"],
                    range=["#3A3A44", "#FF453A"],
                ),
                legend=alt.Legend(title=None, labelColor="#A1A1AA", orient="top-right"),
            ),
            tooltip=["Section", "Entropy", "Status"],
        )
    )

    threshold_rule = (
        alt.Chart(pd.DataFrame({"y": [7.0]}))
        .mark_rule(color="#FF9F0A", strokeDash=[5, 4], strokeWidth=1.5)
        .encode(y="y:Q")
    )

    chart = (
        (bars + threshold_rule)
        .properties(height=280, background="#111114")
        .configure_view(stroke="#1F1F24", strokeWidth=1)
        .configure_axis(domainColor="#1F1F24", tickColor="#1F1F24")
    )
    st.altair_chart(chart, width="stretch")


def _render_imports_yara_tab(report: dict[str, Any]) -> None:
    yara = report.get("yara", {})
    imports = report.get("imports", {})

    yara_matches = yara.get("matches", [])
    if yara.get("error"):
        yara_body = (
            f"<div style='color:#FF453A;display:flex;align-items:center;gap:0.4rem;' class='exray-mono'>"
            f"{_icon_img('x_circle', '#FF453A', 13)}<span>{_esc(yara['error'])}</span></div>"
        )
    elif yara_matches:
        rows = []
        for m in yara_matches:
            sev = str(m.get("severity", "INFO")).upper()
            b_cls = (
                "exray-badge-high"
                if sev == "HIGH"
                else ("exray-badge-medium" if sev == "MEDIUM" else "exray-badge-info")
            )
            rows.append(
                "<tr>"
                f"<td>{_esc(m['rule'])}</td>"
                f"<td><span class='exray-badge {b_cls}'>{_esc(sev)}</span></td>"
                f"<td style='font-family:var(--font-sans);'>{_esc(m.get('category', ''))}</td>"
                f"<td>{_esc(m.get('first_offset') or 'N/A')}</td>"
                f"<td style='font-family:var(--font-sans);color:#F4F4F5;'>{_esc(m.get('description', ''))}</td>"
                "</tr>"
            )
        yara_body = (
            "<table class='exray-data-table'>"
            "<thead><tr><th>Rule ID</th><th>Severity</th><th>Category</th><th>First Offset</th><th>Description</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )
    else:
        yara_body = (
            f"<div style='color:#30D158;display:flex;align-items:center;gap:0.42rem;font-size:0.83rem;'>"
            f"{_icon_img('check_circle', '#30D158', 14)}"
            f"<span>0 YARA-X rule matches across {yara.get('rule_count', 0)} compiled triage rules.</span></div>"
        )

    st.html(
        f"""
        <div class="exray-card">
            <div class="exray-card-title">{_icon_img('shield_alert', '#8E8E93', 14)}<span>YARA-X Static Signature Matches</span></div>
            {yara_body}
        </div>
        """
    )

    flagged = imports.get("flagged_categories", {})
    info_cats = imports.get("informational_categories", {})

    if imports.get("zero_imports_anomaly"):
        iat_body = (
            f"<div style='color:#FF9F0A;display:flex;align-items:center;gap:0.42rem;font-size:0.83rem;'>"
            f"{_icon_img('alert_triangle', '#FF9F0A', 14)}"
            f"<span>No imports — stripped or importless IAT detected (mild packing indicator).</span></div>"
        )
    elif flagged:
        cat_blocks = []
        for category, info in flagged.items():
            chips = " ".join(
                f"<span class='exray-badge exray-badge-info'>{_esc(h['api'])} "
                f"<span style='color:#8E8E93;font-weight:400;'>({_esc(h['dll'])})</span></span>"
                for h in info.get("hits", [])
            )
            cat_blocks.append(
                f"<div style='margin-bottom:0.8rem;padding-bottom:0.7rem;border-bottom:1px solid #1F1F24;'>"
                f"<div style='font-weight:600;color:#F4F4F5;font-size:0.85rem;display:flex;align-items:center;gap:0.38rem;'>"
                f"{_icon_img('alert_triangle', '#FF9F0A', 13)}<span>{_esc(category)}</span></div>"
                f"<div style='color:#A1A1AA;font-size:0.79rem;margin:0.22rem 0 0.5rem 0;'>{_esc(info.get('explanation', ''))}</div>"
                f"<div style='display:flex;flex-wrap:wrap;gap:0.38rem;'>{chips}</div>"
                f"</div>"
            )
        iat_body = "".join(cat_blocks)
    else:
        iat_body = (
            f"<div style='color:#30D158;display:flex;align-items:center;gap:0.42rem;font-size:0.83rem;'>"
            f"{_icon_img('check_circle', '#30D158', 14)}"
            f"<span>No high-risk capability APIs flagged in the Import Address Table.</span></div>"
        )

    if info_cats:
        info_blocks = []
        for category, info in info_cats.items():
            chips = " ".join(
                f"<span class='exray-badge exray-badge-muted'>{_esc(h['api'])} "
                f"<span style='color:#8E8E93;font-weight:400;'>({_esc(h['dll'])})</span></span>"
                for h in info.get("hits", [])
            )
            info_blocks.append(
                f"<div style='margin-top:0.8rem;padding-top:0.7rem;border-top:1px solid #1F1F24;'>"
                f"<div style='font-weight:500;color:#A1A1AA;font-size:0.81rem;'>{_esc(category)}</div>"
                f"<div style='color:#8E8E93;font-size:0.76rem;margin:0.2rem 0 0.45rem 0;'>{_esc(info.get('explanation', ''))}</div>"
                f"<div style='display:flex;flex-wrap:wrap;gap:0.38rem;'>{chips}</div>"
                f"</div>"
            )
        iat_body += "".join(info_blocks)

    st.html(
        f"""
        <div class="exray-card">
            <div class="exray-card-title">{_icon_img('cpu', '#8E8E93', 14)}<span>Categorized Threat Capability APIs ({imports.get('flagged_api_count', 0)} hits)</span></div>
            {iat_body}
        </div>
        """
    )

    dll_map: dict[str, list[str]] = imports.get("dll_map", {})
    with st.expander(
        f":material/table_rows: Full Import Address Table Explorer ({imports.get('dll_count', 0)} DLLs / {imports.get('function_count', 0)} symbols)",
        expanded=False,
    ):
        if not dll_map:
            st.caption("No imported DLLs found in IAT.")
        else:
            api_filter = st.text_input(
                "Filter DLL or API symbol",
                value="",
                placeholder="e.g. kernel32 or VirtualAlloc",
                key="iat_search_filter",
            ).strip().lower()

            for dll_name, funcs in dll_map.items():
                matched_funcs = (
                    [f for f in funcs if api_filter in f.lower() or api_filter in dll_name.lower()]
                    if api_filter
                    else funcs
                )
                if not matched_funcs:
                    continue
                st.html(
                    f"<div class='exray-mono' style='color:#0A84FF;margin-top:0.45rem;font-weight:600;font-size:0.8rem;'>"
                    f"{_esc(dll_name)} ({len(matched_funcs)})</div>"
                )
                st.code("\n".join(matched_funcs), language="text")


def _render_disassembly_tab(report: dict[str, Any]) -> None:
    disasm = report.get("disassembly", {})
    headers = report.get("headers", {})

    st.html(
        f"""
        <div class="exray-card">
            <div class="exray-card-title">{_icon_img('terminal', '#8E8E93', 14)}<span>Entry-Point Metadata</span></div>
            <div class="exray-stat-strip" style="border-left:none;padding-left:0;grid-template-columns:repeat(4,minmax(0,1fr));">
                <div class="exray-stat-cell" style="padding-left:0;">
                    <div class="exray-stat-label">EP RVA</div>
                    <div class="exray-stat-val">{_esc(disasm.get('ep_rva', 'N/A'))}</div>
                </div>
                <div class="exray-stat-cell">
                    <div class="exray-stat-label">Virtual Address</div>
                    <div class="exray-stat-val">{_esc(disasm.get('ep_va') or 'N/A')}</div>
                </div>
                <div class="exray-stat-cell">
                    <div class="exray-stat-label">EP Section</div>
                    <div class="exray-stat-val">{_esc(headers.get('entry_point_section', 'N/A'))}</div>
                </div>
                <div class="exray-stat-cell">
                    <div class="exray-stat-label">Capstone Mode</div>
                    <div class="exray-stat-val">{_esc(disasm.get('mode', 'N/A'))}</div>
                </div>
            </div>
        </div>
        """
    )

    if not disasm.get("available"):
        st.warning(disasm.get("reason") or "Entry-point disassembly unavailable.")
        return

    insns = disasm.get("instructions", [])
    rows_html: list[str] = []
    for idx, insn in enumerate(insns):
        marker = _icon_img("chevron_right", "#0A84FF", 13) if idx == 0 else ""
        row_cls = "exray-ep-row" if idx == 0 else ""
        tag = insn.get("tag", "")
        if tag == "CALL":
            tag_html = "<span class='exray-tag-call'>[CALL]</span>"
        elif tag == "BRANCH":
            tag_html = "<span class='exray-tag-branch'>[BRANCH]</span>"
        elif tag == "INT/TRAP":
            tag_html = "<span class='exray-tag-trap'>[INT/TRAP]</span>"
        elif tag == "RET":
            tag_html = "<span class='exray-tag-ret'>[RET]</span>"
        else:
            tag_html = ""

        instr_html = _format_asm_instruction(insn["mnemonic"], insn["op_str"])
        rows_html.append(
            f"<tr class='{row_cls}'>"
            f"<td style='width:24px;'>{marker}</td>"
            f"<td>{_esc(insn['address'])}</td>"
            f"<td style='color:#8E8E93;'>{_esc(insn['bytes'])}</td>"
            f"<td>{instr_html}</td>"
            f"<td>{tag_html}</td>"
            f"</tr>"
        )

    st.html(
        f"""
        <div class="exray-card">
            <div class="exray-card-title">{_icon_img('terminal', '#8E8E93', 14)}<span>Entry-Point Instruction Stream ({len(insns)} instructions)</span></div>
            <table class="exray-data-table">
                <thead>
                    <tr>
                        <th></th>
                        <th>Address</th>
                        <th>Bytes</th>
                        <th>Instruction</th>
                        <th>Tag</th>
                    </tr>
                </thead>
                <tbody>
                    {"".join(rows_html)}
                </tbody>
            </table>
        </div>
        """
    )


def _render_strings_export_tab(report: dict[str, Any]) -> None:
    strings_info = report.get("strings", {})
    iocs = strings_info.get("iocs", {})

    c1, c2 = st.columns(2)
    with c1:
        st.html(
            f"""
            <div class="exray-card">
                <div class="exray-card-title">{_icon_img('search', '#8E8E93', 14)}<span>Extracted IOC Highlights</span></div>
                <div class="exray-kv-list">
                    <div class="exray-kv-row"><div class="exray-kv-key">Total unique strings</div><div class="exray-kv-val">{strings_info.get('total_unique', 0)} (ASCII: {strings_info.get('ascii_count', 0)} &middot; UTF-16LE: {strings_info.get('wide_count', 0)})</div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">URLs / URIs</div><div class="exray-kv-val">{_esc(', '.join(iocs.get('urls', [])) or 'None')}</div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">IPv4 addresses</div><div class="exray-kv-val">{_esc(', '.join(iocs.get('ipv4', [])) or 'None')}</div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">Paths / Registry</div><div class="exray-kv-val">{_esc(', '.join(iocs.get('paths_registry', [])[:12]) or 'None')}</div></div>
                    <div class="exray-kv-row"><div class="exray-kv-key">Suspicious keywords</div><div class="exray-kv-val">{_esc(', '.join(iocs.get('suspicious_keywords', [])[:20]) or 'None')}</div></div>
                </div>
            </div>
            """
        )

    with c2:
        stem = Path(report.get("filename", "target")).stem
        md_payload = export_markdown(report)
        json_payload = export_json(report)

        st.html(
            f"<div class='exray-card' style='margin-bottom:0.55rem;'>"
            f"<div class='exray-card-title' style='margin-bottom:0.25rem;'>{_icon_img('file', '#8E8E93', 14)}<span>Export Analyst Reports</span></div>"
            f"<div style='color:#A1A1AA;font-size:0.8rem;'>Generated deterministically offline from current scan telemetry.</div>"
            f"</div>"
        )
        dl_col1, dl_col2 = st.columns(2)
        with dl_col1:
            st.download_button(
                label="Download Markdown (.md)",
                data=md_payload,
                file_name=f"exray_{stem}_report.md",
                mime="text/markdown",
                icon=":material/download:",
                use_container_width=True,
            )
        with dl_col2:
            st.download_button(
                label="Download Telemetry (.json)",
                data=json_payload,
                file_name=f"exray_{stem}_report.json",
                mime="application/json",
                icon=":material/download:",
                use_container_width=True,
            )

    st.html(
        f"<div class='exray-card-title' style='margin:0.55rem 0 0.25rem 0;'>{_icon_img('search', '#8E8E93', 14)}<span>String Inspector (ASCII &amp; UTF-16LE, Min Length 6)</span></div>"
    )
    query = st.text_input(
        "Filter extracted strings",
        value="",
        placeholder="Search API names, paths, URLs, or markers...",
        key="strings_filter_input",
    ).strip().lower()

    all_strings: list[str] = strings_info.get("strings", [])
    filtered = [s for s in all_strings if query in s.lower()] if query else all_strings
    st.caption(
        f"Showing {len(filtered)} of {len(all_strings)} indexed strings"
        + (" (capped at 500)." if strings_info.get("truncated") else ".")
    )
    st.code("\n".join(filtered[:250]) if filtered else "(no matching strings)", language="text")


def main() -> None:
    _load_css()
    rule_count, watchlist_count = _engine_status()
    samples = _discover_samples()

    if "active_bytes" not in st.session_state:
        st.session_state["active_bytes"] = None
        st.session_state["active_name"] = None
        st.session_state["last_upload_token"] = None
        st.session_state["last_main_upload_token"] = None

    with st.sidebar:
        st.html("<div class='exray-sidebar-title'>Target Inspector</div>")
        uploaded = st.file_uploader(
            "Upload Windows PE binary",
            type=["exe", "dll", "sys", "bin"],
            help="Analyzed strictly in memory with zero external network calls.",
        )
        _activate_upload(uploaded, "last_upload_token")

        active_name: str | None = st.session_state.get("active_name")

        if samples:
            st.html(
                "<div class='exray-eyebrow' style='margin-top:0.9rem;margin-bottom:0.4rem;'>Quick-Load Samples</div>"
            )
            for label, sample_path, mat_icon in samples:
                is_active = active_name == label
                if st.button(
                    label,
                    key=f"sample_{label}",
                    icon=mat_icon,
                    type="primary" if is_active else "secondary",
                    use_container_width=True,
                ):
                    st.session_state["active_bytes"] = sample_path.read_bytes()
                    st.session_state["active_name"] = label
                    st.rerun()

        if active_name is not None:
            if st.button(
                "Reset / New Scan",
                key="reset_target_btn",
                icon=":material/restart_alt:",
                type="secondary",
                use_container_width=True,
            ):
                st.session_state["active_bytes"] = None
                st.session_state["active_name"] = None
                st.rerun()

        st.html(
            f"""
            <div class="exray-sidebar-status">
                <div style="display:flex;align-items:center;gap:0.5rem;color:#30D158;font-weight:600;margin-bottom:0.5rem;">
                    <span class="exray-pulse-dot"></span><span>Offline Mode Active</span>
                </div>
                <div class="exray-kv-row" style="grid-template-columns:1fr auto;padding:0.28rem 0;">
                    <span class="exray-kv-key" style="font-size:0.75rem;">YARA-X Rules</span>
                    <span class="exray-mono" style="color:#F4F4F5;font-size:0.76rem;">{rule_count}</span>
                </div>
                <div class="exray-kv-row" style="grid-template-columns:1fr auto;padding:0.28rem 0;">
                    <span class="exray-kv-key" style="font-size:0.75rem;">Watchlist</span>
                    <span class="exray-mono" style="color:#F4F4F5;font-size:0.76rem;">{watchlist_count} SHA-256</span>
                </div>
                <div class="exray-kv-row" style="grid-template-columns:1fr auto;padding:0.28rem 0;border-bottom:none;">
                    <span class="exray-kv-key" style="font-size:0.75rem;">External APIs</span>
                    <span class="exray-mono" style="color:#F4F4F5;font-size:0.76rem;">0 (Disabled)</span>
                </div>
            </div>
            """
        )

        with st.expander(":material/info: Static Scope Note", expanded=False):
            st.caption(
                "Static heuristics measure pre-execution structure, API capabilities, and "
                "entropy. Legitimate packed, DRM-protected, or obfuscated commercial binaries "
                "can trigger elevated scores without being malicious."
            )

    active_bytes: bytes | None = st.session_state.get("active_bytes")
    active_name = st.session_state.get("active_name")

    if active_bytes is None or active_name is None:
        _render_header(None, None)
        _render_empty_state(samples)
        return

    report = analyze_bytes(active_bytes, filename=active_name)
    _render_header(report, active_name)

    if "error" in report:
        st.html(
            f"""
            <div class="exray-card" style="border-color:rgba(255,69,58,0.45);">
                <div class="exray-card-title" style="color:#FF453A;">{_icon_img('x_circle', '#FF453A', 15)}<span>Parse Failure &middot; {_esc(active_name)}</span></div>
                <div class="exray-mono" style="color:#F4F4F5;font-size:0.84rem;">{_esc(report['error'])}</div>
            </div>
            """
        )
        return

    _render_verdict_strip(report)

    if not report.get("is_pe", True):
        st.info(report.get("note", "Watchlist match on non-PE buffer."))
        return

    tab_overview, tab_sections, tab_imports, tab_disasm, tab_strings = st.tabs(
        [
            ":material/analytics: Overview",
            ":material/layers: Sections & Entropy",
            ":material/security: Imports & YARA",
            ":material/memory: Disassembly",
            ":material/code: Strings & Export",
        ]
    )

    with tab_overview:
        _render_overview_tab(report)
    with tab_sections:
        _render_sections_tab(report)
    with tab_imports:
        _render_imports_yara_tab(report)
    with tab_disasm:
        _render_disassembly_tab(report)
    with tab_strings:
        _render_strings_export_tab(report)


if __name__ == "__main__":
    main()
