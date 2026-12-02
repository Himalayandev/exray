"""Deterministic 0-100 heuristic risk ledger and SHA-256 watchlist matcher."""

from __future__ import annotations

from pathlib import Path
from typing import Any

DEFAULT_WATCHLIST_PATH = Path(__file__).resolve().parent.parent / "data" / "known_hashes.txt"


def load_known_hashes(watchlist_path: Path | str = DEFAULT_WATCHLIST_PATH) -> dict[str, str]:
    """Load SHA-256 -> label watchlist from disk, ignoring blanks and # comments."""
    path = Path(watchlist_path)
    if not path.exists():
        return {}

    entries: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "," not in stripped:
            continue
        sha256_hex, label = stripped.split(",", 1)
        sha256_clean = sha256_hex.strip().lower()
        label_clean = label.strip()
        if len(sha256_clean) == 64 and label_clean:
            entries[sha256_clean] = label_clean
    return entries


def evaluate_risk(
    pe_info: dict[str, Any],
    imports_info: dict[str, Any],
    yara_info: dict[str, Any],
    watchlist_path: Path | str = DEFAULT_WATCHLIST_PATH,
) -> dict[str, Any]:
    """Compute transparent additive risk score (0-100) and verdict."""
    sha256 = pe_info.get("file_metadata", {}).get("sha256", "").lower()
    known_hashes = load_known_hashes(watchlist_path)

    if sha256 and sha256 in known_hashes:
        matched_label = known_hashes[sha256]
        return {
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
        }

    breakdown: list[dict[str, Any]] = []
    score = 0

    sections: list[dict[str, Any]] = pe_info.get("sections", [])
    high_entropy_secs = [s for s in sections if s.get("is_high_entropy")]
    if high_entropy_secs:
        top_sec = max(high_entropy_secs, key=lambda s: s.get("entropy", 0.0))
        pts = 30
        score += pts
        breakdown.append(
            {
                "points": pts,
                "category": "Entropy",
                "detail": (
                    f"Section {top_sec['name']} entropy {top_sec['entropy']:.3f} "
                    f">= 7.0 threshold ({len(high_entropy_secs)} high-entropy section(s))"
                ),
            }
        )

    rwx_secs = [s for s in sections if s.get("is_rwx")]
    if rwx_secs:
        names = ", ".join(s["name"] for s in rwx_secs)
        pts = 20
        score += pts
        breakdown.append(
            {
                "points": pts,
                "category": "Permissions",
                "detail": f"Section(s) with simultaneous Write+Execute (RWX): {names}",
            }
        )

    size_anomaly_secs = [s for s in sections if s.get("size_anomaly")]
    overlay = pe_info.get("overlay", {})
    high_entropy_overlay = bool(overlay.get("present") and overlay.get("is_high_entropy"))
    if size_anomaly_secs or high_entropy_overlay:
        reasons: list[str] = []
        if size_anomaly_secs:
            reasons.append(
                "Raw/Virtual size anomaly in " + ", ".join(s["name"] for s in size_anomaly_secs)
            )
        if high_entropy_overlay:
            reasons.append(f"high-entropy overlay ({overlay.get('entropy', 0.0):.3f})")
        pts = 10
        score += pts
        breakdown.append(
            {
                "points": pts,
                "category": "Structure",
                "detail": "; ".join(reasons).capitalize(),
            }
        )

    flagged_categories: dict[str, Any] = imports_info.get("flagged_categories", {})
    if flagged_categories:
        cat_names = list(flagged_categories.keys())
        raw_iat_pts = 15 * len(cat_names)
        iat_pts = min(45, raw_iat_pts)
        score += iat_pts
        breakdown.append(
            {
                "points": iat_pts,
                "category": "Imports",
                "detail": (
                    f"{len(cat_names)} threat API category hit(s): "
                    + ", ".join(cat_names)
                    + (" (capped at +45)" if raw_iat_pts > 45 else "")
                ),
            }
        )

    yara_matches: list[dict[str, Any]] = yara_info.get("matches", [])
    if yara_matches:
        rule_names = [m["rule"] for m in yara_matches]
        raw_yara_pts = 10 * len(rule_names)
        yara_pts = min(30, raw_yara_pts)
        score += yara_pts
        breakdown.append(
            {
                "points": yara_pts,
                "category": "YARA-X",
                "detail": (
                    f"{len(rule_names)} YARA-X rule match(es): "
                    + ", ".join(rule_names)
                    + (" (capped at +30)" if raw_yara_pts > 30 else "")
                ),
            }
        )

    mitigations = pe_info.get("mitigations", {})
    if not mitigations.get("ASLR") and not mitigations.get("DEP / NX"):
        pts = 10
        score += pts
        breakdown.append(
            {
                "points": pts,
                "category": "Mitigations",
                "detail": "Missing both ASLR (DYNAMIC_BASE) and DEP/NX (NX_COMPAT)",
            }
        )

    compile_ts = pe_info.get("headers", {}).get("compile_timestamp", {})
    if compile_ts.get("is_anomalous"):
        pts = 5
        score += pts
        breakdown.append(
            {
                "points": pts,
                "category": "Timestamp",
                "detail": compile_ts.get("anomaly_reason") or "Anomalous compile timestamp",
            }
        )

    final_score = min(100, score)
    if final_score <= 25:
        verdict = "LOW RISK"
        glyph = "●"
        severity_level = "low"
    elif final_score <= 55:
        verdict = "MEDIUM RISK"
        glyph = "▲"
        severity_level = "medium"
    else:
        verdict = "HIGH RISK"
        glyph = "■"
        severity_level = "high"

    return {
        "score": final_score,
        "verdict": verdict,
        "glyph": glyph,
        "severity_level": severity_level,
        "watchlist_match": None,
        "watchlist_size": len(known_hashes),
        "score_breakdown": breakdown,
    }
