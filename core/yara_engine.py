"""YARA-X rule compiler, in-memory cache, and static binary scanner."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yara_x

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "triage.yar"

# Cache tuple: (resolved_path, mtime_ns, compiled_rules, rule_count)
_COMPILED_CACHE: dict[Path, tuple[int, yara_x.Rules, int]] = {}


def _count_rules_in_source(rule_source: str) -> int:
    """Count top-level YARA rule declarations for status telemetry."""
    count = 0
    for line in rule_source.splitlines():
        stripped = line.strip()
        if stripped.startswith("rule ") and not stripped.startswith("//"):
            count += 1
    return count


def get_compiled_rules(rules_path: Path | str = DEFAULT_RULES_PATH) -> tuple[yara_x.Rules, int]:
    """Compile and cache YARA-X rules from disk, reloading only if modified."""
    path = Path(rules_path).resolve()
    stat = path.stat()
    mtime_ns = stat.st_mtime_ns

    cached = _COMPILED_CACHE.get(path)
    if cached is not None and cached[0] == mtime_ns:
        return cached[1], cached[2]

    rule_source = path.read_text(encoding="utf-8")
    compiled = yara_x.compile(rule_source)
    rule_count = _count_rules_in_source(rule_source)
    _COMPILED_CACHE[path] = (mtime_ns, compiled, rule_count)
    return compiled, rule_count


def scan_bytes_with_yara(
    file_bytes: bytes,
    rules_path: Path | str = DEFAULT_RULES_PATH,
) -> dict[str, Any]:
    """Scan binary buffer using compiled YARA-X rules and return structured hits."""
    try:
        rules, rule_count = get_compiled_rules(rules_path)
    except Exception as exc:
        return {
            "rule_count": 0,
            "match_count": 0,
            "matches": [],
            "error": f"YARA-X compilation error: {exc}",
        }

    scan_results = rules.scan(file_bytes)
    matches: list[dict[str, Any]] = []

    for rule in scan_results.matching_rules:
        meta = dict(rule.metadata)
        matched_patterns = [
            {
                "pattern": p.identifier,
                "count": len(p.matches),
                "first_offset": hex(p.matches[0].offset) if p.matches else None,
            }
            for p in rule.patterns
            if p.matches
        ]
        first_offset = None
        for pat in matched_patterns:
            if pat["first_offset"] is not None:
                first_offset = pat["first_offset"]
                break

        matches.append(
            {
                "rule": rule.identifier,
                "severity": str(meta.get("severity", "INFO")),
                "category": str(meta.get("category", "General")),
                "description": str(meta.get("description", "")),
                "first_offset": first_offset,
                "patterns": matched_patterns,
            }
        )

    return {
        "rule_count": rule_count,
        "match_count": len(matches),
        "matches": matches,
        "error": None,
    }
