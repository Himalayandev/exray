"""Shannon entropy and byte distribution analytics for PE static triage."""

from __future__ import annotations

import math
from collections import Counter
from typing import Any


def calculate_shannon_entropy(data: bytes) -> float:
    """Compute exact Shannon entropy H(X) in bits/byte, rounded to 3 decimals."""
    if not data:
        return 0.0

    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p_x = count / length
        entropy -= p_x * math.log2(p_x)

    return round(entropy, 3)


def classify_entropy(score: float) -> str:
    """Classify Shannon entropy into Normal, Elevated, or Packed / Encrypted."""
    if score >= 7.0:
        return "Packed / Encrypted"
    if score >= 6.0:
        return "Elevated"
    return "Normal"


def byte_distribution_summary(data: bytes) -> dict[str, Any]:
    """Compute byte-level distribution metrics for a binary buffer."""
    if not data:
        return {
            "total_bytes": 0,
            "unique_bytes": 0,
            "null_byte_ratio": 0.0,
            "printable_ascii_ratio": 0.0,
        }

    length = len(data)
    counts = Counter(data)
    null_count = counts.get(0, 0)
    printable_count = sum(
        count for byte_val, count in counts.items() if 0x20 <= byte_val <= 0x7E
    )

    return {
        "total_bytes": length,
        "unique_bytes": len(counts),
        "null_byte_ratio": round(null_count / length, 4),
        "printable_ascii_ratio": round(printable_count / length, 4),
    }
