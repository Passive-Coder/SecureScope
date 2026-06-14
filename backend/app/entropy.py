"""Shannon-entropy helpers for the Stage 02 secret scanner.

The deck specifies "regex + entropy >= 4.5 on long strings" for secret
detection. This module computes Shannon entropy (bits per character) and
exposes a small classifier for high-entropy tokens that look like credentials.
"""

from __future__ import annotations

import math
import re

# Tokens worth scoring: long base64/hex-ish strings.
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")

DEFAULT_THRESHOLD = 4.5


def shannon_entropy(value: str) -> float:
    """Return the Shannon entropy of ``value`` in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def high_entropy_tokens(
    line: str, threshold: float = DEFAULT_THRESHOLD
) -> list[tuple[str, float]]:
    """Find candidate high-entropy secrets on a single line.

    Returns ``(token, entropy)`` pairs whose entropy meets the threshold.

    Pure hex tokens are *not* given a lowered bar: a single-case hex alphabet
    caps Shannon entropy near 4.0 bits/char, so git SHAs, sha256/sha512
    digests, and other content hashes never reach the 4.5 threshold. Treating
    them as secrets produced constant false positives on integrity digests, so
    only genuinely high-entropy (mixed-alphabet) tokens are returned.
    """
    found: list[tuple[str, float]] = []
    for match in _TOKEN_RE.finditer(line):
        token = match.group(0)
        entropy = shannon_entropy(token)
        if entropy >= threshold:
            found.append((token, round(entropy, 2)))
    return found
