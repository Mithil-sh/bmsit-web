import re


SUSPICIOUS_PATTERNS = (
    re.compile(r"\b(?:union\s+select|select\s+.+\s+from|drop\s+table|or\s+['\"]?1['\"]?\s*=\s*['\"]?1)\b", re.I),
    re.compile(r"(?:--|/\*|\*/|;\s*(?:drop|delete|update|insert)\b)", re.I),
)


def assess_text(value):
    """Classify suspicious-looking text as inert input; this function never executes it."""
    text = (value or "")[:5000]
    if any(pattern.search(text) for pattern in SUSPICIOUS_PATTERNS):
        return "medium", True
    return "low", False
