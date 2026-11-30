import re

_SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|token|password|secret)(\s*[:=]\s*)([^\s,;]+)")
]

def redact_secrets(text: str) -> str:
    result = text
    for pattern in _SECRET_PATTERNS:
        result = pattern.sub(lambda match: match.group(1) + match.group(2) + "[REDACTED]", result)
    return result

def require_https(url: str) -> bool:
    return url.startswith("https://")
