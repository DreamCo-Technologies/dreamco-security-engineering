"""Secret redaction and syntax-level outbound URL policy helpers."""
from __future__ import annotations
import ipaddress
import re
from urllib.parse import urlsplit

PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.DOTALL)
SECRET_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    re.compile(r"(?i)(\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\b\s*[:=]\s*['\"])[^'\"]{8,}(['\"])"),
)

def redact_secrets(text: str) -> str:
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    result = PRIVATE_KEY.sub("[REDACTED_PRIVATE_KEY]", text)
    for pattern in SECRET_PATTERNS:
        result = pattern.sub(lambda match: (match.group(1) + "[REDACTED]" + match.group(2)) if match.lastindex else "[REDACTED]", result)
    return result

def require_https(url: str) -> bool:
    """Syntax-level policy only; DNS resolution and network access are intentionally absent."""
    if not isinstance(url, str) or not url.strip():
        return False
    try:
        parsed = urlsplit(url.strip())
        if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password:
            return False
        host = parsed.hostname.rstrip(".").lower()
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return True
        return not (address.is_loopback or address.is_private or address.is_link_local or address.is_multicast or address.is_reserved or address.is_unspecified)
    except ValueError:
        return False
