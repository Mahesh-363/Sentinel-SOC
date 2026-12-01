"""Structured log sanitization and secret redaction for M08 Log Management."""
import re
from typing import Any, Dict, List, Tuple

_SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer [REDACTED]"),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    (
        "private_key_block",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "auth_kv_pair",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api_key|apikey|access_token|refresh_token|session_id|authorization|x-api-key|x-sensor-key)\s*([=:])\s*([^\s,;\"']+)"
        ),
        r"\1\2[REDACTED]",
    ),
]

_SENSITIVE_KEY_NAMES = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "token",
    "authorization",
    "x-api-key",
    "x-sensor-key",
    "session_id",
    "cookie",
    "set-cookie",
    "aws_secret_access_key",
    "private_key",
}


def redact_text(text: str) -> Tuple[str, List[str]]:
    """Redact secret patterns from free-form text while preserving event structure."""
    if not text:
        return text, []
    redacted = text
    hits: List[str] = []
    for name, pattern, replacement in _SECRET_PATTERNS:
        if pattern.search(redacted):
            redacted = pattern.sub(replacement, redacted)
            hits.append(name)
    return redacted, hits


def redact_structured(value: Any, path: str = "") -> Tuple[Any, List[str]]:
    """Recursively redact sensitive keys and secret patterns in structured JSON payloads."""
    hits: List[str] = []
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).strip().lower()
            cur_path = f"{path}.{k}" if path else str(k)
            if key_lower in _SENSITIVE_KEY_NAMES:
                out[k] = "[REDACTED]"
                hits.append(f"key:{cur_path}")
            else:
                sanitized_v, child_hits = redact_structured(v, cur_path)
                out[k] = sanitized_v
                hits.extend(child_hits)
        return out, hits
    if isinstance(value, list):
        out_list = []
        for idx, item in enumerate(value):
            sanitized_i, child_hits = redact_structured(item, f"{path}[{idx}]")
            out_list.append(sanitized_i)
            hits.extend(child_hits)
        return out_list, hits
    if isinstance(value, str):
        sanitized_s, text_hits = redact_text(value)
        for h in text_hits:
            hits.append(f"{path}:{h}" if path else h)
        return sanitized_s, hits
    return value, hits


def sanitize_event_fields(
    title: str,
    description: str,
    raw_payload: Dict[str, Any] | None = None,
    metadata: Dict[str, Any] | None = None,
) -> Tuple[str, str, Dict[str, Any], Dict[str, Any], List[str]]:
    """Sanitize event text and payloads, returning redacted values and unique hit markers."""
    all_hits: List[str] = []
    clean_title, t_hits = redact_text(title or "")
    all_hits.extend([f"title:{h}" for h in t_hits])

    clean_desc, d_hits = redact_text(description or "")
    all_hits.extend([f"description:{h}" for h in d_hits])

    clean_raw, r_hits = redact_structured(raw_payload or {}, "raw_payload")
    all_hits.extend(r_hits)

    clean_meta, m_hits = redact_structured(metadata or {}, "metadata")
    all_hits.extend(m_hits)

    # Deduplicate hit markers preserving order
    unique_hits = list(dict.fromkeys(all_hits))
    return clean_title, clean_desc, clean_raw, clean_meta, unique_hits
