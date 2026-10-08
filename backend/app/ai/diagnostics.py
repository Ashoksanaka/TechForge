from __future__ import annotations

import json
from typing import Any

_SECRET_KEYS = {"api_key", "authorization", "nvidia_api_key"}
_MAX_STRING = 8_000
_MAX_JSON = 32_000
_TRUNCATION_MARK = "...[truncated]"


def sanitize_diagnostic_payload(value: Any) -> Any:
    cleaned = _strip_secrets(value)
    cleaned = _truncate_strings(cleaned)
    encoded = json.dumps(cleaned, default=str)
    if len(encoded) <= _MAX_JSON:
        return cleaned
    preview = encoded[: _MAX_JSON - len(_TRUNCATION_MARK)] + _TRUNCATION_MARK
    return {"_truncated": True, "preview": preview}


def _strip_secrets(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            normalized = str(key).lower().replace("-", "_")
            if normalized in _SECRET_KEYS:
                continue
            cleaned[key] = _strip_secrets(item)
        return cleaned
    if isinstance(value, list):
        return [_strip_secrets(item) for item in value]
    if isinstance(value, str) and value.lower().startswith("bearer "):
        return "[redacted]"
    return value


def _truncate_strings(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _truncate_strings(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_truncate_strings(item) for item in value]
    if isinstance(value, str) and len(value) > _MAX_STRING:
        return value[: _MAX_STRING - len(_TRUNCATION_MARK)] + _TRUNCATION_MARK
    return value
