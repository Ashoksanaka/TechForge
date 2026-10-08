"""Deterministic identifiers for source-code IR facts."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

_NON_ID = re.compile(r"[^a-z0-9]+")


def normalize_file(path: str | Path) -> str:
    text = str(path).replace("\\", "/")
    if text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


def file_token(path: str | Path) -> str:
    token = _NON_ID.sub("_", normalize_file(path).lower()).strip("_")
    return token or "file"


def entity_id(prefix: str, *parts: str) -> str:
    body = "_".join(file_token(part) if "/" in part or part.endswith((".c", ".h", ".cc", ".cpp", ".hpp")) else _NON_ID.sub("_", part.lower()).strip("_") or "x" for part in parts)
    return f"{prefix}_{body}"


def evidence_id(artifact: str, line_start: int, line_end: int, excerpt: str) -> str:
    payload = f"{normalize_file(artifact)}:{line_start}:{line_end}:{excerpt}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]
    return f"src_evidence_{digest}"


def unique(prefix_id: str, used: set[str]) -> str:
    if prefix_id not in used:
        used.add(prefix_id)
        return prefix_id
    index = 2
    while f"{prefix_id}_{index}" in used:
        index += 1
    resolved = f"{prefix_id}_{index}"
    used.add(resolved)
    return resolved
