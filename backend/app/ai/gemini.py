from __future__ import annotations

import os
import time
from dataclasses import dataclass

import httpx

from app.ai.client import ChatResult, parse_json_content

DEFAULT_MODEL = "gemini-2.5-flash"
DEFAULT_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_TIMEOUT = 60.0


@dataclass(frozen=True)
class GeminiConfig:
    api_key: str | None
    model: str
    base_url: str
    timeout: float

    @classmethod
    def from_env(cls) -> GeminiConfig:
        timeout_raw = os.environ.get("GEMINI_TIMEOUT") or str(DEFAULT_TIMEOUT)
        try:
            timeout = float(timeout_raw)
        except ValueError:
            timeout = DEFAULT_TIMEOUT
        return cls(
            api_key=os.environ.get("GEMINI_API_KEY") or None,
            model=os.environ.get("GEMINI_MODEL") or DEFAULT_MODEL,
            base_url=(os.environ.get("GEMINI_BASE_URL") or DEFAULT_BASE_URL).rstrip("/"),
            timeout=timeout,
        )


def complete_gemini(config: GeminiConfig, system: str, user: str) -> ChatResult:
    if not config.api_key:
        return ChatResult(ok=False, error_code="provider_unavailable", error_message="GEMINI_API_KEY is not set.")
    url = f"{config.base_url}/models/{config.model}:generateContent"
    payload = {
        "systemInstruction": {"parts": [{"text": system}]},
        "contents": [{"role": "user", "parts": [{"text": user}]}],
        "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
    }
    headers = {
        "x-goog-api-key": config.api_key,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    started = time.perf_counter()
    response = None
    try:
        with httpx.Client(timeout=config.timeout) as client:
            response = client.post(url, json=payload, headers=headers)
    except httpx.TimeoutException:
        elapsed = int((time.perf_counter() - started) * 1000)
        return ChatResult(ok=False, error_code="timeout", error_message="Gemini API request timed out.", elapsed_ms=elapsed)
    except httpx.HTTPError:
        elapsed = int((time.perf_counter() - started) * 1000)
        return ChatResult(ok=False, error_code="http_error", error_message="Gemini API request failed.", elapsed_ms=elapsed)
    elapsed = int((time.perf_counter() - started) * 1000)
    status = response.status_code
    if status in {401, 403}:
        return ChatResult(
            ok=False,
            error_code="authentication_error",
            error_message="Gemini API authentication failed.",
            http_status=status,
            elapsed_ms=elapsed,
        )
    if status >= 400:
        return ChatResult(
            ok=False,
            error_code="http_error",
            error_message=f"Gemini API returned HTTP {status}.",
            http_status=status,
            elapsed_ms=elapsed,
        )
    try:
        body = response.json()
    except Exception:
        return ChatResult(
            ok=False,
            error_code="invalid_json",
            error_message="Gemini API returned non-JSON.",
            http_status=status,
            elapsed_ms=elapsed,
        )
    if not isinstance(body, dict):
        return ChatResult(
            ok=False,
            error_code="invalid_json",
            error_message="Gemini API returned non-JSON.",
            http_status=status,
            elapsed_ms=elapsed,
        )
    content = _gemini_text(body)
    if not content:
        return ChatResult(
            ok=False,
            error_code="empty_response",
            error_message="Gemini API returned an empty message.",
            http_status=status,
            elapsed_ms=elapsed,
            model=config.model,
        )
    parsed = parse_json_content(content)
    if parsed is None:
        return ChatResult(
            ok=False,
            error_code="invalid_json",
            error_message="Model content was not valid JSON.",
            http_status=status,
            elapsed_ms=elapsed,
            model=config.model,
        )
    model_name = body.get("modelVersion") or config.model
    return ChatResult(
        ok=True,
        data=parsed,
        content=content,
        model=str(model_name),
        http_status=status,
        elapsed_ms=elapsed,
    )


def _gemini_text(body: dict) -> str | None:
    candidates = body.get("candidates") or []
    if not candidates or not isinstance(candidates[0], dict):
        return None
    content = candidates[0].get("content") or {}
    parts = content.get("parts") or []
    texts: list[str] = []
    for part in parts:
        if isinstance(part, dict) and isinstance(part.get("text"), str) and part["text"].strip():
            texts.append(part["text"])
    joined = "\n".join(texts).strip()
    return joined or None
