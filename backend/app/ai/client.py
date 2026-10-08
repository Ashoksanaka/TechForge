from __future__ import annotations

import json
import os
from dataclasses import dataclass

import httpx

DEFAULT_BASE_URL = "https://integrate.api.nvidia.com/v1"
DEFAULT_MODEL = "moonshotai/kimi-k3"
DEFAULT_REASONING_EFFORT = "high"
DEFAULT_TIMEOUT = 60.0


@dataclass(frozen=True)
class NVIDIAConfig:
    api_key: str | None
    model: str
    base_url: str
    reasoning_effort: str
    timeout: float

    @classmethod
    def from_env(cls) -> NVIDIAConfig:
        timeout_raw = os.environ.get("NVIDIA_TIMEOUT", str(DEFAULT_TIMEOUT))
        try:
            timeout = float(timeout_raw)
        except ValueError:
            timeout = DEFAULT_TIMEOUT
        return cls(
            api_key=os.environ.get("NVIDIA_API_KEY") or None,
            model=os.environ.get("NVIDIA_MODEL", DEFAULT_MODEL),
            base_url=os.environ.get("NVIDIA_BASE_URL", DEFAULT_BASE_URL).rstrip("/"),
            reasoning_effort=os.environ.get("NVIDIA_REASONING_EFFORT", DEFAULT_REASONING_EFFORT),
            timeout=timeout,
        )


@dataclass
class ChatResult:
    ok: bool
    data: dict | None = None
    content: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    model: str | None = None
    http_status: int | None = None
    elapsed_ms: int | None = None


def complete_chat(config: NVIDIAConfig, system: str, user: str) -> ChatResult:
    if not config.api_key:
        return ChatResult(ok=False, error_code="provider_unavailable", error_message="NVIDIA_API_KEY is not set.")
    url = f"{config.base_url}/chat/completions"
    payload = {
        "model": config.model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "stream": False,
        "temperature": 0.2,
        "response_format": {"type": "json_object"},
        "chat_template_kwargs": {"thinking": True},
        "reasoning_effort": config.reasoning_effort,
    }
    headers = {
        "Authorization": f"Bearer {config.api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    try:
        with httpx.Client(timeout=config.timeout) as client:
            response = client.post(url, json=payload, headers=headers)
    except httpx.TimeoutException:
        return ChatResult(ok=False, error_code="timeout", error_message="NVIDIA API request timed out.")
    except httpx.HTTPError:
        return ChatResult(ok=False, error_code="http_error", error_message="NVIDIA API request failed.")
    if response.status_code in {401, 403}:
        return ChatResult(ok=False, error_code="authentication_error", error_message="NVIDIA API authentication failed.")
    if response.status_code >= 400:
        return ChatResult(
            ok=False,
            error_code="http_error",
            error_message=f"NVIDIA API returned HTTP {response.status_code}.",
        )
    try:
        body = response.json()
    except json.JSONDecodeError:
        return ChatResult(ok=False, error_code="invalid_json", error_message="NVIDIA API returned non-JSON.")
    content = _message_content(body)
    if not content:
        return ChatResult(ok=False, error_code="empty_response", error_message="NVIDIA API returned an empty message.")
    parsed = parse_json_content(content)
    if parsed is None:
        return ChatResult(ok=False, error_code="invalid_json", error_message="Model content was not valid JSON.")
    return ChatResult(ok=True, data=parsed, content=content, model=str(body.get("model") or config.model))


def parse_json_content(content: str) -> dict | None:
    text = content.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:]
        text = text.strip()
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def _message_content(body: dict) -> str | None:
    choices = body.get("choices") or []
    if not choices:
        return None
    message = choices[0].get("message") or {}
    content = message.get("content")
    return content if isinstance(content, str) and content.strip() else None
