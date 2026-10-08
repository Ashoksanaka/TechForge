from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from app.ai.client import NVIDIAConfig, complete_chat
from app.ai.gemini import GeminiConfig, complete_gemini
from app.ai.schemas import TaskKind


@dataclass
class StructuredGeneration:
    ok: bool
    data: dict | None = None
    error_code: str | None = None
    error_message: str | None = None
    provider: str = ""
    model: str = ""
    source_model_version: str | None = None
    http_status: int | None = None
    elapsed_ms: int | None = None


class LLMProvider(Protocol):
    def generate_structured(self, system: str, user: str, task: TaskKind) -> StructuredGeneration: ...


class NVIDIAKimiProvider:
    def __init__(self, config: NVIDIAConfig | None = None) -> None:
        self.config = config or NVIDIAConfig.from_env()

    def generate_structured(self, system: str, user: str, task: TaskKind) -> StructuredGeneration:
        result = complete_chat(self.config, system, user)
        if not result.ok:
            return StructuredGeneration(
                ok=False,
                error_code=result.error_code,
                error_message=result.error_message,
                provider="nvidia",
                model=self.config.model,
            )
        return StructuredGeneration(
            ok=True,
            data=result.data,
            provider="nvidia",
            model=self.config.model,
            source_model_version=result.model,
        )


class GeminiProvider:
    def __init__(self, config: GeminiConfig | None = None) -> None:
        self.config = config or GeminiConfig.from_env()

    def generate_structured(self, system: str, user: str, task: TaskKind) -> StructuredGeneration:
        result = complete_gemini(self.config, system, user)
        if not result.ok:
            return StructuredGeneration(
                ok=False,
                error_code=result.error_code,
                error_message=result.error_message,
                provider="gemini",
                model=self.config.model,
                http_status=result.http_status,
                elapsed_ms=result.elapsed_ms,
            )
        return StructuredGeneration(
            ok=True,
            data=result.data,
            provider="gemini",
            model=self.config.model,
            source_model_version=result.model,
            http_status=result.http_status,
            elapsed_ms=result.elapsed_ms,
        )


class MockLLMProvider:
    def __init__(self, payloads: dict[TaskKind, dict | str | StructuredGeneration] | None = None) -> None:
        self.payloads: dict[TaskKind, dict | str | StructuredGeneration] = payloads or {}
        self.calls: list[tuple[TaskKind, str]] = []

    def generate_structured(self, system: str, user: str, task: TaskKind) -> StructuredGeneration:
        self.calls.append((task, user))
        payload = self.payloads.get(task, {"proposals": []})
        if isinstance(payload, StructuredGeneration):
            return payload
        if isinstance(payload, str):
            from app.ai.client import parse_json_content

            data = parse_json_content(payload)
            if data is None:
                return StructuredGeneration(
                    ok=False,
                    error_code="invalid_json",
                    error_message="Mock payload was not valid JSON.",
                    provider="mock",
                    model="mock",
                )
            return StructuredGeneration(ok=True, data=data, provider="mock", model="mock")
        return StructuredGeneration(ok=True, data=payload, provider="mock", model="mock")
