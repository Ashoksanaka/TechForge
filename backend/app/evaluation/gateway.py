from __future__ import annotations

from app.ai.provider import LLMProvider, MockLLMProvider
from app.ai.reasoning import run_ai_analysis
from app.ai.schemas import AIAnalysisResult
from app.evaluation.evaluator import evaluate_model
from app.evaluation.metrics import EvaluationReport
from app.evaluation.scenarios import GATEWAY_CONCEPTS, load_gateway_model
from app.model.canonical import CanonicalModel


def mock_gateway_provider(model: CanonicalModel) -> MockLLMProvider:
    evidence_id = model.evidence[0].id
    mqtt = next(item.id for item in model.components if item.id == "MQTT")
    surface = next(item.id for item in model.attack_surfaces if item.protocol == "MQTT")
    threat_id = next(item.id for item in model.threats if item.target == "MQTT")
    return MockLLMProvider(
        {
            "threats": {
                "proposals": [
                    {
                        "framework": "STRIDE",
                        "category": "Tampering",
                        "title": "MQTT input influencing firmware update",
                        "description": "External MQTT messages and firmware update may interact. This is an inference requiring validation, not a confirmed vulnerability.",
                        "target": mqtt,
                        "attack_surface": surface,
                        "confidence": 0.35,
                        "assumptions": ["Firmware authenticity requires validation."],
                        "rationale": "FACT: MQTT and Update exist. INFERENCE: a cross-path may exist. ASSUMPTION: update controls are unknown.",
                        "evidence_refs": [evidence_id],
                    }
                ]
            },
            "paths": {
                "proposals": [
                    {
                        "threat": threat_id,
                        "goal": "Pivot from MQTT toward firmware update",
                        "steps": ["Reach MQTT", "Influence update manager"],
                        "logic": "AND",
                        "assumptions": ["No confirmed authenticity property is recorded."],
                        "evidence_refs": [evidence_id],
                    }
                ]
            },
            "tests": {
                "proposals": [
                    {
                        "threat": threat_id,
                        "type": "property",
                        "target": mqtt,
                        "objective": "Verify whether MQTT-originated update-related messages are authorized independently of the firmware image.",
                        "expected_behavior": "Unauthorized update-related MQTT requests are rejected if an authorization property exists; otherwise the gap is recorded.",
                        "rationale": "Adds a cross-surface check not covered as a dedicated objective.",
                        "evidence_refs": [evidence_id],
                    }
                ]
            },
        }
    )


def evaluate_gateway(provider: LLMProvider | None = None) -> EvaluationReport:
    model = load_gateway_model()
    chosen = provider or mock_gateway_provider(model)
    ai_result: AIAnalysisResult = run_ai_analysis(model, chosen)
    return evaluate_model(model, ai_result, GATEWAY_CONCEPTS)
