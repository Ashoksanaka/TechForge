from app.ai.provider import MockLLMProvider, StructuredGeneration
from app.ai.reasoning import analyze_threats, build_ai_context, run_ai_analysis, suggest_security_tests
from app.security.threats import generate_threats
from tests.ai.conftest import sample_model, valid_threat_payload


def test_context_has_no_secrets(monkeypatch) -> None:
    monkeypatch.setenv("NVIDIA_API_KEY", "super-secret")
    ctx = build_ai_context(sample_model())
    blob = str(ctx)
    assert "super-secret" not in blob
    assert "NVIDIA_API_KEY" not in blob
    assert ctx["evidence_ids"] == ["e1"]
    assert ctx["threats"][0]["id"] == "thr1"


def test_analyze_threats_accepts_mock_and_records_provenance() -> None:
    model = sample_model()
    provider = MockLLMProvider({"threats": {"proposals": [valid_threat_payload()]}})
    result = analyze_threats(model, provider)
    assert len(result.threat_proposals) == 1
    assert result.provenance.provider == "mock"
    assert result.provenance.prompt_version == "THREAT_REASONING_PROMPT_V1"
    assert result.provenance.timestamp
    assert model.threats[0].status.value == "candidate"
    assert "status" not in result.threat_proposals[0].model_dump()


def test_invalid_json_and_provider_failure_do_not_break_deterministic() -> None:
    model = sample_model()
    before = generate_threats(model)
    failed = analyze_threats(
        model,
        MockLLMProvider({"threats": StructuredGeneration(ok=False, error_code="timeout", error_message="t", provider="mock", model="mock")}),
    )
    assert failed.threat_proposals == []
    assert failed.errors[0].code == "timeout"
    after = generate_threats(model)
    assert [item.id for item in after] == [item.id for item in before]
    bad_json = analyze_threats(model, MockLLMProvider({"threats": "{"}))
    assert bad_json.errors[0].code == "invalid_json"


def test_test_proposals_are_not_executed() -> None:
    model = sample_model()
    provider = MockLLMProvider(
        {
            "tests": {
                "proposals": [
                    {
                        "threat": "thr1",
                        "type": "property",
                        "target": "MQTT",
                        "objective": "Verify whether the MQTT interface requires authentication.",
                        "expected_behavior": "The authentication requirement is recorded.",
                        "rationale": "Authentication is unknown and must be validated, not assumed.",
                        "evidence_refs": ["e1"],
                    }
                ]
            }
        }
    )
    result = suggest_security_tests(model, provider)
    assert len(result.test_proposals) == 1
    assert model.test_results == []
    assert model.security_tests == []


def test_run_ai_analysis_keeps_proposals_separate() -> None:
    model = sample_model()
    original_threats = list(model.threats)
    provider = MockLLMProvider(
        {
            "threats": {"proposals": [valid_threat_payload()]},
            "paths": {
                "proposals": [
                    {
                        "threat": "thr1",
                        "goal": "Chain MQTT into update",
                        "steps": ["Use MQTT", "Reach update"],
                        "logic": "AND",
                        "assumptions": ["Authenticity requires validation."],
                        "evidence_refs": ["e1"],
                    }
                ]
            },
            "tests": {"proposals": []},
        }
    )
    result = run_ai_analysis(model, provider)
    assert len(result.threat_proposals) == 1
    assert len(result.attack_path_proposals) == 1
    assert model.threats == original_threats
    assert result.rejected_proposals == []


def test_rejected_unknown_semantics_is_persisted() -> None:
    model = sample_model()
    payload = valid_threat_payload(description="The MQTT channel is unencrypted.")
    result = analyze_threats(model, MockLLMProvider({"threats": {"proposals": [payload]}}))
    assert result.threat_proposals == []
    assert result.errors[0].code == "unknown_semantics"
    assert len(result.rejected_proposals) == 1
    record = result.rejected_proposals[0]
    assert record.stage == "threat"
    assert record.index == 0
    assert record.error_code == "unknown_semantics"
    assert record.proposal is not None
    assert record.proposal["description"] == payload["description"]
    assert record.parse_failure is False
    dumped = result.model_dump(mode="json")
    assert "rejected_proposals" in dumped
    assert dumped["threat_proposals"] == []


def test_rejected_dangerous_test_is_persisted() -> None:
    model = sample_model()
    result = suggest_security_tests(
        model,
        MockLLMProvider(
            {
                "tests": {
                    "proposals": [
                        {
                            "threat": "thr1",
                            "type": "property",
                            "target": "MQTT",
                            "objective": "Flood until the broker crashes",
                            "expected_behavior": "crash",
                            "rationale": "DoS",
                            "evidence_refs": ["e1"],
                        }
                    ]
                }
            }
        ),
    )
    assert result.test_proposals == []
    assert result.errors[0].code == "dangerous_test"
    assert result.rejected_proposals[0].stage == "security_test"
    assert result.rejected_proposals[0].error_code == "dangerous_test"
    assert "Flood until" in (result.rejected_proposals[0].proposal or {}).get("objective", "")


def test_accepted_proposals_unchanged_when_rejection_recorded() -> None:
    model = sample_model()
    good = valid_threat_payload()
    bad = valid_threat_payload(description="The MQTT channel is unencrypted.", title="Bad unknown claim")
    result = analyze_threats(model, MockLLMProvider({"threats": {"proposals": [good, bad]}}))
    assert len(result.threat_proposals) == 1
    accepted = result.threat_proposals[0].model_dump(mode="json")
    assert accepted["title"] == good["title"]
    assert "rejected_proposals" not in accepted
    assert result.rejected_proposals[0].proposal["title"] == bad["title"]


def test_malformed_json_and_non_object_do_not_crash() -> None:
    model = sample_model()
    bad_json = analyze_threats(model, MockLLMProvider({"threats": "{"}))
    assert bad_json.errors[0].code == "invalid_json"
    assert bad_json.rejected_proposals[0].parse_failure is True
    assert bad_json.rejected_proposals[0].proposal is None
    assert bad_json.rejected_proposals[0].index is None
    not_object = analyze_threats(model, MockLLMProvider({"threats": {"proposals": ["nope"]}}))
    assert not_object.errors[0].code == "schema_validation_failure"
    assert not_object.rejected_proposals[0].parse_failure is True
    assert not_object.rejected_proposals[0].index == 0


def test_oversized_rejected_payload_is_bounded() -> None:
    from app.ai.diagnostics import _MAX_STRING, _TRUNCATION_MARK

    model = sample_model()
    huge = valid_threat_payload(description="unencrypted " + ("x" * 20_000))
    result = analyze_threats(model, MockLLMProvider({"threats": {"proposals": [huge]}}))
    text = result.rejected_proposals[0].proposal["description"]
    assert len(text) <= _MAX_STRING
    assert text.endswith(_TRUNCATION_MARK)


def test_secrets_stripped_from_rejected_payload() -> None:
    model = sample_model()
    payload = valid_threat_payload(description="The MQTT channel is unencrypted.")
    payload["authorization"] = "Bearer super-secret-token"
    payload["api_key"] = "nvapi-secret"
    result = analyze_threats(model, MockLLMProvider({"threats": {"proposals": [payload]}}))
    stored = result.rejected_proposals[0].proposal or {}
    blob = str(stored).lower()
    assert "authorization" not in stored
    assert "api_key" not in stored
    assert "super-secret-token" not in blob
    assert "nvapi-secret" not in blob

