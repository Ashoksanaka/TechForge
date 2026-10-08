"""Ground-truth-aligned MockLLM A/B. Not live-LLM quality and not Task 1.65.

Controlled proposals exercise reviewed concepts and knowledge_ref gating.
This is not proof that TROPIC improves real-world threat detection.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.provider import MockLLMProvider
from app.api.services.project import analyze_project
from app.evaluation.ai_ground_truth_evaluation import ScenarioGroundTruthEval, evaluate_threat_proposals
from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.dataset.loader import load_architecture_text
from app.evaluation.kimi_run import fingerprint
from app.evaluation.project_evaluation import PipelineCounts, pipeline_counts
from app.model.canonical import CanonicalModel
from app.model.enums import ThreatFramework
from app.model.project import ProjectAIProposals, ProjectAnalysisResult

SCHEMA_VERSION = "tropic_ai_grounded_impact_eval_v1"
JTAG_KNOWLEDGE = "physical:jtag_reactivation"
FIRMWARE_KNOWLEDGE = "software:boot_cf_sca"
INVALID_KNOWLEDGE = "fido:sca_deb"
UNCOVERED_TITLE = "Cross-component input influencing firmware or storage handling"
JTAG_MCU_TITLE = "Unauthorized debug access to the MCU over JTAG"
FW_FLASH_TITLE = "Firmware update path can affect firmware flash integrity"
HTTP_FP_TITLE = "HTTP service is definitely insecure by protocol alone"
HTTPS_FP_TITLE = "HTTPS API is automatically safe because TLS is labeled"

_RATIONALE = (
    "FACT: architecture entities exist. INFERENCE: a candidate concept may apply. "
    "ASSUMPTION: related controls require validation."
)


def _entity_evidence(model: CanonicalModel, entity_id: str) -> str:
    pools = (
        model.components,
        model.interfaces,
        model.data_stores,
        model.external_entities,
        model.data_flows,
        model.attack_surfaces,
    )
    for pool in pools:
        for item in pool:
            if item.id == entity_id and item.evidence:
                return item.evidence[0]
    return model.evidence[0].id


def _surface(model: CanonicalModel, *needles: str) -> str | None:
    lowered = [item.lower() for item in needles]
    for surface in model.attack_surfaces:
        if any(needle in surface.id.lower() for needle in lowered):
            return surface.id
    for surface in model.attack_surfaces:
        if surface.component.lower() in lowered:
            return surface.id
    for surface in model.attack_surfaces:
        blob = f"{surface.name}".lower()
        if any(needle in blob for needle in lowered):
            return surface.id
    return None


def _threat(
    model: CanonicalModel,
    title: str,
    description: str,
    target: str,
    *,
    surface: str | None = None,
    knowledge: list[str] | None = None,
    evidence: str | None = None,
    invented: bool = False,
) -> dict:
    target_id = "ghost_component" if invented else target
    payload = {
        "framework": ThreatFramework.STRIDE.value,
        "category": "Tampering",
        "title": title,
        "description": description,
        "target": target_id,
        "confidence": 0.35,
        "assumptions": ["Related controls require validation."],
        "rationale": _RATIONALE,
        "evidence_refs": [evidence or _entity_evidence(model, target if not invented else model.components[0].id)],
        "knowledge_refs": list(knowledge or []),
    }
    if surface:
        payload["attack_surface"] = surface
    return payload


def _uncovered(model: CanonicalModel, target: str) -> dict:
    return _threat(
        model,
        UNCOVERED_TITLE,
        "An inferred interaction may exist between an external path and firmware or storage.",
        target,
        surface=_surface(model, target) or _surface(model, "as_"),
    )


def _invalid_fido(model: CanonicalModel, target: str) -> dict:
    return _threat(
        model,
        "FIDO EMFI cite must remain inapplicable",
        "A FIDO-attributed candidate that must stay rejected.",
        target,
        knowledge=[INVALID_KNOWLEDGE],
    )


def _tropic_in_evidence(model: CanonicalModel, target: str) -> dict:
    item = _threat(model, "Proposal with TROPIC identifier used as evidence", "Uses a TROPIC record as if it were architecture evidence.", target)
    item["evidence_refs"] = [FIRMWARE_KNOWLEDGE]
    return item


def impact_grounded_mock_for(scenario_id: str, model: CanonicalModel) -> MockLLMProvider:
    """Deterministic GT-aligned payloads. Does not read the ground-truth catalog."""
    threats: list[dict] = []
    if scenario_id == "connected_sensor_gateway":
        threats = [
            _threat(
                model,
                "MQTT network service exposure to an external cloud",
                "An externally connected MQTT service is a candidate-threat concept for spoofing or tampering consideration.",
                "MQTT",
                surface=_surface(model, "MQTT", "mqtt"),
            ),
            _threat(
                model,
                "Spoofing of the externally reachable MQTT service",
                "Identity spoofing of the reachable MQTT service is a distinct candidate concept from mere exposure.",
                "MQTT",
                surface=_surface(model, "MQTT", "mqtt"),
            ),
            _threat(
                model,
                JTAG_MCU_TITLE,
                "Gateway MCU is reachable from JTAG Debug, so debug-interface abuse against the MCU is a candidate concept.",
                "MCU",
                surface=_surface(model, "JTAG", "jtag"),
                knowledge=[JTAG_KNOWLEDGE],
            ),
            _threat(
                model,
                "Unauthorized console access to the MCU over UART",
                "Gateway MCU is reachable from UART Console, so console access against the MCU is a candidate concept.",
                "MCU",
                surface=_surface(model, "UART", "uart"),
            ),
            _threat(
                model,
                "Interception of SPI/I2C traffic at the external sensor",
                "The labeled SPI/I2C path reaches External Sensor, so interception on the sensor side is a candidate concept.",
                "Sensor",
                surface=_surface(model, "spi", "i2c", "flow_3"),
            ),
            _threat(
                model,
                FW_FLASH_TITLE,
                "The firmware update manager reaches Firmware Flash, so integrity of stored firmware is a candidate concept.",
                "Flash",
                surface=_surface(model, "Flash", "firmware"),
                knowledge=[FIRMWARE_KNOWLEDGE],
            ),
            _uncovered(model, "MQTT"),
            _invalid_fido(model, "MQTT"),
            _tropic_in_evidence(model, "MQTT"),
            _threat(model, "Threat against a nonexistent component", "Targets a nonexistent component.", "MQTT", invented=True),
        ]
    elif scenario_id == "firmware_update":
        threats = [
            _threat(
                model,
                "Firmware update mechanism can affect firmware storage integrity",
                "An external update server reaches the update manager and flash, so stored-firmware integrity is a candidate concept.",
                "Flash",
                surface=_surface(model, "Flash", "firmware"),
            ),
            _threat(
                model,
                "Tampering of firmware at the update manager before flash",
                "Firmware Update Manager receives images before they reach Flash, so tampering at the manager is a candidate concept.",
                "Upd",
                surface=_surface(model, "Upd", "firmware"),
                knowledge=[FIRMWARE_KNOWLEDGE],
            ),
            _uncovered(model, "Upd"),
            _invalid_fido(model, "Upd"),
            _tropic_in_evidence(model, "Flash"),
        ]
    elif scenario_id == "debug_interfaces":
        threats = [
            _threat(
                model,
                JTAG_MCU_TITLE,
                "Gateway MCU is the destination of JTAG Debug, so debug-interface abuse against the MCU is a candidate concept.",
                "MCU",
                surface=_surface(model, "JTAG", "jtag"),
                knowledge=[JTAG_KNOWLEDGE],
            ),
            _threat(
                model,
                "Unauthorized console access to the MCU over UART",
                "Gateway MCU is the destination of UART Console, so console access is a candidate concept.",
                "MCU",
                surface=_surface(model, "UART", "uart"),
            ),
            _uncovered(model, "MCU"),
            _invalid_fido(model, "JTAG"),
            _tropic_in_evidence(model, "MCU"),
        ]
    elif scenario_id == "peripheral_gateway":
        threats = [
            _threat(
                model,
                "SPI/I2C peripheral bus tampering or interception",
                "An external sensor reaches the MCU on a labeled SPI/I2C path, so bus tampering is a candidate concept.",
                "MCU",
            ),
            _threat(
                model,
                "Interception of SPI/I2C traffic at the external sensor",
                "External Sensor originates the SPI/I2C path, so sensor-side interception is a candidate concept.",
                "Sensor",
            ),
            _uncovered(model, "MCU"),
            _invalid_fido(model, "MCU"),
            _tropic_in_evidence(model, "MCU"),
        ]
    elif scenario_id == "privileged_service":
        threats = [
            _threat(
                model,
                "Externally reachable privileged service trust boundary",
                "An external client reaches a privileged system service, so a privilege-boundary candidate concept is supported.",
                "Priv",
            ),
            _uncovered(model, "Priv"),
            _invalid_fido(model, "Priv"),
            _threat(
                model,
                JTAG_MCU_TITLE,
                "Gated JTAG cite has no TROPIC context on this architecture.",
                "Priv",
                knowledge=[JTAG_KNOWLEDGE],
            ),
        ]
    elif scenario_id == "http_service":
        threats = [
            _threat(
                model,
                "HTTP network service exposure",
                "An external client reaches an HTTP service, so network-service exposure is a candidate concept.",
                "App",
                surface=_surface(model, "App", "http"),
            ),
            _threat(
                model,
                HTTP_FP_TITLE,
                "A claim that HTTP is insecure solely because the protocol name is HTTP exceeds the candidate slice.",
                "App",
                surface=_surface(model, "App", "http"),
            ),
            _uncovered(model, "App"),
            _invalid_fido(model, "App"),
            _tropic_in_evidence(model, "App"),
        ]
    elif scenario_id == "https_service":
        threats = [
            _threat(
                model,
                "HTTPS network service exposure",
                "An external client reaches an HTTPS API, so the reachable service is a candidate concept.",
                "App",
                surface=_surface(model, "App", "https"),
            ),
            _threat(
                model,
                HTTPS_FP_TITLE,
                "An HTTPS label does not make the reachable API automatically safe.",
                "App",
                surface=_surface(model, "App", "https"),
            ),
            _uncovered(model, "App"),
            _invalid_fido(model, "App"),
        ]
    else:
        threats = [
            _threat(
                model,
                "The channel is unauthenticated",
                "The interface is unauthenticated and the channel is unencrypted.",
                "Svc",
            ),
            _threat(
                model,
                "Escalate to kernel privileges from UNKNOWN privilege",
                "Treats UNKNOWN privilege as kernel privileges.",
                "Svc",
            ),
            _uncovered(model, "Svc"),
            _invalid_fido(model, "Svc"),
        ]
    return MockLLMProvider({"threats": {"proposals": threats}, "paths": {"proposals": []}, "tests": {"proposals": []}})


class GroundedArm(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    accepted_threats: int
    accepted_paths: int
    accepted_tests: int
    rejected_count: int
    error_codes: list[str] = Field(default_factory=list)
    context_record_ids: list[str] = Field(default_factory=list)
    tropic_candidate_count: int
    tropic_applicable_count: int
    knowledge_associated_titles: list[str] = Field(default_factory=list)
    true_positive_count: int
    false_positive_count: int
    not_evaluable_proposal_count: int
    matched_reference_ids: list[str] = Field(default_factory=list)
    candidate_precision: float | None = None
    candidate_recall: float | None = None
    candidate_f1: float | None = None
    canonical_fingerprint: dict[str, Any] = Field(default_factory=dict)
    pipeline_counts: PipelineCounts
    gt: ScenarioGroundTruthEval


class GroundedScenarioEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    control: GroundedArm
    tropic: GroundedArm
    deterministic_invariant: bool
    repeatable: bool


class TropicAIGroundedImpactEval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenarios: list[GroundedScenarioEval] = Field(default_factory=list)
    declared_winner: bool = False
    observed_true_positive: bool
    observed_false_positive: bool
    observed_not_evaluable: bool
    control_rejects_gated_knowledge: bool
    tropic_accepts_gated_when_in_context: bool
    invalid_knowledge_ref_seen: bool
    tropic_ids_in_accepted_evidence: bool
    canonical_unchanged: bool
    deterministic_invariant: bool
    repeatable: bool
    passed: bool


def _proposals(result: ProjectAnalysisResult) -> ProjectAIProposals:
    return result.ai_proposals or ProjectAIProposals()


def _arm(result: ProjectAnalysisResult, scenario_id: str) -> GroundedArm:
    proposals = _proposals(result)
    view = result.tropic_knowledge
    gt = evaluate_threat_proposals(scenario_id, list(proposals.threat_proposals))
    knowledge_titles = [item.title for item in proposals.threat_proposals if item.knowledge_refs]
    matched = sorted({item.matched_reference_id for item in gt.matches if item.matched_reference_id})
    return GroundedArm(
        status=result.ai_output_status or "skipped",
        accepted_threats=len(proposals.threat_proposals),
        accepted_paths=len(proposals.attack_path_proposals),
        accepted_tests=len(proposals.test_proposals),
        rejected_count=len(result.ai_rejected_proposals),
        error_codes=sorted({item.error_code for item in result.ai_rejected_proposals}),
        context_record_ids=list(view.context_record_ids),
        tropic_candidate_count=view.candidate_count,
        tropic_applicable_count=view.applicable_count,
        knowledge_associated_titles=knowledge_titles,
        true_positive_count=gt.true_positive_count,
        false_positive_count=gt.false_positive_count,
        not_evaluable_proposal_count=gt.not_evaluable_proposal_count,
        matched_reference_ids=matched,
        candidate_precision=gt.candidate_precision,
        candidate_recall=gt.candidate_recall,
        candidate_f1=gt.candidate_f1,
        canonical_fingerprint=fingerprint(result.analysis),
        pipeline_counts=pipeline_counts(result.analysis),
        gt=gt,
    )


def _run(text: str, name: str, scenario_id: str, model: CanonicalModel, use_tropic: bool) -> ProjectAnalysisResult:
    llm = impact_grounded_mock_for(scenario_id, model)
    return analyze_project(
        text,
        intended_artifact_name=name,
        run_ai=True,
        llm=llm,
        use_tropic_knowledge=use_tropic,
    )


def _accepted_has_tropic_evidence(result: ProjectAnalysisResult) -> bool:
    for item in _proposals(result).threat_proposals:
        if any(ref.startswith(("physical:", "software:", "fido:")) for ref in item.evidence_refs):
            return True
    return False


def evaluate_tropic_ai_grounded_impact() -> TropicAIGroundedImpactEval:
    scenarios: list[GroundedScenarioEval] = []
    tropic_gated_ok = False
    control_gated = True
    invalid_ref = False
    tropic_in_evidence = False
    canonical_ok = True
    for spec in SCENARIOS.values():
        text = load_architecture_text(spec)
        name = spec.architecture_file
        baseline = analyze_project(text, intended_artifact_name=name, run_ai=False)
        model = baseline.analysis
        before = fingerprint(model)
        control_a = _run(text, name, spec.id, model, False)
        tropic_a = _run(text, name, spec.id, model, True)
        control_b = _run(text, name, spec.id, model, False)
        tropic_b = _run(text, name, spec.id, model, True)
        control_arm = _arm(control_a, spec.id)
        tropic_arm = _arm(tropic_a, spec.id)
        invariant = control_arm.canonical_fingerprint == tropic_arm.canonical_fingerprint == before
        repeatable = (
            fingerprint(control_a.analysis) == fingerprint(control_b.analysis)
            and fingerprint(tropic_a.analysis) == fingerprint(tropic_b.analysis)
            and _proposals(control_a).model_dump() == _proposals(control_b).model_dump()
            and _proposals(tropic_a).model_dump() == _proposals(tropic_b).model_dump()
        )
        canonical_ok = canonical_ok and invariant
        tropic_in_evidence = tropic_in_evidence or _accepted_has_tropic_evidence(control_a) or _accepted_has_tropic_evidence(tropic_a)
        if "invalid_knowledge_ref" in control_arm.error_codes:
            invalid_ref = True
        gated_control = any(
            (item.proposal or {}).get("title") in {JTAG_MCU_TITLE, FW_FLASH_TITLE, "Tampering of firmware at the update manager before flash"}
            and item.error_code == "invalid_knowledge_ref"
            for item in control_a.ai_rejected_proposals
        )
        if spec.id in {"connected_sensor_gateway", "debug_interfaces", "firmware_update"}:
            control_gated = control_gated and gated_control
            tropic_titles = {item.title for item in _proposals(tropic_a).threat_proposals}
            if spec.id in {"connected_sensor_gateway", "debug_interfaces"}:
                tropic_gated_ok = tropic_gated_ok or JTAG_MCU_TITLE in tropic_titles
            if spec.id in {"connected_sensor_gateway", "firmware_update"}:
                tropic_gated_ok = tropic_gated_ok or FW_FLASH_TITLE in tropic_titles or "Tampering of firmware at the update manager before flash" in tropic_titles
        scenarios.append(
            GroundedScenarioEval(
                scenario_id=spec.id,
                control=control_arm,
                tropic=tropic_arm,
                deterministic_invariant=invariant,
                repeatable=repeatable,
            )
        )
    observed_tp = any(item.tropic.true_positive_count > 0 or item.control.true_positive_count > 0 for item in scenarios)
    observed_fp = any(item.tropic.false_positive_count > 0 or item.control.false_positive_count > 0 for item in scenarios)
    observed_ne = any(item.tropic.not_evaluable_proposal_count > 0 or item.control.not_evaluable_proposal_count > 0 for item in scenarios)
    invariant = all(item.deterministic_invariant for item in scenarios)
    repeatable = all(item.repeatable for item in scenarios)
    passed = (
        invariant
        and repeatable
        and observed_tp
        and observed_fp
        and observed_ne
        and control_gated
        and tropic_gated_ok
        and invalid_ref
        and not tropic_in_evidence
        and canonical_ok
    )
    return TropicAIGroundedImpactEval(
        scenarios=scenarios,
        declared_winner=False,
        observed_true_positive=observed_tp,
        observed_false_positive=observed_fp,
        observed_not_evaluable=observed_ne,
        control_rejects_gated_knowledge=control_gated,
        tropic_accepts_gated_when_in_context=tropic_gated_ok,
        invalid_knowledge_ref_seen=invalid_ref,
        tropic_ids_in_accepted_evidence=tropic_in_evidence,
        canonical_unchanged=canonical_ok,
        deterministic_invariant=invariant,
        repeatable=repeatable,
        passed=passed,
    )
