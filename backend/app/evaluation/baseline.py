"""Deterministic baseline/control reports from CanonicalModel pipeline output."""

from __future__ import annotations

from collections.abc import Iterable
from statistics import mean
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.dataset.expected import SCENARIOS
from app.evaluation.dataset.loader import build_baseline, load_scenario
from app.evaluation.dataset.models import DatasetScenario
from app.evaluation.kimi_run import fingerprint
from app.model.canonical import CanonicalModel
from app.model.enums import ThreatFramework

SCHEMA_VERSION = "baseline_control_v1"

_AI_QUALITY_KEYS = {
    "schema_validation_rate",
    "evidence_validation_rate",
    "ai_additive_value_rate",
    "ai_unique_additive_value_rate",
    "ai_duplicate_rate",
    "safety_rejection_rate",
    "unsupported_entity_rate",
    "concept_coverage",
    "ai_output_status",
    "provider_available",
    "provider",
    "prompt_versions",
}


class CanonicalCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    component_count: int
    interface_count: int
    data_flow_count: int
    data_store_count: int
    asset_count: int
    trust_boundary_count: int
    security_property_count: int


class AttackSurfaceControl(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int
    by_category: dict[str, int]
    by_protocol: dict[str, int]
    by_exposure: dict[str, int]
    evidence_backed: int
    without_evidence: int


class ThreatControl(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int
    by_framework: dict[str, int]
    by_category: dict[str, int]
    by_status: dict[str, int]


class AttackTreeControl(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int
    nodes_per_tree: dict[str, int]
    confidence_by_tree: dict[str, float]


class SecurityTestControl(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int
    by_type: dict[str, int]
    by_status: dict[str, int]


class EvidenceControl(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int
    by_source_type: dict[str, int]
    by_extraction_method: dict[str, int]
    confidence_min: float | None
    confidence_max: float | None
    confidence_mean: float | None


class SecurityPropertyUncertainty(BaseModel):
    model_config = ConfigDict(extra="forbid")

    security_properties_by_value: dict[str, int]
    interface_encryption: dict[str, int]
    interface_authentication: dict[str, int]
    component_privilege: dict[str, int]
    data_store_encryption: dict[str, int]


class BaselineControlReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    scenario_id: str
    scenario_name: str
    canonical: CanonicalCounts
    attack_surfaces: AttackSurfaceControl
    threats: ThreatControl
    attack_trees: AttackTreeControl
    security_tests: SecurityTestControl
    evidence: EvidenceControl
    security_property_uncertainty: SecurityPropertyUncertainty
    fingerprint: dict[str, Any] = Field(default_factory=dict)


def _sorted_counts(values: Iterable[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in values:
        counts[item] = counts.get(item, 0) + 1
    return {key: counts[key] for key in sorted(counts)}


def summarize_canonical(model: CanonicalModel) -> dict[str, Any]:
    backed = sum(1 for item in model.attack_surfaces if item.evidence)
    confidences = [item.confidence for item in model.evidence]
    framework_counts = {item.value: 0 for item in ThreatFramework}
    for threat in model.threats:
        framework_counts[threat.framework.value] = framework_counts.get(threat.framework.value, 0) + 1
    framework_counts = {key: framework_counts[key] for key in sorted(framework_counts)}
    tree_ids = sorted(item.id for item in model.attack_trees)
    trees = {item.id: item for item in model.attack_trees}
    return {
        "canonical": CanonicalCounts(
            component_count=len(model.components),
            interface_count=len(model.interfaces),
            data_flow_count=len(model.data_flows),
            data_store_count=len(model.data_stores),
            asset_count=len(model.assets),
            trust_boundary_count=len(model.trust_boundaries),
            security_property_count=len(model.security_properties),
        ),
        "attack_surfaces": AttackSurfaceControl(
            total=len(model.attack_surfaces),
            by_category=_sorted_counts(item.category.value for item in model.attack_surfaces),
            by_protocol=_sorted_counts((item.protocol or "unspecified") for item in model.attack_surfaces),
            by_exposure=_sorted_counts(item.exposure.value for item in model.attack_surfaces),
            evidence_backed=backed,
            without_evidence=len(model.attack_surfaces) - backed,
        ),
        "threats": ThreatControl(
            total=len(model.threats),
            by_framework=framework_counts,
            by_category=_sorted_counts(item.category for item in model.threats),
            by_status=_sorted_counts(item.status.value for item in model.threats),
        ),
        "attack_trees": AttackTreeControl(
            total=len(model.attack_trees),
            nodes_per_tree={tree_id: len(trees[tree_id].nodes) for tree_id in tree_ids},
            confidence_by_tree={tree_id: trees[tree_id].confidence for tree_id in tree_ids},
        ),
        "security_tests": SecurityTestControl(
            total=len(model.security_tests),
            by_type=_sorted_counts(item.type.value for item in model.security_tests),
            by_status=_sorted_counts(item.status.value for item in model.security_tests),
        ),
        "evidence": EvidenceControl(
            total=len(model.evidence),
            by_source_type=_sorted_counts(item.source_type.value for item in model.evidence),
            by_extraction_method=_sorted_counts(item.extraction_method.value for item in model.evidence),
            confidence_min=min(confidences) if confidences else None,
            confidence_max=max(confidences) if confidences else None,
            confidence_mean=mean(confidences) if confidences else None,
        ),
        "security_property_uncertainty": SecurityPropertyUncertainty(
            security_properties_by_value=_sorted_counts(item.value for item in model.security_properties),
            interface_encryption=_sorted_counts(item.encrypted.value for item in model.interfaces),
            interface_authentication=_sorted_counts(item.authenticated.value for item in model.interfaces),
            component_privilege=_sorted_counts(item.privilege_level.value for item in model.components),
            data_store_encryption=_sorted_counts(item.encrypted.value for item in model.data_stores),
        ),
    }


def generate_baseline_report(scenario: DatasetScenario | str) -> BaselineControlReport:
    spec = load_scenario(scenario) if isinstance(scenario, str) else scenario
    model = build_baseline(spec)
    before = fingerprint(model)
    body = summarize_canonical(model)
    after = fingerprint(model)
    if before != after:
        raise RuntimeError(f"Baseline summarization mutated canonical model for {spec.id}")
    return BaselineControlReport(
        scenario_id=spec.id,
        scenario_name=spec.name,
        fingerprint=before,
        **body,
    )


def generate_all_baseline_reports() -> list[BaselineControlReport]:
    return [generate_baseline_report(SCENARIOS[scenario_id]) for scenario_id in sorted(SCENARIOS)]


def contains_ai_quality_fields(payload: dict[str, Any]) -> bool:
    keys = set(payload)
    return bool(keys & _AI_QUALITY_KEYS)
