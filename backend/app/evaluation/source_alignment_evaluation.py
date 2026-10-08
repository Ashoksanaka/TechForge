"""Offline architecture ↔ C/C++ source alignment evaluation (Task 1.82).

Not a model-quality benchmark and not a live LLM run.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.extraction.source_code.canonical import build_source_code_canonical_model
from app.extraction.source_code.extractor import extract_source_tree
from app.model.drift import DriftFinding
from app.security.drift.source_alignment import AlignmentResult, align_and_compare
from app.security.drift.source_cases import CONTROLLED_EXPECTATIONS, case_models

SCHEMA_VERSION = "source_alignment_eval_v1"
_FORBIDDEN = (
    "fault injection",
    "root of trust",
    "side-channel",
    "side channel",
    "buffer overflow",
    "secure boot",
)


class ControlledCaseRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    expected_findings: int
    actual_findings: int
    properties: list[str] = Field(default_factory=list)
    unmatched_architecture: int
    unmatched_implementation: int
    passed: bool


class EntityRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str
    architecture_entity_id: str | None = None
    implementation_entity_id: str | None = None
    alignment_method: str
    confidence: float


class GatewayAlignmentReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    matched: list[EntityRef] = Field(default_factory=list)
    unmatched_architecture: list[EntityRef] = Field(default_factory=list)
    unmatched_implementation: list[EntityRef] = Field(default_factory=list)
    alignment_methods: list[str] = Field(default_factory=list)
    drift_findings: list[dict] = Field(default_factory=list)
    drift_count: int


class SourceAlignmentEvaluation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    generated_at: str
    controlled_cases: list[ControlledCaseRow]
    gateway: GatewayAlignmentReport
    repeatable: bool
    evidence_integrity: bool
    controlled_passed: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_source_alignment() -> SourceAlignmentEvaluation:
    rows = [_evaluate_case(case_id) for case_id in ("A", "B", "C", "D", "E", "F", "G", "H")]
    gateway_alignment, gateway_findings = align_and_compare(_gateway_architecture(), _embedded_probe())
    first = _comparison_payload(gateway_alignment, gateway_findings)
    second_alignment, second_findings = align_and_compare(_gateway_architecture(), _embedded_probe())
    repeatable = first == _comparison_payload(second_alignment, second_findings)
    evidence_ok = _evidence_integrity(gateway_alignment, gateway_findings) and all(
        _case_evidence_ok(case_id) for case_id in ("A", "B", "C", "D", "E", "F", "G", "H")
    )
    blob = json.dumps([item.model_dump(mode="json") for item in gateway_findings]).lower()
    forbidden_hit = any(token in blob for token in _FORBIDDEN)
    return SourceAlignmentEvaluation(
        generated_at=_stamp(),
        controlled_cases=rows,
        gateway=_gateway_report(gateway_alignment, gateway_findings),
        repeatable=repeatable,
        evidence_integrity=evidence_ok and not forbidden_hit,
        controlled_passed=all(row.passed for row in rows),
        notes=[
            "This is an alignment/drift evaluation artifact, not a vulnerability-detection score.",
            "UNKNOWN implementation properties and unmatched entities are not drift.",
            "Architecture and source fixtures are different artifacts; unmatched entities are expected.",
            "Threat, surface, tree, and test counts are not compared.",
        ],
    )


def write_artifacts(report: SourceAlignmentEvaluation, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"source_alignment_{stamp}.json"
    md_path = directory / f"source_alignment_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: SourceAlignmentEvaluation) -> str:
    lines = [
        "# Source alignment evaluation",
        "",
        f"schema={report.schema_version}",
        f"controlled_passed={report.controlled_passed}",
        f"repeatable={report.repeatable}",
        f"evidence_integrity={report.evidence_integrity}",
        f"gateway_matches={len(report.gateway.matched)}",
        f"gateway_unmatched_architecture={len(report.gateway.unmatched_architecture)}",
        f"gateway_unmatched_implementation={len(report.gateway.unmatched_implementation)}",
        f"gateway_drift_count={report.gateway.drift_count}",
        "",
        "## Controlled cases",
        "",
    ]
    for row in report.controlled_cases:
        lines.append(
            f"- {row.case_id}: expected={row.expected_findings} actual={row.actual_findings} "
            f"properties={row.properties} passed={row.passed}"
        )
    lines.extend(["", "## Gateway matches", ""])
    for item in report.gateway.matched:
        lines.append(
            f"- {item.kind} {item.architecture_entity_id} ↔ {item.implementation_entity_id} ({item.alignment_method})"
        )
    lines.extend(["", "## Notes", ""])
    lines.extend(f"- {note}" for note in report.notes)
    lines.append("")
    return "\n".join(lines)


def _evaluate_case(case_id: str) -> ControlledCaseRow:
    expected = CONTROLLED_EXPECTATIONS[case_id]
    intended, observed = case_models(case_id)
    alignment, findings = align_and_compare(intended, observed)
    properties = [item.property_name for item in findings]
    passed = len(findings) == expected["findings"] and properties == list(expected["properties"])
    if "unmatched_architecture" in expected:
        passed = passed and len(alignment.unmatched_architecture) == expected["unmatched_architecture"]
    if "unmatched_implementation" in expected:
        passed = passed and len(alignment.unmatched_implementation) == expected["unmatched_implementation"]
    return ControlledCaseRow(
        case_id=case_id,
        expected_findings=int(expected["findings"]),
        actual_findings=len(findings),
        properties=properties,
        unmatched_architecture=len(alignment.unmatched_architecture),
        unmatched_implementation=len(alignment.unmatched_implementation),
        passed=passed,
    )


def _gateway_architecture():
    path = _dataset_architecture()
    return build_canonical_model(parse_mermaid(path.read_text()), path.name)


def _embedded_probe():
    root = Path(__file__).resolve().parents[2] / "tests" / "extraction" / "source_code" / "fixtures" / "embedded_probe"
    if not root.is_dir():
        root = Path("/app/tests/extraction/source_code/fixtures/embedded_probe")
    return build_source_code_canonical_model(extract_source_tree(root))


def _dataset_architecture() -> Path:
    here = Path(__file__).resolve()
    candidate = here.parent / "dataset" / "architectures" / "connected_sensor_gateway.mmd"
    if candidate.is_file():
        return candidate
    return here.parents[3] / "backend" / "app" / "evaluation" / "dataset" / "architectures" / "connected_sensor_gateway.mmd"


def _gateway_report(alignment: AlignmentResult, findings: list[DriftFinding]) -> GatewayAlignmentReport:
    def refs(pairs) -> list[EntityRef]:
        return [
            EntityRef(
                kind=item.kind.value,
                architecture_entity_id=item.architecture_entity_id,
                implementation_entity_id=item.implementation_entity_id,
                alignment_method=item.alignment_method.value,
                confidence=item.confidence,
            )
            for item in pairs
        ]

    methods = sorted({item.alignment_method.value for item in alignment.matches})
    return GatewayAlignmentReport(
        matched=refs(alignment.matches),
        unmatched_architecture=refs(alignment.unmatched_architecture),
        unmatched_implementation=refs(alignment.unmatched_implementation),
        alignment_methods=methods,
        drift_findings=[item.model_dump(mode="json") for item in findings],
        drift_count=len(findings),
    )


def _comparison_payload(alignment: AlignmentResult, findings: list[DriftFinding]) -> dict:
    return {
        "alignment": alignment.model_dump(mode="json"),
        "findings": [item.model_dump(mode="json") for item in findings],
    }


def _evidence_integrity(alignment: AlignmentResult, findings: list[DriftFinding]) -> bool:
    intended, observed = _gateway_architecture(), _embedded_probe()
    arch_ids = {item.id for item in intended.evidence}
    impl_ids = {item.id for item in observed.evidence}
    for finding in findings:
        if finding.architecture_evidence_id not in arch_ids:
            return False
        if finding.implementation_evidence_id not in impl_ids:
            return False
        if finding.confidence > 0.5:
            return False
    for pair in alignment.matches:
        if pair.architecture_evidence and not set(pair.architecture_evidence) <= arch_ids:
            return False
        if pair.implementation_evidence and not set(pair.implementation_evidence) <= impl_ids:
            return False
    return True


def _case_evidence_ok(case_id: str) -> bool:
    intended, observed = case_models(case_id)
    _, findings = align_and_compare(intended, observed)
    arch_ids = {item.id for item in intended.evidence}
    impl_ids = {item.id for item in observed.evidence}
    for finding in findings:
        if finding.architecture_evidence_id not in arch_ids:
            return False
        if finding.implementation_evidence_id not in impl_ids:
            return False
        if finding.confidence > 0.5:
            return False
    return True


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _results_dir() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "experiments" / "results").is_dir():
            return parent / "experiments" / "results"
    path = Path("experiments/results")
    path.mkdir(parents=True, exist_ok=True)
    return path


def gateway_baseline_ok() -> bool:
    counts = evaluate_project_scenario("connected_sensor_gateway_analysis_only").analysis.actual_counts
    return (
        counts.component_count,
        counts.interface_count,
        counts.data_flow_count,
        counts.attack_surface_count,
        counts.threat_count,
        counts.attack_tree_count,
        counts.security_test_count,
        counts.validation_result_count,
    ) == (6, 4, 8, 15, 58, 58, 117, 117)
