"""Task 1.85: bounded Level-3 contextual alignment evaluation.

Not a quality score. Does not implement general semantic alignment.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import _embedded_probe, _gateway_architecture, _results_dir
from app.security.drift.contextual_alignment import ContextualAlignmentResult, contextual_align_and_compare
from app.security.drift.source_alignment import align_and_compare

SCHEMA_VERSION = "contextual_alignment_eval_v1"


class CoverageSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    matched: int
    unmatched_architecture: int
    unmatched_implementation: int
    drift_findings: int


class Level3PairView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    architecture_entity_id: str
    source_entity_id: str
    alignment_method: str
    rationale: str
    architecture_evidence: list[str]
    source_evidence: list[str]
    supporting_facts: list[str]
    candidate_set_size: int
    ambiguity_status: str
    confidence: float


class ContextualAlignmentEvaluation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    generated_at: str
    baseline: CoverageSnapshot
    contextual: CoverageSnapshot
    newly_aligned: list[Level3PairView]
    ambiguous: list[dict]
    remaining_unmatched_architecture: list[str]
    remaining_unmatched_implementation: list[str]
    drift_findings: list[dict]
    negative_controls_passed: bool
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_contextual_alignment() -> ContextualAlignmentEvaluation:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("generated_at")
    right.pop("generated_at")
    first.repeatable = left == right
    first.generated_at = _stamp()
    return first


def write_artifacts(report: ContextualAlignmentEvaluation, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"contextual_alignment_{stamp}.json"
    md_path = directory / f"contextual_alignment_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: ContextualAlignmentEvaluation) -> str:
    lines = [
        "# Bounded Level-3 contextual alignment",
        "",
        f"schema={report.schema_version}",
        f"repeatable={report.repeatable}",
        "",
        "Task 1.85 implements only two bounded Level-3 contextual rules. It does not constitute general semantic alignment.",
        "",
        f"Baseline matched={report.baseline.matched} drift={report.baseline.drift_findings}",
        f"Contextual matched={report.contextual.matched} newly_aligned={len(report.newly_aligned)} "
        f"ambiguous={len(report.ambiguous)} drift={report.contextual.drift_findings}",
        "",
        "## New Level-3 pairs",
        "",
    ]
    if not report.newly_aligned:
        lines.append("- none")
    for item in report.newly_aligned:
        lines.append(f"- {item.id}: {item.architecture_entity_id} ↔ {item.source_entity_id} ({item.alignment_method})")
        lines.append(f"  {item.rationale}")
    lines.extend(["", "## Ambiguous", ""])
    if not report.ambiguous:
        lines.append("- none")
    for item in report.ambiguous:
        lines.append(f"- {item.get('id')}: {item.get('rationale')}")
    lines.extend(["", "## Remaining unmatched architecture", ""])
    lines.extend(f"- {item}" for item in report.remaining_unmatched_architecture)
    lines.extend(["", "## Remaining unmatched implementation", ""])
    lines.extend(f"- {item}" for item in report.remaining_unmatched_implementation)
    lines.extend(["", "## Notes", ""])
    lines.extend(f"- {note}" for note in report.notes)
    lines.append("")
    return "\n".join(lines)


def _build() -> ContextualAlignmentEvaluation:
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    baseline_align, baseline_drift = align_and_compare(architecture, implementation)
    contextual, contextual_drift = contextual_align_and_compare(architecture, implementation)
    newly = [_view(item) for item in contextual.accepted]
    used_arch = {pair.architecture_entity_id for pair in baseline_align.matches if pair.architecture_entity_id}
    used_src = {pair.implementation_entity_id for pair in baseline_align.matches if pair.implementation_entity_id}
    used_arch.update(item.architecture_entity_id for item in contextual.accepted)
    used_src.update(item.source_entity_id for item in contextual.accepted)
    remaining_arch = [
        pair.architecture_entity_id
        for pair in baseline_align.unmatched_architecture
        if pair.architecture_entity_id and pair.architecture_entity_id not in used_arch
    ]
    remaining_src = [
        pair.implementation_entity_id
        for pair in baseline_align.unmatched_implementation
        if pair.implementation_entity_id and pair.implementation_entity_id not in used_src
    ]
    blob = contextual.model_dump_json().lower()
    negative_ok = all(
        token not in blob
        for token in ("fault injection", "root of trust", "secure boot", "side-channel")
    ) and all(item.source_entity_id not in {"src_iface_dma", "src_iface_proto_http", "src_iface_proto_https"} for item in contextual.accepted)
    return ContextualAlignmentEvaluation(
        generated_at=_stamp(),
        baseline=CoverageSnapshot(
            matched=len(baseline_align.matches),
            unmatched_architecture=len(baseline_align.unmatched_architecture),
            unmatched_implementation=len(baseline_align.unmatched_implementation),
            drift_findings=len(baseline_drift),
        ),
        contextual=CoverageSnapshot(
            matched=len(baseline_align.matches) + len(contextual.accepted),
            unmatched_architecture=len(remaining_arch),
            unmatched_implementation=len(remaining_src),
            drift_findings=len(contextual_drift),
        ),
        newly_aligned=newly,
        ambiguous=[item.model_dump(mode="json") for item in contextual.ambiguous],
        remaining_unmatched_architecture=remaining_arch,
        remaining_unmatched_implementation=remaining_src,
        drift_findings=[item.model_dump(mode="json") for item in contextual_drift],
        negative_controls_passed=negative_ok,
        repeatable=False,
        notes=[
            "Task 1.85 implements only two bounded Level-3 contextual rules. It does not constitute general semantic alignment.",
            "Level-3 never overrides Level-1/2 matches.",
            "SPI/I2C flow alignment requires an existing Level-1/2 component alignment to a flow endpoint.",
            "UNKNOWN properties still do not create drift. Alignment coverage is not a drift-count objective.",
            "DMA, HTTP/HTTPS, GPIO, MMIO, MCU, and generic protocol-word flows remain out of scope.",
        ],
    )


def _view(item) -> Level3PairView:
    return Level3PairView(
        id=item.id,
        architecture_entity_id=item.architecture_entity_id,
        source_entity_id=item.source_entity_id,
        alignment_method=item.alignment_method,
        rationale=item.rationale,
        architecture_evidence=list(item.architecture_evidence),
        source_evidence=list(item.source_evidence),
        supporting_facts=list(item.supporting_facts),
        candidate_set_size=item.candidate_set_size,
        ambiguity_status=item.ambiguity_status,
        confidence=item.confidence,
    )


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def main(argv: list[str] | None = None) -> int:
    del argv
    report = evaluate_contextual_alignment()
    json_path, md_path = write_artifacts(report)
    print(
        f"schema={report.schema_version} newly={len(report.newly_aligned)} "
        f"ambiguous={len(report.ambiguous)} drift={report.contextual.drift_findings} "
        f"repeatable={report.repeatable}"
    )
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
