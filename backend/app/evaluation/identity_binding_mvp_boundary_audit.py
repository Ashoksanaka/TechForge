"""Task 1.99: evaluation-only IdentityBinding + drift MVP boundary audit."""

from __future__ import annotations

import inspect
import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.api.services.drift import findings_for_models, run_drift
from app.api.services.project import analyze_project
from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import (
    _dataset_architecture,
    _embedded_probe,
    _gateway_architecture,
    _results_dir,
)
from app.extraction.configuration import IdentityBinding
from app.extraction.source_code.extractor import extract_source_tree
from app.main import app
from app.security.drift.compare import compare_drift
from app.security.drift.contextual_alignment import contextual_align_and_compare
from app.security.drift.identity_binding_alignment import extra_ids_from_source_ir
from app.security.drift.source_alignment import AlignmentMethod, align_and_compare, align_canonical_models

SCHEMA_VERSION = "identity_binding_mvp_boundary_audit_v1"
HANDLER = """flowchart LR
    Handler[HTTPS Handler]
    Cloud[Cloud]
    Handler --> Cloud
"""
HANDLER_UPDATE = """flowchart LR
    Handler[HTTPS Handler]
    Update[HTTPS Update]
    Cloud[Cloud]
    Handler --> Cloud
    Update --> Cloud
"""
PLAIN = """flowchart LR
    Handler[Handler Service]
    Cloud[Cloud]
    Handler --> Cloud
"""
HTTPS = """flowchart LR
    App[HTTPS Application]
    Internet[Internet]
    App --> Internet
"""
_PROBE = Path(__file__).resolve().parents[2] / "tests" / "extraction" / "source_code" / "fixtures" / "embedded_probe"
if not _PROBE.is_dir():
    _PROBE = Path("/app/tests/extraction/source_code/fixtures/embedded_probe")
_FRONTEND = Path(__file__).resolve().parents[3] / "frontend" / "src" / "components" / "DriftPanel.tsx"
_FRONTEND_CONTRACT = Path(__file__).resolve().parents[2] / "tests" / "evaluation" / "fixtures" / "frontend_identity_binding_copy.txt"
if not _FRONTEND_CONTRACT.is_file():
    _FRONTEND_CONTRACT = Path("/app/tests/evaluation/fixtures/frontend_identity_binding_copy.txt")
client = TestClient(app)
Verdict = str


class CheckRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    passed: bool
    detail: str


class BoundaryReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "1.99"
    timestamp: str
    end_to_end_provenance: Verdict
    api_contract: Verdict
    binding_isolation: Verdict
    alignment_precedence: Verdict
    unknown_safety: Verdict
    attack_model_isolation: Verdict
    repeatability: Verdict
    provenance_checks: list[CheckRow]
    api_checks: list[CheckRow]
    isolation_checks: list[CheckRow]
    precedence_checks: list[CheckRow]
    unknown_checks: list[CheckRow]
    attack_model: dict
    supported_correspondence: list[str]
    mechanisms_not_supported: list[str]
    known_limitations: list[str]
    another_implementation_task_justified: bool
    implementation_decision: str
    gateway_baseline: dict
    regression: dict
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_identity_binding_mvp_boundary_audit() -> BoundaryReport:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    first.repeatable = left == right
    first.repeatability = "PASS" if first.repeatable else "FAIL"
    if first.repeatability == "FAIL":
        first.implementation_decision = "DEFECT_FOUND"
        first.another_implementation_task_justified = True
    first.timestamp = _stamp()
    return first


def write_artifacts(report: BoundaryReport, directory: Path | None = None) -> tuple[Path, Path]:
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"identity_binding_mvp_boundary_audit_{stamp}.json"
    md_path = directory / f"identity_binding_mvp_boundary_audit_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: BoundaryReport) -> str:
    return "\n".join(
        [
            "# IdentityBinding MVP boundary audit (Task 1.99)",
            "",
            f"schema={report.schema_version} repeatable={report.repeatable}",
            "",
            f"- end_to_end_provenance: {report.end_to_end_provenance}",
            f"- api_contract: {report.api_contract}",
            f"- binding_isolation: {report.binding_isolation}",
            f"- alignment_precedence: {report.alignment_precedence}",
            f"- unknown_safety: {report.unknown_safety}",
            f"- attack_model_isolation: {report.attack_model_isolation}",
            f"- repeatability: {report.repeatability}",
            "",
            "## Supported correspondence",
            "",
            *(f"- {item}" for item in report.supported_correspondence),
            "",
            "## Deliberately not supported",
            "",
            *(f"- {item}" for item in report.mechanisms_not_supported),
            "",
            "## Known limitations",
            "",
            *(f"- {item}" for item in report.known_limitations),
            "",
            f"implementation_decision={report.implementation_decision}",
            f"another_implementation_task_justified={report.another_implementation_task_justified}",
            f"gateway_freeze={report.gateway_baseline.get('freeze')} passed={report.gateway_baseline.get('freeze_passed')}",
            "",
            *(f"- {note}" for note in report.notes),
            "",
        ]
    )


def _build() -> BoundaryReport:
    provenance = _provenance()
    api = _api()
    isolation = _isolation()
    precedence = _precedence()
    unknown = _unknown()
    attack, freeze_ok, counts = _attack()
    architecture, implementation = _gateway_architecture(), _embedded_probe()
    baseline, drift = align_and_compare(architecture, implementation)
    contextual, _ = contextual_align_and_compare(architecture, implementation)
    verdicts = {
        "end_to_end_provenance": _verdict(provenance),
        "api_contract": _verdict(api),
        "binding_isolation": _verdict(isolation),
        "alignment_precedence": _verdict(precedence),
        "unknown_safety": _verdict(unknown),
        "attack_model_isolation": "PASS" if attack["passed"] else "FAIL",
        "repeatability": "PASS",
    }
    all_pass = all(value == "PASS" for value in verdicts.values())
    return BoundaryReport(
        timestamp=_stamp(),
        **verdicts,
        provenance_checks=provenance,
        api_checks=api,
        isolation_checks=isolation,
        precedence_checks=precedence,
        unknown_checks=unknown,
        attack_model=attack,
        supported_correspondence=[
            "L1 exact entity ID",
            "L2 deterministic semantic identity (protocol+type, storage, unambiguous name)",
            "explicit 1:1 ConfigurationArtifact.identity_bindings below L1/L2",
            "bounded L3 contextual rules that cannot override stronger matches",
        ],
        mechanisms_not_supported=[
            "fuzzy matching",
            "embeddings",
            "LLM correspondence",
            "automatic name/file/namespace/port/protocol binding",
            "1:n or n:1 auto-resolution",
            "IdentityBinding as a security-property source",
        ],
        known_limitations=[
            "Unmatched IDs and UNKNOWN properties produce no drift; that is reduced observability, not insecurity.",
            "DriftFindingView exposes binding provenance as IDs, not a nested Configuration Binding Evidence object.",
            "Gateway vs embedded_probe still has L3=0; SPI/I2C remain unmatched without richer endpoint evidence.",
            "This audit is not a vulnerability-detection accuracy score.",
        ],
        another_implementation_task_justified=not all_pass,
        implementation_decision="NO_NEW_IMPLEMENTATION_REQUIRED" if all_pass else "DEFECT_FOUND",
        gateway_baseline={
            "l1_l2": sorted(
                {
                    token
                    for token in ("MQTT", "JTAG", "UART", "Flash")
                    if any(token in (item.architecture_entity_id or "") for item in baseline.matches)
                }
            ),
            "l3_accepted": len(contextual.accepted),
            "drift": len(drift),
            "freeze": counts,
            "freeze_passed": freeze_ok,
        },
        regression={
            "align_canonical_models_unbound": "identity_bindings" not in align_canonical_models.__code__.co_varnames,
            "compare_drift_unbound": "identity_bindings" not in inspect.signature(compare_drift).parameters,
            "findings_for_models_uses_overlay": "align_and_compare" in inspect.getsource(findings_for_models),
            "run_drift_reads_bindings": "identity_bindings" in inspect.getsource(run_drift),
            "analyze_project_reads_bindings": "identity_bindings" in inspect.getsource(analyze_project),
            "freeze_passed": freeze_ok,
        },
        repeatable=False,
        notes=[
            "Task 1.99 is evaluation-only unless a correctness defect is found.",
            "Explicit IdentityBinding remains the only new correspondence mechanism at the project/API boundary.",
        ],
    )


def _provenance() -> list[CheckRow]:
    drift = _post_drift(HANDLER, _cfg(bindings=[_bind()]))
    project = _post_project(HANDLER, _cfg(bindings=[_bind()]))
    finding = drift["findings"][0] if drift["findings"] else {}
    project_finding = project["drift_findings"][0] if project["drift_findings"] else {}
    required = bool(
        finding.get("architecture_entity_id") == "Handler__interface"
        and finding.get("implementation_entity_id") == "handle_request__interface"
        and finding.get("identity_binding_id")
        and finding.get("architecture_evidence_id")
        and finding.get("implementation_evidence_id")
        and finding.get("identity_binding_evidence_ids")
        and finding.get("expected") == "enabled"
        and finding.get("observed") == "disabled"
        and finding.get("reason")
        and finding.get("status") == "candidate"
        and finding.get("confidence") is not None
        and finding.get("property_name") == "encryption"
        and finding.get("architecture_evidence")
        and finding.get("implementation_evidence")
    )
    return [
        CheckRow(case_id="drift_api_chain", passed=required, detail=finding.get("identity_binding_id") or "missing"),
        CheckRow(
            case_id="project_api_chain",
            passed=project_finding.get("identity_binding_id") == finding.get("identity_binding_id"),
            detail=str(project.get("drift_finding_count")),
        ),
    ]


def _api() -> list[CheckRow]:
    none = _post_drift(HANDLER, _cfg())
    valid = _post_drift(HANDLER, _cfg(bindings=[_bind()]))
    valid_again = _post_drift(HANDLER, _cfg(bindings=[_bind()]))
    malformed = client.post(
        "/api/drift",
        json={
            "intended_text": HANDLER,
            "observed_artifact_type": "configuration",
            "observed_source_type": "configuration",
            "observed_configuration": {
                "interfaces": [{"id": "handle_request__interface", "encrypted": "disabled"}],
                "identity_bindings": [
                    {
                        "architecture_entity_id": "Handler__interface",
                        "implementation_entity_id": "handle_request__interface",
                        "encrypted": "enabled",
                    }
                ],
            },
        },
    )
    empty_id = client.post(
        "/api/drift",
        json={
            "intended_text": HANDLER,
            "observed_artifact_type": "configuration",
            "observed_source_type": "configuration",
            "observed_configuration": {
                "interfaces": [{"id": "handle_request__interface", "encrypted": "disabled"}],
                "identity_bindings": [{"architecture_entity_id": " ", "implementation_entity_id": "x"}],
            },
        },
    )
    one_n = _post_drift(
        HANDLER,
        {
            "interfaces": [
                {"id": "handle_request__interface", "protocol": "HTTPS", "encrypted": "disabled"},
                {"id": "other__interface", "protocol": "HTTPS", "encrypted": "disabled"},
            ],
            "identity_bindings": [_bind(), _bind(impl="other__interface")],
        },
    )
    n_one = _post_drift(HANDLER_UPDATE, _cfg(bindings=[_bind(), _bind(arch="Update__interface")]))
    conflict = _post_drift(
        HTTPS,
        {
            "interfaces": [
                {"id": "App__interface", "protocol": "HTTP", "encrypted": "disabled"},
                {"id": "other__interface", "protocol": "HTTPS", "encrypted": "disabled"},
            ],
            "identity_bindings": [_bind(arch="App__interface", impl="other__interface")],
        },
    )
    schema_reject = False
    try:
        IdentityBinding.model_validate(
            {
                "architecture_entity_id": "Handler__interface",
                "implementation_entity_id": "handle_request__interface",
                "encrypted": "enabled",
            }
        )
    except ValidationError:
        schema_reject = True
    return [
        CheckRow(case_id="no_binding", passed=none["finding_count"] == 0, detail="backward compatible unmatched"),
        CheckRow(
            case_id="valid_deterministic",
            passed=valid["findings"] == valid_again["findings"] and valid["finding_count"] == 1,
            detail="repeat POST /api/drift",
        ),
        CheckRow(case_id="malformed_extra_field", passed=malformed.status_code == 422, detail=str(malformed.status_code)),
        CheckRow(case_id="malformed_blank_id", passed=empty_id.status_code == 422, detail=str(empty_id.status_code)),
        CheckRow(case_id="schema_reject_property", passed=schema_reject, detail="IdentityBinding extra=forbid"),
        CheckRow(case_id="unresolved_impl", passed=_post_drift(HANDLER, _cfg(bindings=[_bind(impl="missing")]))["finding_count"] == 0, detail="unresolved"),
        CheckRow(case_id="unresolved_arch", passed=_post_drift(HANDLER, _cfg(bindings=[_bind(arch="NoSuch__interface")]))["finding_count"] == 0, detail="unresolved"),
        CheckRow(case_id="one_to_many", passed=one_n["finding_count"] == 0, detail="ambiguous"),
        CheckRow(case_id="many_to_one", passed=n_one["finding_count"] == 0, detail="ambiguous"),
        CheckRow(
            case_id="conflicting_l1",
            passed=conflict["finding_count"] == 2 and all(item.get("identity_binding_id") is None for item in conflict["findings"]),
            detail="L1 preserved",
        ),
        CheckRow(case_id="project_no_observed", passed=_post_project_plain(HANDLER)["drift_enabled"] is False, detail="analysis-only"),
    ]


def _isolation() -> list[CheckRow]:
    with_binding = _post_project(HANDLER, _cfg(bindings=[_bind()]))
    without = _post_project_plain(HANDLER)
    decorated = _post_project(
        HANDLER,
        {
            "interfaces": [{"id": "handle_request__interface", "protocol": "HTTPS", "encrypted": "disabled"}],
            "identity_bindings": [
                {
                    **_bind(),
                    "protocol": "HTTPS",
                    "port": 443,
                    "endpoint": "/handle",
                }
            ],
        },
    )
    intended = next(
        item
        for item in with_binding["analysis"]["canonical_model"]["interfaces"]
        if item["id"] == "Handler__interface"
    )
    return [
        CheckRow(
            case_id="threat_counts_unchanged",
            passed=len(without["analysis"]["threats"]) == len(with_binding["analysis"]["threats"]),
            detail=str(len(with_binding["analysis"]["threats"])),
        ),
        CheckRow(
            case_id="surfaces_unchanged",
            passed=len(without["analysis"]["attack_surfaces"]) == len(with_binding["analysis"]["attack_surfaces"]),
            detail=str(len(with_binding["analysis"]["attack_surfaces"])),
        ),
        CheckRow(
            case_id="trees_tests_unchanged",
            passed=len(without["analysis"]["attack_trees"]) == len(with_binding["analysis"]["attack_trees"])
            and len(without["analysis"]["security_tests"]) == len(with_binding["analysis"]["security_tests"])
            and len(without["analysis"]["test_results"]) == len(with_binding["analysis"]["test_results"]),
            detail="attack model isolated",
        ),
        CheckRow(
            case_id="binding_metadata_does_not_set_encryption",
            passed=intended.get("encrypted") == "enabled" and decorated["drift_finding_count"] == 1,
            detail="architecture encryption remains mermaid-derived",
        ),
        CheckRow(
            case_id="binding_not_a_canonical_entity",
            passed="identity_bindings" not in with_binding["analysis"]["canonical_model"],
            detail="IdentityBinding stays on ConfigurationArtifact",
        ),
    ]


def _precedence() -> list[CheckRow]:
    architecture = _gateway_architecture()
    implementation = _embedded_probe()
    extra = extra_ids_from_source_ir(extract_source_tree(_PROBE))
    same = IdentityBinding(
        architecture_entity_id="MQTT__interface",
        implementation_entity_id="src_iface_proto_mqtt",
        implementation_kind="interface",
    )
    conflict = IdentityBinding(
        architecture_entity_id="MQTT__interface",
        implementation_entity_id="src_iface_uart",
        implementation_kind="interface",
    )
    aligned_same, _ = align_and_compare(architecture, implementation, identity_bindings=[same], extra_implementation_ids=extra)
    aligned_conflict, _ = align_and_compare(
        architecture, implementation, identity_bindings=[conflict], extra_implementation_ids=extra
    )
    mqtt_same = next(item for item in aligned_same.matches if item.architecture_entity_id == "MQTT__interface")
    mqtt_conflict = next(item for item in aligned_conflict.matches if item.architecture_entity_id == "MQTT__interface")
    handle = next(item.id for item in extract_source_tree(_PROBE).functions if item.name == "handle_request")
    competing = [
        IdentityBinding(architecture_entity_id="Handler", implementation_entity_id=handle, implementation_kind="function"),
        IdentityBinding(
            architecture_entity_id="Handler",
            implementation_entity_id="src_fn_firmware_c_firmware_update",
            implementation_kind="function",
        ),
    ]
    amb, _ = align_and_compare(architecture, implementation, identity_bindings=competing, extra_implementation_ids=extra)
    contextual, _ = contextual_align_and_compare(architecture, implementation, identity_bindings=[same], extra_implementation_ids=extra)
    overlay_src = inspect.getsource(align_and_compare)
    return [
        CheckRow(
            case_id="corroborating",
            passed=aligned_same.binding_diagnostics[0].classification == "CORROBORATING_BINDING"
            and mqtt_same.alignment_method is not AlignmentMethod.explicit_binding,
            detail=mqtt_same.alignment_method.value,
        ),
        CheckRow(
            case_id="conflicting",
            passed=aligned_conflict.binding_diagnostics[0].classification == "CONFLICTING_BINDING"
            and mqtt_conflict.implementation_entity_id == "src_iface_proto_mqtt",
            detail=mqtt_conflict.alignment_method.value,
        ),
        CheckRow(
            case_id="ambiguous_not_auto_resolved",
            passed=all(item.classification == "AMBIGUOUS_BINDING" for item in amb.binding_diagnostics),
            detail=str(len(amb.binding_diagnostics)),
        ),
        CheckRow(
            case_id="l3_bounded",
            passed=len(contextual.accepted) == 0
            and next(item.implementation_entity_id for item in contextual.baseline.matches if item.architecture_entity_id == "MQTT__interface")
            == "src_iface_proto_mqtt",
            detail=f"l3={len(contextual.accepted)}",
        ),
        CheckRow(
            case_id="overlay_after_l1_l2",
            passed="align_canonical_models" in overlay_src and overlay_src.find("align_canonical_models") < overlay_src.find("apply_identity_bindings"),
            detail="L1/L2 then IdentityBinding",
        ),
    ]


def _unknown() -> list[CheckRow]:
    known_unknown = _post_drift(HANDLER, _cfg(bindings=[_bind()], encrypted="unknown"))
    unknown_known = _post_drift(PLAIN, _cfg(bindings=[_bind()], encrypted="disabled", protocol=None))
    both_unknown = _post_drift(PLAIN, _cfg(bindings=[_bind()], encrypted="unknown", protocol=None))
    enabled_disabled = _post_drift(HANDLER, _cfg(bindings=[_bind()], encrypted="disabled"))
    protocol = _post_drift(
        HTTPS,
        {
            "interfaces": [{"id": "handle_request__interface", "protocol": "HTTP", "encrypted": "enabled"}],
            "identity_bindings": [_bind(arch="App__interface")],
        },
    )
    matching = _post_drift(HANDLER, _cfg(bindings=[_bind()], encrypted="enabled"))
    protocol_names = [item["property_name"] for item in protocol["findings"]]
    return [
        CheckRow(case_id="known_unknown", passed=known_unknown["finding_count"] == 0, detail="no drift"),
        CheckRow(
            case_id="unknown_known",
            passed="encryption" not in [item["property_name"] for item in unknown_known["findings"]],
            detail="no encryption drift",
        ),
        CheckRow(case_id="both_unknown", passed=both_unknown["finding_count"] == 0, detail="no drift"),
        CheckRow(
            case_id="enabled_vs_disabled",
            passed=enabled_disabled["finding_count"] == 1 and enabled_disabled["findings"][0]["property_name"] == "encryption",
            detail="known mismatch",
        ),
        CheckRow(case_id="protocol_a_vs_b", passed="protocol" in protocol_names, detail=",".join(protocol_names)),
        CheckRow(case_id="matching", passed=matching["finding_count"] == 0, detail="no drift"),
        CheckRow(
            case_id="frontend_explicit_copy",
            passed="explicit configuration" in " ".join(_frontend_copy().split()),
            detail="Detect Drift copy",
        ),
    ]


def _attack() -> tuple[dict, bool, tuple[int, ...]]:
    freeze = evaluate_project_scenario("connected_sensor_gateway_analysis_only").analysis.actual_counts
    counts = (
        freeze.component_count,
        freeze.interface_count,
        freeze.data_flow_count,
        freeze.attack_surface_count,
        freeze.threat_count,
        freeze.attack_tree_count,
        freeze.security_test_count,
        freeze.validation_result_count,
    )
    freeze_ok = counts == (6, 4, 8, 15, 58, 58, 117, 117)
    gateway = _dataset_architecture().read_text()
    none = _post_project_plain(gateway)
    unresolved = _post_project(gateway, _cfg(bindings=[_bind()]))
    valid = _post_project(
        gateway,
        {
            "components": [{"id": "observed_handler"}],
            "identity_bindings": [
                {
                    "architecture_entity_id": "Handler",
                    "implementation_entity_id": "observed_handler",
                    "implementation_kind": "module",
                }
            ],
        },
    )
    def snapshot(body: dict) -> tuple[int, ...]:
        analysis = body["analysis"]
        return (
            len(analysis["attack_surfaces"]),
            len(analysis["threats"]),
            len(analysis["attack_trees"]),
            len(analysis["security_tests"]),
            len(analysis["test_results"]),
        )

    none_s, unresolved_s, valid_s = snapshot(none), snapshot(unresolved), snapshot(valid)
    passed = freeze_ok and none_s == unresolved_s == valid_s == (15, 58, 58, 117, 117)
    return (
        {
            "freeze": counts,
            "no_binding": none_s,
            "unresolved_overlay": unresolved_s,
            "valid_overlay": valid_s,
            "passed": passed,
        },
        freeze_ok,
        counts,
    )


def _cfg(*, bindings=None, encrypted="disabled", protocol: str | None = "HTTPS"):
    interface: dict = {"id": "handle_request__interface", "encrypted": encrypted}
    if protocol is not None:
        interface["protocol"] = protocol
    body: dict = {"interfaces": [interface]}
    if bindings is not None:
        body["identity_bindings"] = bindings
    return body


def _bind(arch="Handler__interface", impl="handle_request__interface"):
    return {"architecture_entity_id": arch, "implementation_entity_id": impl, "implementation_kind": "interface"}


def _post_drift(intended: str, configuration: dict) -> dict:
    response = client.post(
        "/api/drift",
        json={
            "intended_text": intended,
            "observed_artifact_type": "configuration",
            "observed_configuration": configuration,
            "observed_source_type": "configuration",
        },
    )
    if response.status_code != 200:
        return {"finding_count": -1, "findings": [], "status_code": response.status_code}
    return response.json()


def _post_project(intended: str, configuration: dict) -> dict:
    response = client.post(
        "/api/project/analyze",
        json={
            "intended_text": intended,
            "observed_configuration": configuration,
            "observed_source_type": "configuration",
        },
    )
    return response.json()


def _post_project_plain(intended: str) -> dict:
    return client.post("/api/project/analyze", json={"intended_text": intended}).json()


def _verdict(rows: list[CheckRow]) -> Verdict:
    return "PASS" if rows and all(item.passed for item in rows) else "FAIL"


def _frontend_copy() -> str:
    if _FRONTEND.is_file():
        return _FRONTEND.read_text()
    if _FRONTEND_CONTRACT.is_file():
        return _FRONTEND_CONTRACT.read_text()
    return ""


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv=None) -> int:
    del argv
    report = evaluate_identity_binding_mvp_boundary_audit()
    json_path, md_path = write_artifacts(report)
    print(f"schema={report.schema_version} decision={report.implementation_decision} freeze={report.gateway_baseline['freeze_passed']}")
    print(f"wrote {json_path} {md_path}")
    return 0 if report.implementation_decision == "NO_NEW_IMPLEMENTATION_REQUIRED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
