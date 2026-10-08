"""Task 1.98: IdentityBinding overlay in project/drift APIs. Evaluation of the wired workflow."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict, Field

from app.evaluation.project_evaluation import evaluate_project_scenario
from app.evaluation.source_alignment_evaluation import (
    _dataset_architecture,
    _embedded_probe,
    _gateway_architecture,
    _results_dir,
)
from app.main import app
from app.model.drift import DriftFinding
from app.security.drift.contextual_alignment import contextual_align_and_compare
from app.security.drift.source_alignment import align_and_compare, align_canonical_models

SCHEMA_VERSION = "identity_binding_project_integration_v1"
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
client = TestClient(app)


class CaseRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    finding_count: int
    identity_binding_id: str | None = None
    passed: bool
    detail: str


class IntegrationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    task: str = "1.98"
    timestamp: str
    workflow_path: list[str]
    request_contract: list[str]
    no_binding_control: CaseRow
    valid_binding_case: CaseRow
    unresolved_cases: list[CaseRow]
    ambiguous_cases: list[CaseRow]
    conflicting_cases: list[CaseRow]
    unknown_safety: list[CaseRow]
    provenance: dict
    attack_model_isolation: dict
    gateway_baseline: dict
    frontend: list[str]
    persistence: list[str]
    regression: dict
    repeatable: bool
    notes: list[str] = Field(default_factory=list)


def evaluate_identity_binding_project_integration() -> IntegrationReport:
    first = _build()
    second = _build()
    left = first.model_dump(mode="json")
    right = second.model_dump(mode="json")
    left.pop("timestamp")
    right.pop("timestamp")
    first.repeatable = left == right
    first.timestamp = _stamp()
    return first


def write_artifacts(report: IntegrationReport, directory=None):
    directory = directory or _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = directory / f"identity_binding_project_integration_{stamp}.json"
    md_path = directory / f"identity_binding_project_integration_{stamp}_summary.md"
    json_path.write_text(json.dumps(report.model_dump(mode="json"), indent=2) + "\n")
    md_path.write_text(format_summary(report))
    return json_path, md_path


def format_summary(report: IntegrationReport) -> str:
    return "\n".join(
        [
            "# IdentityBinding project integration (Task 1.98)",
            "",
            f"schema={report.schema_version} repeatable={report.repeatable}",
            "",
            "## 1. Previously validated internally",
            "",
            "align_and_compare already accepted 1:1 IdentityBindings and compare_drift already scored known mismatches.",
            "",
            "## 2. Now reachable through the real project workflow",
            "",
            "POST /api/drift and POST /api/project/analyze consume ConfigurationArtifact.identity_bindings.",
            "Detect Drift optional configuration JSON posts the same artifact. Analyze Project already had a configuration editor.",
            "",
            "## 3. Explicit versus inferred correspondence",
            "",
            "Bindings remain explicit configuration mappings. No-binding Handler/handle_request stays unmatched.",
            "",
            "## 4. Drift enabled by the binding",
            "",
            f"{report.valid_binding_case.detail} findings={report.valid_binding_case.finding_count}",
            "",
            "## 5. No binding supplied",
            "",
            f"{report.no_binding_control.detail} findings={report.no_binding_control.finding_count}",
            "",
            f"gateway_freeze={report.gateway_baseline.get('freeze')} passed={report.gateway_baseline.get('freeze_passed')}",
            "",
            *(f"- {note}" for note in report.notes),
            "",
        ]
    )


def _build() -> IntegrationReport:
    none = _drift(HANDLER, _cfg())
    valid = _drift(HANDLER, _cfg(bindings=[_bind()]))
    project = client.post(
        "/api/project/analyze",
        json={"intended_text": HANDLER, "observed_configuration": _cfg(bindings=[_bind()]), "observed_source_type": "configuration"},
    ).json()
    finding = valid["findings"][0] if valid["findings"] else {}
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
    architecture, implementation = _gateway_architecture(), _embedded_probe()
    baseline, drift = align_and_compare(architecture, implementation)
    contextual, _ = contextual_align_and_compare(architecture, implementation)
    missing_impl = _drift(HANDLER, _cfg(bindings=[_bind(impl="missing")]))
    missing_arch = _drift(HANDLER, _cfg(bindings=[_bind(arch="NoSuch__interface")]))
    one_n = _drift(
        HANDLER,
        {
            "interfaces": [
                {"id": "handle_request__interface", "protocol": "HTTPS", "encrypted": "disabled"},
                {"id": "other__interface", "protocol": "HTTPS", "encrypted": "disabled"},
            ],
            "identity_bindings": [_bind(), _bind(impl="other__interface")],
        },
    )
    n_one = _drift(HANDLER_UPDATE, _cfg(bindings=[_bind(), _bind(arch="Update__interface")]))
    conflict = _drift(
        HTTPS,
        {
            "interfaces": [
                {"id": "App__interface", "protocol": "HTTP", "encrypted": "disabled"},
                {"id": "other__interface", "protocol": "HTTPS", "encrypted": "disabled"},
            ],
            "identity_bindings": [_bind(arch="App__interface", impl="other__interface")],
        },
    )
    known_unknown = _drift(HANDLER, _cfg(bindings=[_bind()], encrypted="unknown"))
    unknown_expected = _drift(PLAIN, _cfg(bindings=[_bind()], encrypted="disabled", protocol=None))
    matched = _drift(HANDLER, _cfg(bindings=[_bind()], encrypted="enabled"))
    without = client.post("/api/project/analyze", json={"intended_text": HANDLER}).json()
    gateway_text = _dataset_architecture().read_text()
    gateway_plain = client.post("/api/project/analyze", json={"intended_text": gateway_text}).json()
    gateway_bound = client.post(
        "/api/project/analyze",
        json={
            "intended_text": gateway_text,
            "observed_configuration": _cfg(bindings=[_bind()]),
            "observed_source_type": "configuration",
        },
    ).json()
    old = DriftFinding.model_validate(
        {
            "id": "drift_if_protocol",
            "entity_id": "if",
            "property_name": "protocol",
            "expected": "HTTPS",
            "observed": "HTTP",
            "architecture_evidence_id": "e_arch",
            "implementation_evidence_id": "e_impl",
            "confidence": 0.4,
            "reason": "Architecture evidence states protocol=HTTPS, while implementation/configuration evidence states protocol=HTTP.",
        }
    )
    freeze_ok = counts == (6, 4, 8, 15, 58, 58, 117, 117)
    return IntegrationReport(
        timestamp=_stamp(),
        workflow_path=[
            "architecture mermaid",
            "ConfigurationArtifact interfaces + identity_bindings",
            "findings_for_models → align_and_compare overlay",
            "existing compare_drift",
            "DriftFindingView / ProjectAnalyzeResponse",
        ],
        request_contract=[
            "identity_bindings remain on ConfigurationArtifact",
            "empty/absent bindings keep exact-ID compare_drift",
            "no second IdentityBinding schema",
        ],
        no_binding_control=CaseRow(case_id="no_binding", finding_count=none["finding_count"], passed=none["finding_count"] == 0, detail="Handler unmatched without binding"),
        valid_binding_case=CaseRow(
            case_id="valid_binding",
            finding_count=valid["finding_count"],
            identity_binding_id=finding.get("identity_binding_id"),
            passed=valid["finding_count"] == 1 and bool(finding.get("identity_binding_id")) and project["drift_finding_count"] == 1,
            detail="Handler__interface ↔ handle_request__interface encryption enabled vs disabled",
        ),
        unresolved_cases=[
            CaseRow(case_id="unresolved_impl", finding_count=missing_impl["finding_count"], passed=missing_impl["finding_count"] == 0, detail="missing impl"),
            CaseRow(case_id="unresolved_arch", finding_count=missing_arch["finding_count"], passed=missing_arch["finding_count"] == 0, detail="missing arch"),
        ],
        ambiguous_cases=[
            CaseRow(case_id="one_to_many", finding_count=one_n["finding_count"], passed=one_n["finding_count"] == 0, detail="1:n"),
            CaseRow(case_id="many_to_one", finding_count=n_one["finding_count"], passed=n_one["finding_count"] == 0, detail="n:1"),
        ],
        conflicting_cases=[
            CaseRow(
                case_id="conflicting_l1",
                finding_count=conflict["finding_count"],
                passed=conflict["finding_count"] == 2 and all(item.get("identity_binding_id") is None for item in conflict["findings"]),
                detail="L1 App__interface preserved; identity_binding_id null",
            )
        ],
        unknown_safety=[
            CaseRow(case_id="known_unknown", finding_count=known_unknown["finding_count"], passed=known_unknown["finding_count"] == 0, detail="known expected / unknown observed"),
            CaseRow(
                case_id="unknown_expected",
                finding_count=unknown_expected["finding_count"],
                passed="encryption" not in [item["property_name"] for item in unknown_expected["findings"]],
                detail="unknown expected / known observed",
            ),
            CaseRow(case_id="match", finding_count=matched["finding_count"], passed=matched["finding_count"] == 0, detail="matching encryption"),
        ],
        provenance={
            "architecture_entity_id": finding.get("architecture_entity_id"),
            "implementation_entity_id": finding.get("implementation_entity_id"),
            "identity_binding_id": finding.get("identity_binding_id"),
            "architecture_evidence_id": finding.get("architecture_evidence_id"),
            "implementation_evidence_id": finding.get("implementation_evidence_id"),
            "identity_binding_evidence_ids": finding.get("identity_binding_evidence_ids"),
            "complete": bool(
                finding.get("architecture_entity_id")
                and finding.get("implementation_entity_id")
                and finding.get("identity_binding_id")
                and finding.get("architecture_evidence_id")
                and finding.get("implementation_evidence_id")
                and finding.get("identity_binding_evidence_ids")
            ),
        },
        attack_model_isolation={
            "handler_threats_without": len(without["analysis"]["threats"]),
            "handler_threats_with_binding": len(project["analysis"]["threats"]),
            "handler_same": len(without["analysis"]["threats"]) == len(project["analysis"]["threats"]),
            "gateway_threats_without": len(gateway_plain["analysis"]["threats"]),
            "gateway_threats_with_unresolved_binding": len(gateway_bound["analysis"]["threats"]),
            "gateway_same": len(gateway_plain["analysis"]["threats"]) == len(gateway_bound["analysis"]["threats"]),
            "gateway_surfaces_same": len(gateway_plain["analysis"]["attack_surfaces"]) == len(gateway_bound["analysis"]["attack_surfaces"]),
            "freeze": counts,
            "freeze_passed": freeze_ok,
        },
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
        frontend=[
            "Drift Detection optional configuration JSON posts identity_bindings",
            "Analyze Project reuses Observed Configuration JSON",
            "empty JSON/bindings keeps mermaid-only Detect Drift",
        ],
        persistence=[
            f"old_record_loads={old.identity_binding_id is None}",
            f"new_finding_has_binding_id={bool(finding.get('identity_binding_id'))}",
        ],
        regression={
            "align_canonical_models_unbound": "identity_bindings" not in align_canonical_models.__code__.co_varnames,
            "freeze_passed": freeze_ok,
            "no_binding_findings": none["finding_count"] == 0,
        },
        repeatable=False,
        notes=[
            "Capability is configuration-declared correspondence, not inference.",
            "compare_drift semantics are unchanged.",
        ],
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


def _drift(intended: str, configuration: dict) -> dict:
    response = client.post(
        "/api/drift",
        json={
            "intended_text": intended,
            "observed_artifact_type": "configuration",
            "observed_configuration": configuration,
            "observed_source_type": "configuration",
        },
    )
    return response.json()


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv=None) -> int:
    del argv
    report = evaluate_identity_binding_project_integration()
    json_path, md_path = write_artifacts(report)
    print(f"schema={report.schema_version} freeze={report.gateway_baseline['freeze_passed']}")
    print(f"wrote {json_path} {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
