from __future__ import annotations

import json
from pathlib import Path

from app.extraction.source_code import extract_source_tree
from app.model.enums import ExtractionMethod, SourceType
from app.evaluation.project_evaluation import evaluate_project_scenario

_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "embedded_probe"


def _extract():
    return extract_source_tree(_FIXTURE)


def test_positive_facts_and_handle_request_call() -> None:
    ir = _extract()
    names = {item.name for item in ir.functions}
    assert "handle_request" in names
    assert "add" in names
    assert "idle_loop" in names
    assert any(item.callee == "mqtt_publish" and item.caller == "handle_request" for item in ir.calls)
    assert any(item.header == "probe.h" for item in ir.includes)
    assert any(item.name == "buf" and item.type == "char" for item in ir.variables)
    kinds_if = {item.kind for item in ir.interface_indicators}
    assert {"network", "uart", "spi", "i2c", "jtag", "dma", "mmio"} <= kinds_if
    kinds_proto = {item.kind for item in ir.protocol_indicators}
    assert {"mqtt", "http", "https"} <= kinds_proto
    kinds_sec = {item.kind for item in ir.security_api_indicators}
    assert {"string_copy", "tls", "flash_erase", "flash_write", "memory_copy", "memory_allocation"} <= kinds_sec
    assert any(item.token == "strcpy" for item in ir.security_api_indicators)
    assert any(item.token == "SSL_connect" for item in ir.security_api_indicators)


def test_negative_controls_do_not_overinfer() -> None:
    ir = _extract()
    facts = {
        "functions": [item.model_dump() for item in ir.functions],
        "variables": [item.model_dump() for item in ir.variables],
        "calls": [item.model_dump() for item in ir.calls],
        "includes": [item.model_dump() for item in ir.includes],
        "interface_indicators": [item.model_dump() for item in ir.interface_indicators],
        "protocol_indicators": [item.model_dump() for item in ir.protocol_indicators],
        "security_api_indicators": [item.model_dump() for item in ir.security_api_indicators],
    }
    blob = json.dumps(facts).lower()
    spi_lines = {item.line_start for item in ir.interface_indicators if item.kind == "spi"}
    dma_on_spi = [item for item in ir.interface_indicators if item.kind == "dma" and item.line_start in spi_lines]
    assert dma_on_spi == []
    assert "fault injection" not in blob
    assert "fault_injection" not in blob
    assert "root_of_trust" not in blob
    assert "side-channel" not in blob and "side_channel" not in blob
    assert "buffer overflow" not in blob
    assert "confirmed" not in blob
    assert not any(item.kind == "secure_boot_ref" for item in ir.security_api_indicators)
    fw = next(item for item in ir.functions if item.name == "firmware_update")
    boot_on_fw = [
        item
        for item in ir.security_api_indicators
        if item.kind == "secure_boot_ref" and fw.line_start <= item.line_start <= item.line_end
    ]
    assert boot_on_fw == []
    assert not hasattr(ir, "authenticated")
    assert all("encrypted" not in item.model_dump() for item in ir.security_api_indicators)
    mmio_from_ptr = [item for item in ir.interface_indicators if item.kind == "mmio" and item.token == "p"]
    assert mmio_from_ptr == []


def test_evidence_contract_and_repeatability() -> None:
    first = _extract()
    second = _extract()
    assert first.model_dump(mode="json") == second.model_dump(mode="json")
    by_id = {item.id: item for item in first.evidence}
    facts = (
        list(first.functions)
        + list(first.variables)
        + list(first.calls)
        + list(first.includes)
        + list(first.interface_indicators)
        + list(first.protocol_indicators)
        + list(first.security_api_indicators)
        + list(first.network_operations)
        + list(first.peripheral_operations)
        + list(first.storage_operations)
        + list(first.protocol_constants)
        + list(first.structural_units)
        + list(first.declarations)
        + list(first.declaration_definitions)
    )
    assert facts
    for fact in facts:
        assert fact.evidence
        for evid_id in fact.evidence:
            evid = by_id[evid_id]
            assert evid.source_type is SourceType.source_code
            assert evid.extraction_method is ExtractionMethod.static_analysis
            assert evid.location is not None
            assert evid.location.line_start
            assert not evid.artifact.startswith("/")
            assert ":" not in evid.artifact[:2]
            source = (_FIXTURE / evid.artifact).read_text().splitlines()
            start = evid.location.line_start
            end = evid.location.line_end or start
            fragment = "\n".join(source[start - 1 : end]).strip()
            assert evid.excerpt
            assert evid.excerpt in fragment or evid.excerpt.split("\n")[0] in fragment
    assert all(not path.startswith("/") for path in first.files_analyzed)
    package = Path(__file__).resolve().parents[3] / "app" / "extraction" / "source_code"
    for path in package.glob("*.py"):
        text = path.read_text()
        assert "GeminiProvider" not in text
        assert "complete_gemini" not in text
        assert "build_canonical_model" not in text


def test_gateway_baseline_unchanged() -> None:
    counts = evaluate_project_scenario("connected_sensor_gateway_analysis_only").analysis.actual_counts
    assert (
        counts.component_count,
        counts.interface_count,
        counts.data_flow_count,
        counts.attack_surface_count,
        counts.threat_count,
        counts.attack_tree_count,
        counts.security_test_count,
        counts.validation_result_count,
    ) == (6, 4, 8, 15, 58, 58, 117, 117)
