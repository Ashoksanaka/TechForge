from __future__ import annotations

import json
from pathlib import Path

from app.extraction.source_code import build_source_code_canonical_model, extract_source_tree
from app.model.enums import ExtractionMethod, SourceType

_ROOT = Path(__file__).resolve().parent / "fixtures" / "source_structure"
_PROBE = Path(__file__).resolve().parent / "fixtures" / "embedded_probe"


def _ir():
    return extract_source_tree(_ROOT)


def test_a_namespace_contains_function() -> None:
    ir = _ir()
    ns = next(item for item in ir.structural_units if item.kind == "namespace" and item.name == "sensor")
    fn = next(item for item in ir.functions if item.name == "sample")
    assert fn.structural_parent_id == ns.id
    assert fn.id in ns.member_ids
    assert ns.parent_id is not None


def test_b_class_contains_method() -> None:
    ir = _ir()
    cls = next(item for item in ir.structural_units if item.kind == "class" and item.file == "b_class.cpp")
    fn = next(item for item in ir.functions if item.name == "read_bus")
    assert fn.structural_parent_id == cls.id


def test_c_struct_declaration() -> None:
    ir = _ir()
    assert any(item.kind == "struct" and item.name == "SensorState" for item in ir.structural_units)


def test_d_nested_namespace_class() -> None:
    ir = _ir()
    outer = next(item for item in ir.structural_units if item.name == "outer")
    inner = next(item for item in ir.structural_units if item.name == "inner")
    nested = next(item for item in ir.structural_units if item.name == "Nested")
    leaf = next(item for item in ir.functions if item.name == "leaf")
    assert inner.parent_id == outer.id
    assert nested.parent_id == inner.id
    assert leaf.structural_parent_id == nested.id


def test_e_header_declaration_definition() -> None:
    ir = _ir()
    link = next(item for item in ir.declaration_definitions if item.name == "named_entry")
    assert link.declaration_file.endswith("e_decl.h")
    assert link.definition_file.endswith("e_def.cpp")


def test_f_include_resolves_local_header() -> None:
    ir = _ir()
    hits = [item for item in ir.includes if item.header == "e_decl.h"]
    assert hits
    assert all(item.resolved_file == "e_decl.h" for item in hits)


def test_g_multiple_files() -> None:
    ir = _ir()
    assert "g_second.cpp" in ir.files_analyzed
    assert any(item.name == "other_file" for item in ir.functions)
    tus = [item for item in ir.structural_units if item.kind in {"translation_unit", "header"}]
    assert len(tus) == len(ir.files_analyzed)


def test_h_ambiguous_unresolved() -> None:
    ir = _ir()
    assert not any(item.name == "clash" for item in ir.declaration_definitions)
    assert any("clash" in item for item in ir.unresolved)


def test_i_comments_strings_not_structure() -> None:
    ir = _ir()
    bait_file = [item for item in ir.structural_units if item.file == "i_bait.cpp"]
    assert not any(item.kind in {"namespace", "class", "struct"} for item in bait_file)
    assert not any(item.name in {"Handler", "Sensor", "MCU", "gateway"} and item.file == "i_bait.cpp" for item in ir.structural_units)


def test_gateway_style_is_source_not_architecture() -> None:
    ir = _ir()
    gateway = next(item for item in ir.structural_units if item.kind == "namespace" and item.name == "gateway")
    sensor = next(item for item in ir.structural_units if item.kind == "class" and item.name == "SensorDriver" and item.file == "gateway_style.cpp")
    mqtt = next(item for item in ir.structural_units if item.kind == "class" and item.name == "MqttClient")
    spi = next(item for item in ir.functions if item.name == "read_spi")
    i2c = next(item for item in ir.functions if item.name == "read_i2c")
    pub = next(item for item in ir.functions if item.name == "publish")
    assert sensor.parent_id == gateway.id
    assert mqtt.parent_id == gateway.id
    assert spi.structural_parent_id == sensor.id
    assert i2c.structural_parent_id == sensor.id
    assert pub.structural_parent_id == mqtt.id
    model = build_source_code_canonical_model(ir)
    assert len(model.components) == 1
    names = {item.name.lower() for item in model.components}
    assert "sensordriver" not in names
    assert "mqttclient" not in names
    assert "handler" not in names
    blob = json.dumps([item.model_dump() for item in ir.structural_units]).lower()
    assert "trust boundary" not in blob
    assert "fault injection" not in blob
    assert "root of trust" not in blob
    assert "secure boot" not in blob
    assert "side-channel" not in blob
    assert all(not hasattr(item, "encrypted") for item in ir.structural_units)


def test_evidence_and_repeatability() -> None:
    first = _ir()
    second = extract_source_tree(_ROOT)
    assert first.model_dump(mode="json") == second.model_dump(mode="json")
    by_id = {item.id: item for item in first.evidence}
    facts = list(first.structural_units) + list(first.declarations) + list(first.declaration_definitions)
    assert facts
    for fact in facts:
        assert fact.evidence
        for evid_id in fact.evidence:
            evid = by_id[evid_id]
            assert evid.source_type is SourceType.source_code
            assert evid.extraction_method is ExtractionMethod.static_analysis


def test_embedded_probe_compatible_and_canonical_unchanged() -> None:
    ir = extract_source_tree(_PROBE)
    assert any(item.name == "handle_request" for item in ir.functions)
    assert any(item.header == "probe.h" and item.resolved_file == "probe.h" for item in ir.includes)
    assert any(item.name == "uart_write" for item in ir.declaration_definitions)
    model = build_source_code_canonical_model(ir)
    assert len(model.components) == 1
    assert len(model.interfaces) == 11
    assert len(model.data_stores) == 1
