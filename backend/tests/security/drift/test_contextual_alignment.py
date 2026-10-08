from __future__ import annotations

from app.model.enums import InterfaceType, SecurityStatus
from app.security.drift.contextual_alignment import align_contextual_models, contextual_align_and_compare
from app.security.drift.source_alignment import align_and_compare
from app.security.drift.source_cases import (
    architecture_evidence,
    case_models,
    component,
    flow,
    interface,
    model,
    source_evidence,
)


def _pair_spi(*, two_source: bool = False, src_protocol: str = "SPI", src_component: str = "Handler", align_handler: bool = True):
    arch_e = architecture_evidence()
    src_e = source_evidence()
    arch_comps = [component(component_id="Handler", name="Handler", evidence="e_arch")]
    src_comps = []
    if align_handler:
        src_comps.append(component(component_id="Handler", name="Handler", evidence="e_src"))
    else:
        src_comps.append(component(component_id="Probe", name="Probe", evidence="e_src"))
    if src_component != "Handler":
        src_comps.append(component(component_id=src_component, name=src_component, evidence="e_src"))
        arch_comps.append(component(component_id=src_component, name=src_component, evidence="e_arch"))
    src_ifaces = [
        interface(
            interface_id="src_spi",
            name="SPI",
            protocol=src_protocol,
            evidence="e_src",
            interface_type=InterfaceType.peripheral,
            component=src_component,
        )
    ]
    if two_source:
        src_ifaces.append(
            interface(
                interface_id="src_spi_b",
                name="SPI",
                protocol="SPI",
                evidence="e_src",
                interface_type=InterfaceType.peripheral,
                component=src_component,
            )
        )
    arch = model(
        system_id="arch",
        evidence=[arch_e],
        components=arch_comps,
        data_flows=[flow(flow_id="flow_spi", source="Handler", destination="Sensor", protocol="SPI", evidence="e_arch")],
    )
    src = model(
        system_id="src",
        evidence=[src_e],
        components=src_comps,
        interfaces=src_ifaces,
    )
    return arch, src


def test_spi_unique_flow_interface_is_level3() -> None:
    result, findings = contextual_align_and_compare(*_pair_spi())
    assert len(result.accepted) == 1
    pair = result.accepted[0]
    assert pair.alignment_level == 3
    assert pair.alignment_method == "flow_interface_protocol"
    assert pair.ambiguity_status == "unambiguous"
    assert pair.architecture_evidence and pair.source_evidence
    assert pair.candidate_set_size == 1
    assert findings == []


def test_i2c_unique_flow_interface_is_level3() -> None:
    arch, src = _pair_spi()
    arch.data_flows[0].protocol = "I2C"
    src.interfaces[0].protocol = "I2C"
    src.interfaces[0].name = "I2C"
    result, _ = contextual_align_and_compare(arch, src)
    assert result.accepted[0].source_entity_id == "src_spi"
    assert "I2C" in result.accepted[0].supporting_facts[1]


def test_two_spi_candidates_are_ambiguous() -> None:
    result, findings = contextual_align_and_compare(*_pair_spi(two_source=True))
    assert result.accepted == []
    assert result.ambiguous
    assert result.ambiguous[0].candidate_set_size == 2
    assert findings == []


def test_spi_flow_does_not_match_i2c_interface() -> None:
    result, _ = contextual_align_and_compare(*_pair_spi(src_protocol="I2C"))
    assert result.accepted == []
    assert result.ambiguous == []


def test_incompatible_endpoint_is_not_aligned() -> None:
    result, _ = contextual_align_and_compare(*_pair_spi(src_component="Other"))
    assert result.accepted == []


def test_no_alignable_endpoint_component_is_unmatched() -> None:
    result, _ = contextual_align_and_compare(*_pair_spi(align_handler=False))
    assert result.accepted == []


def test_hierarchy_aligned_parent_matching_interface() -> None:
    arch_e, src_e = architecture_evidence(), source_evidence()
    arch = model(
        system_id="arch",
        evidence=[arch_e],
        components=[component(component_id="cmp", name="Firmware", evidence="e_arch")],
        interfaces=[
            interface(
                interface_id="arch_bus",
                name="Bus Port",
                protocol=None,
                evidence="e_arch",
                interface_type=InterfaceType.peripheral,
                encrypted=SecurityStatus.enabled,
            )
        ],
    )
    src = model(
        system_id="src",
        evidence=[src_e],
        components=[component(component_id="cmp", name="Firmware", evidence="e_src")],
        interfaces=[
            interface(
                interface_id="src_spi",
                name="SPI",
                protocol="SPI",
                evidence="e_src",
                interface_type=InterfaceType.peripheral,
            )
        ],
    )
    result, findings = contextual_align_and_compare(arch, src)
    assert [item.alignment_method for item in result.accepted] == ["hierarchy_interface"]
    assert result.accepted[0].alignment_level == 3
    assert findings == []


def test_two_architecture_interfaces_are_ambiguous() -> None:
    arch_e, src_e = architecture_evidence(), source_evidence()
    arch = model(
        system_id="arch",
        evidence=[arch_e],
        components=[component(component_id="cmp", name="Firmware", evidence="e_arch")],
        interfaces=[
            interface(interface_id="arch_a", name="Bus A", protocol=None, evidence="e_arch", interface_type=InterfaceType.peripheral),
            interface(interface_id="arch_b", name="Bus B", protocol=None, evidence="e_arch", interface_type=InterfaceType.peripheral),
        ],
    )
    src = model(
        system_id="src",
        evidence=[src_e],
        components=[component(component_id="cmp", name="Firmware", evidence="e_src")],
        interfaces=[
            interface(interface_id="src_spi", name="SPI", protocol="SPI", evidence="e_src", interface_type=InterfaceType.peripheral),
        ],
    )
    result, _ = contextual_align_and_compare(arch, src)
    assert result.accepted == []
    assert result.ambiguous


def test_source_interface_cannot_map_to_two_architecture_interfaces() -> None:
    test_two_architecture_interfaces_are_ambiguous()


def test_parent_component_mismatch_skips_hierarchy() -> None:
    arch_e, src_e = architecture_evidence(), source_evidence()
    arch = model(
        system_id="arch",
        evidence=[arch_e],
        components=[
            component(component_id="left", name="Left", evidence="e_arch"),
            component(component_id="right", name="Right", evidence="e_arch"),
        ],
        interfaces=[
            interface(
                interface_id="arch_bus",
                name="Bus Port",
                protocol=None,
                evidence="e_arch",
                interface_type=InterfaceType.peripheral,
                component="left",
            )
        ],
    )
    src = model(
        system_id="src",
        evidence=[src_e],
        components=[
            component(component_id="left", name="Left", evidence="e_src"),
            component(component_id="right", name="Right", evidence="e_src"),
        ],
        interfaces=[
            interface(
                interface_id="src_spi",
                name="SPI",
                protocol="SPI",
                evidence="e_src",
                interface_type=InterfaceType.peripheral,
                component="right",
            )
        ],
    )
    result, _ = contextual_align_and_compare(arch, src)
    assert result.accepted == []


def test_known_equal_protocol_zero_drift() -> None:
    _, findings = contextual_align_and_compare(*case_models("A"))
    assert findings == []


def test_https_vs_http_protocol_drift() -> None:
    _, findings = contextual_align_and_compare(*case_models("B"))
    assert [item.property_name for item in findings] == ["protocol"]


def test_encryption_unknown_is_not_drift() -> None:
    _, findings = contextual_align_and_compare(*case_models("C"))
    assert findings == []


def test_encryption_disabled_is_one_finding() -> None:
    _, findings = contextual_align_and_compare(*case_models("D"))
    assert [item.property_name for item in findings] == ["encryption"]


def test_level3_does_not_override_level2() -> None:
    baseline, _ = align_and_compare(*case_models("A"))
    result, _ = contextual_align_and_compare(*case_models("A"))
    assert result.baseline.matches
    assert not any(pair.architecture_entity_id in {item.architecture_entity_id for item in result.baseline.matches} for pair in result.accepted)


def test_negative_controls_no_forbidden_inferences() -> None:
    result, findings = contextual_align_and_compare(*_pair_spi())
    blob = result.model_dump_json().lower() + str(findings).lower()
    for phrase in (
        "fault injection",
        "root of trust",
        "secure boot",
        "side-channel",
        "buffer overflow",
    ):
        assert phrase not in blob
    dma = interface(interface_id="src_dma", name="DMA", protocol="DMA", evidence="e_src", interface_type=InterfaceType.memory)
    arch, src = _pair_spi()
    src.interfaces.append(dma)
    result, _ = contextual_align_and_compare(arch, src)
    assert all(pair.source_entity_id != "src_dma" for pair in result.accepted)
    mqtt_arch, mqtt_src = case_models("E")
    mqtt_src.interfaces.append(
        interface(interface_id="src_https", name="HTTPS", protocol="HTTPS", evidence="e_src")
    )
    result, _ = contextual_align_and_compare(mqtt_arch, mqtt_src)
    assert all(pair.source_entity_id != "src_https" for pair in result.accepted)
    mqtt_flow_arch = model(
        system_id="arch",
        evidence=[architecture_evidence()],
        components=[component(component_id="MQTT", name="MQTT", evidence="e_arch")],
        data_flows=[flow(flow_id="flow_mqtt", source="Cloud", destination="MQTT", protocol="MQTT", evidence="e_arch")],
    )
    mqtt_flow_src = model(
        system_id="src",
        evidence=[source_evidence()],
        components=[component(component_id="MQTT", name="MQTT", evidence="e_src")],
        interfaces=[interface(interface_id="src_mqtt", name="MQTT", protocol="MQTT", evidence="e_src")],
    )
    result, _ = contextual_align_and_compare(mqtt_flow_arch, mqtt_flow_src)
    assert all(pair.kind != "flow_interface" for pair in result.accepted)
