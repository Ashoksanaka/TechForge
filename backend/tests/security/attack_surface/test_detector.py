from app.model.canonical import CanonicalModel, System
from app.model.entities import (
    Asset,
    Component,
    DataFlow,
    DataStore,
    ExternalEntity,
    Interface,
    TrustBoundary,
)
from app.model.enums import (
    ComponentType,
    Criticality,
    ExposureLevel,
    ExtractionMethod,
    FlowDirection,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    SourceType,
    TrustBoundaryType,
    TrustLevel,
)
from app.model.evidence import Evidence, EvidenceLocation
from app.security.attack_surface import detect_attack_surfaces


def _model(**kwargs) -> CanonicalModel:
    return CanonicalModel(
        system=System(id="system", name="test", version="1"),
        evidence=[
            Evidence(
                id="e1",
                source_type=SourceType.architecture,
                artifact="t.mmd",
                location=EvidenceLocation(line_start=2, line_end=2),
                extraction_method=ExtractionMethod.parser,
                confidence=0.8,
            )
        ],
        **kwargs,
    )


def _component(id: str = "c1", **kwargs) -> Component:
    values = dict(
        id=id,
        name=id,
        type=ComponentType.software,
        privilege_level=PrivilegeLevel.unknown,
        trust_level=TrustLevel.unknown,
        evidence=["e1"],
    )
    values.update(kwargs)
    return Component(**values)


def _iface(**kwargs) -> Interface:
    values = dict(
        id="if1",
        name="iface",
        type=InterfaceType.network,
        encrypted=SecurityStatus.unknown,
        authenticated=SecurityStatus.unknown,
        exposure=ExposureLevel.unknown,
        component="c1",
        evidence=["e1"],
    )
    values.update(kwargs)
    return Interface(**values)


def _flow(**kwargs) -> DataFlow:
    values = dict(
        id="flow_1",
        source="ext",
        destination="c1",
        direction=FlowDirection.unknown,
        crosses_trust_boundary=False,
        evidence=["e1"],
    )
    values.update(kwargs)
    return DataFlow(**values)


def test_network_interface_detection() -> None:
    model = _model(components=[_component()], interfaces=[_iface(protocol="MQTT")])
    surfaces = detect_attack_surfaces(model)
    assert any(item.id.startswith("as_AS-001_") for item in surfaces)
    network = next(item for item in surfaces if item.id.startswith("as_AS-001_"))
    assert network.category is InterfaceType.network
    assert network.exposure is ExposureLevel.unknown
    assert network.authentication is SecurityStatus.unknown
    assert network.encryption is SecurityStatus.unknown


def test_wireless_interface_detection() -> None:
    model = _model(
        components=[_component()],
        interfaces=[_iface(type=InterfaceType.wireless, protocol="Wi-Fi")],
    )
    surfaces = detect_attack_surfaces(model)
    assert any(item.id.startswith("as_AS-003_") for item in surfaces)


def test_mqtt_protocol_specific_detection() -> None:
    model = _model(components=[_component()], interfaces=[_iface(protocol="MQTT")])
    surfaces = detect_attack_surfaces(model)
    proto = next(item for item in surfaces if item.id.startswith("as_AS-004_"))
    assert proto.protocol == "MQTT"


def test_jtag_detection() -> None:
    model = _model(
        components=[_component(id="jtag", name="JTAG Debug")],
        interfaces=[_iface(id="jtag__interface", name="JTAG Debug", type=InterfaceType.physical, protocol="JTAG", component="jtag")],
    )
    surfaces = detect_attack_surfaces(model)
    assert any(item.id.startswith("as_AS-008_") for item in surfaces)


def test_uart_detection() -> None:
    model = _model(
        components=[_component(id="uart")],
        interfaces=[_iface(id="uart__interface", name="UART Console", type=InterfaceType.physical, protocol="UART", component="uart")],
    )
    surfaces = detect_attack_surfaces(model)
    assert any(item.id.startswith("as_AS-009_") for item in surfaces)


def test_usb_detection() -> None:
    model = _model(
        components=[_component(id="usb")],
        interfaces=[_iface(id="usb__interface", name="USB Port", type=InterfaceType.physical, protocol="USB", component="usb")],
    )
    surfaces = detect_attack_surfaces(model)
    assert any(item.id.startswith("as_AS-010_") for item in surfaces)


def test_spi_i2c_peripheral_detection() -> None:
    model = _model(
        components=[_component()],
        data_flows=[_flow(source="c1", destination="ext", protocol="SPI/I2C")],
        external_entities=[
            ExternalEntity(
                id="ext",
                name="External Sensor",
                type=ComponentType.external,
                trust_level=TrustLevel.untrusted,
                evidence=["e1"],
            )
        ],
    )
    surfaces = detect_attack_surfaces(model)
    assert any(item.id.startswith("as_AS-011_") and item.protocol == "SPI/I2C" for item in surfaces)


def test_firmware_update_detection() -> None:
    model = _model(
        components=[_component(id="upd", name="Firmware Update Manager")],
        interfaces=[
            _iface(
                id="upd__interface",
                name="Firmware Update Manager",
                type=InterfaceType.firmware,
                component="upd",
            )
        ],
        data_flows=[_flow(destination="upd", data="Firmware Update", protocol=None)],
    )
    surfaces = detect_attack_surfaces(model)
    assert any(item.id.startswith("as_AS-015_") for item in surfaces)


def test_sensitive_storage_detection() -> None:
    model = _model(
        components=[_component(id="flash")],
        data_stores=[
            DataStore(
                id="flash",
                name="Firmware Flash",
                type="flash",
                component="flash",
                encrypted=SecurityStatus.unknown,
                evidence=["e1"],
            )
        ],
    )
    surfaces = detect_attack_surfaces(model)
    store = next(item for item in surfaces if item.id.startswith("as_AS-017_"))
    assert store.encryption is SecurityStatus.unknown
    assert store.category is InterfaceType.storage


def test_external_exposure_inference_from_valid_topology() -> None:
    model = _model(
        external_entities=[
            ExternalEntity(
                id="ext",
                name="Cloud",
                type=ComponentType.external,
                trust_level=TrustLevel.untrusted,
                evidence=["e1"],
            )
        ],
        components=[_component(id="mqtt", name="MQTT Service", type=ComponentType.service)],
        interfaces=[
            _iface(id="mqtt__interface", name="MQTT Service", protocol="MQTT", component="mqtt")
        ],
        data_flows=[_flow(source="ext", destination="mqtt", interface="mqtt__interface", protocol="MQTT")],
    )
    surfaces = detect_attack_surfaces(model)
    network = next(item for item in surfaces if item.id.startswith("as_AS-001_"))
    assert network.exposure is ExposureLevel.external
    assert any(item.id.startswith("as_AS-002_") for item in surfaces)


def test_unknown_exposure_when_topology_insufficient() -> None:
    model = _model(components=[_component()], interfaces=[_iface(protocol="MQTT")])
    surfaces = detect_attack_surfaces(model)
    network = next(item for item in surfaces if item.id.startswith("as_AS-001_"))
    assert network.exposure is ExposureLevel.unknown


def test_trust_boundary_crossing_only_when_supported() -> None:
    without = _model(
        components=[_component(), _component(id="c2")],
        data_flows=[_flow(source="c1", destination="c2")],
    )
    assert not any(item.id.startswith("as_AS-018_") for item in detect_attack_surfaces(without))

    with_boundary = _model(
        components=[_component(), _component(id="c2")],
        data_flows=[_flow(source="c1", destination="c2", crosses_trust_boundary=True)],
        trust_boundaries=[
            TrustBoundary(
                id="tb1",
                name="net",
                type=TrustBoundaryType.network,
                between=["c1", "c2"],
                evidence=["e1"],
            )
        ],
    )
    assert any(item.id.startswith("as_AS-018_") for item in detect_attack_surfaces(with_boundary))


def test_as019_does_not_trigger_for_unknown_privilege() -> None:
    model = _model(
        external_entities=[
            ExternalEntity(
                id="ext",
                name="Cloud",
                type=ComponentType.external,
                trust_level=TrustLevel.untrusted,
                evidence=["e1"],
            )
        ],
        components=[_component(privilege_level=PrivilegeLevel.unknown)],
        data_flows=[_flow()],
    )
    assert not any(item.id.startswith("as_AS-019_") for item in detect_attack_surfaces(model))


def test_as020_does_not_trigger_for_unknown_criticality() -> None:
    model = _model(
        external_entities=[
            ExternalEntity(
                id="ext",
                name="Cloud",
                type=ComponentType.external,
                trust_level=TrustLevel.untrusted,
                evidence=["e1"],
            )
        ],
        components=[_component()],
        assets=[
            Asset(
                id="a1",
                name="keys",
                type="secret",
                criticality=Criticality.unknown,
                owner="c1",
                evidence=["e1"],
            )
        ],
        data_flows=[_flow()],
    )
    assert not any(item.id.startswith("as_AS-020_") for item in detect_attack_surfaces(model))


def test_evidence_is_preserved() -> None:
    model = _model(components=[_component()], interfaces=[_iface()])
    surfaces = detect_attack_surfaces(model)
    assert all(item.evidence for item in surfaces)
    assert all("e1" in item.evidence for item in surfaces)


def test_deterministic_ids() -> None:
    model = _model(components=[_component()], interfaces=[_iface(protocol="MQTT")])
    first = [item.id for item in detect_attack_surfaces(model)]
    second = [item.id for item in detect_attack_surfaces(model)]
    assert first == second
    assert all(item_id.startswith("as_AS-") for item_id in first)


def test_duplicate_handling_keeps_distinct_categories() -> None:
    model = _model(components=[_component()], interfaces=[_iface(protocol="MQTT")])
    surfaces = detect_attack_surfaces(model)
    ids = [item.id for item in surfaces]
    assert len(ids) == len(set(ids))
    assert any(item.id.startswith("as_AS-001_") for item in surfaces)
    assert any(item.id.startswith("as_AS-004_") for item in surfaces)


def test_hardware_does_not_imply_dma() -> None:
    model = _model(components=[_component(name="Gateway MCU", type=ComponentType.hardware)])
    surfaces = detect_attack_surfaces(model)
    assert not any(item.id.startswith("as_AS-013_") for item in surfaces)
