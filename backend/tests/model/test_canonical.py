import json

from app.model.canonical import CanonicalModel, System
from app.model.entities import Component, Interface
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    ExtractionMethod,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    SourceType,
    TrustLevel,
)
from app.model.evidence import Evidence


def test_canonical_model_can_be_created_with_collections() -> None:
    model = CanonicalModel(
        system=System(id="sys1", name="Device", version="1.0"),
        components=[
            Component(
                id="c1",
                name="Firmware",
                type=ComponentType.software,
                privilege_level=PrivilegeLevel.system,
                trust_level=TrustLevel.trusted,
            )
        ],
        interfaces=[
            Interface(
                id="i1",
                name="UART0",
                type=InterfaceType.physical,
                encrypted=SecurityStatus.unknown,
                authenticated=SecurityStatus.unknown,
                exposure=ExposureLevel.physical,
                component="c1",
            )
        ],
        evidence=[
            Evidence(
                id="e1",
                source_type=SourceType.architecture,
                artifact="arch.mmd",
                extraction_method=ExtractionMethod.parser,
                confidence=0.9,
            )
        ],
    )
    assert model.system.id == "sys1"
    assert len(model.components) == 1
    assert model.threats == []
    assert model.attack_trees == []


def test_canonical_model_serializes_to_json() -> None:
    model = CanonicalModel(system=System(id="sys1", name="Device", version="1.0"))
    data = model.model_dump(mode="json")
    json_string = model.model_dump_json()
    parsed = json.loads(json_string)
    assert data["system"]["id"] == "sys1"
    assert parsed["components"] == []
    assert parsed["evidence"] == []


def test_enum_values_serialize_as_strings() -> None:
    model = CanonicalModel(
        system=System(id="sys1", name="Device", version="1.0"),
        components=[
            Component(
                id="c1",
                name="Firmware",
                type=ComponentType.software,
                privilege_level=PrivilegeLevel.kernel,
                trust_level=TrustLevel.unknown,
            )
        ],
        interfaces=[
            Interface(
                id="i1",
                name="ETH",
                type=InterfaceType.network,
                encrypted=SecurityStatus.unknown,
                authenticated=SecurityStatus.unknown,
                exposure=ExposureLevel.external,
                component="c1",
            )
        ],
    )
    data = model.model_dump(mode="json")
    assert data["components"][0]["type"] == "software"
    assert data["components"][0]["privilege_level"] == "kernel"
    assert data["interfaces"][0]["type"] == "network"
    assert data["interfaces"][0]["encrypted"] == "unknown"
    parsed = json.loads(model.model_dump_json())
    assert parsed["interfaces"][0]["exposure"] == "external"
