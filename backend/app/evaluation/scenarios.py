from __future__ import annotations

from dataclasses import dataclass

from app.extraction.mermaid import parse_mermaid
from app.extraction.semantic import build_canonical_model
from app.model.canonical import CanonicalModel
from app.security.attack_surface import detect_attack_surfaces
from app.security.attack_tree import generate_attack_trees
from app.security.testing import generate_security_tests
from app.security.threats import generate_threats

GATEWAY_MERMAID = """flowchart LR
    Cloud[Monitoring Cloud]

    subgraph Gateway["Embedded Gateway"]
        MQTT[MQTT Service]
        Handler[Sensor Handler]
        Update[Firmware Update Manager]
        Flash[(Firmware Flash)]
        MCU[Gateway MCU]
    end

    Sensor[External Sensor]

    Cloud -->|MQTT| MQTT
    MQTT --> Handler
    Handler -->|SPI/I2C| Sensor

    Cloud -->|Firmware Update| Update
    Update --> Flash

    JTAG[JTAG Debug]
    UART[UART Console]

    JTAG --> MCU
    UART --> MCU
    MCU --> Flash
"""

GATEWAY_CONCEPTS: list[tuple[str, ...]] = [
    ("mqtt", "spoof"),
    ("mqtt", "tamper"),
    ("mqtt", "encrypt"),
    ("mqtt", "denial"),
    ("jtag",),
    ("uart",),
    ("spi",),
    ("firmware", "update"),
    ("storage",),
]


@dataclass(frozen=True)
class EvaluationScenario:
    name: str
    mermaid: str
    expected_concepts: list[tuple[str, ...]]


SCENARIOS: list[EvaluationScenario] = [
    EvaluationScenario("connected_sensor_gateway", GATEWAY_MERMAID, GATEWAY_CONCEPTS),
    EvaluationScenario(
        "http_https",
        """flowchart LR
Cloud[Cloud]
API[HTTPS API]
Client[Client]
Legacy[HTTP Service]
Cloud -->|HTTPS| API
Client -->|HTTP| Legacy
""",
        [("https",), ("http",)],
    ),
    EvaluationScenario(
        "firmware_update",
        """flowchart LR
Cloud[Cloud]
Upd[Firmware Update Manager]
Flash[(Firmware Flash)]
Cloud -->|Firmware Update| Upd
Upd --> Flash
""",
        [("firmware", "update"), ("flash",)],
    ),
    EvaluationScenario(
        "debug_ports",
        """flowchart LR
JTAG[JTAG Debug]
UART[UART Console]
MCU[MCU]
JTAG --> MCU
UART --> MCU
""",
        [("jtag",), ("uart",)],
    ),
    EvaluationScenario(
        "peripheral_bus",
        """flowchart LR
Host[Host]
Sensor[External Sensor]
Host -->|SPI/I2C| Sensor
""",
        [("spi",)],
    ),
    EvaluationScenario(
        "unknown_properties",
        """flowchart LR
Ext[Cloud]
Svc[MQTT Service]
Ext -->|MQTT| Svc
""",
        [("mqtt",)],
    ),
    EvaluationScenario(
        "explicit_https",
        """flowchart LR
Ext[Cloud]
Svc[HTTPS API]
Ext -->|HTTPS| Svc
""",
        [("https",)],
    ),
]


def build_scenario_model(scenario: EvaluationScenario) -> CanonicalModel:
    ir = parse_mermaid(scenario.mermaid)
    model = build_canonical_model(ir, f"{scenario.name}.mmd")
    model.attack_surfaces = detect_attack_surfaces(model)
    model.threats = generate_threats(model)
    model.attack_trees = generate_attack_trees(model)
    model.security_tests = generate_security_tests(model)
    return model


def load_gateway_model() -> CanonicalModel:
    return build_scenario_model(SCENARIOS[0])
