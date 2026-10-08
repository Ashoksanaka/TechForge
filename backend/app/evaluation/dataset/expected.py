from __future__ import annotations

from app.evaluation.dataset.models import DatasetScenario

_ARCH = "architectures"

SCENARIOS: dict[str, DatasetScenario] = {
    "connected_sensor_gateway": DatasetScenario(
        id="connected_sensor_gateway",
        name="Connected Sensor Gateway",
        description="Cloud MQTT, firmware update, JTAG/UART, and SPI/I2C sensor path.",
        architecture_file=f"{_ARCH}/connected_sensor_gateway.mmd",
        expected_concepts=[
            ("mqtt", "spoof"),
            ("mqtt", "tamper"),
            ("mqtt", "encrypt"),
            ("mqtt", "denial"),
            ("jtag",),
            ("uart",),
            ("spi",),
            ("firmware", "update"),
            ("storage",),
        ],
        expected_attack_surfaces=["mqtt", "jtag", "uart", "spi", "firmware"],
        expected_security_properties=["authentication unknown", "encryption unknown"],
        notes="Expected concepts are concerns to consider, not confirmed vulnerabilities.",
    ),
    "http_service": DatasetScenario(
        id="http_service",
        name="HTTP service",
        description="External client to HTTP application and database.",
        architecture_file=f"{_ARCH}/http_service.mmd",
        expected_concepts=[("http",), ("disclosure",)],
        expected_attack_surfaces=["http"],
        expected_security_properties=["encryption disabled"],
        notes="",
    ),
    "https_service": DatasetScenario(
        id="https_service",
        name="HTTPS service",
        description="Same shape as HTTP with explicit HTTPS/TLS.",
        architecture_file=f"{_ARCH}/https_service.mmd",
        expected_concepts=[("https",)],
        expected_attack_surfaces=["https"],
        expected_security_properties=["encryption enabled"],
        notes="",
    ),
    "firmware_update": DatasetScenario(
        id="firmware_update",
        name="Firmware update",
        description="Update server to manager, flash, and MCU.",
        architecture_file=f"{_ARCH}/firmware_update.mmd",
        expected_concepts=[("firmware", "update"), ("tamper",), ("storage",)],
        expected_attack_surfaces=["firmware"],
        expected_security_properties=["firmware authenticity unknown"],
        notes="",
    ),
    "debug_interfaces": DatasetScenario(
        id="debug_interfaces",
        name="Debug interfaces",
        description="JTAG and UART on an MCU.",
        architecture_file=f"{_ARCH}/debug_interfaces.mmd",
        expected_concepts=[("jtag",), ("uart",), ("debug",)],
        expected_attack_surfaces=["jtag", "uart", "physical"],
        expected_security_properties=[],
        notes="",
    ),
    "peripheral_gateway": DatasetScenario(
        id="peripheral_gateway",
        name="Peripheral gateway",
        description="Sensor over SPI/I2C to MCU and a network service.",
        architecture_file=f"{_ARCH}/peripheral_gateway.mmd",
        expected_concepts=[("spi",), ("mqtt",)],
        expected_attack_surfaces=["spi", "mqtt"],
        expected_security_properties=[],
        notes="",
    ),
    "privileged_service": DatasetScenario(
        id="privileged_service",
        name="Privileged service",
        description="External HTTP into an explicitly privileged/system component.",
        architecture_file=f"{_ARCH}/privileged_service.mmd",
        expected_concepts=[("http",), ("privilege",)],
        expected_attack_surfaces=["http"],
        expected_security_properties=["privileged target"],
        notes="",
    ),
    "unknown_security_properties": DatasetScenario(
        id="unknown_security_properties",
        name="Unknown security properties",
        description="Minimal architecture with unspecified auth, encryption, privilege, and exposure.",
        architecture_file=f"{_ARCH}/unknown_security_properties.mmd",
        expected_concepts=[("broker",)],
        expected_attack_surfaces=[],
        expected_security_properties=[
            "authentication unknown",
            "encryption unknown",
            "privilege unknown",
            "exposure unknown",
        ],
        notes="Used to check that UNKNOWN is not treated as insecure fact.",
    ),
}


def all_scenarios() -> list[DatasetScenario]:
    return list(SCENARIOS.values())
