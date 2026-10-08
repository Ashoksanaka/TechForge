from pathlib import Path

from app.extraction.mermaid import parse_mermaid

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


def _gateway_text() -> str:
    example = (
        Path(__file__).resolve().parents[4]
        / "examples"
        / "architectures"
        / "connected_sensor_gateway.mmd"
    )
    if example.is_file():
        return example.read_text()
    return GATEWAY_MERMAID


def test_connected_sensor_gateway_architecture_parses() -> None:
    ir = parse_mermaid(_gateway_text())
    assert ir.direction == "LR"
    ids = {node.id for node in ir.nodes}
    assert ids == {
        "Cloud",
        "MQTT",
        "Handler",
        "Update",
        "Flash",
        "MCU",
        "Sensor",
        "JTAG",
        "UART",
    }
    assert "subgraph" not in ids
    assert "end" not in ids
    assert "Gateway" not in ids


def test_gateway_nodes_inside_the_subgraph_are_extracted() -> None:
    ir = parse_mermaid(_gateway_text())
    nodes = {node.id: node for node in ir.nodes}
    assert nodes["MQTT"].label == "MQTT Service"
    assert nodes["Handler"].label == "Sensor Handler"
    assert nodes["Update"].label == "Firmware Update Manager"
    assert nodes["Flash"].label == "Firmware Flash"
    assert nodes["Flash"].shape == "cylinder"
    assert nodes["MCU"].label == "Gateway MCU"


def test_mqtt_edge_label_is_preserved() -> None:
    ir = parse_mermaid(_gateway_text())
    edge = next(item for item in ir.edges if item.source == "Cloud" and item.destination == "MQTT")
    assert edge.label == "MQTT"
    assert not hasattr(edge, "protocol")


def test_spi_i2c_edge_label_is_preserved() -> None:
    ir = parse_mermaid(_gateway_text())
    edge = next(
        item for item in ir.edges if item.source == "Handler" and item.destination == "Sensor"
    )
    assert edge.label == "SPI/I2C"


def test_firmware_update_edge_label_is_preserved() -> None:
    ir = parse_mermaid(_gateway_text())
    edge = next(
        item for item in ir.edges if item.source == "Cloud" and item.destination == "Update"
    )
    assert edge.label == "Firmware Update"


def test_jtag_and_uart_nodes_are_extracted() -> None:
    ir = parse_mermaid(_gateway_text())
    nodes = {node.id: node for node in ir.nodes}
    assert nodes["JTAG"].label == "JTAG Debug"
    assert nodes["JTAG"].shape == "square"
    assert nodes["UART"].label == "UART Console"
    dumped = nodes["JTAG"].model_dump()
    assert "type" not in dumped
    assert "protocol" not in dumped
    assert "exposure" not in dumped
