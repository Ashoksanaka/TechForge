from __future__ import annotations

import json
from pathlib import Path

from app.extraction.source_code.extractor import extract_file, extract_source_tree
from app.model.enums import ExtractionMethod, SourceType

_CONTROLS = Path(__file__).resolve().parent / "fixtures" / "evidence_controls"


def _file(name: str):
    path = _CONTROLS / name
    used: set[str] = set()
    catalog: list = []
    buckets = extract_file(name, path.read_text(encoding="utf-8"), used, catalog)
    return buckets, catalog


def test_a_network_ops_inside_function() -> None:
    buckets, catalog = _file("a_network.c")
    ops = buckets["network_operations"]
    kinds = {item.operation_kind for item in ops}
    assert kinds == {"socket", "bind", "listen", "accept", "connect"}
    assert all(item.function_name == "net_ops" for item in ops)
    bind = next(item for item in ops if item.operation_kind == "bind")
    assert bind.local_endpoint == "127.0.0.1"
    assert bind.port == "1883"
    assert bind.address == "127.0.0.1"
    listen = next(item for item in ops if item.operation_kind == "listen")
    assert listen.port is None
    net_fn = next(item for item in buckets["functions"] if item.name == "net_ops")
    assert net_fn.line_start < bind.line_start < net_fn.line_end
    assert net_fn.parent_module == "a_network.c"
    ports = [item for item in buckets["protocol_constants"] if item.constant_kind == "port"]
    assert any(item.token == "1883" and item.macro_name == "MQTT_PORT" for item in ports)
    assert all(item.source_type is SourceType.source_code for item in catalog)
    assert all(item.extraction_method is ExtractionMethod.static_analysis for item in catalog)


def test_b_spi_i2c_ownership() -> None:
    buckets, _catalog = _file("b_spi_i2c.c")
    spi = [item for item in buckets["peripheral_operations"] if item.operation_kind == "spi"]
    i2c = [item for item in buckets["peripheral_operations"] if item.operation_kind == "i2c"]
    assert spi and all(item.function_name == "bus_ops" for item in spi)
    assert i2c and all(item.function_name == "bus_ops" for item in i2c)
    assert any(item.device_identifier == "SPI0" for item in spi)
    assert any(item.device_identifier == "0x50" for item in i2c)
    assert not any(item.operation_kind == "dma" for item in buckets["peripheral_operations"])


def test_c_uart_jtag_not_fault_injection() -> None:
    buckets, _catalog = _file("c_uart_jtag.c")
    kinds = {item.operation_kind for item in buckets["peripheral_operations"]}
    assert "uart" in kinds and "jtag" in kinds
    blob = json.dumps([item.model_dump() for item in buckets["peripheral_operations"]]).lower()
    assert "fault injection" not in blob
    assert all(item.function_name == "debug_ops" for item in buckets["peripheral_operations"])


def test_d_flash_firmware_no_secure_boot() -> None:
    buckets, _catalog = _file("d_flash.c")
    storage = buckets["storage_operations"]
    assert any(item.token == "flash_erase" and item.function_name == "bootloader_jump" for item in storage)
    assert any(item.token == "flash_write" and item.function_name == "firmware_update" for item in storage)
    fw = next(item for item in storage if item.token == "flash_write")
    assert fw.firmware_token == "firmware_update"
    assert fw.target_identifier == "4"
    blob = json.dumps([item.model_dump() for item in storage]).lower()
    assert "secure boot" not in blob
    assert "root of trust" not in blob


def test_e_dma_mmio_not_confused() -> None:
    buckets, _catalog = _file("e_dma_mmio.c")
    dma = [item for item in buckets["peripheral_operations"] if item.operation_kind == "dma"]
    mmio = [item for item in buckets["peripheral_operations"] if item.operation_kind == "mmio"]
    assert dma and dma[0].function_name == "mem_ops"
    assert mmio and any(item.token == "HW_STATUS_REG" for item in mmio)
    assert all(item.device_identifier is None for item in mmio)


def test_f_protocol_constants_only_with_operations() -> None:
    buckets, _catalog = _file("f_constants.c")
    kinds = {item.constant_kind: item.token for item in buckets["protocol_constants"] if item.constant_kind == "protocol"}
    tokens = {item.token for item in buckets["protocol_constants"] if item.constant_kind == "protocol"}
    assert {"mqtt", "http", "https"} <= tokens
    assert all(item.function_name == "proto_ops" for item in buckets["protocol_constants"])
    del kinds


def test_g_direct_calls_repeatable() -> None:
    first, _ = _file("g_calls.c")
    second, _ = _file("g_calls.c")
    assert [item.model_dump() for item in first["calls"]] == [item.model_dump() for item in second["calls"]]
    assert any(item.caller == "caller" and item.callee == "helper" for item in first["calls"])
    caller = next(item for item in first["functions"] if item.name == "caller")
    helper = next(item for item in first["functions"] if item.name == "helper")
    edge = next(item for item in first["calls"] if item.callee == "helper")
    assert caller.line_start <= edge.line_start <= caller.line_end
    assert edge.line_start > helper.line_start
    assert edge.caller_function_id == caller.id


def test_h_negative_comments_and_strings() -> None:
    buckets, _catalog = _file("h_negative.c")
    assert buckets["network_operations"] == []
    assert buckets["peripheral_operations"] == []
    assert buckets["storage_operations"] == []
    assert buckets["protocol_constants"] == []
    assert not any(item.kind == "secure_boot_ref" for item in buckets["security_api_indicators"])
    fields = json.dumps(
        [item.model_dump() for collection in ("network_operations", "peripheral_operations", "storage_operations", "protocol_constants") for item in buckets[collection]]
    )
    assert "exposure" not in fields
    assert "authenticated" not in fields
    assert "encrypted" not in fields


def test_unrelated_operations_not_associated() -> None:
    ir = extract_source_tree(_CONTROLS)
    net = next(item for item in ir.functions if item.name == "net_ops")
    bus = next(item for item in ir.functions if item.name == "bus_ops")
    assert all(
        (item.function_name != "net_ops") or item.operation_kind in {"socket", "bind", "listen", "accept", "connect"}
        for item in ir.network_operations
    )
    spi_in_net = [item.id for item in ir.peripheral_operations if item.operation_kind == "spi" and item.function_id == net.id]
    assert spi_in_net == []
    assert any(item.function_id == bus.id and item.operation_kind == "spi" for item in ir.peripheral_operations)
    comments = next(item for item in ir.functions if item.name == "comments_only")
    assert comments.contained_operation_ids == []
    assert comments.contained_constant_ids == []
