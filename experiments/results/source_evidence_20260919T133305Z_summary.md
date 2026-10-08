# Source evidence (Task 1.87)

schema=source_evidence_v1 fixture=embedded_probe repeatable=True

## 1. What richer evidence was added

Function ownership (file, line range, parent translation unit), network endpoint context,
peripheral ownership context, flash/firmware operation context, protocol/port/address/device
constants attached only to recognized operations, and same-file caller→callee edges.

## 2. What facts are now explicitly represented

files=2 functions=18 operations=34 constants=1 calls=25 evidence=58

- MQTT: functions=handle_request, mqtt_publish tokens=mqtt_publish
- SPI: functions=handle_request, spi_transfer tokens=spi_transfer
- I2C: functions=handle_request, i2c_master_write tokens=i2c_master_write
- JTAG: functions=debug_probe, handle_request, jtag_enable tokens=debug_probe, jtag_enable
- UART: functions=handle_request, uart_write tokens=uart_write
- flash/firmware: functions=firmware_update, flash_erase, flash_write, handle_request tokens=firmware_update, flash_erase, flash_write
- DMA: functions=dma_copy, handle_request tokens=dma_copy
- MMIO: functions=(none) tokens=HW_STATUS_REG, UART0_REG
- protocol_constants: functions=handle_request tokens=protocol:http
- calls: functions=firmware_update, handle_request, idle_loop, jtag_enable tokens=firmware_update->flash_write, firmware_update->https_connect, handle_request->SSL_connect, handle_request->accept, handle_request->authenticate, handle_request->bind, handle_request->connect, handle_request->dma_copy, handle_request->flash_erase, handle_request->flash_write, handle_request->gpio_write, handle_request->http_get, handle_request->i2c_master_write, handle_request->idle_loop, handle_request->jtag_enable, handle_request->listen, handle_request->malloc, handle_request->memcpy, handle_request->mqtt_publish, handle_request->socket, handle_request->spi_transfer, handle_request->strcpy, handle_request->uart_write, idle_loop->add, jtag_enable->debug_probe

## 3. What remains UNKNOWN

Authentication, encryption, internet exposure, DMA-from-SPI, JTAG/UART fault injection,
MCU root of trust, secure boot, and integrity/confidentiality are not inferred.
Cross-file calls and whole-program graphs remain absent.

## 4. Why this is useful for future alignment

Later alignment can use containing functions and explicit tokens instead of inventing
component correspondence from names. These facts are not consumed by alignment in this task.

## 5. Alignment logic

No alignment logic was changed.

gateway_freeze=(6, 4, 8, 15, 58, 58, 117, 117) passed=True
security_inference_audit=True

- Task 1.87 records function ownership, endpoint/peripheral/storage context, associated constants, and same-file calls.
- Alignment, compare_drift, threat generation, and attack-surface rules were not changed.
- socket/connect do not establish exposure, authentication, or encryption.
