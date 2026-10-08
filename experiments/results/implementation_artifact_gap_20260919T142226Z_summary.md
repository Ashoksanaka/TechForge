# Implementation-artifact gap (Task 1.91)

schema=implementation_artifact_gap_v1 decision=ARTIFACT_CONTRACT_GAP repeatable=True

## 1. Why current C/C++ source cannot provide the missing correspondence

embedded_probe is one software tree. handle_request owns MQTT plus UART/JTAG/SPI/I2C/flash/DMA/HTTP.
Namespaces/classes are source spelling. Protocol tokens already supply L1/L2 MQTT/JTAG/UART/Flash.
They do not uniquely bind Handler, Sensor, Update, MCU, or SPI/I2C flow endpoints.

## 2. Which artifact could provide it

The project already has an explicit JSON configuration extractor. That is the right category:
stable architecture IDs plus optional implementation bindings. The current schema cannot record
those bindings (no implementation references, endpoints, service/device registration, or ports).

## 3. What exact explicit evidence is required

Records of the form architecture_entity_id + implementation_entity_id (and optional endpoint fields)
with configuration provenance. Example: Handler binds to a named source function/module ID;
Handler→Sensor SPI/I2C flow binds to an explicit bus/device pair.

## 4. What must not be inferred

- UNKNOWN remains UNKNOWN; missing config fields are not disabled
- absence is not a negative security property
- a binding record is candidate correspondence until uniqueness checks pass
- ambiguous bindings stay unmatched
- alignment confidence is not drift confidence
- one source entity cannot bind multiple architecture entities unless the artifact says so explicitly
- protocol agreement alone is insufficient for endpoint identity
- function names and file names are not component identity

## 5. Single recommended next implementation step

Extend ConfigurationArtifact with optional explicit identity-binding records: architecture_entity_id, implementation_entity_id, optional endpoint/protocol/port fields, and configuration provenance. Do not infer bindings from names. Do not implement alignment heuristics.

gateway_freeze=(6, 4, 8, 15, 58, 58, 117, 117) passed=True

- Task 1.91 does not modify configuration.py or alignment.
- MQTT/JTAG/UART/Flash remain the only L1/L2 source matches.
- Build metadata, device trees, and Docker compose are not project extractors.
