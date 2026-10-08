# Source alignment gap analysis

schema=source_alignment_gap_v1
repeatable=True

## 1. Executive findings

Architecture C+I+DS alignment rate=0.36363636363636365.
Source C+I+DS alignment rate=0.3076923076923077.
Comparable property pairs=6.
Unknown property pairs=10.
Unmatched entity properties=52.
Drift findings emitted by Task 1.82=0.
Unmatched entities and UNKNOWN properties are not evidence of insecurity.

## 2. Entity alignment coverage

Architecture C/I/DS/F=6/4/1/8 matched=0/3/1/0
Source C/I/DS/F=1/11/1/1 matched=0/3/1/0

## 3-5. Unmatched classifications

- architecture component Sensor Handler (Handler): different_granularity [inferred_from_artifact_structure]
- architecture component JTAG Debug (JTAG): different_granularity [inferred_from_artifact_structure]
- architecture component Gateway MCU (MCU): missing_in_other_artifact [inferred_from_artifact_structure]
- architecture component MQTT Service (MQTT): different_granularity [inferred_from_artifact_structure]
- architecture component UART Console (UART): different_granularity [inferred_from_artifact_structure]
- architecture component Firmware Update Manager (Update): different_granularity [inferred_from_artifact_structure]
- architecture data_flow MQTT (flow_1): unsupported_entity_type [measured]
- architecture data_flow flow_2 (flow_2): unsupported_entity_type [measured]
- architecture data_flow SPI/I2C (flow_3): unsupported_entity_type [measured]
- architecture data_flow Firmware Update (flow_4): unsupported_entity_type [measured]
- architecture data_flow flow_5 (flow_5): unsupported_entity_type [measured]
- architecture data_flow flow_6 (flow_6): unsupported_entity_type [measured]
- architecture data_flow flow_7 (flow_7): unsupported_entity_type [measured]
- architecture data_flow flow_8 (flow_8): unsupported_entity_type [measured]
- architecture interface Firmware Update Manager (Update__interface): insufficient_explicit_semantics [measured]
- implementation component embedded_probe (src_cmp_embedded_probe): different_granularity [inferred_from_artifact_structure]
- implementation data_flow src_flow_flash (src_flow_flash): unsupported_entity_type [measured]
- implementation interface DMA (src_iface_dma): missing_in_other_artifact [inferred_from_artifact_structure]
- implementation interface GPIO (src_iface_gpio): missing_in_other_artifact [inferred_from_artifact_structure]
- implementation interface I2C (src_iface_i2c): representation_mismatch [inferred_from_artifact_structure]
- implementation interface MMIO (src_iface_mmio): missing_in_other_artifact [inferred_from_artifact_structure]
- implementation interface NETWORK (src_iface_network): insufficient_explicit_semantics [measured]
- implementation interface HTTP (src_iface_proto_http): missing_in_other_artifact [inferred_from_artifact_structure]
- implementation interface HTTPS (src_iface_proto_https): missing_in_other_artifact [inferred_from_artifact_structure]
- implementation interface SPI (src_iface_spi): representation_mismatch [inferred_from_artifact_structure]

## 6. Property comparability

known_architecture_only=0
known_source_only=0
known_both=6
unknown_both=10
contradiction_capable_pairs=6

## 7. Drift observability

- no_drift_observable=6
- unknown_both=10

## 8. Gateway matched

- Flash
- JTAG
- MQTT
- UART

## 9. Synthetic cases

- A: expected=normalized_name actual=['normalized_name'] passed=True
- B: expected=protocol_type actual=['protocol_type'] passed=True
- C: expected=storage_semantics actual=['storage_semantics'] passed=True
- D: expected=ambiguous actual=[] passed=True
- E: expected=missing_in_other_artifact actual=[] passed=True
- F: expected=missing_in_other_artifact actual=[] passed=True

## 10. Limitations

- Deterministic alignment is intentionally conservative.
- Unmatched entities and UNKNOWN properties reduce drift observability, but they are not themselves evidence of insecurity.
- Flows are outside Task 1.82 matching (unsupported_entity_type).
- HTTP/HTTPS cannot align to MQTT; that is an alignment limitation, not a vulnerability.
- This evaluation does not change matching rules and does not compute a quality score.

## 11. Research answers

- RQ1 [measured] Architecture C+I+DS alignment rate=0.36363636363636365; source C+I+DS alignment rate=0.3076923076923077.
- RQ2 [inferred_from_artifact_structure] Representation/granularity unmatched entity IDs=['Handler', 'JTAG', 'MQTT', 'UART', 'Update', 'src_cmp_embedded_probe', 'src_iface_i2c', 'src_iface_spi'].
- RQ3 [inferred_from_artifact_structure] Missing-in-other-artifact entity IDs=['MCU', 'src_iface_dma', 'src_iface_gpio', 'src_iface_mmio', 'src_iface_proto_http', 'src_iface_proto_https'].
- RQ4 [measured] Comparable matched property fraction=0.375 (6/16).
- RQ5 [measured] comparable_property_pairs=6; Task 1.82 drift findings=0; unknown_property_pairs=10; unmatched_entity_properties=52.
