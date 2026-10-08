# Source alignment evaluation

schema=source_alignment_eval_v1
controlled_passed=True
repeatable=True
evidence_integrity=True
gateway_matches=4
gateway_unmatched_architecture=7
gateway_unmatched_implementation=9
gateway_drift_count=0

## Controlled cases

- A: expected=0 actual=0 properties=[] passed=True
- B: expected=1 actual=1 properties=['protocol'] passed=True
- C: expected=0 actual=0 properties=[] passed=True
- D: expected=1 actual=1 properties=['encryption'] passed=True
- E: expected=0 actual=0 properties=[] passed=True
- F: expected=1 actual=1 properties=['authentication'] passed=True
- G: expected=0 actual=0 properties=[] passed=True
- H: expected=0 actual=0 properties=[] passed=True

## Gateway matches

- datastore Flash ↔ src_ds_flash (storage_semantics)
- interface JTAG__interface ↔ src_iface_jtag (protocol_type)
- interface MQTT__interface ↔ src_iface_proto_mqtt (protocol_type)
- interface UART__interface ↔ src_iface_uart (protocol_type)

## Notes

- This is an alignment/drift evaluation artifact, not a vulnerability-detection score.
- UNKNOWN implementation properties and unmatched entities are not drift.
- Architecture and source fixtures are different artifacts; unmatched entities are expected.
- Threat, surface, tree, and test counts are not compared.
