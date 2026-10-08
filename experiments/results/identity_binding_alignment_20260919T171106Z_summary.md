# IdentityBinding alignment (Task 1.94)

schema=identity_binding_alignment_v1 repeatable=True

## 1. Existing deterministic alignment

L1 exact ID and L2 protocol/storage/normalized-name matches are unchanged.
Gateway L1/L2: Flash, JTAG__interface, MQTT__interface, UART__interface.
L3 accepted pairs: 0. Drift: 0.

## 2. Explicit configuration-provided correspondence

- handler_function: Handler ↔ src_fn_firmware_c_handle_request (ACCEPTED_EXPLICIT_BINDING)
- sensor_class: Sensor ↔ src_su_b_class_cpp_class_sensordriver_1 (ACCEPTED_EXPLICIT_BINDING)
- update_function: Update ↔ src_fn_firmware_c_firmware_update (ACCEPTED_EXPLICIT_BINDING)
- mqtt_corroborating: MQTT__interface ↔ src_iface_proto_mqtt (CORROBORATING_BINDING)

## 3. Inferred alignment

ZERO inferred alignment. Names, protocols, ports, files, namespaces, embeddings, and LLMs are not used to create bindings.

## Precedence

- L1 exact ID
- L2 protocol_type / storage_semantics / normalized_name
- explicit IdentityBinding
- L3 contextual
- unmatched

gateway_freeze=(6, 4, 8, 15, 58, 58, 117, 117) passed=True

- Existing projects without identity_bindings keep L1/L2/L3 behavior.
- The Handler overlay is configuration-declared, not a discovery metric.
