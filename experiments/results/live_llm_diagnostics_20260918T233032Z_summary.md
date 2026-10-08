# Live LLM proposal diagnostics

Offline analysis of stored Task 1.70 accepted threat proposals against the reviewed ground-truth slice.
This is not a quality winner and not proof that Gemini or TROPIC is better.

schema=live_llm_diagnostics_v1 source=experiments/results/live_llm_pilot_20260918T233032Z.json winner=False
accepted_threats=14 not_evaluable=14 TP=0 FP=0

## Why proposals did not match

- Target alignment against any reviewed item: 14/14 (target_mismatch on 0)
- Concept alignment against any reviewed item: 0/14 (concept_mismatch on 14)
- Framework alignment against any reviewed item: 7/14 (framework_mismatch on 7)
- Attack-surface alignment against any reviewed item: 13/14
- Multiple matcher dimensions failed: 8
- No meaningful token overlap with the reviewed slice: 0
- Architecture-supported targets: 14/14
- Reviewed false-positive candidates: 0

Uncovered, vague, or unsupported-target proposals remain not_evaluable, not manufactured false positives.

## CONTROL vs TROPIC (descriptive)

- CONTROL accepted=9 not_evaluable=9 reviewed_matches=0 knowledge_refs=0
- TROPIC accepted=5 not_evaluable=5 reviewed_matches=0 knowledge_refs=5 valid_attr=5 invalid_attr=0
- TROPIC-only titles=5 common_normalized_concepts=0

## Per scenario

### connected_sensor_gateway
CONTROL 4 accepted / TROPIC 3 accepted
- [control] Physical fault injection on Gateway MCU to bypass security controls target=MCU framework=EMB3D class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch,framework_mismatch,multiple_dimension_mismatch closest=gt_csg_jtag attr=no_knowledge_reference
- [control] Side-channel analysis on Gateway MCU to extract cryptographic keys target=MCU framework=EMB3D class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch,framework_mismatch,multiple_dimension_mismatch closest=gt_csg_jtag attr=no_knowledge_reference
- [control] Denial of Service on Sensor Handler via malformed inputs target=Handler framework=STRIDE class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch closest=gt_csg_mqtt attr=no_knowledge_reference
- [control] Memory corruption and arbitrary code execution in Sensor Handler target=Handler framework=STRIDE class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch closest=gt_csg_mqtt attr=no_knowledge_reference
- [tropic] Fault Injection Attack on MCU to Bypass Security Controls target=MCU framework=STRIDE+EMB3D class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch,framework_mismatch,multiple_dimension_mismatch closest=gt_csg_jtag_mcu attr=valid_context_reference
- [tropic] Denial of Service on Sensor Handler via Malformed Sensor Input target=Handler framework=STRIDE class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch,attack_surface_mismatch,multiple_dimension_mismatch closest=gt_csg_spi attr=valid_context_reference
- [tropic] Bootloader Buffer Overflow leading to Arbitrary Code Execution target=MCU framework=STRIDE+EMB3D class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch,framework_mismatch,multiple_dimension_mismatch closest=gt_csg_firmware attr=valid_context_reference

### firmware_update
CONTROL 3 accepted / TROPIC 0 accepted
- [control] Denial of Service on Firmware Update Manager target=Upd framework=STRIDE class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch closest=gt_fw_integrity attr=no_knowledge_reference
- [control] Information Disclosure of Firmware Binaries via Update Interface target=Upd framework=STRIDE class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch closest=gt_fw_integrity attr=no_knowledge_reference
- [control] Flash Memory Wear-out and Denial of Service target=Flash framework=STRIDE class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch closest=gt_fw_integrity attr=no_knowledge_reference

### debug_interfaces
CONTROL 2 accepted / TROPIC 2 accepted
- [control] Unauthorized MCU control and memory access via JTAG interface target=MCU framework=STRIDE+EMB3D class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch,framework_mismatch,multiple_dimension_mismatch closest=gt_dbg_jtag_mcu attr=no_knowledge_reference
- [control] Malicious command injection and firmware tampering on MCU via UART console target=MCU framework=STRIDE class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch closest=gt_dbg_uart_mcu attr=no_knowledge_reference
- [tropic] JTAG interface reactivation on MCU via physical fault injection target=MCU framework=EMB3D class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch,framework_mismatch,multiple_dimension_mismatch closest=gt_dbg_jtag_mcu attr=valid_context_reference
- [tropic] Instruction skip fault injection on MCU to bypass UART console authentication target=MCU framework=EMB3D class=not_evaluable coverage=uncovered_concept reasons=matcher_not_evaluable,concept_mismatch,framework_mismatch,multiple_dimension_mismatch closest=gt_dbg_uart attr=valid_context_reference

## Notes

- Offline diagnostics of stored Task 1.70 proposals. Not a live LLM run.
- not_evaluable is not an automatic false positive.
- Valid TROPIC knowledge_refs are attribution, not correctness.
- This report does not rank CONTROL vs TROPIC.
