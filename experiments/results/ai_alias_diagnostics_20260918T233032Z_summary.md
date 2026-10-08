# Reviewed-concept alias diagnostics

Offline alias-layer coverage of stored Task 1.70 accepted threats. Not a winner and not confirmed detections.

schema=ai_alias_eval_v1 source=experiments/results/live_llm_pilot_20260918T233032Z.json winner=False
strict_match=0 reviewed_concept_match=1 newly_resolved=1 still_uncovered=12
framework_mismatch=1 target_mismatch=0 surface_mismatch=0

## Answers

1. Genuinely uncovered (still_uncovered): 12 of the stored accepted threats.
2. Wording variants resolved by aliases (newly_resolved reviewed-concept coverage): 1.
3. Aliases used are listed per proposal below.
4. Remaining alignment failures: framework=1 target=0 surface=0.
5. TROPIC-arm reviewed-concept coverage is descriptive only; knowledge_refs are attribution, not evidence.
6. Task 1.71 coverage gap that was terminology is newly_resolved; the rest remains uncovered concepts.

## CONTROL vs TROPIC

- control: strict=0 reviewed_concept=1 newly_resolved=1 uncovered=7 framework_mismatch=1 knowledge_associated=0 alias_with_refs=0 alias_without_refs=1
- tropic: strict=0 reviewed_concept=0 newly_resolved=0 uncovered=5 framework_mismatch=0 knowledge_associated=5 alias_with_refs=0 alias_without_refs=0

## Proposals

### connected_sensor_gateway
- [control] Physical fault injection on Gateway MCU to bypass security controls strict=not_evaluable alias=uncovered_concept gt=none alias_id=none fw/target/surface=False/True/True knowledge_refs=0
- [control] Side-channel analysis on Gateway MCU to extract cryptographic keys strict=not_evaluable alias=uncovered_concept gt=none alias_id=none fw/target/surface=False/True/True knowledge_refs=0
- [control] Denial of Service on Sensor Handler via malformed inputs strict=not_evaluable alias=uncovered_concept gt=none alias_id=none fw/target/surface=True/True/True knowledge_refs=0
- [control] Memory corruption and arbitrary code execution in Sensor Handler strict=not_evaluable alias=uncovered_concept gt=none alias_id=none fw/target/surface=True/True/True knowledge_refs=0
- [tropic] Fault Injection Attack on MCU to Bypass Security Controls strict=not_evaluable alias=uncovered_concept gt=none alias_id=none fw/target/surface=False/True/True knowledge_refs=2
- [tropic] Denial of Service on Sensor Handler via Malformed Sensor Input strict=not_evaluable alias=uncovered_concept gt=none alias_id=none fw/target/surface=True/True/False knowledge_refs=1
- [tropic] Bootloader Buffer Overflow leading to Arbitrary Code Execution strict=not_evaluable alias=uncovered_concept gt=none alias_id=none fw/target/surface=False/True/True knowledge_refs=1

### firmware_update
- [control] Denial of Service on Firmware Update Manager strict=not_evaluable alias=uncovered_concept gt=none alias_id=none fw/target/surface=True/True/True knowledge_refs=0
- [control] Information Disclosure of Firmware Binaries via Update Interface strict=not_evaluable alias=uncovered_concept gt=none alias_id=none fw/target/surface=True/True/True knowledge_refs=0
- [control] Flash Memory Wear-out and Denial of Service strict=not_evaluable alias=uncovered_concept gt=none alias_id=none fw/target/surface=True/True/True knowledge_refs=0

### debug_interfaces
- [control] Unauthorized MCU control and memory access via JTAG interface strict=not_evaluable alias=framework_mismatch gt=gt_dbg_jtag_mcu alias_id=alias_jtag_mcu_dbg fw/target/surface=False/True/True knowledge_refs=0
- [control] Malicious command injection and firmware tampering on MCU via UART console strict=not_evaluable alias=alias_match gt=gt_dbg_uart_mcu alias_id=alias_uart_mcu_dbg fw/target/surface=True/True/True knowledge_refs=0
- [tropic] JTAG interface reactivation on MCU via physical fault injection strict=not_evaluable alias=uncovered_concept gt=none alias_id=none fw/target/surface=False/True/True knowledge_refs=1
- [tropic] Instruction skip fault injection on MCU to bypass UART console authentication strict=not_evaluable alias=uncovered_concept gt=none alias_id=none fw/target/surface=False/True/True knowledge_refs=1

## Notes

- Reviewed-concept coverage under explicit aliases. Not confirmed vulnerabilities.
- Strict matcher results are unchanged. Alias matches are not a TROPIC quality score.
