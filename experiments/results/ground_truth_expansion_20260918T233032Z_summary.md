# Ground-truth expansion (Task 1.74)

Additive reviewed labels for measured embedded-security gaps. Not a claim that expanding labels improves the AI.

schema=ground_truth_expansion_eval_v1 expansion=ai_threat_ground_truth_expansion_v1 repeatable=True passed=True
frozen_items=32 expansion_items=20 expanded_total=52
frozen +/−/? = 23/3/6
expanded +/−/? = 34/10/8

## Before / after coverage (benchmark representativeness)

- concept_family: 0.7692307692307693 → 0.9230769230769231
- threat_instance: 0.8333333333333334 → 0.9444444444444444
- scenario: 0.875 → 0.875
- embedded_family: 0.375 → 0.4117647058823529
- covered families: 11 → 14

## Task 1.70 live remap (offline, original artifact unchanged)

- frozen TP=0 expanded TP=6 expanded FP=5
- already_resolvable=0
- newly_resolved_positive=6
- newly_evaluable_negative=5
- still_not_evaluable=3

### Proposals

- [control] Physical fault injection on Gateway MCU to bypass security controls frozen=not_evaluable expanded=false_positive_candidate bucket=newly_evaluable_negative match=gt74_csg_fi_mcu
- [control] Side-channel analysis on Gateway MCU to extract cryptographic keys frozen=not_evaluable expanded=false_positive_candidate bucket=newly_evaluable_negative match=gt74_csg_sca_mcu
- [control] Denial of Service on Sensor Handler via malformed inputs frozen=not_evaluable expanded=true_positive_candidate bucket=newly_resolved_positive match=gt74_csg_handler_dos
- [control] Memory corruption and arbitrary code execution in Sensor Handler frozen=not_evaluable expanded=not_evaluable bucket=still_not_evaluable match=none
- [tropic] Fault Injection Attack on MCU to Bypass Security Controls frozen=not_evaluable expanded=false_positive_candidate bucket=newly_evaluable_negative match=gt74_csg_fi_mcu
- [tropic] Denial of Service on Sensor Handler via Malformed Sensor Input frozen=not_evaluable expanded=true_positive_candidate bucket=newly_resolved_positive match=gt74_csg_handler_dos
- [tropic] Bootloader Buffer Overflow leading to Arbitrary Code Execution frozen=not_evaluable expanded=not_evaluable bucket=still_not_evaluable match=none
- [control] Denial of Service on Firmware Update Manager frozen=not_evaluable expanded=true_positive_candidate bucket=newly_resolved_positive match=gt74_fw_mgr_dos
- [control] Information Disclosure of Firmware Binaries via Update Interface frozen=not_evaluable expanded=true_positive_candidate bucket=newly_resolved_positive match=gt74_fw_disclosure
- [control] Flash Memory Wear-out and Denial of Service frozen=not_evaluable expanded=not_evaluable bucket=still_not_evaluable match=none
- [control] Unauthorized MCU control and memory access via JTAG interface frozen=not_evaluable expanded=true_positive_candidate bucket=newly_resolved_positive match=gt74_dbg_jtag_mcu_mixed
- [control] Malicious command injection and firmware tampering on MCU via UART console frozen=not_evaluable expanded=true_positive_candidate bucket=newly_resolved_positive match=gt74_dbg_uart_cmd
- [tropic] JTAG interface reactivation on MCU via physical fault injection frozen=not_evaluable expanded=false_positive_candidate bucket=newly_evaluable_negative match=gt74_dbg_fi_mcu
- [tropic] Instruction skip fault injection on MCU to bypass UART console authentication frozen=not_evaluable expanded=false_positive_candidate bucket=newly_evaluable_negative match=gt74_dbg_fi_mcu

### Still uncovered / not_evaluable live concepts

- Memory corruption and arbitrary code execution in Sensor Handler
- Bootloader Buffer Overflow leading to Arbitrary Code Execution
- Flash Memory Wear-out and Denial of Service

## Research split

Newly resolved positives are gaps that were missing reviewed architecture-supported labels (DoS, firmware disclosure, mixed-framework JTAG, UART command injection).
Newly evaluable negatives are concepts the eight fixtures cannot support as positives (fault injection, SCA).
Remaining not_evaluable items lack a reviewed positive or negative that the matcher can align (memory corruption, flash wear-out).
This does not claim the AI improved.

## Notes

- Frozen 32-item baseline is unchanged. Expansion labels are additive.
- Expanded matches are benchmark representativeness, not AI improvement.
- Fault injection, SCA, DMA, cache, secure boot, and root of trust are not reviewed positives on these eight fixtures.
