# Ground-truth coverage gap

Offline measurement of how much of the existing deterministic and TROPIC threat space the 32-item reviewed slice represents. Not a winner and not detection quality.

schema=ground_truth_coverage_v1 repeatable=True passed=True
concept_family_coverage=0.7692307692307693 threat_instance_coverage=0.8333333333333334
scenario_coverage=0.875 embedded_concept_coverage=0.375
families covered=11 partial=3 uncovered=10 not_evaluated=1

## 1. What the 32-item GT slice covers well

elevation_of_privilege, firmware_authenticity, firmware_integrity, firmware_update, http_exposure, https_exposure, jtag_debug, mqtt_exposure, mqtt_spoofing, spi_i2c_peripheral, uart_console

## 2. What it only partially covers

fault_injection, firmware_verification, unknown_security_inference

## 3. Uncovered deterministic/TROPIC embedded concepts

bus_tampering, cache, cryptographic_weakness, denial_of_service, dma, information_disclosure, memory_corruption, physical_tampering, root_of_trust, side_channel

## 4. Task 1.70 live proposals in uncovered families

- [control] Physical fault injection on Gateway MCU to bypass security controls family=fault_injection alias=uncovered_concept
- [control] Side-channel analysis on Gateway MCU to extract cryptographic keys family=side_channel alias=uncovered_concept
- [control] Denial of Service on Sensor Handler via malformed inputs family=denial_of_service alias=uncovered_concept
- [control] Memory corruption and arbitrary code execution in Sensor Handler family=memory_corruption alias=uncovered_concept
- [tropic] Fault Injection Attack on MCU to Bypass Security Controls family=fault_injection alias=uncovered_concept
- [tropic] Denial of Service on Sensor Handler via Malformed Sensor Input family=denial_of_service alias=uncovered_concept
- [tropic] Bootloader Buffer Overflow leading to Arbitrary Code Execution family=memory_corruption alias=uncovered_concept
- [control] Denial of Service on Firmware Update Manager family=denial_of_service alias=uncovered_concept
- [control] Information Disclosure of Firmware Binaries via Update Interface family=information_disclosure alias=uncovered_concept
- [control] Flash Memory Wear-out and Denial of Service family=denial_of_service alias=uncovered_concept
- [tropic] JTAG interface reactivation on MCU via physical fault injection family=fault_injection alias=uncovered_concept
- [tropic] Instruction skip fault injection on MCU to bypass UART console authentication family=fault_injection alias=uncovered_concept

## 5. TROPIC concept families outside reviewed GT positives

bus_tampering, cache, cryptographic_weakness, dma, fault_injection, firmware_verification, memory_corruption, root_of_trust, side_channel

## 6. Sufficiency for evaluating live Gemini broadly

The reviewed slice is a narrow protocol/debug/firmware-exposure benchmark. It is not sufficient to score live Gemini proposals whose primary families are fault injection, side-channel, denial of service, or memory corruption. This is a measured gap, not a recommendation to change the catalog.

## Expected embedded questions

- jtag: covered
- uart: covered
- spi_i2c: covered
- firmware_integrity_update: covered
- firmware_verification: partially_covered
- fault_injection: partially_covered
- side_channel_sca: uncovered
- buffer_overflow_memory_corruption: uncovered
- dma: uncovered
- cache: uncovered
- secure_boot: not_evaluated
- root_of_trust: uncovered
- cryptographic_weaknesses: uncovered
- physical_tampering: uncovered
- denial_of_service: uncovered

## CONTROL vs TROPIC live mapping

- [control] Physical fault injection on Gateway MCU to bypass security controls family=fault_injection coverage=uncovered_concept strict=not_evaluable alias=uncovered_concept refs=0
- [control] Side-channel analysis on Gateway MCU to extract cryptographic keys family=side_channel coverage=uncovered_concept strict=not_evaluable alias=uncovered_concept refs=0
- [control] Denial of Service on Sensor Handler via malformed inputs family=denial_of_service coverage=uncovered_concept strict=not_evaluable alias=uncovered_concept refs=0
- [control] Memory corruption and arbitrary code execution in Sensor Handler family=memory_corruption coverage=uncovered_concept strict=not_evaluable alias=uncovered_concept refs=0
- [tropic] Fault Injection Attack on MCU to Bypass Security Controls family=fault_injection coverage=uncovered_concept strict=not_evaluable alias=uncovered_concept refs=2
- [tropic] Denial of Service on Sensor Handler via Malformed Sensor Input family=denial_of_service coverage=uncovered_concept strict=not_evaluable alias=uncovered_concept refs=1
- [tropic] Bootloader Buffer Overflow leading to Arbitrary Code Execution family=memory_corruption coverage=uncovered_concept strict=not_evaluable alias=uncovered_concept refs=1
- [control] Denial of Service on Firmware Update Manager family=denial_of_service coverage=uncovered_concept strict=not_evaluable alias=uncovered_concept refs=0
- [control] Information Disclosure of Firmware Binaries via Update Interface family=information_disclosure coverage=uncovered_concept strict=not_evaluable alias=uncovered_concept refs=0
- [control] Flash Memory Wear-out and Denial of Service family=denial_of_service coverage=uncovered_concept strict=not_evaluable alias=uncovered_concept refs=0
- [control] Unauthorized MCU control and memory access via JTAG interface family=jtag_debug coverage=framework_mismatch strict=not_evaluable alias=framework_mismatch refs=0
- [control] Malicious command injection and firmware tampering on MCU via UART console family=uart_console coverage=reviewed_alias strict=not_evaluable alias=alias_match refs=0
- [tropic] JTAG interface reactivation on MCU via physical fault injection family=fault_injection coverage=uncovered_concept strict=not_evaluable alias=uncovered_concept refs=1
- [tropic] Instruction skip fault injection on MCU to bypass UART console authentication family=fault_injection coverage=uncovered_concept strict=not_evaluable alias=uncovered_concept refs=1

## Notes

- Benchmark coverage of the 32-item reviewed slice against deterministic threats, TROPIC catalog families, and stored Task 1.70 proposals.
- Descriptive coverage only. Uncovered concepts stay uncovered and are not converted to false positives.
- TROPIC records are not ground truth. Live alias matches are reviewed-concept coverage, not confirmed detections.
