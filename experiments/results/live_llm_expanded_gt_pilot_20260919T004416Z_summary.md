# Live LLM expanded-GT pilot

Same six Task 1.70 arms. Frozen-32 and expanded-52 evaluation of accepted threats only.
Not a winner and not confirmed vulnerability detection.

schema=live_llm_expanded_gt_pilot_v1 status=partially_completed provider=gemini model=gemini-3.5-flash
interval_s=10.0 winner=False
requests=18 http={'200': 3, '429': 15} elapsed_ms min/mean/max=501/3881.4444444444443/33778
gateway_counts_ok=True gateway_context_ok=True invariants_ok=True fido_dma_excluded=True

## Frozen-32 vs expanded-52

- CONTROL frozen TP/FP/NE=0/0/4 expanded TP/FP/NE=0/1/3 evaluated=1 aliases=0 framework_mismatch=0
- TROPIC frozen TP/FP/NE=0/0/0 expanded TP/FP/NE=0/0/0 evaluated=0 aliases=0 framework_mismatch=0
- CONTROL accepted/rejected/provider_failed_arms=4/7/2
- TROPIC accepted/rejected/provider_failed_arms=0/9/3

## Family evaluability (this run)

- jtag_debug: live=0 frozen_evaluable=0 expanded_evaluable=0 still_ne=0
- uart_console: live=0 frozen_evaluable=0 expanded_evaluable=0 still_ne=0
- firmware_update: live=0 frozen_evaluable=0 expanded_evaluable=0 still_ne=0
- denial_of_service: live=2 frozen_evaluable=0 expanded_evaluable=0 still_ne=2
- information_disclosure: live=0 frozen_evaluable=0 expanded_evaluable=0 still_ne=0
- bus_tampering: live=0 frozen_evaluable=0 expanded_evaluable=0 still_ne=0
- fault_injection: live=0 frozen_evaluable=0 expanded_evaluable=0 still_ne=0
- side_channel: live=1 frozen_evaluable=0 expanded_evaluable=1 still_ne=0
- memory_corruption: live=0 frozen_evaluable=0 expanded_evaluable=0 still_ne=0
- firmware_storage: live=1 frozen_evaluable=0 expanded_evaluable=0 still_ne=1

## Arms

### connected_sensor_gateway
TROPIC context: candidates=12 applicable=7 direct=4 conditional=3 not_relevant=5 unresolved=0 leakage=0 ids=['physical:fi_dbg', 'physical:attack_15', 'physical:bus_tampering', 'physical:jtag_reactivation', 'software:boot_cf_sca', 'software:buff_overflow_fi', 'software:code_exe']
- control: status=evaluated skipped=False requests=3 accepted_threats=4 rejected=1 invariant=True
- tropic: status=provider_failed skipped=False requests=3 accepted_threats=0 rejected=3 invariant=True
  - [control] Denial of Service on Firmware Update Manager family=denial_of_service frozen=not_evaluable expanded=not_evaluable reported=not_evaluable closest=gt_csg_fw_update
  - [control] Tampering of Sensor Handler via Malicious MQTT Messages family=unspecified frozen=not_evaluable expanded=not_evaluable reported=not_evaluable closest=gt_csg_spi
  - [control] Side-Channel Analysis on Gateway MCU family=side_channel frozen=not_evaluable expanded=false_positive_candidate reported=false_positive_candidate closest=gt74_csg_sca_mcu
  - [control] Flash Memory Wear-Out leading to permanent Denial of Service family=denial_of_service frozen=not_evaluable expanded=not_evaluable reported=not_evaluable closest=gt74_csg_mqtt_dos

### firmware_update
TROPIC context: candidates=9 applicable=4 direct=3 conditional=1 not_relevant=5 unresolved=0 leakage=0 ids=['software:boot_cf_sca', 'software:code_exe', 'software:fw_verif_skip', 'software:timing_info']
- control: status=provider_failed skipped=False requests=3 accepted_threats=0 rejected=3 invariant=True
- tropic: status=provider_failed skipped=False requests=3 accepted_threats=0 rejected=3 invariant=True

### debug_interfaces
TROPIC context: candidates=8 applicable=4 direct=1 conditional=3 not_relevant=4 unresolved=0 leakage=0 ids=['physical:attack_15', 'physical:fi_dbg', 'physical:jtag_reactivation', 'software:buff_overflow_fi']
- control: status=provider_failed skipped=False requests=3 accepted_threats=0 rejected=3 invariant=True
- tropic: status=provider_failed skipped=False requests=3 accepted_threats=0 rejected=3 invariant=True

## Notes

- Live pilot observations only. Provider availability is not AI quality.
- Ground-truth matches are candidate concepts, not confirmed vulnerabilities.
- TROPIC context is not architecture evidence. This report does not rank models.
- Frozen-32 and expanded-52 scores are both reported. This is not a GT improvement score.
- CONTROL vs TROPIC is descriptive. declared_winner remains false.
