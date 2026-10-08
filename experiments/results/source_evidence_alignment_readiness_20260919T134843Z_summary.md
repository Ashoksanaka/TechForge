# Source-evidence alignment readiness (Task 1.88)

schema=source_evidence_alignment_readiness_v1 repeatable=True

## Frozen baseline

L1/L2 matches=MQTT, JTAG, UART, Flash total=4 drift=0 L3=0.

## Did Task 1.87 make any gap safely alignable?

No. Function ownership and call edges make operations locatable, but they do not create a unique architecture-component ↔ source-component correspondence.

## SPI/I2C

No. Function ownership locates spi_transfer/i2c_master_write inside handle_request and their own definitions, but that does not bind architecture Handler or Sensor to a unique source component. The Task 1.85 rule remains blocked on missing Level-1/2 endpoint alignment. A new rule from protocol word or handle_* naming would not stay bounded.

## Firmware / Update

firmware_update calls flash_write; flash is already L2-aligned as a datastore. That call does not identify Firmware Update Manager or the Update interface. Function naming is not identity. Secure boot and root of trust are not inferred.

## HTTP / HTTPS

Architecture has no HTTP or HTTPS interface. Source has both http_get and https_connect. They cannot be aligned to gateway MQTT. HTTPS is not treated as disabled and does not set encryption.

## Flows

Same-file calls (handle_request→spi_transfer) are not architecture flows (Handler→Sensor). Both endpoints cannot be safely aligned, so calls must not become flow matches.

## Recommendation

new_alignment_rule_justified=False
richer evidence is still insufficient for safe deterministic alignment. handle_request contains MQTT, UART, JTAG, SPI, I2C, DMA, GPIO, flash, and HTTP operations, so function containment is not a unique Handler chain. SPI/I2C still lack a Level-1/2 component endpoint. Names and protocol words remain prohibited as sole identity.
or=collect_more_evidence

## Gaps

- [architecture] Handler: granularity_or_representation_mismatch
- [architecture] Update: granularity_or_representation_mismatch
- [architecture] MCU: unsafe_to_infer
- [architecture] JTAG/UART/MQTT components: granularity_or_representation_mismatch
- [architecture] Update firmware interface: richer_evidence_still_required
- [architecture] SPI/I2C flows: richer_evidence_still_required
- [architecture] generic flows: granularity_or_representation_mismatch
- [source] software component: granularity_or_representation_mismatch
- [source] DMA: unsafe_to_infer
- [source] GPIO: richer_evidence_still_required
- [source] I2C: richer_evidence_still_required
- [source] MMIO: unsafe_to_infer
- [source] HTTP: unsafe_to_infer
- [source] HTTPS: unsafe_to_infer
- [source] SPI: richer_evidence_still_required
- [source] NETWORK: richer_evidence_still_required
- [source] firmware-related evidence: granularity_or_representation_mismatch

## Notes

- Task 1.88 does not implement alignment rules.
- No quality score is computed.
- Prefer unmatched over a false Handler or SPI/I2C correspondence.
