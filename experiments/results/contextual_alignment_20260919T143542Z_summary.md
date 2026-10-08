# Bounded Level-3 contextual alignment

schema=contextual_alignment_eval_v1
repeatable=True

Task 1.85 implements only two bounded Level-3 contextual rules. It does not constitute general semantic alignment.

Baseline matched=4 drift=0
Contextual matched=4 newly_aligned=0 ambiguous=0 drift=0

## New Level-3 pairs

- none

## Ambiguous

- none

## Remaining unmatched architecture

- Handler
- JTAG
- MCU
- MQTT
- UART
- Update
- Update__interface

## Remaining unmatched implementation

- src_cmp_embedded_probe
- src_iface_dma
- src_iface_gpio
- src_iface_i2c
- src_iface_mmio
- src_iface_network
- src_iface_proto_http
- src_iface_proto_https
- src_iface_spi

## Notes

- Task 1.85 implements only two bounded Level-3 contextual rules. It does not constitute general semantic alignment.
- Level-3 never overrides Level-1/2 matches.
- SPI/I2C flow alignment requires an existing Level-1/2 component alignment to a flow endpoint.
- UNKNOWN properties still do not create drift. Alignment coverage is not a drift-count objective.
- DMA, HTTP/HTTPS, GPIO, MMIO, MCU, and generic protocol-word flows remain out of scope.
