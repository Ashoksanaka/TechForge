# Deterministic threat generation

Converts detected attack surfaces into **candidate** STRIDE and EMB3D threats. A detected surface is not a vulnerability. A generated threat is not confirmed.

## STRIDE

Maps surface category and model facts to Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, and Elevation of Privilege. Not every category is applied to every surface. Elevation requires a known elevated privilege level. Repudiation requires an explicit lack-of-logging/accountability property.

## EMB3D

Uses a small project-local category list (debug/JTAG/UART, firmware update/storage, peripheral bus, memory, physical access). No official EMB3D technique IDs are fabricated.

## UNKNOWN

Unknown authentication or encryption is recorded in `assumptions`. Descriptions must not claim the channel is unauthenticated or unencrypted.

## Severity vs confidence

`severity` is potential impact when the model supports it; otherwise `unknown`. `confidence` is confidence that the item is a plausible **candidate** (~0.6), not that the system is vulnerable.

All generated threats use `status=candidate`. Evidence IDs are reused from the attack surface and target component.
