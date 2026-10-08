# Extraction

Deterministic ingestion into intermediate representations. Architecture (Mermaid) and configuration remain the CanonicalModel path. C/C++ source-code extraction (Task 1.79) stops at a source-code IR plus evidence.

Source-code extraction records observed implementation facts; it does not by itself establish vulnerabilities or security properties.

## Mermaid architecture

`app.extraction.mermaid.parse_mermaid` produces `ArchitectureIR`. `app.extraction.semantic.build_canonical_model` classifies nodes/edges into CanonicalModel. Security fields stay unknown unless closed Mermaid classes (`:::auth_required`, `:::encryption_required`) or existing protocol rules apply. This path is unchanged by Task 1.79.

## Configuration

`build_configuration_model` maps an explicit configuration artifact into a CanonicalModel for drift comparison.

Task 1.93 evaluated IdentityBinding as a future alignment input. Task 1.94 consumes optional bindings as an explicit overlay below L1/L2; `build_configuration_model` still does not map them into CanonicalModel entities.

## C/C++ source-code IR

Entry: `extract_source_tree(root)` / `analyze_source_tree(root)` in `app.extraction.source_code`.

The extractor is lexical/structural (regex + comment/string masking). It is not a compiler, not a full AST, and not CanonicalModel mapping.

### Supported (explicit only)

- Function definitions with a following `{`, including parent translation-unit identity, line ranges, contained interface/call/operation IDs, and explicit structural parent (namespace/class/struct/file)
- Translation units, headers, namespaces, classes, structs, and enums with brace ranges and parent_id
- Unique exact-identifier declaration/definition links; overloads stay unresolved
- `#include` tokens, with local path resolution only when exactly one matching file exists in the artifact
- Network endpoint operations (`socket`/`bind`/`listen`/`accept`/`connect`) with containing function and explicit address/port/protocol literals only when present in that call
- Peripheral ownership context for SPI/I2C/UART/JTAG/GPIO/DMA/MMIO
- Flash/firmware/bootloader operations with containing function and explicit target tokens
- String/macro constants only when they are arguments of a recognized operation
- Same-file syntactic calls `name(` with caller function ID
- Explicit `char` / `uint8_t` / `unsigned char` arrays with a numeric size
- Same-file syntactic calls `name(`
- `#include` headers
- Network APIs: `socket`, `bind`, `listen`, `accept`, `connect` (not `SSL_connect`)
- Protocol tokens: `mqtt*`, `http_*`, `https*`
- Interface tokens: `uart`/`serial`, `spi*`, `i2c*`, `jtag`/`debug_probe`, `gpio*`, `dma*`
- MMIO: `volatile` integer register objects and `#define` names containing `REG` or `MMIO`
- Security-relevant API *usages*: `strcpy`/`memcpy`/`malloc`, `SSL_*`/`TLS_*`, `AES_*`/`SHA*`, `authenticate`, `flash_erase`/`flash_write`, identifier `secure_boot*`

### Unsupported / unresolved

- Macros that hide calls, K&R definitions, templates, lambdas
- Interprocedural data flow, taint, or exploitability
- Inferring SPI→DMA, JTAG/UART→fault injection, MCU→root of trust, firmware update→secure boot, crypto→side-channel, `strcpy`→overflow, `SSL_connect`→encrypted=enabled
- Arbitrary pointer writes as MMIO
- Tokens that appear only in comments or string literals

### Evidence

Every fact cites `Evidence` with `source_type=source_code`, `extraction_method=static_analysis`, a path relative to the artifact root, line range, and a short excerpt. IDs are hashes/normalized names, not UUIDs. Two runs over identical sources yield identical IR.

### Example

`handle_request` calling `mqtt_publish(...)` yields a `SourceCall` `handle_request -> mqtt_publish` plus a protocol indicator `mqtt`, each with source evidence. That is not a confirmed MQTT vulnerability.

### Known limitations

Lexical matching can miss unusual formatting and can still collide on unusual identifiers. Confidence is conservative. Do not treat this IR as architecture or as a security verdict.

## SourceCodeIR → CanonicalModel

`build_source_code_canonical_model(ir)` maps **explicit** SourceCodeIR facts into CanonicalModel. It does not run threat generation, attack trees, tests, TROPIC, or AI. It does not use Mermaid protocol-encryption rules.

The source-code mapper represents observed implementation facts in the canonical security model; it does not independently establish exploitability or security correctness.

### Supported mappings

- One software `Component` for the analyzed tree (`privilege`/`trust` = unknown)
- Interface indicators: UART/JTAG → physical; SPI/I2C/GPIO → peripheral; socket APIs → network; DMA/MMIO → memory
- Protocol indicators MQTT/HTTP/HTTPS → network interfaces with `protocol` set; `authenticated`/`encrypted`/`exposure` stay unknown
- `flash_erase`/`flash_write` → a flash `DataStore` (encryption unknown) and a conservative component→store DataFlow
- Evidence IDs are copied from SourceCodeIR; entity IDs are deterministic (`src_cmp_`, `src_iface_`, `src_ds_`)

### Unsupported inference

Functions stay in SourceCodeIR (not one Component per function). Calls do not become network DataFlows without both endpoints. HTTPS does not set `encrypted=enabled`. `SSL_connect`/`strcpy`/JTAG/UART/SPI do not become authentication, overflows, fault injection, DMA, secure boot, or root of trust.

### Attack-surface compatibility

The mapped model is schema-compatible with `detect_attack_surfaces`. Surfaces are interaction points, not vulnerabilities. Gateway Mermaid baselines are unchanged.

## Source-code security analysis (Task 1.81)

`analyze_source_code(root)` runs:

`C/C++ → SourceCodeIR → CanonicalModel → detect_attack_surfaces → generate_threats → generate_attack_trees → generate_security_tests`

It reuses the same deterministic generators as the Mermaid architecture path. It does not execute tests or call an LLM.

## Architecture ↔ C/C++ alignment (Task 1.82)

Raw Mermaid IDs and source-code IDs are different representations of the same kinds of facts. `align_canonical_models` binds only unambiguous protocol/type, storage semantics, normalized names, or exact IDs, then `compare_aligned_drift` reuses `compare_drift`.

A difference in representation is not implementation drift. A drift finding requires an aligned entity, an explicitly established expected property, an explicitly established observed property, and evidence for both sides.

UNKNOWN implementation properties do not create drift (`UNKNOWN != DISABLED`). Unmatched entities are recorded as unmatched, not findings (`missing != contradicted`). Source code remains implementation evidence. Compared fields are protocol, interface type, authentication, encryption, exposure, component privilege, and datastore encryption. Threat/surface/tree/test counts are not drift.

Task 1.83 measures this boundary (`evaluate_source_alignment_gap`). It does not add matching rules. Deterministic alignment is intentionally conservative. Unmatched entities and UNKNOWN properties reduce drift observability, but they are not themselves evidence of insecurity.

Task 1.84 records the semantic alignment contract (`evaluate_semantic_alignment_contract`) in the evaluation layer only. It does not change `source_alignment.py` or `compare_drift`.

Task 1.85 adds bounded Level-3 rules beside that baseline (`align_contextual_models`). It implements only SPI/I2C flow↔interface and hierarchy-aware interface pairing. It does not constitute general semantic alignment.

Task 1.87 expands SourceCodeIR with function ownership, network/peripheral/storage operation context, associated protocol/port/device constants, and same-file calls. Canonical mapping, alignment, and threat/surface generators do not consume these fields.

Task 1.91 evaluates the next implementation artifact. Decision: ARTIFACT_CONTRACT_GAP. Expand existing JSON configuration with explicit architecture↔implementation identity bindings; do not add matcher rules against the current C/C++ fixtures.

Source code is implementation evidence. Extracted facts and generated candidate threats are not vulnerability findings. UNKNOWN authentication, encryption, and exposure remain unknown. Generated tests stay specifications with `status=not_run`.
