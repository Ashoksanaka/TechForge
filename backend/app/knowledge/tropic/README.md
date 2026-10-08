# TROPIC / EMB3D knowledge overlay

This package is a **read-only knowledge overlay** over the cloned ORSHIN/TROPIC repository (`tropic-adf/`). It is not an architecture dataset and is not part of CanonicalModel construction.

The deterministic pipeline (attack surfaces, STRIDE, EMB3D drafts, attack trees, security tests, validation, drift) must not import this package. Overlay queries answer:

> What TROPIC/EMB3D knowledge is associated with this label or ID?

They do not generate or rewrite threats.

## Why an overlay

TROPIC `catalog-mitre` records are AttackDefense (AD) catalog entries: attack narratives, defense policies, surface/vector taxonomies, and attacker models. They do **not** contain components, interfaces, data flows, trust boundaries, or attack trees.

`surf` is a taxonomy / device-property mapping. It is **not** our `AttackSurface`, `Interface`, or `Component`.

`vect` is an attack-vector taxonomy. It is **not** an `AttackTreeNode`, `SecurityTest`, or internal threat category.

`model` is attacker capability (Remote, MitM, Physical). It is **not** our CanonicalModel.

CVE / CWE / CAPEC remain external references. They are not internal `Threat.id` values.

## ADF → EMB3D join

Source of truth is `dicts/*.yaml` (and TROPIC `check_tool.py` / visualization), not the README paragraph that swaps PID and TID.

```text
ADF surf label
    → casefold name / alias in dicts/<catalog>.yaml surf
    → optional integer pid
    → PID-{n}

ADF vect label
    → casefold name / alias in dicts/<catalog>.yaml vect
    → optional integer tid
    → TID-{n}
```

One AD may map to multiple PIDs and TIDs. Multiple labels may collapse to the same ID. Labels without a pid/tid are kept as taxonomy text; the record still must resolve at least one PID and one TID.

Some mappings are **reviewed overlays**, not semantic identity. Many physical/crypto surfaces collapse to `PID-11` (device includes a microprocessor). BLE `Session` maps to `PID-41` (remote network services). Treat those as expert links, not architecture facts.

Every dictionary PID/TID is checked against bundled `mitre/emb3d-stix-2.0.1.json`. Missing IDs fail load; they are not dropped.

## Provenance

Each overlay record keeps:

- repository-relative source file (`catalog-mitre/bt.yaml`)
- source record id (YAML key, e.g. `knob`)
- catalog name (`bt`, `physical`, `software`, `fido`)
- `source_type=tropic_ad`

Stable overlay id is `{catalog}:{record_id}` (e.g. `bt:knob`).

## Licensing

TROPIC is MIT (Copyright 2024 Daniele Antonioli; 2025 Tropic Square). Bundled EMB3D STIX is MITRE catalog data. Preserve notices if redistributing; do not treat MITRE terms as identical to the TROPIC MIT license.

## Expected dataset statistics

Statistics are **computed** at load time from `catalog-mitre` + dictionary join + STIX. Reconnaissance of the current clone:

- 120 AD records
- 120 records with at least one PID
- 120 records with at least one TID
- 0 dictionary PIDs/TIDs missing from STIX

Do not hard-code those numbers in the loader.

## API

```python
from app.knowledge.tropic import load_tropic_overlay

overlay = load_tropic_overlay()
overlay.get_record("bt:knob")
overlay.find_by_pid("PID-11")
overlay.find_by_tid("TID-411")
overlay.stats()
```

No FastAPI routes. No network. No LLM.
