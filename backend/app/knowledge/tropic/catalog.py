from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from app.knowledge.tropic.dictionaries import CATALOGS
from app.knowledge.tropic.errors import TropicOverlayError
from app.knowledge.tropic.models import TropicDefense, TropicProvenance

REQUIRED_LIST_FIELDS = ("surf", "vect", "model", "tag")


class RawAdRecord:
    def __init__(
        self,
        catalog: str,
        record_id: str,
        source_file: str,
        attack: str,
        defenses: list[TropicDefense],
        surface_labels: list[str],
        vector_labels: list[str],
        attacker_models: list[str],
        tags: list[str],
        cve: list[str],
        cwe: list[str],
        capec: list[str],
        risk: float | None,
        year: int | None,
        provenance: TropicProvenance,
    ) -> None:
        self.catalog = catalog
        self.record_id = record_id
        self.source_file = source_file
        self.attack = attack
        self.defenses = defenses
        self.surface_labels = surface_labels
        self.vector_labels = vector_labels
        self.attacker_models = attacker_models
        self.tags = tags
        self.cve = cve
        self.cwe = cwe
        self.capec = capec
        self.risk = risk
        self.year = year
        self.provenance = provenance


def load_catalog_mitre(root: Path) -> list[RawAdRecord]:
    catalog_dir = root / "catalog-mitre"
    if not catalog_dir.is_dir():
        raise TropicOverlayError(f"Missing catalog-mitre directory: {catalog_dir}")
    records: list[RawAdRecord] = []
    seen: set[str] = set()
    for catalog in CATALOGS:
        path = catalog_dir / f"{catalog}.yaml"
        if not path.is_file():
            raise TropicOverlayError(f"Missing catalog-mitre file: {path}")
        records.extend(_parse_catalog_file(catalog, path, seen))
    return records


def _parse_catalog_file(catalog: str, path: Path, seen: set[str]) -> list[RawAdRecord]:
    try:
        data = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        raise TropicOverlayError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(data, dict) or not data:
        raise TropicOverlayError(f"catalog-mitre file must be a non-empty mapping: {path}")
    source_file = f"catalog-mitre/{catalog}.yaml"
    parsed: list[RawAdRecord] = []
    for record_id, body in data.items():
        if not isinstance(record_id, str) or not record_id.strip():
            raise TropicOverlayError(f"Invalid AD name in {path}: {record_id!r}")
        overlay_id = f"{catalog}:{record_id}"
        if overlay_id in seen:
            raise TropicOverlayError(f"Duplicate TROPIC record id: {overlay_id}")
        seen.add(overlay_id)
        if not isinstance(body, dict):
            raise TropicOverlayError(f"AD {record_id!r} in {path} is not a mapping")
        parsed.append(_parse_ad(catalog, record_id, source_file, path, body))
    return parsed


def _parse_ad(
    catalog: str,
    record_id: str,
    source_file: str,
    path: Path,
    body: dict[str, Any],
) -> RawAdRecord:
    attack = body.get("a")
    if not isinstance(attack, str) or not attack.strip():
        raise TropicOverlayError(f"AD {record_id!r} in {path} is missing attack text 'a'")
    defenses = _parse_defenses(record_id, path, body.get("d"))
    lists = {field: _string_list(record_id, path, field, body.get(field), required=True) for field in REQUIRED_LIST_FIELDS}
    return RawAdRecord(
        catalog=catalog,
        record_id=record_id,
        source_file=source_file,
        attack=attack.strip(),
        defenses=defenses,
        surface_labels=lists["surf"],
        vector_labels=lists["vect"],
        attacker_models=lists["model"],
        tags=lists["tag"],
        cve=_string_list(record_id, path, "cve", body.get("cve"), required=False),
        cwe=_string_list(record_id, path, "cwe", body.get("cwe"), required=False),
        capec=_string_list(record_id, path, "capec", body.get("capec"), required=False),
        risk=_optional_float(record_id, path, body.get("risk")),
        year=_optional_int(record_id, path, body.get("year")),
        provenance=TropicProvenance(
            source_file=source_file,
            record_id=record_id,
            catalog=catalog,
            source_type="tropic_ad",
        ),
    )


def _parse_defenses(record_id: str, path: Path, raw: Any) -> list[TropicDefense]:
    if not isinstance(raw, dict) or not raw:
        raise TropicOverlayError(f"AD {record_id!r} in {path} is missing defenses 'd'")
    defenses: list[TropicDefense] = []
    for policy, mechanisms in raw.items():
        if not isinstance(policy, str) or not policy.strip():
            raise TropicOverlayError(f"AD {record_id!r} in {path} has an invalid defense policy")
        if mechanisms is None:
            mech_list: list[str] = []
        elif isinstance(mechanisms, list):
            mech_list = []
            for item in mechanisms:
                if not isinstance(item, str):
                    raise TropicOverlayError(
                        f"AD {record_id!r} in {path} has a non-string defense mechanism"
                    )
                mech_list.append(item)
        else:
            raise TropicOverlayError(
                f"AD {record_id!r} in {path} defense {policy!r} must map to a list of mechanisms"
            )
        defenses.append(TropicDefense(policy=policy, mechanisms=mech_list))
    return defenses


def _string_list(record_id: str, path: Path, field: str, raw: Any, *, required: bool) -> list[str]:
    if raw is None:
        if required:
            raise TropicOverlayError(f"AD {record_id!r} in {path} is missing required field {field!r}")
        return []
    if not isinstance(raw, list):
        raise TropicOverlayError(f"AD {record_id!r} in {path} field {field!r} must be a list")
    values: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise TropicOverlayError(
                f"AD {record_id!r} in {path} field {field!r} contains a non-string value"
            )
        values.append(item)
    if required and not values:
        raise TropicOverlayError(f"AD {record_id!r} in {path} field {field!r} must not be empty")
    return values


def _optional_float(record_id: str, path: Path, raw: Any) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int | float):
        raise TropicOverlayError(f"AD {record_id!r} in {path} has invalid risk: {raw!r}")
    return float(raw)


def _optional_int(record_id: str, path: Path, raw: Any) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise TropicOverlayError(f"AD {record_id!r} in {path} has invalid year: {raw!r}")
    return raw
