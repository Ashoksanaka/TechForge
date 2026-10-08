from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from app.knowledge.tropic.errors import TropicOverlayError

CATALOGS = ("bt", "physical", "software", "fido")


def format_pid(value: int) -> str:
    return f"PID-{value}"


def format_tid(value: int) -> str:
    return f"TID-{value}"


def normalize_emb3d_id(value: str, prefix: str) -> str:
    text = value.strip()
    upper = text.upper()
    if upper.startswith(prefix):
        return f"{prefix}{text[len(prefix):]}"
    if text.isdigit():
        return f"{prefix}{text}"
    raise TropicOverlayError(f"Invalid {prefix.rstrip('-')} identifier: {value!r}")


class CatalogDictionary:
    def __init__(
        self,
        catalog: str,
        source_file: str,
        surf_pid: dict[str, int],
        vect_tid: dict[str, int],
        surf_groups: dict[str, frozenset[str]] | None = None,
        vect_groups: dict[str, frozenset[str]] | None = None,
    ) -> None:
        self.catalog = catalog
        self.source_file = source_file
        self._surf_pid = surf_pid
        self._vect_tid = vect_tid
        self._surf_groups = surf_groups or {}
        self._vect_groups = vect_groups or {}

    def pid_for_surface(self, label: str) -> str | None:
        pid = self._surf_pid.get(_key(label))
        return format_pid(pid) if pid is not None else None

    def tid_for_vector(self, label: str) -> str | None:
        tid = self._vect_tid.get(_key(label))
        return format_tid(tid) if tid is not None else None

    def referenced_pids(self) -> set[str]:
        return {format_pid(v) for v in self._surf_pid.values()}

    def referenced_tids(self) -> set[str]:
        return {format_tid(v) for v in self._vect_tid.values()}

    def equivalent_surface_keys(self, label: str) -> set[str]:
        key = _key(label)
        return set(self._surf_groups.get(key, {key}))

    def equivalent_vector_keys(self, label: str) -> set[str]:
        key = _key(label)
        return set(self._vect_groups.get(key, {key}))


def load_dictionaries(root: Path) -> dict[str, CatalogDictionary]:
    dicts_dir = root / "dicts"
    loaded: dict[str, CatalogDictionary] = {}
    for catalog in CATALOGS:
        path = dicts_dir / f"{catalog}.yaml"
        if not path.is_file():
            raise TropicOverlayError(f"Missing TROPIC dictionary: {path}")
        loaded[catalog] = _parse_dictionary(catalog, path)
    return loaded


def _parse_dictionary(catalog: str, path: Path) -> CatalogDictionary:
    try:
        data = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        raise TropicOverlayError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise TropicOverlayError(f"TROPIC dictionary must be a mapping: {path}")
    surf = data.get("surf")
    vect = data.get("vect")
    if not isinstance(surf, dict) or not isinstance(vect, dict):
        raise TropicOverlayError(f"Dictionary {path} must contain surf and vect mappings")
    surf_pid = _index_ids(surf, "pid", path, "surf")
    vect_tid = _index_ids(vect, "tid", path, "vect")
    return CatalogDictionary(
        catalog=catalog,
        source_file=f"dicts/{catalog}.yaml",
        surf_pid=surf_pid,
        vect_tid=vect_tid,
        surf_groups=_index_groups(surf, path, "surf"),
        vect_groups=_index_groups(vect, path, "vect"),
    )


def _index_ids(section: dict[str, Any], field: str, path: Path, kind: str) -> dict[str, int]:
    index: dict[str, int] = {}
    for name, meta in section.items():
        if not isinstance(name, str) or not name.strip():
            raise TropicOverlayError(f"Invalid {kind} name in {path}: {name!r}")
        if not isinstance(meta, dict):
            raise TropicOverlayError(f"Invalid {kind} entry {name!r} in {path}")
        if field not in meta:
            continue
        raw = meta[field]
        if not isinstance(raw, int) or isinstance(raw, bool):
            raise TropicOverlayError(f"{kind} {name!r} in {path} has invalid {field}: {raw!r}")
        keys = [_key(name)]
        aliases = meta.get("alias") or []
        if not isinstance(aliases, list):
            raise TropicOverlayError(f"{kind} {name!r} in {path} has invalid alias list")
        for alias in aliases:
            if alias is None:
                continue
            keys.append(_key(str(alias)))
        for key in keys:
            existing = index.get(key)
            if existing is not None and existing != raw:
                raise TropicOverlayError(
                    f"Conflicting {field} for {kind} label {key!r} in {path}: {existing} vs {raw}"
                )
            index[key] = raw
    return index


def _index_groups(section: dict[str, Any], path: Path, kind: str) -> dict[str, frozenset[str]]:
    groups: dict[str, frozenset[str]] = {}
    for name, meta in section.items():
        if not isinstance(name, str) or not name.strip():
            raise TropicOverlayError(f"Invalid {kind} name in {path}: {name!r}")
        if not isinstance(meta, dict):
            raise TropicOverlayError(f"Invalid {kind} entry {name!r} in {path}")
        aliases = meta.get("alias") or []
        if not isinstance(aliases, list):
            raise TropicOverlayError(f"{kind} {name!r} in {path} has invalid alias list")
        keys = [_key(name), *(_key(str(alias)) for alias in aliases if alias is not None)]
        frozen = frozenset(keys)
        for key in keys:
            groups[key] = frozen
    return groups


def label_key(label: str) -> str:
    return _key(label)


def _key(label: str) -> str:
    return " ".join(label.strip().casefold().split())
