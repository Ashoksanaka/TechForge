from __future__ import annotations

import json
from pathlib import Path

from app.knowledge.tropic.errors import TropicOverlayError
from app.knowledge.tropic.models import Emb3dObjectRef

_STIX_RELATIVE = Path("mitre") / "emb3d-stix-2.0.1.json"


class Emb3dStixIndex:
    def __init__(self, objects: dict[str, Emb3dObjectRef]) -> None:
        self._objects = objects

    def get(self, emb3d_id: str) -> Emb3dObjectRef | None:
        return self._objects.get(emb3d_id)

    def require(self, emb3d_id: str) -> Emb3dObjectRef:
        found = self.get(emb3d_id)
        if found is None:
            raise TropicOverlayError(f"EMB3D identifier missing from bundled STIX: {emb3d_id}")
        return found

    def contains(self, emb3d_id: str) -> bool:
        return emb3d_id in self._objects


def load_stix_index(root: Path) -> Emb3dStixIndex:
    path = root / _STIX_RELATIVE
    if not path.is_file():
        raise TropicOverlayError(f"Missing bundled EMB3D STIX: {path}")
    try:
        bundle = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise TropicOverlayError(f"Invalid STIX JSON in {path}: {exc}") from exc
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    if not isinstance(objects, list):
        raise TropicOverlayError(f"STIX bundle has no objects list: {path}")
    indexed: dict[str, Emb3dObjectRef] = {}
    for item in objects:
        if not isinstance(item, dict):
            continue
        pid = item.get("x_mitre_emb3d_property_id")
        tid = item.get("x_mitre_emb3d_threat_id")
        emb3d_id: str | None = None
        if isinstance(pid, str) and pid.strip():
            emb3d_id = pid.strip()
        elif isinstance(tid, str) and tid.strip():
            emb3d_id = tid.strip()
        if emb3d_id is None:
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            name = emb3d_id
        description = item.get("description")
        if not isinstance(description, str) or not description.strip():
            description = None
        indexed[emb3d_id] = Emb3dObjectRef(
            id=emb3d_id,
            object_type=str(item.get("type") or "unknown"),
            name=name,
            description=description,
        )
    if not indexed:
        raise TropicOverlayError(f"STIX bundle contains no EMB3D PID/TID objects: {path}")
    return Emb3dStixIndex(indexed)
