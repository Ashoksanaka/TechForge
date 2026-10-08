from __future__ import annotations

import os
from pathlib import Path

from app.knowledge.tropic.errors import TropicOverlayError

_ENV = "TECHGIUM_TROPIC_DIR"
_STIX = Path("mitre") / "emb3d-stix-2.0.1.json"


def is_tropic_root(path: Path) -> bool:
    return (
        path.is_dir()
        and (path / "catalog-mitre").is_dir()
        and (path / "dicts").is_dir()
        and (path / _STIX).is_file()
    )


def tropic_dir(explicit: Path | None = None) -> Path:
    if explicit is not None:
        resolved = explicit.resolve()
        if not is_tropic_root(resolved):
            raise TropicOverlayError(
                f"TROPIC root is missing catalog-mitre, dicts, or {_STIX}: {resolved}"
            )
        return resolved
    env = os.environ.get(_ENV)
    if env:
        resolved = Path(env).resolve()
        if not is_tropic_root(resolved):
            raise TropicOverlayError(
                f"{_ENV} is set but is not a TROPIC root ({resolved})"
            )
        return resolved
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "tropic-adf"
        if is_tropic_root(candidate):
            return candidate
        if is_tropic_root(parent):
            return parent
    raise TropicOverlayError(
        "TROPIC repository not found; set TECHGIUM_TROPIC_DIR or keep tropic-adf next to the project"
    )
