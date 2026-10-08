from __future__ import annotations

import os
from pathlib import Path

_ENV = "TECHGIUM_KNOWLEDGE_DIR"


def is_project_knowledge_dir(path: Path) -> bool:
    return (
        (path / "stride" / "stride.json").is_file()
        or (path / "emb3d" / "emb3d.json").is_file()
        or (path / "protocols" / "protocols.json").is_file()
    )


def project_knowledge_dir() -> Path:
    env = os.environ.get(_ENV)
    if env:
        return Path(env)
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "knowledge"
        if is_project_knowledge_dir(candidate):
            return candidate
    return Path("/knowledge")
