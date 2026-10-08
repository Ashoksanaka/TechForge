from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from app.knowledge.fs import project_knowledge_dir as knowledge_dir


@lru_cache(maxsize=1)
def load_stride_knowledge() -> dict[str, Any]:
    return json.loads((knowledge_dir() / "stride" / "stride.json").read_text())


@lru_cache(maxsize=1)
def load_emb3d_knowledge() -> dict[str, Any]:
    return json.loads((knowledge_dir() / "emb3d" / "emb3d.json").read_text())
