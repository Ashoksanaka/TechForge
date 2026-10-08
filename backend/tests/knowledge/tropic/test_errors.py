from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml

from app.knowledge.tropic import TropicOverlayError, clear_tropic_overlay_cache, load_tropic_overlay
from app.knowledge.tropic.paths import tropic_dir


def _copy_tropic(tmp_path: Path) -> Path:
    src = tropic_dir()
    dest = tmp_path / "tropic-adf"
    shutil.copytree(src / "catalog-mitre", dest / "catalog-mitre")
    shutil.copytree(src / "dicts", dest / "dicts")
    shutil.copytree(src / "mitre", dest / "mitre")
    return dest


def test_missing_tropic_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TECHGIUM_TROPIC_DIR", str(tmp_path / "missing"))
    clear_tropic_overlay_cache()
    with pytest.raises(TropicOverlayError, match="TECHGIUM_TROPIC_DIR"):
        load_tropic_overlay()


def test_missing_catalog_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = _copy_tropic(tmp_path)
    (dest / "catalog-mitre" / "bt.yaml").unlink()
    monkeypatch.setenv("TECHGIUM_TROPIC_DIR", str(dest))
    clear_tropic_overlay_cache()
    with pytest.raises(TropicOverlayError, match="Missing catalog-mitre"):
        load_tropic_overlay()


def test_malformed_ad_missing_attack(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = _copy_tropic(tmp_path)
    path = dest / "catalog-mitre" / "bt.yaml"
    data = yaml.safe_load(path.read_text())
    first = next(iter(data))
    del data[first]["a"]
    path.write_text(yaml.safe_dump(data))
    monkeypatch.setenv("TECHGIUM_TROPIC_DIR", str(dest))
    clear_tropic_overlay_cache()
    with pytest.raises(TropicOverlayError, match="missing attack"):
        load_tropic_overlay()


def test_dictionary_pid_missing_from_stix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = _copy_tropic(tmp_path)
    path = dest / "dicts" / "bt.yaml"
    data = yaml.safe_load(path.read_text())
    data["surf"]["Application-level Software Present"]["pid"] = 9999
    path.write_text(yaml.safe_dump(data))
    monkeypatch.setenv("TECHGIUM_TROPIC_DIR", str(dest))
    clear_tropic_overlay_cache()
    with pytest.raises(TropicOverlayError, match="missing from bundled STIX"):
        load_tropic_overlay()


def test_invalid_stix_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = _copy_tropic(tmp_path)
    (dest / "mitre" / "emb3d-stix-2.0.1.json").write_text("{not json")
    monkeypatch.setenv("TECHGIUM_TROPIC_DIR", str(dest))
    clear_tropic_overlay_cache()
    with pytest.raises(TropicOverlayError, match="Invalid STIX"):
        load_tropic_overlay()


def test_stix_missing_id_on_joined_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = _copy_tropic(tmp_path)
    stix_path = dest / "mitre" / "emb3d-stix-2.0.1.json"
    bundle = json.loads(stix_path.read_text())
    bundle["objects"] = [
        obj
        for obj in bundle["objects"]
        if obj.get("x_mitre_emb3d_property_id") != "PID-11"
    ]
    stix_path.write_text(json.dumps(bundle))
    monkeypatch.setenv("TECHGIUM_TROPIC_DIR", str(dest))
    clear_tropic_overlay_cache()
    with pytest.raises(TropicOverlayError, match="PID-11"):
        load_tropic_overlay()
