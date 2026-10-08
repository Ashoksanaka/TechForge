from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from app.knowledge.tropic import TropicOverlayError, load_tropic_overlay
from app.knowledge.tropic.dictionaries import load_dictionaries
from app.knowledge.tropic.stix import load_stix_index

PACKAGE_ROOT = Path(__file__).resolve().parents[3] / "app" / "knowledge" / "tropic"
FORBIDDEN_IMPORTS = (
    "app.model.canonical",
    "app.model.entities",
    "app.model.threats",
    "app.security.attack_surface",
    "app.security.threats",
    "from app.model",
)


@pytest.fixture(scope="module")
def overlay():
    return load_tropic_overlay()


def test_catalog_mitre_loads_120_records(overlay) -> None:
    assert overlay.stats().total_ad_records == 120
    assert len(overlay.get_all_records()) == 120


def test_every_record_has_pid_and_tid(overlay) -> None:
    stats = overlay.stats()
    assert stats.records_with_pid == stats.total_ad_records
    assert stats.records_with_tid == stats.total_ad_records
    for record in overlay.get_all_records():
        assert record.pids
        assert record.tids
        assert all(pid.startswith("PID-") for pid in record.pids)
        assert all(tid.startswith("TID-") for tid in record.tids)


def test_dictionary_ids_exist_in_bundled_stix(overlay) -> None:
    tropic = _tropic()
    dictionaries = load_dictionaries(tropic)
    stix = load_stix_index(tropic)
    pids = {pid for dictionary in dictionaries.values() for pid in dictionary.referenced_pids()}
    tids = {tid for dictionary in dictionaries.values() for tid in dictionary.referenced_tids()}
    missing_pids = sorted(pid for pid in pids if not stix.contains(pid))
    missing_tids = sorted(tid for tid in tids if not stix.contains(tid))
    assert missing_pids == []
    assert missing_tids == []
    assert overlay.stats().missing_pids == 0
    assert overlay.stats().missing_tids == 0


def test_surf_maps_to_pid_not_tid() -> None:
    tropic = _tropic()
    data = yaml.safe_load((tropic / "dicts" / "bt.yaml").read_text())
    for name, meta in data["surf"].items():
        assert "tid" not in meta, name
    for name, meta in data["vect"].items():
        assert "pid" not in meta, name


def test_vect_maps_to_tid_not_pid() -> None:
    tropic = _tropic()
    for catalog in ("bt", "physical", "software", "fido"):
        data = yaml.safe_load((tropic / "dicts" / f"{catalog}.yaml").read_text())
        assert all("tid" not in meta for meta in data["surf"].values())
        assert all("pid" not in meta for meta in data["vect"].values())


def test_alias_resolution_bc_to_pid_11(overlay) -> None:
    knob = overlay.get_record("bt:knob")
    assert knob is not None
    assert "BC" in knob.surface_labels
    assert "PID-11" in knob.pids


def test_one_to_many_mappings_preserved(overlay) -> None:
    knob = overlay.get_record("bt:knob")
    assert knob is not None
    assert set(knob.pids) >= {"PID-11", "PID-41", "PID-4113"}
    assert set(knob.tids) >= {"TID-411", "TID-317"}


def test_many_to_one_pid_11_preserved(overlay) -> None:
    pid11 = overlay.find_by_pid("PID-11")
    catalogs = {record.provenance.catalog for record in pid11}
    names = {record.id for record in pid11}
    assert "physical" in catalogs
    assert len(names) > 1
    assert "bt:knob" in names


def test_knob_emb3d_ids(overlay) -> None:
    knob = overlay.get_record("bt:knob")
    assert knob is not None
    assert knob.attack.startswith("Key Negotiation of Bluetooth")
    assert knob.provenance.source_file == "catalog-mitre/bt.yaml"
    assert knob.provenance.source_type == "tropic_ad"
    assert set(knob.pids) == {"PID-11", "PID-41", "PID-4113"}
    assert set(knob.tids) == {"TID-317", "TID-411"}
    assert overlay.emb3d_object("PID-11") is not None
    assert overlay.emb3d_object("TID-411") is not None


def test_fw_verif_skip_mapping(overlay) -> None:
    record = overlay.get_record("software:fw_verif_skip")
    assert record is not None
    assert "PID-21" in record.pids
    assert "TID-105" in record.tids


def test_time_khandles_tid_330(overlay) -> None:
    record = overlay.get_record("fido:time_khandles")
    assert record is not None
    assert "TID-330" in record.tids


def test_overlay_modules_do_not_import_canonical_model() -> None:
    for path in PACKAGE_ROOT.glob("*.py"):
        text = path.read_text()
        for forbidden in FORBIDDEN_IMPORTS:
            assert forbidden not in text, f"{path.name} references {forbidden}"


def test_overlay_records_are_not_canonical_threats(overlay) -> None:
    from app.knowledge.tropic.models import TropicAdRecord
    from app.model.threats import Threat

    record = overlay.get_record("bt:knob")
    assert isinstance(record, TropicAdRecord)
    assert not isinstance(record, Threat)
    assert "framework" not in record.model_dump()


def _tropic() -> Path:
    from app.knowledge.tropic.paths import tropic_dir

    return tropic_dir()
