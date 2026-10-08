from __future__ import annotations

import hashlib
import inspect
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.ai.knowledge import architecture_capabilities, retrieve_applicable_tropic_knowledge, retrieve_tropic_knowledge
from app.evaluation.tropic_retrieval_evaluation import _build_model
from app.knowledge.tropic.applicability import TropicApplicabilityDecision, filter_tropic_applicability, tropic_concept_metadata
from app.knowledge.tropic.retrieve import TropicKnowledgeContext, TropicKnowledgeHit
from app.knowledge.tropic.models import TropicProvenance
from app.evaluation.project_evaluation import GATEWAY_SCENARIO_ID

_BACKEND = Path(__file__).resolve().parents[3]
_RETRIEVE_SHA256 = "be497d93b92f4154c051d500d3ee2cacb0d55714c88a533cd5898305f772c900"
_DICTIONARIES_SHA256 = "ee45faa7b36704ae536e7fc95d909a9f89ab678639d183b7ce9c855939cd59df"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_retriever_files_unchanged() -> None:
    assert _sha256(_BACKEND / "app" / "knowledge" / "tropic" / "retrieve.py") == _RETRIEVE_SHA256
    assert _sha256(_BACKEND / "app" / "knowledge" / "tropic" / "dictionaries.py") == _DICTIONARIES_SHA256


def test_applicability_schema_forbids_extra() -> None:
    with pytest.raises(ValidationError):
        TropicApplicabilityDecision(
            record_id="physical:jtag_reactivation",
            classification="direct",
            rationale="x",
            extra_field="no",  # type: ignore[call-arg]
        )


def test_unresolved_is_distinct_from_not_relevant() -> None:
    direct = TropicApplicabilityDecision(record_id="a", classification="direct", rationale="r")
    unresolved = TropicApplicabilityDecision(record_id="b", classification="unresolved", rationale="r")
    rejected = TropicApplicabilityDecision(record_id="c", classification="not_relevant", rationale="r")
    assert unresolved.classification != rejected.classification
    assert direct.supporting_tid_ids == []


def test_gateway_candidates_unchanged_and_jtag_direct() -> None:
    model = _build_model(GATEWAY_SCENARIO_ID)
    candidates = retrieve_tropic_knowledge(model)
    filtered = retrieve_applicable_tropic_knowledge(model)
    assert filtered.candidates.record_ids() == candidates.record_ids()
    by_id = {item.record_id: item.classification for item in filtered.decisions}
    assert by_id["physical:jtag_reactivation"] == "direct"
    assert by_id["physical:bus_tampering"] == "direct"
    for record_id in ("fido:sca_deb", "fido:sca_i2c", "fido:sca_sk_fi", "fido:sca_sk_microecc"):
        assert by_id[record_id] != "direct"
        assert by_id[record_id] == "not_relevant"
    assert by_id["software:bus_contention"] == "not_relevant"
    assert all(item.supporting_tid_ids == [] for item in filtered.decisions)


def test_pid_overlap_alone_is_not_direct() -> None:
    model = _build_model(GATEWAY_SCENARIO_ID)
    provenance = TropicProvenance(source_file="catalog-mitre/fido.yaml", record_id="x", catalog="fido")
    hit = TropicKnowledgeHit(
        record_id="fido:synthetic_pid_only",
        attack="Unrelated product attack",
        pids=["PID-15"],
        tids=["TID-105"],
        provenance=provenance,
        reasons=["matched_emb3d_pid"],
        surface_labels=["Debug Interface"],
        vector_labels=[],
    )
    filtered = filter_tropic_applicability(architecture_capabilities(model), TropicKnowledgeContext(hits=[hit]))
    assert filtered.decisions[0].classification != "direct"
    assert filtered.decisions[0].classification == "not_relevant"


def test_capability_extraction_and_non_inference() -> None:
    gateway = architecture_capabilities(_build_model(GATEWAY_SCENARIO_ID))
    assert gateway.jtag is True
    assert gateway.uart is True
    assert gateway.debug is True
    assert gateway.spi is True
    assert gateway.i2c is True
    assert gateway.peripheral_bus is True
    assert gateway.firmware_update is True
    assert gateway.firmware_storage is True
    assert gateway.nonvolatile_memory is True
    assert gateway.memory is True
    assert gateway.dma is False
    assert gateway.secure_boot is False
    assert gateway.root_of_trust is False
    assert gateway.cryptographic_engine is False
    assert gateway.fault_injection is False
    peripheral = architecture_capabilities(_build_model("peripheral_gateway"))
    assert peripheral.spi is True
    assert peripheral.i2c is True
    assert peripheral.dma is False
    debug = architecture_capabilities(_build_model("debug_interfaces"))
    assert debug.jtag is True
    assert debug.uart is True
    firmware = architecture_capabilities(_build_model("firmware_update"))
    assert firmware.firmware_update is True
    assert firmware.secure_boot is False
    assert firmware.root_of_trust is False


def test_applicability_module_has_no_record_id_switches() -> None:
    from app.knowledge.tropic import applicability as module

    source = inspect.getsource(module)
    assert "record_id ==" not in source
    assert 'record_id == "' not in source
    assert "nvidia" not in source.lower()
    assert "httpx" not in source.lower()


def test_spi_does_not_imply_dma() -> None:
    model = _build_model("peripheral_gateway")
    filtered = retrieve_applicable_tropic_knowledge(model)
    by_id = {item.record_id: item.classification for item in filtered.decisions}
    assert "software:bus_contention" in retrieve_tropic_knowledge(model).record_ids()
    assert by_id["software:bus_contention"] == "not_relevant"
    assert by_id["physical:bus_tampering"] == "direct"
    concepts = " ".join(
        " ".join(item.matched_architecture_concepts)
        for item in filtered.decisions
        if item.record_id == "software:bus_contention"
    )
    assert "dma" not in concepts
    assert any("dma" in item.rationale.lower() for item in filtered.decisions if item.record_id == "software:bus_contention")


def test_physical_extraction_does_not_infer_fi() -> None:
    from app.evaluation.physical_security_fixtures import (
        fixture_emfi,
        fixture_jtag,
        fixture_test_pad,
        fixture_voltage_glitch,
    )

    jtag = architecture_capabilities(fixture_jtag())
    assert jtag.jtag is True
    assert jtag.debug is True
    assert jtag.physical_debug is True
    assert jtag.fault_injection is False
    assert jtag.voltage_glitch is False
    uart_model = _build_model("debug_interfaces")
    uart = architecture_capabilities(uart_model)
    assert uart.uart is True
    assert uart.fault_injection is False
    spi = architecture_capabilities(_build_model("peripheral_gateway"))
    assert spi.spi is True
    assert spi.fault_injection is False
    pads = architecture_capabilities(fixture_test_pad())
    assert pads.test_pad is True
    assert pads.physical_debug is True
    assert pads.physical_access is True
    assert pads.fault_injection is False
    glitch = architecture_capabilities(fixture_voltage_glitch())
    assert glitch.voltage_glitch is True
    assert glitch.fault_injection is True
    assert glitch.jtag is False
    emfi = architecture_capabilities(fixture_emfi())
    assert emfi.fault_injection is True
    assert emfi.voltage_glitch is False
    assert emfi.jtag is False


def test_explicit_fi_direct_and_fido_excluded() -> None:
    from app.evaluation.physical_security_fixtures import SYNTHETIC_INJECTED_RECORD_IDS, fixture_voltage_glitch, fixture_jtag
    from app.evaluation.tropic_applicability_holdout import _hit_from_record
    from app.knowledge.tropic.overlay import load_tropic_overlay

    overlay = load_tropic_overlay()
    hits = TropicKnowledgeContext(
        hits=[_hit_from_record(record) for record_id in SYNTHETIC_INJECTED_RECORD_IDS if (record := overlay.get_record(record_id))]
    )
    glitch = filter_tropic_applicability(architecture_capabilities(fixture_voltage_glitch()), hits, overlay)
    by_id = {item.record_id: item.classification for item in glitch.decisions}
    assert by_id["physical:fi_voltage_instructionskip"] == "direct"
    assert by_id["physical:fi_dbg"] == "direct"
    assert by_id["fido:sca_sk_emfi"] == "not_relevant"
    jtag = filter_tropic_applicability(architecture_capabilities(fixture_jtag()), hits, overlay)
    jtag_ids = {item.record_id: item.classification for item in jtag.decisions}
    assert jtag_ids["physical:fi_voltage_instructionskip"] == "unresolved"
    assert jtag_ids["physical:fi_dbg"] == "conditional"
    assert jtag_ids["physical:fi_voltage_instructionskip"] != "not_relevant"
    assert "fault injection" in jtag.decisions[0].rationale.lower() or "voltage" in " ".join(
        item.rationale.lower() for item in jtag.decisions if item.record_id == "physical:fi_voltage_instructionskip"
    )
    assert all(item.supporting_tid_ids == [] for item in glitch.decisions)


def test_required_capabilities_come_from_surfaces_vectors_tags() -> None:
    provenance = TropicProvenance(source_file="catalog-mitre/physical.yaml", record_id="x", catalog="physical")
    fi_hit = TropicKnowledgeHit(
        record_id="physical:synth_fi",
        attack="The attacker uses fault injection against the chip",
        pids=["PID-15"],
        tids=["TID-105"],
        provenance=provenance,
        reasons=[],
        surface_labels=["Controller Implementation"],
        vector_labels=["Fault Attack", "Voltage Glitching"],
    )
    meta = tropic_concept_metadata(fi_hit, ["Implementation Attack"], "physical")
    assert "fault_injection" in meta.required_capabilities
    assert "voltage_glitch" in meta.required_capabilities
    prose_only = TropicKnowledgeHit(
        record_id="physical:synth_prose",
        attack="The attacker uses fault injection against the chip",
        pids=[],
        tids=[],
        provenance=provenance,
        reasons=[],
        surface_labels=["MCU"],
        vector_labels=[],
    )
    prose_meta = tropic_concept_metadata(prose_only, [], "physical")
    assert "fault_injection" not in prose_meta.required_capabilities
    assert prose_meta.extra_fault_injection is False
