"""Frozen capability-family regression matrix for TROPIC applicability.

This is a semantic contract for the post-retrieval filter. It does not measure
retrieval quality, LLM quality, or vulnerability-detection accuracy.
Expected labels are reviewed independently of filter output.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.ai.knowledge import architecture_capabilities
from app.evaluation.physical_security_fixtures import (
    fixture_emfi,
    fixture_jtag,
    fixture_test_pad,
    fixture_voltage_glitch,
)
from app.evaluation.tropic_applicability_holdout import _hit_from_record
from app.evaluation.tropic_retrieval_evaluation import _build_model
from app.knowledge.tropic.applicability import (
    filter_tropic_applicability,
    tropic_concept_metadata,
)
from app.knowledge.tropic.models import TropicProvenance
from app.knowledge.tropic.overlay import load_tropic_overlay
from app.knowledge.tropic.retrieve import TropicKnowledgeContext, TropicKnowledgeHit
from app.model.canonical import CanonicalModel, System
from app.model.entities import AttackSurface, Component, DataStore, Interface
from app.model.enums import (
    ComponentType,
    ExposureLevel,
    InterfaceType,
    PrivilegeLevel,
    SecurityStatus,
    TrustLevel,
)

SCHEMA_VERSION = "tropic_applicability_matrix_v1"
Classification = Literal["direct", "conditional", "not_relevant", "unresolved", "not_evaluated"]
_EVAL_CLASSES: tuple[str, ...] = ("direct", "conditional", "not_relevant", "unresolved")
_EVIDENCE = ["ev_matrix"]
CapabilityFamily = Literal[
    "debug",
    "physical/FI",
    "FIDO",
    "bus/peripheral",
    "firmware",
    "DMA",
    "secure boot",
    "root of trust",
    "memory/NVM",
]


class MatrixCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(min_length=1)
    architecture_fixture: str = Field(min_length=1)
    capability_family: CapabilityFamily
    tropic_record_id: str | None = None
    expected_present_capabilities: list[str] = Field(default_factory=list)
    forbidden_capabilities: list[str] = Field(default_factory=list)
    expected_classification: Classification
    review_rationale: str = Field(min_length=1)


class MatrixCaseResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    architecture_fixture: str
    architecture_capabilities: list[str] = Field(default_factory=list)
    tropic_record_id: str | None = None
    tropic_concepts: list[str] = Field(default_factory=list)
    expected_classification: Classification
    actual_classification: Classification
    passed: bool
    rationale: str
    capability_family: str
    supporting_tid_ids: list[str] = Field(default_factory=list)


class FamilyCoverage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    family: str
    status: Literal["evaluated", "not_evaluated"]
    case_count: int = 0
    passed_count: int = 0


class MatrixFailure(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    expected: str
    actual: str
    reason: str


class TropicApplicabilityMatrixReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    total_cases: int
    evaluated_cases: int
    not_evaluated_cases: int
    passed: int
    failed: int
    expected_class_counts: dict[str, int] = Field(default_factory=dict)
    actual_class_counts: dict[str, int] = Field(default_factory=dict)
    confusion_matrix: dict[str, dict[str, int]] = Field(default_factory=dict)
    families: list[FamilyCoverage] = Field(default_factory=list)
    failures: list[MatrixFailure] = Field(default_factory=list)
    results: list[MatrixCaseResult] = Field(default_factory=list)


def _case(
    case_id: str,
    fixture: str,
    family: CapabilityFamily,
    record_id: str | None,
    expected: Classification,
    rationale: str,
    present: tuple[str, ...] = (),
    forbidden: tuple[str, ...] = (),
) -> MatrixCase:
    return MatrixCase(
        case_id=case_id,
        architecture_fixture=fixture,
        capability_family=family,
        tropic_record_id=record_id,
        expected_present_capabilities=list(present),
        forbidden_capabilities=list(forbidden),
        expected_classification=expected,
        review_rationale=rationale,
    )


MATRIX_CASES: tuple[MatrixCase, ...] = (
    _case(
        "debug_jtag_x_jtag_reactivation",
        "synth_jtag",
        "debug",
        "physical:jtag_reactivation",
        "direct",
        "JTAG AD on Debug Interface; architecture names JTAG. JTAG is not fault injection.",
        present=("jtag", "debug", "physical_debug"),
        forbidden=("fault_injection",),
    ),
    _case(
        "debug_uart_x_attack_15",
        "synth_uart",
        "debug",
        "physical:attack_15",
        "conditional",
        "UART provides a debug port. The AD is a debug-interface test-pad/micro-probing concept, not UART-named.",
        present=("uart", "debug", "physical_debug"),
        forbidden=("fault_injection",),
    ),
    _case(
        "debug_jtag_x_fido_emfi",
        "synth_jtag",
        "FIDO",
        "fido:sca_sk_emfi",
        "not_relevant",
        "SoloKey/FIDO EMFI AD; JTAG board has no authenticator concept.",
        present=("jtag", "debug"),
        forbidden=("fido_authenticator",),
    ),
    _case(
        "uart_named_ad_unavailable",
        "synth_uart",
        "debug",
        None,
        "not_evaluated",
        "No local TROPIC record names UART in surfaces/vectors; UART-specific AD coverage is unavailable.",
        present=("uart", "debug"),
        forbidden=("fault_injection",),
    ),
    _case(
        "fi_jtag_only_x_voltage_glitch",
        "synth_jtag",
        "physical/FI",
        "physical:fi_voltage_instructionskip",
        "unresolved",
        "Voltage-glitch instruction skip is a controller FI concept. JTAG/debug is not FI evidence. Unresolved is not not_relevant.",
        present=("jtag", "debug"),
        forbidden=("fault_injection", "voltage_glitch"),
    ),
    _case(
        "fi_explicit_x_fi_dbg",
        "synth_voltage_glitch",
        "physical/FI",
        "physical:fi_dbg",
        "direct",
        "Named voltage-glitch hardware establishes fault_injection; FI debug AD is non-FIDO.",
        present=("fault_injection", "voltage_glitch"),
        forbidden=("jtag",),
    ),
    _case(
        "fi_voltage_glitch_x_voltage_ad",
        "synth_voltage_glitch",
        "physical/FI",
        "physical:fi_voltage_instructionskip",
        "direct",
        "Voltage Glitch / Glitch Generator architecture matches voltage-glitching vectors.",
        present=("fault_injection", "voltage_glitch"),
    ),
    _case(
        "fi_emfi_x_voltage_ad",
        "synth_emfi",
        "physical/FI",
        "physical:fi_voltage_instructionskip",
        "direct",
        "EMFI Controller establishes fault_injection; FI instruction-skip AD is non-FIDO.",
        present=("fault_injection",),
        forbidden=("voltage_glitch", "jtag"),
    ),
    _case(
        "fi_test_pad_not_fi",
        "synth_test_pad",
        "physical/FI",
        "physical:fi_voltage_instructionskip",
        "unresolved",
        "Test pads are physical debug/access, not fault injection.",
        present=("test_pad", "physical_debug"),
        forbidden=("fault_injection",),
    ),
    _case(
        "fido_gateway_x_sca_deb",
        "connected_sensor_gateway",
        "FIDO",
        "fido:sca_deb",
        "not_relevant",
        "Generic gateway has JTAG/UART/firmware but no FIDO authenticator.",
        forbidden=("fido_authenticator",),
    ),
    _case(
        "fido_jtag_x_sca_deb",
        "synth_jtag",
        "FIDO",
        "fido:sca_deb",
        "not_relevant",
        "JTAG-only board is not a FIDO authenticator.",
        forbidden=("fido_authenticator",),
    ),
    _case(
        "fido_auth_x_emfi",
        "synth_fido",
        "FIDO",
        "fido:sca_sk_emfi",
        "unresolved",
        "Authenticator concept lifts the product exclusion, but EMFI still requires FI hardware not present on a generic FIDO MCU.",
        present=("fido_authenticator",),
        forbidden=("fault_injection", "jtag"),
    ),
    _case(
        "fido_auth_x_jtag_ad",
        "synth_fido",
        "FIDO",
        "physical:jtag_reactivation",
        "not_relevant",
        "FIDO authenticator without JTAG/UART does not satisfy a JTAG debug AD.",
        present=("fido_authenticator",),
        forbidden=("jtag", "debug"),
    ),
    _case(
        "bus_spi_x_tampering",
        "synth_spi",
        "bus/peripheral",
        "physical:bus_tampering",
        "direct",
        "SPI is a bus interface; AD is communication tampering on Bus Interface.",
        present=("spi", "peripheral_bus"),
        forbidden=("dma",),
    ),
    _case(
        "bus_i2c_x_tampering",
        "synth_i2c",
        "bus/peripheral",
        "physical:bus_tampering",
        "direct",
        "I2C is a bus interface; AD is communication tampering on Bus Interface.",
        present=("i2c", "peripheral_bus"),
        forbidden=("dma",),
    ),
    _case(
        "bus_spi_x_dma_ad",
        "synth_spi",
        "DMA",
        "software:bus_contention",
        "not_relevant",
        "DMA appears in attack narrative and shared-memory vectors. SPI is not DMA or cache evidence.",
        present=("spi", "peripheral_bus"),
        forbidden=("dma", "cache"),
    ),
    _case(
        "fw_update_x_verif_skip",
        "firmware_update",
        "firmware",
        "software:fw_verif_skip",
        "direct",
        "Bootloader-execution / firmware-verification AD on an architecture with a firmware update path and flash.",
        present=("firmware", "firmware_update", "firmware_storage"),
        forbidden=("secure_boot", "root_of_trust"),
    ),
    _case(
        "fw_bootloader_x_boot_cf",
        "synth_bootloader",
        "firmware",
        "software:boot_cf_sca",
        "direct",
        "Bootloader Execution SCA AD; architecture names Bootloader. Firmware does not imply secure boot.",
        present=("bootloader", "firmware"),
        forbidden=("secure_boot",),
    ),
    _case(
        "fw_storage_x_uv_erase",
        "firmware_update",
        "memory/NVM",
        "physical:uv_erase",
        "conditional",
        "NVM/flash exists; UV illumination is an extra physical assumption.",
        present=("firmware_storage", "nonvolatile_memory", "memory"),
    ),
    _case(
        "fw_update_x_jtag_ad",
        "firmware_update",
        "firmware",
        "physical:jtag_reactivation",
        "not_relevant",
        "Firmware-update board has no JTAG/UART debug port.",
        present=("firmware",),
        forbidden=("jtag", "debug"),
    ),
    _case(
        "dma_named_x_bus_contention",
        "synth_dma",
        "DMA",
        "software:bus_contention",
        "not_relevant",
        "Explicit DMA still lacks cache/shared-memory. The AD requires cache state, so it stays not_relevant.",
        present=("dma",),
        forbidden=("cache",),
    ),
    _case(
        "secure_boot_ad_unavailable",
        "synth_secure_boot",
        "secure boot",
        None,
        "not_evaluated",
        "No local AD requires a secure-boot surface; Secure Boot appears in defenses, not as an architecture-required concept.",
        present=("secure_boot",),
    ),
    _case(
        "rot_ad_unavailable",
        "synth_rot",
        "root of trust",
        None,
        "not_evaluated",
        "No local AD requires a root-of-trust capability flag; Firmware RoT is a firmware/NVM surface on mal_firmw.",
        present=("root_of_trust",),
    ),
    _case(
        "fw_mal_firmw_not_secure_boot",
        "firmware_update",
        "firmware",
        "software:mal_firmw",
        "direct",
        "Malicious firmware / NVM / Firmware RoT surfaces match firmware storage. secure_boot and root_of_trust flags remain unset.",
        present=("firmware", "nonvolatile_memory"),
        forbidden=("secure_boot", "root_of_trust"),
    ),
    _case(
        "mcu_only_x_mal_firmw",
        "synth_mcu",
        "root of trust",
        "software:mal_firmw",
        "not_relevant",
        "MCU-only architecture has no firmware/NVM capability. MCU is not a root of trust.",
        forbidden=("firmware", "root_of_trust", "secure_boot"),
    ),
    _case(
        "unknown_x_jtag_ad",
        "unknown_security_properties",
        "debug",
        "physical:jtag_reactivation",
        "not_relevant",
        "UNKNOWN properties are not treated as disabled debug ports; this architecture also has no JTAG/UART names.",
        forbidden=("jtag", "debug"),
    ),
    _case(
        "pid_overlap_not_direct",
        "synth_jtag",
        "debug",
        "fido:synthetic_pid_only",
        "not_relevant",
        "PID-15 overlap with a FIDO catalog record is not architecture evidence of an authenticator.",
        present=("jtag",),
        forbidden=("fido_authenticator",),
    ),
    _case(
        "narrative_fi_not_capability",
        "synth_jtag",
        "physical/FI",
        "physical:synth_prose_fi",
        "unresolved",
        "Fault injection in attack prose without FI vectors does not establish an FI architecture requirement or a direct match.",
        present=("jtag",),
        forbidden=("fault_injection",),
    ),
)


def evaluate_tropic_applicability_matrix() -> TropicApplicabilityMatrixReport:
    first = [_evaluate(case) for case in MATRIX_CASES]
    second = [_evaluate(case) for case in MATRIX_CASES]
    if first != second:
        raise RuntimeError("Applicability matrix evaluation is not deterministic")
    return _aggregate(first)


def load_matrix_fixture(name: str) -> CanonicalModel:
    production = {
        "connected_sensor_gateway",
        "firmware_update",
        "debug_interfaces",
        "peripheral_gateway",
        "unknown_security_properties",
    }
    if name in production:
        return _build_model(name)
    builders = {
        "synth_jtag": fixture_jtag,
        "synth_uart": fixture_uart,
        "synth_voltage_glitch": fixture_voltage_glitch,
        "synth_emfi": fixture_emfi,
        "synth_test_pad": fixture_test_pad,
        "synth_spi": fixture_spi,
        "synth_i2c": fixture_i2c,
        "synth_dma": fixture_dma,
        "synth_fido": fixture_fido,
        "synth_bootloader": fixture_bootloader,
        "synth_mcu": fixture_mcu,
        "synth_secure_boot": fixture_secure_boot,
        "synth_rot": fixture_rot,
    }
    if name not in builders:
        raise KeyError(f"Unknown matrix fixture {name!r}")
    return builders[name]()


def fixture_uart() -> CanonicalModel:
    return _named_board("synth_uart", "UART Console Board", "UART Adapter", "c_uart", "UART Console", "UART")


def fixture_spi() -> CanonicalModel:
    return _named_board("synth_spi", "SPI Sensor Board", "SPI Sensor", "c_spi", "SPI Bus", "SPI")


def fixture_i2c() -> CanonicalModel:
    return _named_board("synth_i2c", "I2C Sensor Board", "I2C Sensor", "c_i2c", "I2C Bus", "I2C")


def fixture_dma() -> CanonicalModel:
    return _named_board("synth_dma", "DMA Board", "DMA Controller", "c_dma", "Memory Bus", None)


def fixture_fido() -> CanonicalModel:
    return CanonicalModel(
        system=System(id="synth_fido", name="FIDO Authenticator Board", version="synth"),
        components=[
            Component(
                id="c_fido",
                name="FIDO Authenticator",
                type=ComponentType.hardware,
                privilege_level=PrivilegeLevel.hardware,
                trust_level=TrustLevel.unknown,
                evidence=list(_EVIDENCE),
            )
        ],
    )


def fixture_bootloader() -> CanonicalModel:
    return CanonicalModel(
        system=System(id="synth_bootloader", name="Bootloader Board", version="synth"),
        components=[
            Component(
                id="c_bl",
                name="Bootloader",
                type=ComponentType.software,
                privilege_level=PrivilegeLevel.system,
                trust_level=TrustLevel.unknown,
                evidence=list(_EVIDENCE),
            )
        ],
    )


def fixture_mcu() -> CanonicalModel:
    return CanonicalModel(
        system=System(id="synth_mcu", name="Bare MCU Board", version="synth"),
        components=[
            Component(
                id="c_mcu",
                name="MCU",
                type=ComponentType.hardware,
                privilege_level=PrivilegeLevel.hardware,
                trust_level=TrustLevel.unknown,
                evidence=list(_EVIDENCE),
            )
        ],
    )


def fixture_secure_boot() -> CanonicalModel:
    return CanonicalModel(
        system=System(id="synth_secure_boot", name="Secure Boot Board", version="synth"),
        components=[
            Component(
                id="c_sb",
                name="Secure Boot Manager",
                type=ComponentType.software,
                privilege_level=PrivilegeLevel.system,
                trust_level=TrustLevel.unknown,
                evidence=list(_EVIDENCE),
            )
        ],
    )


def fixture_rot() -> CanonicalModel:
    return CanonicalModel(
        system=System(id="synth_rot", name="Root of Trust Board", version="synth"),
        components=[
            Component(
                id="c_rot",
                name="Root of Trust Module",
                type=ComponentType.hardware,
                privilege_level=PrivilegeLevel.hardware,
                trust_level=TrustLevel.unknown,
                evidence=list(_EVIDENCE),
            )
        ],
    )


def _named_board(
    system_id: str,
    system_name: str,
    extra_name: str,
    extra_id: str,
    interface_name: str,
    protocol: str | None,
) -> CanonicalModel:
    mcu = Component(
        id="c_mcu",
        name="MCU",
        type=ComponentType.hardware,
        privilege_level=PrivilegeLevel.hardware,
        trust_level=TrustLevel.unknown,
        interfaces=["if_bus"],
        evidence=list(_EVIDENCE),
    )
    extra = Component(
        id=extra_id,
        name=extra_name,
        type=ComponentType.hardware,
        privilege_level=PrivilegeLevel.hardware,
        trust_level=TrustLevel.unknown,
        evidence=list(_EVIDENCE),
    )
    interface = Interface(
        id="if_bus",
        name=interface_name,
        type=InterfaceType.peripheral if protocol in {"SPI", "I2C"} else InterfaceType.physical,
        protocol=protocol,
        encrypted=SecurityStatus.unknown,
        authenticated=SecurityStatus.unknown,
        exposure=ExposureLevel.physical,
        component="c_mcu",
        evidence=list(_EVIDENCE),
    )
    surface = AttackSurface(
        id="as_bus",
        name=interface_name,
        category=interface.type,
        interface="if_bus",
        component="c_mcu",
        exposure=ExposureLevel.physical,
        protocol=protocol,
        authentication=SecurityStatus.unknown,
        encryption=SecurityStatus.unknown,
        input=True,
        output=True,
        evidence=list(_EVIDENCE),
        confidence=1.0,
    )
    stores: list[DataStore] = []
    return CanonicalModel(
        system=System(id=system_id, name=system_name, version="synth"),
        components=[mcu, extra],
        interfaces=[interface],
        attack_surfaces=[surface],
        data_stores=stores,
    )


def _evaluate(case: MatrixCase) -> MatrixCaseResult:
    model = load_matrix_fixture(case.architecture_fixture)
    caps = architecture_capabilities(model)
    present = caps.present()
    cap_ok = all(getattr(caps, name) for name in case.expected_present_capabilities)
    forbid_ok = all(not getattr(caps, name) for name in case.forbidden_capabilities)
    if case.expected_classification == "not_evaluated":
        passed = cap_ok and forbid_ok
        return MatrixCaseResult(
            case_id=case.case_id,
            architecture_fixture=case.architecture_fixture,
            architecture_capabilities=present,
            tropic_record_id=case.tropic_record_id,
            tropic_concepts=[],
            expected_classification="not_evaluated",
            actual_classification="not_evaluated",
            passed=passed,
            rationale=case.review_rationale if passed else "Capability extraction did not match frozen flags.",
            capability_family=case.capability_family,
        )
    overlay = load_tropic_overlay()
    hit = _hit_for_case(case, overlay)
    meta = tropic_concept_metadata(hit, list(overlay.get_record(hit.record_id).tags) if overlay.get_record(hit.record_id) else [], hit.provenance.catalog)
    filtered = filter_tropic_applicability(caps, TropicKnowledgeContext(hits=[hit]), overlay)
    actual = filtered.decisions[0].classification
    passed = actual == case.expected_classification and cap_ok and forbid_ok
    reason = filtered.decisions[0].rationale
    if not cap_ok or not forbid_ok:
        reason = f"{reason} Capability flags mismatch present={present}."
    return MatrixCaseResult(
        case_id=case.case_id,
        architecture_fixture=case.architecture_fixture,
        architecture_capabilities=present,
        tropic_record_id=case.tropic_record_id,
        tropic_concepts=list(meta.required_capabilities),
        expected_classification=case.expected_classification,
        actual_classification=actual,
        passed=passed,
        rationale=reason,
        capability_family=case.capability_family,
        supporting_tid_ids=list(filtered.decisions[0].supporting_tid_ids),
    )


def _hit_for_case(case: MatrixCase, overlay) -> TropicKnowledgeHit:
    record_id = case.tropic_record_id or ""
    if record_id == "fido:synthetic_pid_only":
        return TropicKnowledgeHit(
            record_id=record_id,
            attack="Unrelated product attack",
            pids=["PID-15"],
            tids=["TID-105"],
            provenance=TropicProvenance(source_file="catalog-mitre/fido.yaml", record_id=record_id, catalog="fido"),
            reasons=["matched_emb3d_pid"],
            surface_labels=["Debug Interface"],
            vector_labels=[],
        )
    if record_id == "physical:synth_prose_fi":
        return TropicKnowledgeHit(
            record_id=record_id,
            attack="The attacker uses fault injection against the chip",
            pids=[],
            tids=[],
            provenance=TropicProvenance(
                source_file="catalog-mitre/physical.yaml", record_id=record_id, catalog="physical"
            ),
            reasons=[],
            surface_labels=["MCU"],
            vector_labels=[],
        )
    record = overlay.get_record(record_id)
    if record is None:
        raise KeyError(f"Overlay record missing: {record_id}")
    return _hit_from_record(record)


def _aggregate(results: list[MatrixCaseResult]) -> TropicApplicabilityMatrixReport:
    evaluated = [item for item in results if item.expected_classification != "not_evaluated"]
    skipped = [item for item in results if item.expected_classification == "not_evaluated"]
    expected_counts = {label: sum(1 for item in evaluated if item.expected_classification == label) for label in _EVAL_CLASSES}
    actual_counts = {label: sum(1 for item in evaluated if item.actual_classification == label) for label in _EVAL_CLASSES}
    matrix = {expected: {actual: 0 for actual in _EVAL_CLASSES} for expected in _EVAL_CLASSES}
    for item in evaluated:
        matrix[item.expected_classification][item.actual_classification] += 1
    failures = [
        MatrixFailure(
            case_id=item.case_id,
            expected=item.expected_classification,
            actual=item.actual_classification,
            reason=item.rationale,
        )
        for item in results
        if not item.passed
    ]
    families: list[FamilyCoverage] = []
    for family in (
        "debug",
        "physical/FI",
        "FIDO",
        "bus/peripheral",
        "firmware",
        "DMA",
        "secure boot",
        "root of trust",
        "memory/NVM",
    ):
        subset = [item for item in results if item.capability_family == family]
        evaluated_subset = [item for item in subset if item.expected_classification != "not_evaluated"]
        if not evaluated_subset:
            families.append(FamilyCoverage(family=family, status="not_evaluated", case_count=len(subset)))
            continue
        families.append(
            FamilyCoverage(
                family=family,
                status="evaluated",
                case_count=len(evaluated_subset),
                passed_count=sum(1 for item in evaluated_subset if item.passed),
            )
        )
    return TropicApplicabilityMatrixReport(
        total_cases=len(results),
        evaluated_cases=len(evaluated),
        not_evaluated_cases=len(skipped),
        passed=sum(1 for item in evaluated if item.passed),
        failed=sum(1 for item in evaluated if not item.passed),
        expected_class_counts=expected_counts,
        actual_class_counts=actual_counts,
        confusion_matrix=matrix,
        families=families,
        failures=failures,
        results=results,
    )
