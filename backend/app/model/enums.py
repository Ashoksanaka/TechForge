from enum import Enum


class ComponentType(str, Enum):
    software = "software"
    hardware = "hardware"
    service = "service"
    process = "process"
    external = "external"


class TrustLevel(str, Enum):
    untrusted = "untrusted"
    partially_trusted = "partially_trusted"
    trusted = "trusted"
    unknown = "unknown"


class PrivilegeLevel(str, Enum):
    user = "user"
    application = "application"
    system = "system"
    kernel = "kernel"
    hardware = "hardware"
    unknown = "unknown"


class SourceType(str, Enum):
    architecture = "architecture"
    source_code = "source_code"
    configuration = "configuration"
    test_result = "test_result"


class ExtractionMethod(str, Enum):
    parser = "parser"
    static_analysis = "static_analysis"
    llm_inference = "llm_inference"
    human = "human"


class InterfaceType(str, Enum):
    network = "network"
    wireless = "wireless"
    physical = "physical"
    peripheral = "peripheral"
    memory = "memory"
    application = "application"
    firmware = "firmware"
    storage = "storage"
    human = "human"
    unknown = "unknown"


class ExposureLevel(str, Enum):
    external = "external"
    internal = "internal"
    local = "local"
    physical = "physical"
    unknown = "unknown"


class SecurityStatus(str, Enum):
    enabled = "enabled"
    disabled = "disabled"
    unknown = "unknown"


class FlowDirection(str, Enum):
    inbound = "inbound"
    outbound = "outbound"
    bidirectional = "bidirectional"
    unknown = "unknown"


class TrustBoundaryType(str, Enum):
    network = "network"
    process = "process"
    privilege = "privilege"
    physical = "physical"
    hardware = "hardware"
    unknown = "unknown"


class Criticality(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"
    unknown = "unknown"


class ThreatFramework(str, Enum):
    STRIDE = "STRIDE"
    EMB3D = "EMB3D"
    STRIDE_EMB3D = "STRIDE+EMB3D"


class ThreatStatus(str, Enum):
    candidate = "candidate"
    needs_review = "needs_review"
    confirmed = "confirmed"
    mitigated = "mitigated"
    validated = "validated"
    rejected = "rejected"


class LogicType(str, Enum):
    AND = "AND"
    OR = "OR"


class AttackNodeType(str, Enum):
    goal = "goal"
    action = "action"
    condition = "condition"


class TestType(str, Enum):
    __test__ = False

    fuzz = "fuzz"
    property = "property"
    unit = "unit"
    integration = "integration"
    static = "static"
    dynamic = "dynamic"


class TestStatus(str, Enum):
    __test__ = False

    not_run = "not_run"
    running = "running"
    passed = "passed"
    failed = "failed"
    error = "error"
    inconclusive = "inconclusive"
    not_applicable = "not_applicable"
