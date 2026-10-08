from app.model.enums import InterfaceType
from app.security.attack_surface.models import AttackSurfaceRule

AS_001 = AttackSurfaceRule(
    id="AS-001",
    name="External Network Interface",
    description="A network interface that may be an interaction point.",
    category=InterfaceType.network,
)
AS_002 = AttackSurfaceRule(
    id="AS-002",
    name="Internet-Facing Service",
    description="A service component reached from an external entity over a network interface.",
    category=InterfaceType.network,
)
AS_003 = AttackSurfaceRule(
    id="AS-003",
    name="Wireless Interface",
    description="A wireless interface that may be an interaction point.",
    category=InterfaceType.wireless,
)
AS_004 = AttackSurfaceRule(
    id="AS-004",
    name="Protocol-Specific Interface",
    description="A known protocol on an interface or data flow.",
    category=InterfaceType.unknown,
)
AS_005 = AttackSurfaceRule(
    id="AS-005",
    name="Application/API Interface",
    description="An HTTP/HTTPS or application API interaction point.",
    category=InterfaceType.application,
)
AS_006 = AttackSurfaceRule(
    id="AS-006",
    name="Untrusted Input Path",
    description="A data flow originating from an external or untrusted source.",
    category=InterfaceType.unknown,
)
AS_007 = AttackSurfaceRule(
    id="AS-007",
    name="Dangerous Sink",
    description="A flow into a firmware-update path or firmware storage.",
    category=InterfaceType.firmware,
)
AS_008 = AttackSurfaceRule(
    id="AS-008",
    name="JTAG Debug Interface",
    description="A JTAG debug interaction point.",
    category=InterfaceType.physical,
)
AS_009 = AttackSurfaceRule(
    id="AS-009",
    name="UART Console",
    description="A UART console interaction point.",
    category=InterfaceType.physical,
)
AS_010 = AttackSurfaceRule(
    id="AS-010",
    name="USB / External Connector",
    description="A USB or external connector interaction point.",
    category=InterfaceType.physical,
)
AS_011 = AttackSurfaceRule(
    id="AS-011",
    name="Peripheral Bus",
    description="An SPI, I2C, CAN, or GPIO peripheral interaction point.",
    category=InterfaceType.peripheral,
)
AS_012 = AttackSurfaceRule(
    id="AS-012",
    name="Memory-Mapped I/O",
    description="Explicit memory-mapped I/O evidence.",
    category=InterfaceType.memory,
)
AS_013 = AttackSurfaceRule(
    id="AS-013",
    name="DMA",
    description="Explicit DMA evidence.",
    category=InterfaceType.memory,
)
AS_014 = AttackSurfaceRule(
    id="AS-014",
    name="Shared Memory",
    description="Explicit shared-memory evidence.",
    category=InterfaceType.memory,
)
AS_015 = AttackSurfaceRule(
    id="AS-015",
    name="Firmware Update Interface",
    description="A firmware-update interface or data-flow path.",
    category=InterfaceType.firmware,
)
AS_016 = AttackSurfaceRule(
    id="AS-016",
    name="Bootloader Interface",
    description="An explicit bootloader interaction point.",
    category=InterfaceType.firmware,
)
AS_017 = AttackSurfaceRule(
    id="AS-017",
    name="Sensitive Storage",
    description="Firmware flash or EEPROM storage that may hold sensitive images or data.",
    category=InterfaceType.storage,
)
AS_018 = AttackSurfaceRule(
    id="AS-018",
    name="Trust-Boundary Crossing",
    description="A data flow that crosses a modeled trust boundary.",
    category=InterfaceType.unknown,
)
AS_019 = AttackSurfaceRule(
    id="AS-019",
    name="External Input to Privileged Component",
    description="Untrusted or external input reaching a component with known elevated privilege.",
    category=InterfaceType.unknown,
)
AS_020 = AttackSurfaceRule(
    id="AS-020",
    name="External Input to Sensitive Asset",
    description="Untrusted or external input reaching an asset with high or critical criticality.",
    category=InterfaceType.unknown,
)

RULES: tuple[AttackSurfaceRule, ...] = (
    AS_001,
    AS_002,
    AS_003,
    AS_004,
    AS_005,
    AS_006,
    AS_007,
    AS_008,
    AS_009,
    AS_010,
    AS_011,
    AS_012,
    AS_013,
    AS_014,
    AS_015,
    AS_016,
    AS_017,
    AS_018,
    AS_019,
    AS_020,
)
