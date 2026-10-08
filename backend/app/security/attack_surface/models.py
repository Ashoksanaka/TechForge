from dataclasses import dataclass

from app.model.enums import InterfaceType


@dataclass(frozen=True)
class AttackSurfaceRule:
    id: str
    name: str
    description: str
    category: InterfaceType
