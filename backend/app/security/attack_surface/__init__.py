"""Deterministic attack-surface detection."""

from app.security.attack_surface.detector import detect_attack_surfaces
from app.security.attack_surface.rules import RULES

__all__ = ["RULES", "detect_attack_surfaces"]
