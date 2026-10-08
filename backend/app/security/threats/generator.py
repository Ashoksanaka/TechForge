from __future__ import annotations

import re

from app.model.canonical import CanonicalModel
from app.model.entities import AttackSurface, Component
from app.model.enums import Criticality, ThreatFramework, ThreatStatus
from app.model.threats import Threat
from app.security.attack_surface import detect_attack_surfaces
from app.security.threats.emb3d import emb3d_drafts
from app.security.threats.stride import ThreatDraft, stride_drafts

_CANDIDATE_CONFIDENCE = 0.6


def generate_threats(model: CanonicalModel) -> list[Threat]:
    surfaces = model.attack_surfaces or detect_attack_surfaces(model)
    components = {item.id: item for item in model.components}
    threats: list[Threat] = []
    seen: set[tuple[str, str, str, str]] = set()

    for surface in surfaces:
        component = components.get(surface.component)
        for draft in stride_drafts(model, surface, component):
            threat = _to_threat(model, surface, component, ThreatFramework.STRIDE, draft)
            key = (threat.framework.value, threat.category, threat.target, threat.attack_surface or "")
            if key in seen:
                continue
            seen.add(key)
            threats.append(threat)
        for draft in emb3d_drafts(model, surface, component):
            threat = _to_threat(model, surface, component, ThreatFramework.EMB3D, draft)
            key = (threat.framework.value, threat.category, threat.target, threat.attack_surface or "")
            if key in seen:
                continue
            seen.add(key)
            threats.append(threat)
    return threats


def _to_threat(
    model: CanonicalModel,
    surface: AttackSurface,
    component: Component | None,
    framework: ThreatFramework,
    draft: ThreatDraft,
) -> Threat:
    letter = _id_token(framework, draft.category)
    surface_token = re.sub(r"[^A-Za-z0-9]+", "_", surface.id).strip("_")
    evidence = list(surface.evidence)
    if component:
        for item in component.evidence:
            if item not in evidence:
                evidence.append(item)
    return Threat(
        id=f"thr_{framework.value}_{letter}_{surface.component}_{surface_token}",
        framework=framework,
        category=draft.category,
        title=draft.title,
        description=draft.description,
        target=surface.component,
        attack_surface=surface.id,
        severity=_severity(model, surface, component),
        confidence=_CANDIDATE_CONFIDENCE,
        status=ThreatStatus.candidate,
        evidence=evidence,
        mitigations=draft.mitigations,
        assumptions=draft.assumptions,
    )


def _id_token(framework: ThreatFramework, category: str) -> str:
    if framework is ThreatFramework.STRIDE:
        return {
            "Spoofing": "S",
            "Tampering": "T",
            "Repudiation": "R",
            "Information Disclosure": "I",
            "Denial of Service": "D",
            "Elevation of Privilege": "E",
        }.get(category, category)
    return category


def _severity(model: CanonicalModel, surface: AttackSurface, component: Component | None) -> Criticality:
    for asset_id in surface.assets_accessible:
        for asset in model.assets:
            if asset.id == asset_id and asset.criticality in {Criticality.high, Criticality.critical}:
                return asset.criticality
    if component is not None and component.privilege_level.value in {"system", "kernel", "hardware"}:
        return Criticality.high
    return Criticality.unknown
