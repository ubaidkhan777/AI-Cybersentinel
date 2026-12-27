"""Combine the three signals into one 0-100 risk score + severity + plain-language reasons."""
from __future__ import annotations

from dataclasses import dataclass, field

from cybersentinel import config
from cybersentinel.risk.behavior import BehaviorResult


@dataclass
class RiskResult:
    risk: float
    severity: str
    reasons: list[str] = field(default_factory=list)


def severity_for(risk: float) -> str:
    sev = config.SEVERITY_BANDS[0][1]
    for threshold, name in config.SEVERITY_BANDS:
        if risk >= threshold:
            sev = name
    return sev


def compute_risk(p_attack: float, anomaly: float, behavior: BehaviorResult | None = None) -> RiskResult:
    b = behavior.score if behavior else 0.0
    risk = 100.0 * (config.W_CLASSIFIER * p_attack + config.W_ANOMALY * anomaly + config.W_BEHAVIOR * b)
    reasons = []
    if p_attack >= 0.5:
        reasons.append(f"Random Forest rates this flow {p_attack:.0%} likely to be an attack")
    if anomaly >= 0.5:
        reasons.append(f"Isolation Forest: unusual compared with the benign baseline (score {anomaly:.2f})")
    if behavior and behavior.score > 0:
        reasons.append(behavior.detail)
        if b >= config.B_FLOOR_THRESHOLD and risk < config.B_FLOOR_SCORE:
            risk = config.B_FLOOR_SCORE
            reasons.append("Strong multi-flow behavior evidence: severity raised to at least High")
    risk = min(risk, 100.0)
    return RiskResult(round(risk, 1), severity_for(risk), reasons)
