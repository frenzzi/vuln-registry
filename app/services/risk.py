import math

from app.models.enums import Criticality, Severity
from app.services.cvss import severity_for

CRITICALITY_WEIGHT = {
    Criticality.low: 0.50,
    Criticality.medium: 0.75,
    Criticality.high: 1.00,
    Criticality.critical: 1.25,
}


def roundup_1(value: float) -> float:
    """Округление вверх до десятых; эпсилон гасит ошибку двоичного представления."""
    return math.ceil(value * 10 - 1e-9) / 10


def risk_score(cvss_base_score: float, criticality: Criticality) -> float:
    return roundup_1(min(cvss_base_score * CRITICALITY_WEIGHT[criticality], 10.0))


def risk_level(score: float) -> Severity:
    return severity_for(score)
