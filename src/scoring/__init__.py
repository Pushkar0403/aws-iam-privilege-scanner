"""
Risk Scoring Module

Calculates risk scores and prioritizes findings for remediation.
"""

from .risk_scorer import (
    RiskScorer,
    ScoredFinding,
    ToxicCombination,
    PrincipalRiskProfile,
    AccountRiskScore,
    ScoringResult,
    calculate_risk_scores,
)
from .factors import (
    ScoringWeights,
    ScoringFactors,
    RemediationEffort,
    ExploitComplexity,
    SEVERITY_BASE_SCORES,
    TOXIC_COMBINATIONS,
    find_toxic_combinations,
    get_remediation_effort,
    get_exploit_complexity,
)

__all__ = [
    # Main scorer
    "RiskScorer",
    "ScoredFinding",
    "ToxicCombination",
    "PrincipalRiskProfile",
    "AccountRiskScore",
    "ScoringResult",
    "calculate_risk_scores",
    # Factors and configuration
    "ScoringWeights",
    "ScoringFactors",
    "RemediationEffort",
    "ExploitComplexity",
    "SEVERITY_BASE_SCORES",
    "TOXIC_COMBINATIONS",
    "find_toxic_combinations",
    "get_remediation_effort",
    "get_exploit_complexity",
]
