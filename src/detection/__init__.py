"""
Privilege Escalation Detection Module

Detects dangerous IAM permission combinations that enable privilege escalation.
"""

from .detector import (
    PrivilegeEscalationDetector,
    Finding,
    DetectionResult,
    detect_escalation_paths,
)
from .techniques import (
    EscalationTechnique,
    Severity,
    MitreAttackTechnique,
    MITRE_DESCRIPTIONS,
    ESCALATION_TECHNIQUES,
    get_technique,
    get_all_techniques,
    get_techniques_by_severity,
    get_techniques_by_mitre,
)
from .permission_matcher import (
    action_matches,
    resource_matches,
    has_action,
    has_any_action,
    has_all_actions,
    get_all_granted_actions,
    has_dangerous_resource_scope,
)

__all__ = [
    # Main detector
    "PrivilegeEscalationDetector",
    "Finding",
    "DetectionResult",
    "detect_escalation_paths",
    # Techniques
    "EscalationTechnique",
    "Severity",
    "MitreAttackTechnique",
    "MITRE_DESCRIPTIONS",
    "ESCALATION_TECHNIQUES",
    "get_technique",
    "get_all_techniques",
    "get_techniques_by_severity",
    "get_techniques_by_mitre",
    # Permission matching
    "action_matches",
    "resource_matches",
    "has_action",
    "has_any_action",
    "has_all_actions",
    "get_all_granted_actions",
    "has_dangerous_resource_scope",
]
