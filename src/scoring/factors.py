"""
Risk Scoring Factors

Defines scoring factors, weights, and calculation logic for risk assessment.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class RemediationEffort(Enum):
    """Effort level required for remediation."""
    QUICK_WIN = "quick_win"  # Simple policy change, < 1 hour
    MODERATE = "moderate"  # Requires testing, 1-4 hours
    COMPLEX = "complex"  # Architecture changes, > 4 hours
    REQUIRES_REVIEW = "requires_review"  # Needs business review


class ExploitComplexity(Enum):
    """Complexity of exploiting the vulnerability."""
    TRIVIAL = "trivial"  # Single API call
    LOW = "low"  # Few steps, no special knowledge
    MEDIUM = "medium"  # Multiple steps or some knowledge needed
    HIGH = "high"  # Complex multi-step or special conditions


@dataclass
class ScoringWeights:
    """Configurable weights for risk scoring components."""
    base_severity: float = 0.40  # 40% weight
    exploitability: float = 0.25  # 25% weight
    blast_radius: float = 0.20  # 20% weight
    attack_chain: float = 0.15  # 15% weight

    def validate(self) -> bool:
        """Ensure weights sum to 1.0."""
        total = self.base_severity + self.exploitability + self.blast_radius + self.attack_chain
        return abs(total - 1.0) < 0.001


# Base severity scores (1-10 scale)
SEVERITY_BASE_SCORES = {
    "critical": 9.0,
    "high": 7.0,
    "medium": 5.0,
    "low": 3.0,
    "info": 1.0,
}

# Exploitability modifiers
EXPLOITABILITY_FACTORS = {
    # MFA status (reduces exploitability if present)
    "has_mfa": -1.5,
    "no_mfa": 0.0,

    # Resource constraints
    "wildcard_resources": 2.0,  # Resource: "*"
    "constrained_resources": -1.0,  # Specific ARNs
    "self_only_resources": -2.0,  # Can only affect self

    # Conditions present
    "has_conditions": -0.5,
    "no_conditions": 0.0,

    # Permission boundary
    "has_permission_boundary": -1.0,
    "no_permission_boundary": 0.0,
}

# Blast radius modifiers
BLAST_RADIUS_FACTORS = {
    # Scope of impact
    "can_affect_all_users": 2.0,
    "can_affect_all_roles": 2.0,
    "can_affect_all_policies": 1.5,
    "can_affect_specific_targets": 0.5,
    "self_only": -1.5,

    # Service scope for PassRole
    "multiple_services_available": 1.0,
    "single_service_available": 0.0,
    "no_services_available": -2.0,

    # Admin potential
    "can_gain_admin": 2.0,
    "limited_escalation": 0.0,
}

# Attack chain complexity modifiers
ATTACK_CHAIN_FACTORS = {
    # Number of steps
    "single_step": 1.5,  # Direct escalation
    "two_steps": 0.5,
    "multi_step": -0.5,  # 3+ steps

    # Prerequisites
    "no_prerequisites": 1.0,
    "requires_existing_resource": 0.0,  # Needs existing Lambda, EC2, etc.
    "requires_specific_conditions": -1.0,

    # Detectability (harder to detect = higher risk)
    "low_detectability": 1.0,
    "medium_detectability": 0.0,
    "high_detectability": -0.5,
}

# Technique-specific complexity scores
TECHNIQUE_COMPLEXITY = {
    "PE-001": ExploitComplexity.TRIVIAL,  # CreateAccessKey
    "PE-002": ExploitComplexity.TRIVIAL,  # AttachUserPolicy
    "PE-003": ExploitComplexity.LOW,  # AttachRolePolicy
    "PE-004": ExploitComplexity.LOW,  # AttachGroupPolicy
    "PE-005": ExploitComplexity.TRIVIAL,  # PutUserPolicy
    "PE-006": ExploitComplexity.LOW,  # PutRolePolicy
    "PE-007": ExploitComplexity.LOW,  # PutGroupPolicy
    "PE-008": ExploitComplexity.MEDIUM,  # PassRole + Lambda
    "PE-009": ExploitComplexity.MEDIUM,  # PassRole + EC2
    "PE-010": ExploitComplexity.MEDIUM,  # PassRole + ECS
    "PE-011": ExploitComplexity.MEDIUM,  # PassRole + Glue
    "PE-012": ExploitComplexity.MEDIUM,  # PassRole + CloudFormation
    "PE-013": ExploitComplexity.TRIVIAL,  # CreateLoginProfile
    "PE-014": ExploitComplexity.TRIVIAL,  # UpdateLoginProfile
    "PE-015": ExploitComplexity.LOW,  # UpdateAssumeRolePolicy
    "PE-016": ExploitComplexity.TRIVIAL,  # CreatePolicyVersion
    "PE-017": ExploitComplexity.LOW,  # SetDefaultPolicyVersion
    "PE-018": ExploitComplexity.LOW,  # LambdaUpdateCode
    "PE-019": ExploitComplexity.LOW,  # AssumeRole permissive
    "PE-020": ExploitComplexity.TRIVIAL,  # AddUserToGroup
    "PE-021": ExploitComplexity.LOW,  # CreateRole
    "PE-022": ExploitComplexity.MEDIUM,  # EC2 SSM
}

# Remediation effort by technique
TECHNIQUE_REMEDIATION_EFFORT = {
    "PE-001": RemediationEffort.QUICK_WIN,  # Add resource constraint
    "PE-002": RemediationEffort.QUICK_WIN,  # Add resource constraint
    "PE-003": RemediationEffort.MODERATE,  # May need role restructuring
    "PE-004": RemediationEffort.MODERATE,  # May need group restructuring
    "PE-005": RemediationEffort.QUICK_WIN,  # Add resource constraint
    "PE-006": RemediationEffort.MODERATE,  # May need role restructuring
    "PE-007": RemediationEffort.MODERATE,  # May need group restructuring
    "PE-008": RemediationEffort.COMPLEX,  # PassRole requires careful review
    "PE-009": RemediationEffort.COMPLEX,  # PassRole requires careful review
    "PE-010": RemediationEffort.COMPLEX,  # PassRole requires careful review
    "PE-011": RemediationEffort.COMPLEX,  # PassRole requires careful review
    "PE-012": RemediationEffort.COMPLEX,  # PassRole requires careful review
    "PE-013": RemediationEffort.QUICK_WIN,  # Add resource constraint
    "PE-014": RemediationEffort.QUICK_WIN,  # Add resource constraint
    "PE-015": RemediationEffort.REQUIRES_REVIEW,  # Trust policy changes need review
    "PE-016": RemediationEffort.MODERATE,  # May need SCP
    "PE-017": RemediationEffort.MODERATE,  # May need SCP
    "PE-018": RemediationEffort.COMPLEX,  # Lambda security review
    "PE-019": RemediationEffort.REQUIRES_REVIEW,  # Trust policy review
    "PE-020": RemediationEffort.QUICK_WIN,  # Add resource constraint
    "PE-021": RemediationEffort.COMPLEX,  # Role creation workflow review
    "PE-022": RemediationEffort.COMPLEX,  # SSM access review
}

# Toxic combinations - multiple techniques on same principal
# that together create severe risk
TOXIC_COMBINATIONS = [
    {
        "name": "Full IAM Admin",
        "description": "Can create users, attach policies, and create access keys - complete IAM takeover",
        "techniques": ["PE-001", "PE-002", "PE-005"],
        "severity_boost": 2.0,
    },
    {
        "name": "Role Takeover Chain",
        "description": "Can modify trust policies and assume roles - can compromise any role",
        "techniques": ["PE-015", "PE-019"],
        "severity_boost": 1.5,
    },
    {
        "name": "Policy Version Escalation",
        "description": "Can create and set policy versions - can modify any attached policy",
        "techniques": ["PE-016", "PE-017"],
        "severity_boost": 1.0,
    },
    {
        "name": "Compute Takeover",
        "description": "Can pass roles and create/modify Lambda - can execute code as any Lambda role",
        "techniques": ["PE-008", "PE-018"],
        "severity_boost": 1.5,
    },
    {
        "name": "Group Privilege Escalation",
        "description": "Can add users to groups and attach group policies - can escalate via groups",
        "techniques": ["PE-004", "PE-007", "PE-020"],
        "severity_boost": 1.5,
    },
    {
        "name": "Account Takeover",
        "description": "Can create access keys and login profiles for other users",
        "techniques": ["PE-001", "PE-013"],
        "severity_boost": 2.0,
    },
    {
        "name": "Persistent Access Chain",
        "description": "Can create roles and attach policies - can create backdoor access",
        "techniques": ["PE-021", "PE-003"],
        "severity_boost": 1.5,
    },
    {
        "name": "Multi-Service Abuse",
        "description": "Can pass roles to multiple services - wide attack surface",
        "techniques": ["PE-008", "PE-009", "PE-010"],
        "severity_boost": 1.5,
    },
]


@dataclass
class ScoringFactors:
    """Collection of scoring factors for a finding."""
    # Base
    base_severity_score: float = 5.0

    # Exploitability
    has_mfa: bool = False
    has_wildcard_resources: bool = False
    has_constrained_resources: bool = False
    is_self_only: bool = False
    has_conditions: bool = False
    has_permission_boundary: bool = False

    # Blast radius
    can_affect_all_users: bool = False
    can_affect_all_roles: bool = False
    can_affect_all_policies: bool = False
    service_role_count: int = 0
    can_gain_admin: bool = False

    # Attack chain
    exploit_complexity: ExploitComplexity = ExploitComplexity.LOW
    requires_existing_resource: bool = False
    detectability: str = "medium"  # low, medium, high

    # Metadata
    remediation_effort: RemediationEffort = RemediationEffort.MODERATE
    toxic_combinations: list = field(default_factory=list)

    def calculate_exploitability_score(self) -> float:
        """Calculate exploitability component (0-10)."""
        score = 5.0  # Base exploitability

        if self.has_mfa:
            score += EXPLOITABILITY_FACTORS["has_mfa"]

        if self.has_wildcard_resources:
            score += EXPLOITABILITY_FACTORS["wildcard_resources"]
        elif self.is_self_only:
            score += EXPLOITABILITY_FACTORS["self_only_resources"]
        elif self.has_constrained_resources:
            score += EXPLOITABILITY_FACTORS["constrained_resources"]

        if self.has_conditions:
            score += EXPLOITABILITY_FACTORS["has_conditions"]

        if self.has_permission_boundary:
            score += EXPLOITABILITY_FACTORS["has_permission_boundary"]

        # Complexity modifier
        complexity_modifiers = {
            ExploitComplexity.TRIVIAL: 2.0,
            ExploitComplexity.LOW: 1.0,
            ExploitComplexity.MEDIUM: 0.0,
            ExploitComplexity.HIGH: -1.0,
        }
        score += complexity_modifiers.get(self.exploit_complexity, 0.0)

        return max(1.0, min(10.0, score))

    def calculate_blast_radius_score(self) -> float:
        """Calculate blast radius component (0-10)."""
        score = 5.0  # Base blast radius

        if self.can_affect_all_users:
            score += BLAST_RADIUS_FACTORS["can_affect_all_users"]
        if self.can_affect_all_roles:
            score += BLAST_RADIUS_FACTORS["can_affect_all_roles"]
        if self.can_affect_all_policies:
            score += BLAST_RADIUS_FACTORS["can_affect_all_policies"]
        if self.is_self_only:
            score += BLAST_RADIUS_FACTORS["self_only"]

        # Service availability for PassRole techniques
        if self.service_role_count > 3:
            score += BLAST_RADIUS_FACTORS["multiple_services_available"]
        elif self.service_role_count == 0:
            score += BLAST_RADIUS_FACTORS["no_services_available"]

        if self.can_gain_admin:
            score += BLAST_RADIUS_FACTORS["can_gain_admin"]

        return max(1.0, min(10.0, score))

    def calculate_attack_chain_score(self) -> float:
        """Calculate attack chain complexity component (0-10)."""
        score = 5.0  # Base attack chain

        # Complexity affects chain score inversely
        # (simpler = higher risk)
        complexity_scores = {
            ExploitComplexity.TRIVIAL: 2.0,  # Single step
            ExploitComplexity.LOW: 1.0,  # Two steps
            ExploitComplexity.MEDIUM: 0.0,  # Multi-step
            ExploitComplexity.HIGH: -1.0,  # Complex
        }
        score += complexity_scores.get(self.exploit_complexity, 0.0)

        if self.requires_existing_resource:
            score += ATTACK_CHAIN_FACTORS["requires_existing_resource"]
        else:
            score += ATTACK_CHAIN_FACTORS["no_prerequisites"]

        detectability_scores = {
            "low": ATTACK_CHAIN_FACTORS["low_detectability"],
            "medium": ATTACK_CHAIN_FACTORS["medium_detectability"],
            "high": ATTACK_CHAIN_FACTORS["high_detectability"],
        }
        score += detectability_scores.get(self.detectability, 0.0)

        return max(1.0, min(10.0, score))


def get_remediation_effort(technique_id: str) -> RemediationEffort:
    """Get remediation effort for a technique."""
    return TECHNIQUE_REMEDIATION_EFFORT.get(
        technique_id, RemediationEffort.MODERATE
    )


def get_exploit_complexity(technique_id: str) -> ExploitComplexity:
    """Get exploit complexity for a technique."""
    return TECHNIQUE_COMPLEXITY.get(
        technique_id, ExploitComplexity.MEDIUM
    )


def find_toxic_combinations(technique_ids: list[str]) -> list[dict]:
    """
    Find toxic combinations in a list of technique IDs.

    Args:
        technique_ids: List of technique IDs found on a principal

    Returns:
        List of matching toxic combination definitions
    """
    matches = []
    technique_set = set(technique_ids)

    for combo in TOXIC_COMBINATIONS:
        combo_techniques = set(combo["techniques"])
        # Check if all techniques in the combo are present
        if combo_techniques.issubset(technique_set):
            matches.append(combo)

    return matches
