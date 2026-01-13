"""
Risk Scorer

Calculates risk scores for findings and provides account-level risk assessment.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
from collections import defaultdict

from src.detection import Finding, DetectionResult, Severity

from .factors import (
    ScoringWeights,
    ScoringFactors,
    RemediationEffort,
    ExploitComplexity,
    SEVERITY_BASE_SCORES,
    TECHNIQUE_COMPLEXITY,
    TECHNIQUE_REMEDIATION_EFFORT,
    TOXIC_COMBINATIONS,
    find_toxic_combinations,
    get_remediation_effort,
    get_exploit_complexity,
)

logger = logging.getLogger(__name__)


@dataclass
class ScoredFinding:
    """A finding with calculated risk scores."""
    finding: Finding
    risk_score: float  # 1-10 scale
    risk_score_normalized: float  # 0-100 scale

    # Component scores
    base_severity_score: float
    exploitability_score: float
    blast_radius_score: float
    attack_chain_score: float

    # Metadata
    scoring_factors: ScoringFactors
    remediation_effort: RemediationEffort
    exploit_complexity: ExploitComplexity
    priority_rank: int = 0  # Set during prioritization

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "finding": self.finding.to_dict(),
            "risk_score": round(self.risk_score, 2),
            "risk_score_normalized": round(self.risk_score_normalized, 1),
            "component_scores": {
                "base_severity": round(self.base_severity_score, 2),
                "exploitability": round(self.exploitability_score, 2),
                "blast_radius": round(self.blast_radius_score, 2),
                "attack_chain": round(self.attack_chain_score, 2),
            },
            "remediation_effort": self.remediation_effort.value,
            "exploit_complexity": self.exploit_complexity.value,
            "priority_rank": self.priority_rank,
        }


@dataclass
class ToxicCombination:
    """A detected toxic combination of findings."""
    name: str
    description: str
    principal_name: str
    principal_type: str
    principal_arn: str
    technique_ids: list[str]
    findings: list[ScoredFinding]
    combined_risk_score: float
    severity_boost: float

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "name": self.name,
            "description": self.description,
            "principal": {
                "name": self.principal_name,
                "type": self.principal_type,
                "arn": self.principal_arn,
            },
            "technique_ids": self.technique_ids,
            "finding_count": len(self.findings),
            "combined_risk_score": round(self.combined_risk_score, 2),
            "severity_boost": self.severity_boost,
        }


@dataclass
class PrincipalRiskProfile:
    """Risk profile for a single principal."""
    principal_name: str
    principal_type: str
    principal_arn: str
    findings: list[ScoredFinding]
    total_risk_score: float
    max_risk_score: float
    average_risk_score: float
    finding_count: int
    critical_count: int
    high_count: int
    toxic_combinations: list[ToxicCombination]
    risk_rank: int = 0

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "principal_name": self.principal_name,
            "principal_type": self.principal_type,
            "principal_arn": self.principal_arn,
            "total_risk_score": round(self.total_risk_score, 2),
            "max_risk_score": round(self.max_risk_score, 2),
            "average_risk_score": round(self.average_risk_score, 2),
            "finding_count": self.finding_count,
            "severity_breakdown": {
                "critical": self.critical_count,
                "high": self.high_count,
            },
            "toxic_combinations": [tc.to_dict() for tc in self.toxic_combinations],
            "risk_rank": self.risk_rank,
        }


@dataclass
class AccountRiskScore:
    """Overall account risk assessment."""
    security_posture_score: float  # 0-100, higher is better
    risk_score: float  # 0-100, higher is worse
    risk_level: str  # critical, high, medium, low

    total_findings: int
    total_principals_at_risk: int
    total_toxic_combinations: int

    severity_distribution: dict
    risk_distribution: dict  # Distribution across risk score ranges
    remediation_distribution: dict  # Distribution by effort level

    highest_risk_principals: list[PrincipalRiskProfile]
    highest_risk_findings: list[ScoredFinding]

    recommendations: list[str]

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "security_posture_score": round(self.security_posture_score, 1),
            "risk_score": round(self.risk_score, 1),
            "risk_level": self.risk_level,
            "summary": {
                "total_findings": self.total_findings,
                "total_principals_at_risk": self.total_principals_at_risk,
                "total_toxic_combinations": self.total_toxic_combinations,
            },
            "distributions": {
                "by_severity": self.severity_distribution,
                "by_risk_score": self.risk_distribution,
                "by_remediation_effort": self.remediation_distribution,
            },
            "highest_risk_principals": [
                p.to_dict() for p in self.highest_risk_principals[:5]
            ],
            "highest_risk_findings": [
                f.to_dict() for f in self.highest_risk_findings[:10]
            ],
            "recommendations": self.recommendations,
        }


@dataclass
class ScoringResult:
    """Complete scoring results."""
    timestamp: datetime
    account_id: Optional[str]

    # Scored findings
    scored_findings: list[ScoredFinding]

    # Prioritized lists
    prioritized_findings: list[ScoredFinding]
    quick_wins: list[ScoredFinding]
    complex_fixes: list[ScoredFinding]

    # Toxic combinations
    toxic_combinations: list[ToxicCombination]

    # Principal profiles
    principal_profiles: list[PrincipalRiskProfile]

    # Account-level assessment
    account_risk: AccountRiskScore

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "account_id": self.account_id,
            "account_risk": self.account_risk.to_dict(),
            "prioritized_findings": [f.to_dict() for f in self.prioritized_findings],
            "quick_wins": [f.to_dict() for f in self.quick_wins],
            "complex_fixes": [f.to_dict() for f in self.complex_fixes],
            "toxic_combinations": [tc.to_dict() for tc in self.toxic_combinations],
            "principal_profiles": [p.to_dict() for p in self.principal_profiles],
        }


class RiskScorer:
    """
    Calculates risk scores for privilege escalation findings.

    Provides individual finding scores, account-level assessment,
    and prioritized remediation recommendations.
    """

    def __init__(
        self,
        detection_results: DetectionResult,
        enumeration_data: Optional[dict] = None,
        weights: Optional[ScoringWeights] = None,
    ):
        """
        Initialize the risk scorer.

        Args:
            detection_results: Results from PrivilegeEscalationDetector
            enumeration_data: Original enumeration data (for MFA, etc.)
            weights: Custom scoring weights
        """
        self.detection_results = detection_results
        self.enumeration_data = enumeration_data or {}
        self.weights = weights or ScoringWeights()

        if not self.weights.validate():
            raise ValueError("Scoring weights must sum to 1.0")

        # Build lookup maps
        self._build_lookups()

    def _build_lookups(self) -> None:
        """Build lookup maps for user/role data."""
        self.users_by_name = {}
        self.roles_by_name = {}

        for user in self.enumeration_data.get("users", []):
            self.users_by_name[user.get("user_name")] = user

        for role in self.enumeration_data.get("roles", []):
            self.roles_by_name[role.get("role_name")] = role

    def score_all(self) -> ScoringResult:
        """
        Score all findings and generate complete risk assessment.

        Returns:
            ScoringResult with all scored data
        """
        logger.info("Starting risk scoring")

        # Score individual findings
        scored_findings = []
        for finding in self.detection_results.findings:
            scored = self._score_finding(finding)
            scored_findings.append(scored)

        # Detect toxic combinations
        toxic_combinations = self._detect_toxic_combinations(scored_findings)

        # Build principal profiles
        principal_profiles = self._build_principal_profiles(
            scored_findings, toxic_combinations
        )

        # Prioritize findings
        prioritized = self._prioritize_findings(scored_findings)

        # Categorize by remediation effort
        quick_wins = [
            f for f in prioritized
            if f.remediation_effort == RemediationEffort.QUICK_WIN
        ]
        complex_fixes = [
            f for f in prioritized
            if f.remediation_effort in (RemediationEffort.COMPLEX, RemediationEffort.REQUIRES_REVIEW)
        ]

        # Calculate account-level risk
        account_risk = self._calculate_account_risk(
            scored_findings, principal_profiles, toxic_combinations
        )

        logger.info(
            f"Scoring complete. Account risk score: {account_risk.risk_score:.1f}, "
            f"Security posture: {account_risk.security_posture_score:.1f}"
        )

        return ScoringResult(
            timestamp=datetime.utcnow(),
            account_id=self.detection_results.account_id,
            scored_findings=scored_findings,
            prioritized_findings=prioritized,
            quick_wins=quick_wins,
            complex_fixes=complex_fixes,
            toxic_combinations=toxic_combinations,
            principal_profiles=principal_profiles,
            account_risk=account_risk,
        )

    def _score_finding(self, finding: Finding) -> ScoredFinding:
        """
        Calculate risk score for a single finding.

        Args:
            finding: The finding to score

        Returns:
            ScoredFinding with calculated scores
        """
        # Build scoring factors
        factors = self._build_scoring_factors(finding)

        # Calculate component scores
        base_score = factors.base_severity_score
        exploitability_score = factors.calculate_exploitability_score()
        blast_radius_score = factors.calculate_blast_radius_score()
        attack_chain_score = factors.calculate_attack_chain_score()

        # Weighted combination
        risk_score = (
            base_score * self.weights.base_severity +
            exploitability_score * self.weights.exploitability +
            blast_radius_score * self.weights.blast_radius +
            attack_chain_score * self.weights.attack_chain
        )

        # Ensure score is in 1-10 range
        risk_score = max(1.0, min(10.0, risk_score))

        # Normalize to 0-100 for easier interpretation
        risk_score_normalized = (risk_score - 1) * (100 / 9)

        return ScoredFinding(
            finding=finding,
            risk_score=risk_score,
            risk_score_normalized=risk_score_normalized,
            base_severity_score=base_score,
            exploitability_score=exploitability_score,
            blast_radius_score=blast_radius_score,
            attack_chain_score=attack_chain_score,
            scoring_factors=factors,
            remediation_effort=factors.remediation_effort,
            exploit_complexity=factors.exploit_complexity,
        )

    def _build_scoring_factors(self, finding: Finding) -> ScoringFactors:
        """
        Build scoring factors for a finding.

        Args:
            finding: The finding to analyze

        Returns:
            ScoringFactors with all relevant factors
        """
        factors = ScoringFactors()

        # Base severity
        severity_str = finding.severity.value.lower()
        factors.base_severity_score = SEVERITY_BASE_SCORES.get(severity_str, 5.0)

        # Get technique metadata
        factors.exploit_complexity = get_exploit_complexity(finding.technique_id)
        factors.remediation_effort = get_remediation_effort(finding.technique_id)

        # Check principal details from enumeration data
        principal_data = None
        if finding.principal_type == "user":
            principal_data = self.users_by_name.get(finding.principal_name)
        else:
            principal_data = self.roles_by_name.get(finding.principal_name)

        if principal_data:
            # Check for MFA (users only)
            if finding.principal_type == "user":
                # MFA would be in credential report, simplified here
                factors.has_mfa = False  # Would need credential report

            # Check for permission boundary
            if principal_data.get("permissions_boundary"):
                factors.has_permission_boundary = True

        # Analyze resources scope
        context = finding.additional_context
        affected_resources = finding.affected_resources

        if context.get("is_wildcard") or "*" in affected_resources:
            factors.has_wildcard_resources = True
        elif context.get("can_affect_self") and not context.get("can_affect_others"):
            factors.is_self_only = True
        elif affected_resources and len(affected_resources) < 5:
            factors.has_constrained_resources = True

        # Check for conditions
        if finding.conditions:
            factors.has_conditions = True

        # Blast radius factors
        if context.get("can_affect_others", True):
            if "user" in finding.technique_name.lower():
                factors.can_affect_all_users = factors.has_wildcard_resources
            if "role" in finding.technique_name.lower():
                factors.can_affect_all_roles = factors.has_wildcard_resources
            if "policy" in finding.technique_name.lower():
                factors.can_affect_all_policies = factors.has_wildcard_resources

        # Service role count for PassRole techniques
        for key in ["lambda_role_count", "ec2_role_count", "ecs_role_count",
                    "glue_role_count", "cfn_role_count"]:
            if key in context:
                factors.service_role_count += context[key]

        # Can gain admin?
        admin_techniques = ["PE-002", "PE-005", "PE-016", "PE-015"]
        if finding.technique_id in admin_techniques and factors.has_wildcard_resources:
            factors.can_gain_admin = True

        # Requires existing resources?
        resource_dependent = ["PE-008", "PE-009", "PE-010", "PE-011", "PE-012", "PE-018"]
        if finding.technique_id in resource_dependent:
            factors.requires_existing_resource = True

        # Detectability
        low_detect = ["PE-016", "PE-017", "PE-015"]  # Policy modifications
        high_detect = ["PE-009", "PE-012"]  # Creates visible resources
        if finding.technique_id in low_detect:
            factors.detectability = "low"
        elif finding.technique_id in high_detect:
            factors.detectability = "high"

        return factors

    def _detect_toxic_combinations(
        self,
        scored_findings: list[ScoredFinding]
    ) -> list[ToxicCombination]:
        """
        Detect toxic combinations of findings.

        Args:
            scored_findings: List of scored findings

        Returns:
            List of detected toxic combinations
        """
        toxic_combos = []

        # Group findings by principal
        findings_by_principal = defaultdict(list)
        for sf in scored_findings:
            key = (sf.finding.principal_name, sf.finding.principal_type)
            findings_by_principal[key].append(sf)

        # Check each principal for toxic combinations
        for (principal_name, principal_type), findings in findings_by_principal.items():
            technique_ids = [f.finding.technique_id for f in findings]
            matches = find_toxic_combinations(technique_ids)

            for match in matches:
                # Find the findings involved
                involved_findings = [
                    f for f in findings
                    if f.finding.technique_id in match["techniques"]
                ]

                # Calculate combined risk score (boosted)
                base_risk = max(f.risk_score for f in involved_findings)
                combined_risk = min(10.0, base_risk + match["severity_boost"])

                toxic_combos.append(ToxicCombination(
                    name=match["name"],
                    description=match["description"],
                    principal_name=principal_name,
                    principal_type=principal_type,
                    principal_arn=involved_findings[0].finding.principal_arn,
                    technique_ids=match["techniques"],
                    findings=involved_findings,
                    combined_risk_score=combined_risk,
                    severity_boost=match["severity_boost"],
                ))

        # Sort by combined risk score
        toxic_combos.sort(key=lambda x: x.combined_risk_score, reverse=True)

        return toxic_combos

    def _build_principal_profiles(
        self,
        scored_findings: list[ScoredFinding],
        toxic_combinations: list[ToxicCombination]
    ) -> list[PrincipalRiskProfile]:
        """
        Build risk profiles for each principal.

        Args:
            scored_findings: List of scored findings
            toxic_combinations: Detected toxic combinations

        Returns:
            List of principal risk profiles
        """
        profiles = []

        # Group findings by principal
        findings_by_principal = defaultdict(list)
        for sf in scored_findings:
            key = (sf.finding.principal_name, sf.finding.principal_type)
            findings_by_principal[key].append(sf)

        # Group toxic combinations by principal
        toxics_by_principal = defaultdict(list)
        for tc in toxic_combinations:
            key = (tc.principal_name, tc.principal_type)
            toxics_by_principal[key].append(tc)

        # Build profile for each principal
        for (name, ptype), findings in findings_by_principal.items():
            risk_scores = [f.risk_score for f in findings]

            # Count severities
            critical_count = sum(
                1 for f in findings if f.finding.severity == Severity.CRITICAL
            )
            high_count = sum(
                1 for f in findings if f.finding.severity == Severity.HIGH
            )

            profile = PrincipalRiskProfile(
                principal_name=name,
                principal_type=ptype,
                principal_arn=findings[0].finding.principal_arn,
                findings=findings,
                total_risk_score=sum(risk_scores),
                max_risk_score=max(risk_scores),
                average_risk_score=sum(risk_scores) / len(risk_scores),
                finding_count=len(findings),
                critical_count=critical_count,
                high_count=high_count,
                toxic_combinations=toxics_by_principal.get((name, ptype), []),
            )
            profiles.append(profile)

        # Rank profiles by risk
        profiles.sort(key=lambda x: (x.max_risk_score, x.total_risk_score), reverse=True)
        for i, profile in enumerate(profiles):
            profile.risk_rank = i + 1

        return profiles

    def _prioritize_findings(
        self,
        scored_findings: list[ScoredFinding]
    ) -> list[ScoredFinding]:
        """
        Prioritize findings for remediation.

        Args:
            scored_findings: List of scored findings

        Returns:
            Prioritized list of findings
        """
        # Sort by multiple factors:
        # 1. Risk score (primary)
        # 2. Remediation effort (quick wins first within same risk)
        # 3. Exploit complexity (easier to exploit = higher priority)

        effort_priority = {
            RemediationEffort.QUICK_WIN: 0,
            RemediationEffort.MODERATE: 1,
            RemediationEffort.COMPLEX: 2,
            RemediationEffort.REQUIRES_REVIEW: 3,
        }

        complexity_priority = {
            ExploitComplexity.TRIVIAL: 0,
            ExploitComplexity.LOW: 1,
            ExploitComplexity.MEDIUM: 2,
            ExploitComplexity.HIGH: 3,
        }

        def sort_key(sf: ScoredFinding):
            return (
                -sf.risk_score,  # Higher risk first
                effort_priority.get(sf.remediation_effort, 2),
                complexity_priority.get(sf.exploit_complexity, 2),
            )

        prioritized = sorted(scored_findings, key=sort_key)

        # Assign priority ranks
        for i, sf in enumerate(prioritized):
            sf.priority_rank = i + 1

        return prioritized

    def _calculate_account_risk(
        self,
        scored_findings: list[ScoredFinding],
        principal_profiles: list[PrincipalRiskProfile],
        toxic_combinations: list[ToxicCombination]
    ) -> AccountRiskScore:
        """
        Calculate overall account risk score.

        Args:
            scored_findings: All scored findings
            principal_profiles: Risk profiles by principal
            toxic_combinations: Detected toxic combinations

        Returns:
            AccountRiskScore with overall assessment
        """
        # Calculate base risk score
        if not scored_findings:
            return AccountRiskScore(
                security_posture_score=100.0,
                risk_score=0.0,
                risk_level="low",
                total_findings=0,
                total_principals_at_risk=0,
                total_toxic_combinations=0,
                severity_distribution={},
                risk_distribution={},
                remediation_distribution={},
                highest_risk_principals=[],
                highest_risk_findings=[],
                recommendations=["No privilege escalation paths detected."],
            )

        # Severity distribution
        severity_dist = defaultdict(int)
        for sf in scored_findings:
            severity_dist[sf.finding.severity.value] += 1

        # Risk score distribution (buckets)
        risk_dist = {
            "critical (8-10)": 0,
            "high (6-8)": 0,
            "medium (4-6)": 0,
            "low (1-4)": 0,
        }
        for sf in scored_findings:
            if sf.risk_score >= 8:
                risk_dist["critical (8-10)"] += 1
            elif sf.risk_score >= 6:
                risk_dist["high (6-8)"] += 1
            elif sf.risk_score >= 4:
                risk_dist["medium (4-6)"] += 1
            else:
                risk_dist["low (1-4)"] += 1

        # Remediation effort distribution
        effort_dist = defaultdict(int)
        for sf in scored_findings:
            effort_dist[sf.remediation_effort.value] += 1

        # Calculate overall risk score (0-100)
        # Weighted by severity and count
        max_possible_risk = len(scored_findings) * 10  # All findings at risk=10
        actual_risk = sum(sf.risk_score for sf in scored_findings)

        # Add toxic combination penalty
        toxic_penalty = sum(tc.severity_boost for tc in toxic_combinations) * 5
        actual_risk += toxic_penalty

        risk_score = min(100, (actual_risk / max(1, max_possible_risk)) * 100)

        # Adjust for finding count (more findings = worse)
        finding_count_factor = min(1.5, 1 + len(scored_findings) / 50)
        risk_score = min(100, risk_score * finding_count_factor)

        # Security posture is inverse of risk
        security_posture = max(0, 100 - risk_score)

        # Determine risk level
        if risk_score >= 75:
            risk_level = "critical"
        elif risk_score >= 50:
            risk_level = "high"
        elif risk_score >= 25:
            risk_level = "medium"
        else:
            risk_level = "low"

        # Generate recommendations
        recommendations = self._generate_account_recommendations(
            scored_findings, toxic_combinations, severity_dist
        )

        # Get highest risk items
        sorted_findings = sorted(scored_findings, key=lambda x: x.risk_score, reverse=True)
        sorted_principals = sorted(
            principal_profiles,
            key=lambda x: x.max_risk_score,
            reverse=True
        )

        return AccountRiskScore(
            security_posture_score=security_posture,
            risk_score=risk_score,
            risk_level=risk_level,
            total_findings=len(scored_findings),
            total_principals_at_risk=len(principal_profiles),
            total_toxic_combinations=len(toxic_combinations),
            severity_distribution=dict(severity_dist),
            risk_distribution=risk_dist,
            remediation_distribution=dict(effort_dist),
            highest_risk_principals=sorted_principals[:5],
            highest_risk_findings=sorted_findings[:10],
            recommendations=recommendations,
        )

    def _generate_account_recommendations(
        self,
        scored_findings: list[ScoredFinding],
        toxic_combinations: list[ToxicCombination],
        severity_dist: dict
    ) -> list[str]:
        """Generate account-level recommendations."""
        recommendations = []

        # Critical findings recommendation
        critical_count = severity_dist.get("critical", 0)
        if critical_count > 0:
            recommendations.append(
                f"URGENT: Address {critical_count} critical severity findings immediately. "
                "These allow direct privilege escalation with minimal effort."
            )

        # Toxic combinations
        if toxic_combinations:
            recommendations.append(
                f"Found {len(toxic_combinations)} toxic permission combinations. "
                "These represent compound risks where multiple permissions together "
                "create severe escalation paths."
            )

        # Quick wins
        quick_win_count = sum(
            1 for sf in scored_findings
            if sf.remediation_effort == RemediationEffort.QUICK_WIN
        )
        if quick_win_count > 0:
            recommendations.append(
                f"Start with {quick_win_count} quick-win remediations that can be "
                "fixed with simple policy resource constraints."
            )

        # PassRole recommendations
        pass_role_findings = [
            sf for sf in scored_findings
            if "PassRole" in sf.finding.technique_name
        ]
        if pass_role_findings:
            recommendations.append(
                "Review iam:PassRole permissions carefully. Use resource constraints "
                "to limit which roles can be passed and add iam:PassedToService conditions."
            )

        # Policy modification recommendations
        policy_mod_findings = [
            sf for sf in scored_findings
            if sf.finding.technique_id in ["PE-016", "PE-017"]
        ]
        if policy_mod_findings:
            recommendations.append(
                "Implement Service Control Policies (SCPs) to prevent creation of "
                "overly permissive policy versions."
            )

        # Trust policy recommendations
        trust_findings = [
            sf for sf in scored_findings
            if sf.finding.technique_id in ["PE-015", "PE-019"]
        ]
        if trust_findings:
            recommendations.append(
                "Audit all role trust policies. Use conditions like aws:PrincipalArn "
                "to restrict who can assume roles."
            )

        # General recommendations
        if len(scored_findings) > 20:
            recommendations.append(
                "Consider implementing permission boundaries as a defense-in-depth "
                "measure to limit maximum permissions for all IAM principals."
            )

        if not recommendations:
            recommendations.append(
                "Continue monitoring for new privilege escalation paths as IAM "
                "configurations change."
            )

        return recommendations


def calculate_risk_scores(detection_results: DetectionResult) -> ScoringResult:
    """
    Convenience function to calculate risk scores.

    Args:
        detection_results: Results from detect_escalation_paths

    Returns:
        ScoringResult with all scored data
    """
    scorer = RiskScorer(detection_results)
    return scorer.score_all()
