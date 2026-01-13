"""
Privilege Escalation Detector

Analyzes enumerated IAM data to detect potential privilege escalation paths.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from .techniques import (
    ESCALATION_TECHNIQUES,
    EscalationTechnique,
    Severity,
    MITRE_DESCRIPTIONS,
)
from .permission_matcher import (
    has_action,
    has_any_action,
    has_all_actions,
    has_dangerous_resource_scope,
    get_all_granted_actions,
)

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    """A detected privilege escalation finding."""
    technique_id: str
    technique_name: str
    description: str
    severity: Severity
    principal_type: str  # "user" or "role"
    principal_name: str
    principal_arn: str
    permissions: list[str]
    attack_path: str
    mitre_techniques: list[dict]
    affected_resources: list[str] = field(default_factory=list)
    conditions: list[dict] = field(default_factory=list)
    source_policies: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    additional_context: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Convert finding to dictionary."""
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "description": self.description,
            "severity": self.severity.value,
            "principal": {
                "type": self.principal_type,
                "name": self.principal_name,
                "arn": self.principal_arn,
            },
            "permissions": self.permissions,
            "attack_path": self.attack_path,
            "mitre_techniques": self.mitre_techniques,
            "affected_resources": self.affected_resources,
            "conditions": self.conditions,
            "source_policies": self.source_policies,
            "recommendations": self.recommendations,
            "additional_context": self.additional_context,
        }


@dataclass
class DetectionResult:
    """Results of privilege escalation detection."""
    scan_timestamp: datetime
    account_id: Optional[str]
    findings: list[Finding]
    summary: dict
    errors: list[dict]

    def to_dict(self) -> dict:
        """Convert results to dictionary."""
        return {
            "scan_timestamp": self.scan_timestamp.isoformat(),
            "account_id": self.account_id,
            "findings": [f.to_dict() for f in self.findings],
            "summary": self.summary,
            "errors": self.errors,
        }


class PrivilegeEscalationDetector:
    """
    Detects privilege escalation paths in AWS IAM configurations.

    Analyzes enumerated IAM data to identify dangerous permission combinations
    that could allow attackers to escalate their privileges.
    """

    def __init__(self, enumeration_data: dict):
        """
        Initialize the detector with enumeration data.

        Args:
            enumeration_data: Output from IAMEnumerator.enumerate_all()
        """
        self.data = enumeration_data
        self.account_id = enumeration_data.get("account_id")
        self.users = enumeration_data.get("users", [])
        self.roles = enumeration_data.get("roles", [])
        self.policies = enumeration_data.get("policies", [])
        self.findings: list[Finding] = []
        self.errors: list[dict] = enumeration_data.get("errors", [])

        # Build lookup maps for efficient access
        self._build_lookup_maps()

    def _build_lookup_maps(self) -> None:
        """Build lookup maps for efficient data access."""
        self.roles_by_name = {r["role_name"]: r for r in self.roles}
        self.users_by_name = {u["user_name"]: u for u in self.users}
        self.policies_by_arn = {p["arn"]: p for p in self.policies}

        # Build map of service roles (roles that can be assumed by services)
        self.service_roles = {}
        for role in self.roles:
            assumable = role.get("assumable_by", {})
            for service in assumable.get("services", []):
                if service not in self.service_roles:
                    self.service_roles[service] = []
                self.service_roles[service].append(role)

    def detect_all(self) -> DetectionResult:
        """
        Run all detection methods.

        Returns:
            DetectionResult with all findings
        """
        logger.info("Starting privilege escalation detection")
        self.findings = []

        # Detect for users
        for user in self.users:
            self._detect_user_escalation_paths(user)

        # Detect for roles
        for role in self.roles:
            self._detect_role_escalation_paths(role)

        # Detect overly permissive trust policies
        self._detect_permissive_trust_policies()

        # Generate summary
        summary = self._generate_summary()

        logger.info(f"Detection complete. Found {len(self.findings)} potential escalation paths")

        return DetectionResult(
            scan_timestamp=datetime.utcnow(),
            account_id=self.account_id,
            findings=self.findings,
            summary=summary,
            errors=self.errors,
        )

    def _get_principal_policies(self, principal: dict, principal_type: str) -> list[dict]:
        """
        Get all parsed policies for a principal (including group policies for users).

        Args:
            principal: User or role dict
            principal_type: "user" or "role"

        Returns:
            List of parsed policy dicts
        """
        policies = []

        # Attached managed policies
        for policy in principal.get("attached_policies", []):
            if policy.get("parsed_policy"):
                policies.append(policy["parsed_policy"])

        # Inline policies
        for policy in principal.get("inline_policies", []):
            if policy.get("parsed_policy"):
                policies.append(policy["parsed_policy"])

        # Group policies (for users)
        if principal_type == "user":
            for group_policy in principal.get("group_policies", []):
                for policy in group_policy.get("attached_policies", []):
                    if policy.get("parsed_policy"):
                        policies.append(policy["parsed_policy"])
                for policy in group_policy.get("inline_policies", []):
                    if policy.get("parsed_policy"):
                        policies.append(policy["parsed_policy"])

        return policies

    def _get_policy_sources(self, principal: dict, principal_type: str) -> list[str]:
        """Get names of all policy sources for a principal."""
        sources = []

        for policy in principal.get("attached_policies", []):
            sources.append(f"attached:{policy.get('policy_name', 'unknown')}")

        for policy in principal.get("inline_policies", []):
            sources.append(f"inline:{policy.get('policy_name', 'unknown')}")

        if principal_type == "user":
            for group_policy in principal.get("group_policies", []):
                group_name = group_policy.get("group_name", "unknown")
                for policy in group_policy.get("attached_policies", []):
                    sources.append(f"group:{group_name}/attached:{policy.get('policy_name', 'unknown')}")
                for policy in group_policy.get("inline_policies", []):
                    sources.append(f"group:{group_name}/inline:{policy.get('policy_name', 'unknown')}")

        return sources

    def _check_permission_set(
        self,
        policies: list[dict],
        required_permissions: list[str]
    ) -> tuple[bool, list[str]]:
        """
        Check if a set of policies grants all required permissions.

        Args:
            policies: List of parsed policies
            required_permissions: List of required action patterns

        Returns:
            Tuple of (all_matched, list of matched permissions)
        """
        matched = set()

        for policy in policies:
            for perm in required_permissions:
                if has_action(policy, perm):
                    matched.add(perm)

        all_matched = len(matched) == len(required_permissions)
        return all_matched, list(matched)

    def _create_finding(
        self,
        technique: EscalationTechnique,
        principal_type: str,
        principal_name: str,
        principal_arn: str,
        matched_permissions: list[str],
        source_policies: list[str],
        affected_resources: Optional[list[str]] = None,
        conditions: Optional[list[dict]] = None,
        additional_context: Optional[dict] = None,
    ) -> Finding:
        """Create a Finding object for a detected escalation path."""
        mitre_info = [
            {
                "id": m.value,
                "description": MITRE_DESCRIPTIONS.get(m, "")
            }
            for m in technique.mitre_techniques
        ]

        recommendations = self._generate_recommendations(technique, matched_permissions)

        return Finding(
            technique_id=technique.id,
            technique_name=technique.name,
            description=technique.description,
            severity=technique.severity,
            principal_type=principal_type,
            principal_name=principal_name,
            principal_arn=principal_arn,
            permissions=matched_permissions,
            attack_path=technique.attack_path,
            mitre_techniques=mitre_info,
            affected_resources=affected_resources or [],
            conditions=conditions or [],
            source_policies=source_policies,
            recommendations=recommendations,
            additional_context=additional_context or {},
        )

    def _generate_recommendations(
        self,
        technique: EscalationTechnique,
        permissions: list[str]
    ) -> list[str]:
        """Generate remediation recommendations for a finding."""
        recommendations = []

        # General recommendations based on permissions
        dangerous_perms = {
            "iam:CreateAccessKey": "Restrict iam:CreateAccessKey to specific users or remove if not needed",
            "iam:AttachUserPolicy": "Use resource constraints to limit which policies can be attached",
            "iam:AttachRolePolicy": "Use resource constraints to limit which roles and policies can be modified",
            "iam:AttachGroupPolicy": "Use resource constraints to limit which groups can be modified",
            "iam:PutUserPolicy": "Restrict iam:PutUserPolicy to specific users or use SCP to block",
            "iam:PutRolePolicy": "Restrict iam:PutRolePolicy to specific roles",
            "iam:PutGroupPolicy": "Restrict iam:PutGroupPolicy to specific groups",
            "iam:PassRole": "Use resource constraints to limit which roles can be passed",
            "iam:CreateLoginProfile": "Restrict to only user self-service or remove entirely",
            "iam:UpdateLoginProfile": "Restrict to only user self-service password changes",
            "iam:UpdateAssumeRolePolicy": "Restrict to specific roles with SCP or permission boundary",
            "iam:CreatePolicyVersion": "Use SCP to prevent creating overly permissive policy versions",
            "iam:SetDefaultPolicyVersion": "Audit policy versions before allowing version changes",
            "lambda:UpdateFunctionCode": "Restrict to specific functions and implement code review",
            "lambda:CreateFunction": "Use permission boundaries on Lambda execution roles",
        }

        for perm in permissions:
            perm_lower = perm.lower()
            for key, rec in dangerous_perms.items():
                if key.lower() in perm_lower or perm_lower in key.lower():
                    recommendations.append(rec)
                    break

        # Technique-specific recommendations
        if "PassRole" in technique.name:
            recommendations.append(
                "Review all roles that trust the service and ensure least privilege"
            )
            recommendations.append(
                "Use iam:PassedToService condition key to restrict which services can receive the role"
            )

        if technique.severity == Severity.CRITICAL:
            recommendations.append(
                "Consider using Service Control Policies (SCPs) to create guardrails"
            )
            recommendations.append(
                "Implement permission boundaries for IAM principals"
            )

        return list(set(recommendations))  # Remove duplicates

    # =========================================================================
    # User Escalation Detection
    # =========================================================================

    def _detect_user_escalation_paths(self, user: dict) -> None:
        """Detect escalation paths for a user."""
        user_name = user["user_name"]
        user_arn = user.get("arn", f"arn:aws:iam::{self.account_id}:user/{user_name}")

        policies = self._get_principal_policies(user, "user")
        policy_sources = self._get_policy_sources(user, "user")

        if not policies:
            return

        logger.debug(f"Checking escalation paths for user: {user_name}")

        # Check each technique
        self._check_create_access_key(user_name, user_arn, policies, policy_sources, "user")
        self._check_attach_policy(user_name, user_arn, policies, policy_sources, "user")
        self._check_put_policy(user_name, user_arn, policies, policy_sources, "user")
        self._check_pass_role_lambda(user_name, user_arn, policies, policy_sources, "user")
        self._check_pass_role_ec2(user_name, user_arn, policies, policy_sources, "user")
        self._check_pass_role_ecs(user_name, user_arn, policies, policy_sources, "user")
        self._check_pass_role_glue(user_name, user_arn, policies, policy_sources, "user")
        self._check_pass_role_cloudformation(user_name, user_arn, policies, policy_sources, "user")
        self._check_login_profile(user_name, user_arn, policies, policy_sources, "user")
        self._check_update_assume_role_policy(user_name, user_arn, policies, policy_sources, "user")
        self._check_policy_version(user_name, user_arn, policies, policy_sources, "user")
        self._check_lambda_update_code(user_name, user_arn, policies, policy_sources, "user")
        self._check_add_user_to_group(user_name, user_arn, policies, policy_sources, "user")
        self._check_create_role(user_name, user_arn, policies, policy_sources, "user")
        self._check_ssm_access(user_name, user_arn, policies, policy_sources, "user")

    # =========================================================================
    # Role Escalation Detection
    # =========================================================================

    def _detect_role_escalation_paths(self, role: dict) -> None:
        """Detect escalation paths for a role."""
        role_name = role["role_name"]
        role_arn = role.get("arn", f"arn:aws:iam::{self.account_id}:role/{role_name}")

        policies = self._get_principal_policies(role, "role")
        policy_sources = self._get_policy_sources(role, "role")

        if not policies:
            return

        logger.debug(f"Checking escalation paths for role: {role_name}")

        # Check each technique
        self._check_create_access_key(role_name, role_arn, policies, policy_sources, "role")
        self._check_attach_policy(role_name, role_arn, policies, policy_sources, "role")
        self._check_put_policy(role_name, role_arn, policies, policy_sources, "role")
        self._check_pass_role_lambda(role_name, role_arn, policies, policy_sources, "role")
        self._check_pass_role_ec2(role_name, role_arn, policies, policy_sources, "role")
        self._check_pass_role_ecs(role_name, role_arn, policies, policy_sources, "role")
        self._check_pass_role_glue(role_name, role_arn, policies, policy_sources, "role")
        self._check_pass_role_cloudformation(role_name, role_arn, policies, policy_sources, "role")
        self._check_login_profile(role_name, role_arn, policies, policy_sources, "role")
        self._check_update_assume_role_policy(role_name, role_arn, policies, policy_sources, "role")
        self._check_policy_version(role_name, role_arn, policies, policy_sources, "role")
        self._check_lambda_update_code(role_name, role_arn, policies, policy_sources, "role")
        self._check_add_user_to_group(role_name, role_arn, policies, policy_sources, "role")
        self._check_create_role(role_name, role_arn, policies, policy_sources, "role")
        self._check_ssm_access(role_name, role_arn, policies, policy_sources, "role")

    # =========================================================================
    # Individual Technique Checks
    # =========================================================================

    def _check_create_access_key(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for iam:CreateAccessKey on other users."""
        technique = ESCALATION_TECHNIQUES["CreateAccessKey"]

        for policy in policies:
            if has_action(policy, "iam:CreateAccessKey"):
                # Check if it's scoped to only self
                scope = has_dangerous_resource_scope(
                    policy, "iam:CreateAccessKey", principal_arn
                )

                if scope["can_affect_others"]:
                    self.findings.append(self._create_finding(
                        technique=technique,
                        principal_type=principal_type,
                        principal_name=principal_name,
                        principal_arn=principal_arn,
                        matched_permissions=["iam:CreateAccessKey"],
                        source_policies=policy_sources,
                        affected_resources=scope["resources"],
                        additional_context={
                            "is_wildcard": scope["is_wildcard"],
                            "note": "Can create access keys for other IAM users"
                        }
                    ))
                    return

    def _check_attach_policy(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for policy attachment permissions."""
        attach_perms = [
            ("AttachUserPolicy", "iam:AttachUserPolicy"),
            ("AttachRolePolicy", "iam:AttachRolePolicy"),
            ("AttachGroupPolicy", "iam:AttachGroupPolicy"),
        ]

        for tech_name, perm in attach_perms:
            technique = ESCALATION_TECHNIQUES[tech_name]

            for policy in policies:
                if has_action(policy, perm):
                    scope = has_dangerous_resource_scope(policy, perm, principal_arn)

                    self.findings.append(self._create_finding(
                        technique=technique,
                        principal_type=principal_type,
                        principal_name=principal_name,
                        principal_arn=principal_arn,
                        matched_permissions=[perm],
                        source_policies=policy_sources,
                        affected_resources=scope["resources"],
                        additional_context={
                            "can_affect_self": not scope["can_affect_others"] or scope["is_wildcard"],
                            "can_affect_others": scope["can_affect_others"],
                        }
                    ))
                    break

    def _check_put_policy(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for inline policy creation permissions."""
        put_perms = [
            ("PutUserPolicy", "iam:PutUserPolicy"),
            ("PutRolePolicy", "iam:PutRolePolicy"),
            ("PutGroupPolicy", "iam:PutGroupPolicy"),
        ]

        for tech_name, perm in put_perms:
            technique = ESCALATION_TECHNIQUES[tech_name]

            for policy in policies:
                if has_action(policy, perm):
                    scope = has_dangerous_resource_scope(policy, perm, principal_arn)

                    self.findings.append(self._create_finding(
                        technique=technique,
                        principal_type=principal_type,
                        principal_name=principal_name,
                        principal_arn=principal_arn,
                        matched_permissions=[perm],
                        source_policies=policy_sources,
                        affected_resources=scope["resources"],
                        additional_context={
                            "can_affect_self": not scope["can_affect_others"] or scope["is_wildcard"],
                            "can_affect_others": scope["can_affect_others"],
                        }
                    ))
                    break

    def _check_pass_role_lambda(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for PassRole + Lambda function creation."""
        technique = ESCALATION_TECHNIQUES["PassRoleLambda"]

        has_pass_role = False
        has_create_function = False
        has_invoke = False
        matched_perms = []

        for policy in policies:
            if has_action(policy, "iam:PassRole"):
                has_pass_role = True
                matched_perms.append("iam:PassRole")
            if has_action(policy, "lambda:CreateFunction"):
                has_create_function = True
                matched_perms.append("lambda:CreateFunction")
            if has_action(policy, "lambda:InvokeFunction") or has_action(policy, "lambda:InvokeFunctionUrl"):
                has_invoke = True
                matched_perms.append("lambda:InvokeFunction")

        if has_pass_role and has_create_function and has_invoke:
            # Find Lambda-assumable roles
            lambda_roles = self.service_roles.get("lambda.amazonaws.com", [])

            self.findings.append(self._create_finding(
                technique=technique,
                principal_type=principal_type,
                principal_name=principal_name,
                principal_arn=principal_arn,
                matched_permissions=list(set(matched_perms)),
                source_policies=policy_sources,
                affected_resources=[r["arn"] for r in lambda_roles],
                additional_context={
                    "lambda_assumable_roles": [r["role_name"] for r in lambda_roles],
                    "lambda_role_count": len(lambda_roles),
                }
            ))

    def _check_pass_role_ec2(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for PassRole + EC2 instance launch."""
        technique = ESCALATION_TECHNIQUES["PassRoleEC2"]

        has_pass_role = False
        has_run_instances = False
        matched_perms = []

        for policy in policies:
            if has_action(policy, "iam:PassRole"):
                has_pass_role = True
                matched_perms.append("iam:PassRole")
            if has_action(policy, "ec2:RunInstances"):
                has_run_instances = True
                matched_perms.append("ec2:RunInstances")

        if has_pass_role and has_run_instances:
            ec2_roles = self.service_roles.get("ec2.amazonaws.com", [])

            self.findings.append(self._create_finding(
                technique=technique,
                principal_type=principal_type,
                principal_name=principal_name,
                principal_arn=principal_arn,
                matched_permissions=list(set(matched_perms)),
                source_policies=policy_sources,
                affected_resources=[r["arn"] for r in ec2_roles],
                additional_context={
                    "ec2_assumable_roles": [r["role_name"] for r in ec2_roles],
                    "ec2_role_count": len(ec2_roles),
                }
            ))

    def _check_pass_role_ecs(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for PassRole + ECS task definition."""
        technique = ESCALATION_TECHNIQUES["PassRoleECS"]

        has_pass_role = False
        has_register_task = False
        has_run_task = False
        matched_perms = []

        for policy in policies:
            if has_action(policy, "iam:PassRole"):
                has_pass_role = True
                matched_perms.append("iam:PassRole")
            if has_action(policy, "ecs:RegisterTaskDefinition"):
                has_register_task = True
                matched_perms.append("ecs:RegisterTaskDefinition")
            if has_action(policy, "ecs:RunTask") or has_action(policy, "ecs:StartTask"):
                has_run_task = True
                matched_perms.append("ecs:RunTask")

        if has_pass_role and has_register_task and has_run_task:
            ecs_roles = self.service_roles.get("ecs-tasks.amazonaws.com", [])

            self.findings.append(self._create_finding(
                technique=technique,
                principal_type=principal_type,
                principal_name=principal_name,
                principal_arn=principal_arn,
                matched_permissions=list(set(matched_perms)),
                source_policies=policy_sources,
                affected_resources=[r["arn"] for r in ecs_roles],
                additional_context={
                    "ecs_assumable_roles": [r["role_name"] for r in ecs_roles],
                    "ecs_role_count": len(ecs_roles),
                }
            ))

    def _check_pass_role_glue(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for PassRole + Glue job creation."""
        technique = ESCALATION_TECHNIQUES["PassRoleGlue"]

        has_pass_role = False
        has_create_job = False
        has_start_job = False
        matched_perms = []

        for policy in policies:
            if has_action(policy, "iam:PassRole"):
                has_pass_role = True
                matched_perms.append("iam:PassRole")
            if has_action(policy, "glue:CreateJob") or has_action(policy, "glue:UpdateJob"):
                has_create_job = True
                matched_perms.append("glue:CreateJob")
            if has_action(policy, "glue:StartJobRun"):
                has_start_job = True
                matched_perms.append("glue:StartJobRun")

        if has_pass_role and has_create_job and has_start_job:
            glue_roles = self.service_roles.get("glue.amazonaws.com", [])

            self.findings.append(self._create_finding(
                technique=technique,
                principal_type=principal_type,
                principal_name=principal_name,
                principal_arn=principal_arn,
                matched_permissions=list(set(matched_perms)),
                source_policies=policy_sources,
                affected_resources=[r["arn"] for r in glue_roles],
                additional_context={
                    "glue_assumable_roles": [r["role_name"] for r in glue_roles],
                    "glue_role_count": len(glue_roles),
                }
            ))

    def _check_pass_role_cloudformation(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for PassRole + CloudFormation stack creation."""
        technique = ESCALATION_TECHNIQUES["PassRoleCloudFormation"]

        has_pass_role = False
        has_create_stack = False
        matched_perms = []

        for policy in policies:
            if has_action(policy, "iam:PassRole"):
                has_pass_role = True
                matched_perms.append("iam:PassRole")
            if has_action(policy, "cloudformation:CreateStack") or has_action(policy, "cloudformation:UpdateStack"):
                has_create_stack = True
                matched_perms.append("cloudformation:CreateStack")

        if has_pass_role and has_create_stack:
            cfn_roles = self.service_roles.get("cloudformation.amazonaws.com", [])

            self.findings.append(self._create_finding(
                technique=technique,
                principal_type=principal_type,
                principal_name=principal_name,
                principal_arn=principal_arn,
                matched_permissions=list(set(matched_perms)),
                source_policies=policy_sources,
                affected_resources=[r["arn"] for r in cfn_roles],
                additional_context={
                    "cfn_assumable_roles": [r["role_name"] for r in cfn_roles],
                    "cfn_role_count": len(cfn_roles),
                }
            ))

    def _check_login_profile(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for login profile manipulation."""
        login_perms = [
            ("CreateLoginProfile", "iam:CreateLoginProfile"),
            ("UpdateLoginProfile", "iam:UpdateLoginProfile"),
        ]

        for tech_name, perm in login_perms:
            technique = ESCALATION_TECHNIQUES[tech_name]

            for policy in policies:
                if has_action(policy, perm):
                    scope = has_dangerous_resource_scope(policy, perm, principal_arn)

                    if scope["can_affect_others"]:
                        self.findings.append(self._create_finding(
                            technique=technique,
                            principal_type=principal_type,
                            principal_name=principal_name,
                            principal_arn=principal_arn,
                            matched_permissions=[perm],
                            source_policies=policy_sources,
                            affected_resources=scope["resources"],
                            additional_context={
                                "can_affect_other_users": True,
                            }
                        ))
                        break

    def _check_update_assume_role_policy(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for trust policy modification."""
        technique = ESCALATION_TECHNIQUES["UpdateAssumeRolePolicy"]

        has_update_trust = False
        has_assume_role = False
        matched_perms = []

        for policy in policies:
            if has_action(policy, "iam:UpdateAssumeRolePolicy"):
                has_update_trust = True
                matched_perms.append("iam:UpdateAssumeRolePolicy")
            if has_action(policy, "sts:AssumeRole"):
                has_assume_role = True
                matched_perms.append("sts:AssumeRole")

        if has_update_trust:
            # Even without explicit sts:AssumeRole, this is dangerous
            self.findings.append(self._create_finding(
                technique=technique,
                principal_type=principal_type,
                principal_name=principal_name,
                principal_arn=principal_arn,
                matched_permissions=list(set(matched_perms)),
                source_policies=policy_sources,
                additional_context={
                    "has_assume_role": has_assume_role,
                    "note": "Can modify trust policies to gain access to any role"
                }
            ))

    def _check_policy_version(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for policy version manipulation."""
        version_perms = [
            ("CreatePolicyVersion", "iam:CreatePolicyVersion"),
            ("SetDefaultPolicyVersion", "iam:SetDefaultPolicyVersion"),
        ]

        for tech_name, perm in version_perms:
            technique = ESCALATION_TECHNIQUES[tech_name]

            for policy in policies:
                if has_action(policy, perm):
                    self.findings.append(self._create_finding(
                        technique=technique,
                        principal_type=principal_type,
                        principal_name=principal_name,
                        principal_arn=principal_arn,
                        matched_permissions=[perm],
                        source_policies=policy_sources,
                        additional_context={
                            "note": "Can modify customer-managed policies to escalate privileges"
                        }
                    ))
                    break

    def _check_lambda_update_code(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for Lambda code update permission."""
        technique = ESCALATION_TECHNIQUES["LambdaUpdateCode"]

        for policy in policies:
            if has_action(policy, "lambda:UpdateFunctionCode"):
                lambda_roles = self.service_roles.get("lambda.amazonaws.com", [])

                self.findings.append(self._create_finding(
                    technique=technique,
                    principal_type=principal_type,
                    principal_name=principal_name,
                    principal_arn=principal_arn,
                    matched_permissions=["lambda:UpdateFunctionCode"],
                    source_policies=policy_sources,
                    affected_resources=[r["arn"] for r in lambda_roles],
                    additional_context={
                        "note": "Can inject code into existing Lambda functions",
                        "potential_targets": len(lambda_roles),
                    }
                ))
                return

    def _check_add_user_to_group(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for iam:AddUserToGroup permission."""
        technique = ESCALATION_TECHNIQUES["AddUserToGroup"]

        for policy in policies:
            if has_action(policy, "iam:AddUserToGroup"):
                self.findings.append(self._create_finding(
                    technique=technique,
                    principal_type=principal_type,
                    principal_name=principal_name,
                    principal_arn=principal_arn,
                    matched_permissions=["iam:AddUserToGroup"],
                    source_policies=policy_sources,
                    additional_context={
                        "note": "Can add users to privileged groups"
                    }
                ))
                return

    def _check_create_role(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for role creation with policy attachment."""
        technique = ESCALATION_TECHNIQUES["CreateRole"]

        has_create_role = False
        has_attach_or_put = False
        has_assume = False
        matched_perms = []

        for policy in policies:
            if has_action(policy, "iam:CreateRole"):
                has_create_role = True
                matched_perms.append("iam:CreateRole")
            if has_action(policy, "iam:AttachRolePolicy") or has_action(policy, "iam:PutRolePolicy"):
                has_attach_or_put = True
                matched_perms.append("iam:AttachRolePolicy")
            if has_action(policy, "sts:AssumeRole"):
                has_assume = True
                matched_perms.append("sts:AssumeRole")

        if has_create_role and has_attach_or_put and has_assume:
            self.findings.append(self._create_finding(
                technique=technique,
                principal_type=principal_type,
                principal_name=principal_name,
                principal_arn=principal_arn,
                matched_permissions=list(set(matched_perms)),
                source_policies=policy_sources,
                additional_context={
                    "note": "Can create a new privileged role and assume it"
                }
            ))

    def _check_ssm_access(
        self,
        principal_name: str,
        principal_arn: str,
        policies: list[dict],
        policy_sources: list[str],
        principal_type: str,
    ) -> None:
        """Check for SSM/EC2 Instance Connect access."""
        technique = ESCALATION_TECHNIQUES["EC2SSMAgent"]

        ssm_perms = ["ssm:SendCommand", "ssm:StartSession", "ec2-instance-connect:SendSSHPublicKey"]
        matched_perms = []

        for policy in policies:
            for perm in ssm_perms:
                if has_action(policy, perm):
                    matched_perms.append(perm)

        if matched_perms:
            ec2_roles = self.service_roles.get("ec2.amazonaws.com", [])

            self.findings.append(self._create_finding(
                technique=technique,
                principal_type=principal_type,
                principal_name=principal_name,
                principal_arn=principal_arn,
                matched_permissions=list(set(matched_perms)),
                source_policies=policy_sources,
                affected_resources=[r["arn"] for r in ec2_roles],
                additional_context={
                    "note": "Can access EC2 instances and potentially steal role credentials",
                    "ec2_roles_available": len(ec2_roles),
                }
            ))

    # =========================================================================
    # Trust Policy Detection
    # =========================================================================

    def _detect_permissive_trust_policies(self) -> None:
        """Detect roles with overly permissive trust policies."""
        technique = ESCALATION_TECHNIQUES["AssumeRoleOverlyPermissive"]

        for role in self.roles:
            assumable_by = role.get("assumable_by", {})
            role_name = role["role_name"]
            role_arn = role.get("arn", "")

            issues = []

            # Check for anyone (*) trust
            if assumable_by.get("anyone"):
                issues.append("Trust policy allows any AWS principal (*)")

            # Check for account-wide trust without conditions
            if assumable_by.get("aws_accounts"):
                parsed_trust = role.get("parsed_trust_policy", {})
                for statement in parsed_trust.get("statements", []):
                    if statement.get("effect") == "Allow" and not statement.get("conditions"):
                        issues.append(
                            f"Trust policy allows entire accounts without conditions: "
                            f"{assumable_by['aws_accounts']}"
                        )
                        break

            if issues:
                self.findings.append(self._create_finding(
                    technique=technique,
                    principal_type="role",
                    principal_name=role_name,
                    principal_arn=role_arn,
                    matched_permissions=["sts:AssumeRole"],
                    source_policies=["trust_policy"],
                    additional_context={
                        "issues": issues,
                        "assumable_by": assumable_by,
                        "note": "Role can be assumed by more principals than intended"
                    }
                ))

    # =========================================================================
    # Summary Generation
    # =========================================================================

    def _generate_summary(self) -> dict:
        """Generate a summary of detection results."""
        severity_counts = {s.value: 0 for s in Severity}
        technique_counts = {}
        principal_counts = {"user": 0, "role": 0}
        affected_principals = {"users": set(), "roles": set()}

        for finding in self.findings:
            severity_counts[finding.severity.value] += 1

            tech_name = finding.technique_name
            technique_counts[tech_name] = technique_counts.get(tech_name, 0) + 1

            principal_counts[finding.principal_type] += 1

            if finding.principal_type == "user":
                affected_principals["users"].add(finding.principal_name)
            else:
                affected_principals["roles"].add(finding.principal_name)

        return {
            "total_findings": len(self.findings),
            "severity_breakdown": severity_counts,
            "technique_breakdown": technique_counts,
            "principal_breakdown": principal_counts,
            "unique_affected_users": len(affected_principals["users"]),
            "unique_affected_roles": len(affected_principals["roles"]),
            "total_users_scanned": len(self.users),
            "total_roles_scanned": len(self.roles),
            "total_policies_scanned": len(self.policies),
            "enumeration_errors": len(self.errors),
        }


def detect_escalation_paths(enumeration_data: dict) -> DetectionResult:
    """
    Convenience function to detect privilege escalation paths.

    Args:
        enumeration_data: Output from IAMEnumerator.enumerate_all()

    Returns:
        DetectionResult with all findings
    """
    detector = PrivilegeEscalationDetector(enumeration_data)
    return detector.detect_all()
