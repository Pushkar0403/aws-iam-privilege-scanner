"""
Privilege Escalation Techniques Definitions

Defines known AWS IAM privilege escalation techniques with MITRE ATT&CK mappings.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(Enum):
    """Severity levels for escalation findings."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class MitreAttackTechnique(Enum):
    """MITRE ATT&CK technique identifiers."""
    T1098 = "T1098"  # Account Manipulation
    T1078 = "T1078"  # Valid Accounts
    T1078_004 = "T1078.004"  # Valid Accounts: Cloud Accounts
    T1098_001 = "T1098.001"  # Account Manipulation: Additional Cloud Credentials
    T1098_003 = "T1098.003"  # Account Manipulation: Additional Cloud Roles
    T1136 = "T1136"  # Create Account
    T1136_003 = "T1136.003"  # Create Account: Cloud Account
    T1548 = "T1548"  # Abuse Elevation Control Mechanism
    T1550 = "T1550"  # Use Alternate Authentication Material
    T1550_001 = "T1550.001"  # Use Alternate Authentication Material: Application Access Token


MITRE_DESCRIPTIONS = {
    MitreAttackTechnique.T1098: "Account Manipulation - Adversaries may manipulate accounts to maintain access to victim systems.",
    MitreAttackTechnique.T1078: "Valid Accounts - Adversaries may obtain and abuse credentials of existing accounts.",
    MitreAttackTechnique.T1078_004: "Valid Accounts: Cloud Accounts - Adversaries may obtain and abuse credentials of cloud accounts.",
    MitreAttackTechnique.T1098_001: "Additional Cloud Credentials - Adversaries may add adversary-controlled credentials to cloud accounts.",
    MitreAttackTechnique.T1098_003: "Additional Cloud Roles - Adversaries may add additional roles or permissions to an adversary-controlled cloud account.",
    MitreAttackTechnique.T1136: "Create Account - Adversaries may create accounts to maintain access to victim systems.",
    MitreAttackTechnique.T1136_003: "Create Account: Cloud Account - Adversaries may create cloud accounts to maintain access.",
    MitreAttackTechnique.T1548: "Abuse Elevation Control Mechanism - Adversaries may circumvent mechanisms designed to control elevated privileges.",
    MitreAttackTechnique.T1550: "Use Alternate Authentication Material - Adversaries may use alternate authentication material to move laterally.",
    MitreAttackTechnique.T1550_001: "Application Access Token - Adversaries may use stolen application access tokens.",
}


@dataclass
class EscalationTechnique:
    """Definition of a privilege escalation technique."""
    id: str
    name: str
    description: str
    severity: Severity
    mitre_techniques: list[MitreAttackTechnique]
    required_permissions: list[list[str]]  # List of permission sets (any match triggers)
    resource_constraints: Optional[list[str]] = None  # Resource ARN patterns
    attack_path: str = ""
    references: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)


# =============================================================================
# Privilege Escalation Technique Definitions
# =============================================================================

ESCALATION_TECHNIQUES = {
    # -------------------------------------------------------------------------
    # Access Key Creation
    # -------------------------------------------------------------------------
    "CreateAccessKey": EscalationTechnique(
        id="PE-001",
        name="Create Access Key for Another User",
        description=(
            "The principal can create access keys for other IAM users, allowing "
            "them to authenticate as those users and inherit their permissions."
        ),
        severity=Severity.CRITICAL,
        mitre_techniques=[MitreAttackTechnique.T1098_001, MitreAttackTechnique.T1078_004],
        required_permissions=[
            ["iam:CreateAccessKey"]
        ],
        attack_path=(
            "1. Identify a target user with higher privileges\n"
            "2. Call iam:CreateAccessKey for the target user\n"
            "3. Use the new access key to authenticate as the target user\n"
            "4. Perform actions with the target user's permissions"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/",
            "https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/"
        ]
    ),

    # -------------------------------------------------------------------------
    # Policy Attachment
    # -------------------------------------------------------------------------
    "AttachUserPolicy": EscalationTechnique(
        id="PE-002",
        name="Attach Managed Policy to User",
        description=(
            "The principal can attach managed policies to IAM users, potentially "
            "attaching AdministratorAccess or other high-privilege policies to themselves."
        ),
        severity=Severity.CRITICAL,
        mitre_techniques=[MitreAttackTechnique.T1098_003],
        required_permissions=[
            ["iam:AttachUserPolicy"]
        ],
        attack_path=(
            "1. Identify available managed policies (e.g., AdministratorAccess)\n"
            "2. Call iam:AttachUserPolicy to attach the policy to self or another user\n"
            "3. The target user now has all permissions from the attached policy"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    "AttachRolePolicy": EscalationTechnique(
        id="PE-003",
        name="Attach Managed Policy to Role",
        description=(
            "The principal can attach managed policies to IAM roles. If they can also "
            "assume a role, they can escalate privileges by attaching powerful policies."
        ),
        severity=Severity.HIGH,
        mitre_techniques=[MitreAttackTechnique.T1098_003],
        required_permissions=[
            ["iam:AttachRolePolicy"]
        ],
        attack_path=(
            "1. Find or create a role the attacker can assume\n"
            "2. Attach AdministratorAccess or similar policy to the role\n"
            "3. Assume the role to gain elevated privileges"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    "AttachGroupPolicy": EscalationTechnique(
        id="PE-004",
        name="Attach Managed Policy to Group",
        description=(
            "The principal can attach managed policies to IAM groups. If they belong "
            "to a group, they can escalate by attaching powerful policies to it."
        ),
        severity=Severity.HIGH,
        mitre_techniques=[MitreAttackTechnique.T1098_003],
        required_permissions=[
            ["iam:AttachGroupPolicy"]
        ],
        attack_path=(
            "1. Identify groups the attacker belongs to\n"
            "2. Attach AdministratorAccess to one of those groups\n"
            "3. Inherit the elevated permissions through group membership"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    # -------------------------------------------------------------------------
    # Inline Policy Creation
    # -------------------------------------------------------------------------
    "PutUserPolicy": EscalationTechnique(
        id="PE-005",
        name="Create/Update Inline User Policy",
        description=(
            "The principal can create or update inline policies on IAM users, "
            "allowing direct privilege escalation by adding arbitrary permissions."
        ),
        severity=Severity.CRITICAL,
        mitre_techniques=[MitreAttackTechnique.T1098_003],
        required_permissions=[
            ["iam:PutUserPolicy"]
        ],
        attack_path=(
            "1. Craft a policy document with desired permissions (e.g., *:*)\n"
            "2. Call iam:PutUserPolicy to add the inline policy to self\n"
            "3. Immediately gain all permissions in the new policy"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    "PutRolePolicy": EscalationTechnique(
        id="PE-006",
        name="Create/Update Inline Role Policy",
        description=(
            "The principal can create or update inline policies on IAM roles. "
            "Combined with the ability to assume a role, this enables escalation."
        ),
        severity=Severity.HIGH,
        mitre_techniques=[MitreAttackTechnique.T1098_003],
        required_permissions=[
            ["iam:PutRolePolicy"]
        ],
        attack_path=(
            "1. Find or create a role the attacker can assume\n"
            "2. Add an inline policy granting full access\n"
            "3. Assume the role to gain elevated privileges"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    "PutGroupPolicy": EscalationTechnique(
        id="PE-007",
        name="Create/Update Inline Group Policy",
        description=(
            "The principal can create or update inline policies on IAM groups. "
            "If they belong to the group, they inherit the new permissions."
        ),
        severity=Severity.HIGH,
        mitre_techniques=[MitreAttackTechnique.T1098_003],
        required_permissions=[
            ["iam:PutGroupPolicy"]
        ],
        attack_path=(
            "1. Identify groups the attacker belongs to\n"
            "2. Add an inline policy granting full access\n"
            "3. Inherit elevated permissions through group membership"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    # -------------------------------------------------------------------------
    # PassRole + Service Exploitation
    # -------------------------------------------------------------------------
    "PassRoleLambda": EscalationTechnique(
        id="PE-008",
        name="PassRole to Lambda Function",
        description=(
            "The principal can pass a high-privilege role to a new Lambda function "
            "and execute code with that role's permissions."
        ),
        severity=Severity.CRITICAL,
        mitre_techniques=[MitreAttackTechnique.T1548, MitreAttackTechnique.T1078_004],
        required_permissions=[
            ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
            ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunctionUrl"],
        ],
        attack_path=(
            "1. Identify a role with higher privileges that trusts lambda.amazonaws.com\n"
            "2. Create a Lambda function with malicious code, passing the privileged role\n"
            "3. Invoke the function to execute code with the role's permissions\n"
            "4. The function can perform any action the role allows"
        ),
        prerequisites=["A role that trusts lambda.amazonaws.com with higher privileges"],
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    "PassRoleEC2": EscalationTechnique(
        id="PE-009",
        name="PassRole to EC2 Instance",
        description=(
            "The principal can pass a high-privilege role to an EC2 instance "
            "and access the instance metadata to retrieve temporary credentials."
        ),
        severity=Severity.CRITICAL,
        mitre_techniques=[MitreAttackTechnique.T1548, MitreAttackTechnique.T1078_004],
        required_permissions=[
            ["iam:PassRole", "ec2:RunInstances"]
        ],
        attack_path=(
            "1. Identify a role with higher privileges that trusts ec2.amazonaws.com\n"
            "2. Launch an EC2 instance with the privileged instance profile\n"
            "3. Access the instance metadata service to retrieve credentials\n"
            "4. Use credentials to perform actions with the role's permissions"
        ),
        prerequisites=["A role/instance profile that trusts ec2.amazonaws.com"],
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    "PassRoleECS": EscalationTechnique(
        id="PE-010",
        name="PassRole to ECS Task",
        description=(
            "The principal can register an ECS task definition with a high-privilege "
            "role and run a task to execute code with those permissions."
        ),
        severity=Severity.HIGH,
        mitre_techniques=[MitreAttackTechnique.T1548, MitreAttackTechnique.T1078_004],
        required_permissions=[
            ["iam:PassRole", "ecs:RegisterTaskDefinition", "ecs:RunTask"],
            ["iam:PassRole", "ecs:RegisterTaskDefinition", "ecs:StartTask"],
        ],
        attack_path=(
            "1. Identify a role with higher privileges that trusts ecs-tasks.amazonaws.com\n"
            "2. Register a task definition with a malicious container and the privileged role\n"
            "3. Run the task to execute code with the role's permissions"
        ),
        prerequisites=["A role that trusts ecs-tasks.amazonaws.com"],
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    "PassRoleGlue": EscalationTechnique(
        id="PE-011",
        name="PassRole to Glue Job",
        description=(
            "The principal can create a Glue job with a high-privilege role "
            "and execute arbitrary code with that role's permissions."
        ),
        severity=Severity.HIGH,
        mitre_techniques=[MitreAttackTechnique.T1548, MitreAttackTechnique.T1078_004],
        required_permissions=[
            ["iam:PassRole", "glue:CreateJob", "glue:StartJobRun"],
            ["iam:PassRole", "glue:UpdateJob", "glue:StartJobRun"],
        ],
        attack_path=(
            "1. Identify a role with higher privileges that trusts glue.amazonaws.com\n"
            "2. Create a Glue job with malicious script, passing the privileged role\n"
            "3. Start the job to execute code with the role's permissions"
        ),
        prerequisites=["A role that trusts glue.amazonaws.com"],
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    "PassRoleCloudFormation": EscalationTechnique(
        id="PE-012",
        name="PassRole to CloudFormation Stack",
        description=(
            "The principal can create a CloudFormation stack with a high-privilege "
            "service role, allowing resource creation with elevated permissions."
        ),
        severity=Severity.HIGH,
        mitre_techniques=[MitreAttackTechnique.T1548, MitreAttackTechnique.T1078_004],
        required_permissions=[
            ["iam:PassRole", "cloudformation:CreateStack"],
            ["iam:PassRole", "cloudformation:UpdateStack"],
        ],
        attack_path=(
            "1. Identify a role with higher privileges that trusts cloudformation.amazonaws.com\n"
            "2. Create a stack with a template that creates privileged resources\n"
            "3. The stack creates resources using the service role's permissions"
        ),
        prerequisites=["A role that trusts cloudformation.amazonaws.com"],
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    # -------------------------------------------------------------------------
    # Login Profile Manipulation
    # -------------------------------------------------------------------------
    "CreateLoginProfile": EscalationTechnique(
        id="PE-013",
        name="Create Console Login Profile",
        description=(
            "The principal can create a console login profile for IAM users "
            "that don't have one, enabling console access to those accounts."
        ),
        severity=Severity.CRITICAL,
        mitre_techniques=[MitreAttackTechnique.T1098_001, MitreAttackTechnique.T1078_004],
        required_permissions=[
            ["iam:CreateLoginProfile"]
        ],
        attack_path=(
            "1. Identify a user without console access but with high privileges\n"
            "2. Call iam:CreateLoginProfile to set a password\n"
            "3. Log into the AWS Console as that user"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    "UpdateLoginProfile": EscalationTechnique(
        id="PE-014",
        name="Update Console Login Profile",
        description=(
            "The principal can update the password for other IAM users' console access, "
            "allowing them to take over those accounts."
        ),
        severity=Severity.CRITICAL,
        mitre_techniques=[MitreAttackTechnique.T1098_001, MitreAttackTechnique.T1078_004],
        required_permissions=[
            ["iam:UpdateLoginProfile"]
        ],
        attack_path=(
            "1. Identify a target user with console access and high privileges\n"
            "2. Call iam:UpdateLoginProfile to change their password\n"
            "3. Log into the AWS Console as that user"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    # -------------------------------------------------------------------------
    # Trust Policy Manipulation
    # -------------------------------------------------------------------------
    "UpdateAssumeRolePolicy": EscalationTechnique(
        id="PE-015",
        name="Update Role Trust Policy",
        description=(
            "The principal can modify role trust policies, allowing them to add "
            "themselves as a trusted principal and assume high-privilege roles."
        ),
        severity=Severity.CRITICAL,
        mitre_techniques=[MitreAttackTechnique.T1098_003, MitreAttackTechnique.T1078_004],
        required_permissions=[
            ["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"]
        ],
        attack_path=(
            "1. Identify a role with high privileges\n"
            "2. Modify the trust policy to allow your user/role to assume it\n"
            "3. Call sts:AssumeRole to get temporary credentials\n"
            "4. Operate with the role's full permissions"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    # -------------------------------------------------------------------------
    # Policy Version Manipulation
    # -------------------------------------------------------------------------
    "CreatePolicyVersion": EscalationTechnique(
        id="PE-016",
        name="Create Malicious Policy Version",
        description=(
            "The principal can create new versions of customer-managed policies. "
            "By creating a version with elevated permissions and setting it as default, "
            "they can escalate privileges for all entities using that policy."
        ),
        severity=Severity.CRITICAL,
        mitre_techniques=[MitreAttackTechnique.T1098_003],
        required_permissions=[
            ["iam:CreatePolicyVersion"]
        ],
        attack_path=(
            "1. Identify a managed policy attached to your user/role/group\n"
            "2. Create a new version with elevated permissions (e.g., *:*)\n"
            "3. Set the new version as default\n"
            "4. Inherit the elevated permissions immediately"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    "SetDefaultPolicyVersion": EscalationTechnique(
        id="PE-017",
        name="Set Default Policy Version",
        description=(
            "The principal can change which version of a managed policy is the default. "
            "If an older version has more permissions, they can revert to escalate."
        ),
        severity=Severity.HIGH,
        mitre_techniques=[MitreAttackTechnique.T1098_003],
        required_permissions=[
            ["iam:SetDefaultPolicyVersion"]
        ],
        attack_path=(
            "1. List versions of a policy attached to your user/role/group\n"
            "2. Identify a version with more permissive access\n"
            "3. Set that version as the default\n"
            "4. Inherit the elevated permissions"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    # -------------------------------------------------------------------------
    # Lambda Code Update
    # -------------------------------------------------------------------------
    "LambdaUpdateCode": EscalationTechnique(
        id="PE-018",
        name="Update Lambda Function Code",
        description=(
            "The principal can update the code of existing Lambda functions. "
            "If a function has a high-privilege role, they can inject malicious code."
        ),
        severity=Severity.HIGH,
        mitre_techniques=[MitreAttackTechnique.T1548, MitreAttackTechnique.T1078_004],
        required_permissions=[
            ["lambda:UpdateFunctionCode"]
        ],
        attack_path=(
            "1. Identify a Lambda function with a high-privilege execution role\n"
            "2. Update the function code with malicious payload\n"
            "3. Trigger the function (or wait for scheduled/event trigger)\n"
            "4. The code executes with the function's role permissions"
        ),
        prerequisites=["An existing Lambda function with a privileged role"],
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    # -------------------------------------------------------------------------
    # STS AssumeRole
    # -------------------------------------------------------------------------
    "AssumeRoleOverlyPermissive": EscalationTechnique(
        id="PE-019",
        name="Assume Overly Permissive Role",
        description=(
            "A role has an overly permissive trust policy (e.g., allows any principal "
            "in the account) that could allow unintended privilege escalation."
        ),
        severity=Severity.HIGH,
        mitre_techniques=[MitreAttackTechnique.T1078_004, MitreAttackTechnique.T1550_001],
        required_permissions=[
            ["sts:AssumeRole"]
        ],
        attack_path=(
            "1. Identify roles with permissive trust policies\n"
            "2. Call sts:AssumeRole to get temporary credentials\n"
            "3. Operate with the role's permissions"
        ),
        references=[
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use.html"
        ]
    ),

    # -------------------------------------------------------------------------
    # Additional Techniques
    # -------------------------------------------------------------------------
    "AddUserToGroup": EscalationTechnique(
        id="PE-020",
        name="Add User to Privileged Group",
        description=(
            "The principal can add users to groups, potentially adding themselves "
            "to a group with administrator or elevated permissions."
        ),
        severity=Severity.HIGH,
        mitre_techniques=[MitreAttackTechnique.T1098_003],
        required_permissions=[
            ["iam:AddUserToGroup"]
        ],
        attack_path=(
            "1. Identify groups with high privileges (e.g., Administrators)\n"
            "2. Add your user to the privileged group\n"
            "3. Inherit all permissions from the group"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    "CreateRole": EscalationTechnique(
        id="PE-021",
        name="Create Role with Elevated Privileges",
        description=(
            "The principal can create new IAM roles. Combined with iam:AttachRolePolicy "
            "and sts:AssumeRole, they can create and assume a privileged role."
        ),
        severity=Severity.HIGH,
        mitre_techniques=[MitreAttackTechnique.T1136_003, MitreAttackTechnique.T1098_003],
        required_permissions=[
            ["iam:CreateRole", "iam:AttachRolePolicy", "sts:AssumeRole"],
            ["iam:CreateRole", "iam:PutRolePolicy", "sts:AssumeRole"],
        ],
        attack_path=(
            "1. Create a new role with a trust policy allowing your user to assume it\n"
            "2. Attach AdministratorAccess or create an inline policy with full access\n"
            "3. Assume the new role to gain elevated privileges"
        ),
        references=[
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
        ]
    ),

    "EC2SSMAgent": EscalationTechnique(
        id="PE-022",
        name="EC2 Instance Connect / SSM Access",
        description=(
            "The principal can send SSH keys to EC2 instances or use SSM to execute "
            "commands, potentially accessing instances with high-privilege roles."
        ),
        severity=Severity.MEDIUM,
        mitre_techniques=[MitreAttackTechnique.T1078_004],
        required_permissions=[
            ["ec2-instance-connect:SendSSHPublicKey"],
            ["ssm:SendCommand"],
            ["ssm:StartSession"],
        ],
        attack_path=(
            "1. Identify EC2 instances with high-privilege instance profiles\n"
            "2. Use EC2 Instance Connect or SSM to access the instance\n"
            "3. Query instance metadata to get role credentials\n"
            "4. Use credentials to perform privileged actions"
        ),
        prerequisites=["EC2 instances with privileged roles and SSM agent running"],
        references=[
            "https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html"
        ]
    ),
}


def get_technique(technique_id: str) -> EscalationTechnique:
    """Get a technique by its ID."""
    return ESCALATION_TECHNIQUES.get(technique_id)


def get_all_techniques() -> dict[str, EscalationTechnique]:
    """Get all defined escalation techniques."""
    return ESCALATION_TECHNIQUES.copy()


def get_techniques_by_severity(severity: Severity) -> list[EscalationTechnique]:
    """Get all techniques of a specific severity."""
    return [t for t in ESCALATION_TECHNIQUES.values() if t.severity == severity]


def get_techniques_by_mitre(mitre_id: MitreAttackTechnique) -> list[EscalationTechnique]:
    """Get all techniques mapped to a specific MITRE technique."""
    return [t for t in ESCALATION_TECHNIQUES.values() if mitre_id in t.mitre_techniques]
