# AWS IAM Privilege Escalation Scanner

A security assessment tool that identifies privilege escalation vulnerabilities in AWS IAM configurations. It analyzes users, roles, and policies to detect 22 known attack techniques, calculates risk scores, and generates actionable reports for security teams.

![Python](https://img.shields.io/badge/python-3.8+-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![AWS](https://img.shields.io/badge/AWS-IAM%20Security-orange)

---

## Features

- **22 Privilege Escalation Techniques** - Comprehensive detection of IAM-based attack paths
- **MITRE ATT&CK Mapping** - All findings mapped to ATT&CK framework techniques
- **Risk Scoring System** - Numerical scores (1-10) based on severity, exploitability, and impact
- **Security Posture Score** - Account-level security health metric (0-100)
- **Toxic Combination Detection** - Identifies dangerous permission combinations
- **Multiple Report Formats** - JSON, HTML (with dark theme), and console output
- **Enterprise Ready** - Handles large AWS accounts with pagination and error resilience

---

## Installation

### Prerequisites

- Python 3.8 or higher
- AWS CLI configured with credentials
- IAM permissions for security auditing (see [Required Permissions](#required-iam-permissions))

### Setup

```bash
# Clone the repository
git clone https://github.com/Pushkar0403/aws-iam-privilege-scanner.git
cd aws-iam-privilege-scanner

# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Configure AWS credentials
aws configure
```

---

## Usage

### Basic Commands

```bash
# Run scan with default profile
python main.py

# Scan with specific AWS profile
python main.py --profile production

# Quick scan (users only)
python main.py --skip-roles --skip-policies

# Generate HTML report with dark theme
python main.py --format html --dark-theme

# Console output with verbose details
python main.py --format console --verbose

# Validate credentials without scanning
python main.py --dry-run
```

### CLI Options

| Option | Description | Default |
|--------|-------------|---------|
| `--profile` | AWS profile name | `default` |
| `--region` | AWS region | `us-east-1` |
| `--output-dir` | Report output directory | `./reports` |
| `--format` | Output format: `json`, `html`, `console`, `all` | `all` |
| `--dark-theme` | Dark theme for HTML reports | `false` |
| `--verbose`, `-v` | Detailed console output | `false` |
| `--skip-roles` | Skip role enumeration | `false` |
| `--skip-policies` | Skip managed policy enumeration | `false` |
| `--dry-run` | Validate credentials only | `false` |
| `--debug` | Enable debug logging | `false` |

---

## Detection Techniques

| ID | Technique Name | Severity | MITRE ATT&CK |
|----|----------------|----------|--------------|
| PE-001 | Create Access Key for Another User | CRITICAL | T1098.001, T1078.004 |
| PE-002 | Attach Managed Policy to User | CRITICAL | T1098.003 |
| PE-003 | Attach Managed Policy to Role | HIGH | T1098.003 |
| PE-004 | Attach Managed Policy to Group | HIGH | T1098.003 |
| PE-005 | Create/Update Inline User Policy | CRITICAL | T1098.003 |
| PE-006 | Create/Update Inline Role Policy | HIGH | T1098.003 |
| PE-007 | Create/Update Inline Group Policy | HIGH | T1098.003 |
| PE-008 | PassRole to Lambda Function | CRITICAL | T1548, T1078.004 |
| PE-009 | PassRole to EC2 Instance | CRITICAL | T1548, T1078.004 |
| PE-010 | PassRole to ECS Task | HIGH | T1548, T1078.004 |
| PE-011 | PassRole to Glue Job | HIGH | T1548, T1078.004 |
| PE-012 | PassRole to CloudFormation Stack | HIGH | T1548, T1078.004 |
| PE-013 | Create Console Login Profile | CRITICAL | T1098.001, T1078.004 |
| PE-014 | Update Console Login Profile | CRITICAL | T1098.001, T1078.004 |
| PE-015 | Update Role Trust Policy | CRITICAL | T1098.003, T1078.004 |
| PE-016 | Create Malicious Policy Version | CRITICAL | T1098.003 |
| PE-017 | Set Default Policy Version | HIGH | T1098.003 |
| PE-018 | Update Lambda Function Code | HIGH | T1548, T1078.004 |
| PE-019 | Assume Overly Permissive Role | HIGH | T1078.004, T1550.001 |
| PE-020 | Add User to Privileged Group | HIGH | T1098.003 |
| PE-021 | Create Role with Elevated Privileges | HIGH | T1136.003, T1098.003 |
| PE-022 | EC2 Instance Connect / SSM Access | MEDIUM | T1078.004 |

---

## Architecture

```mermaid
flowchart TB
    subgraph AWS["AWS Account"]
        IAM[("IAM Service")]
    end

    subgraph Scanner["IAM Privilege Escalation Scanner"]
        subgraph Enum["Enumeration Module"]
            EU[Enumerate Users]
            ER[Enumerate Roles]
            EP[Enumerate Policies]
            PP[Parse Policies]
        end

        subgraph Detect["Detection Module"]
            T1[22 Technique Rules]
            PM[Permission Matcher]
            TC[Toxic Combinations]
        end

        subgraph Score["Scoring Module"]
            RS[Risk Scorer]
            PS[Posture Score]
            PR[Prioritization]
        end

        subgraph Report["Reporting Module"]
            JSON[JSON Reporter]
            HTML[HTML Reporter]
            CON[Console Reporter]
        end
    end

    subgraph Output["Output"]
        JF[("JSON File")]
        HF[("HTML Report")]
        TM[("Terminal")]
    end

    IAM -->|boto3 API| EU
    IAM -->|boto3 API| ER
    IAM -->|boto3 API| EP

    EU --> PP
    ER --> PP
    EP --> PP

    PP --> T1
    T1 --> PM
    PM --> TC

    TC --> RS
    RS --> PS
    PS --> PR

    PR --> JSON
    PR --> HTML
    PR --> CON

    JSON --> JF
    HTML --> HF
    CON --> TM
```

### Module Overview

| Module | Purpose |
|--------|---------|
| **Enumeration** | Collects IAM users, roles, and policies via boto3 with pagination support |
| **Detection** | Analyzes permissions against 22 escalation techniques with wildcard matching |
| **Scoring** | Calculates risk scores using severity, exploitability, blast radius, and attack chain factors |
| **Reporting** | Generates JSON, HTML, and console output with prioritized findings |

---

## Required IAM Permissions

The scanner requires read-only access. Use the AWS managed `SecurityAudit` policy or create a custom policy:

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "IAMPrivilegeEscalationScanner",
            "Effect": "Allow",
            "Action": [
                "iam:GetAccountAuthorizationDetails",
                "iam:GetAccountSummary",
                "iam:GetPolicy",
                "iam:GetPolicyVersion",
                "iam:GetRole",
                "iam:GetRolePolicy",
                "iam:GetUser",
                "iam:GetUserPolicy",
                "iam:GetGroup",
                "iam:GetGroupPolicy",
                "iam:ListAccountAliases",
                "iam:ListAttachedGroupPolicies",
                "iam:ListAttachedRolePolicies",
                "iam:ListAttachedUserPolicies",
                "iam:ListEntitiesForPolicy",
                "iam:ListGroupPolicies",
                "iam:ListGroups",
                "iam:ListGroupsForUser",
                "iam:ListPolicies",
                "iam:ListPolicyVersions",
                "iam:ListRolePolicies",
                "iam:ListRoles",
                "iam:ListUserPolicies",
                "iam:ListUsers",
                "sts:GetCallerIdentity"
            ],
            "Resource": "*"
        }
    ]
}
```

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

## Disclaimer

This tool is intended for authorized security assessments only. Ensure you have proper authorization before scanning any AWS account.

---

## Author

**Pushkar Vishwas**

- GitHub: [github.com/Pushkar0403](https://github.com/Pushkar0403)
- LinkedIn: [linkedin.com/in/pushkar-v](https://www.linkedin.com/in/pushkar-v/)
