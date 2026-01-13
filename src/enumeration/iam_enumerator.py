"""
IAM Enumerator

Enumerates AWS IAM users, roles, and policies using boto3.
Handles pagination and AccessDenied exceptions gracefully.
"""

import logging
from typing import Optional
from urllib.parse import unquote

import boto3
from botocore.exceptions import ClientError

from .policy_parser import parse_policy_document

logger = logging.getLogger(__name__)


class IAMEnumerationError(Exception):
    """Custom exception for IAM enumeration errors."""
    pass


class IAMEnumerator:
    """
    Enumerates IAM resources in an AWS account.

    Provides methods to list users, roles, and policies with their
    associated permissions. Handles pagination automatically and
    gracefully handles AccessDenied exceptions.
    """

    def __init__(
        self,
        session: Optional[boto3.Session] = None,
        profile_name: Optional[str] = None,
        region_name: Optional[str] = None
    ):
        """
        Initialize the IAM Enumerator.

        Args:
            session: Existing boto3 session to use
            profile_name: AWS profile name for credentials
            region_name: AWS region (IAM is global but region may be needed)
        """
        if session:
            self.session = session
        else:
            self.session = boto3.Session(
                profile_name=profile_name,
                region_name=region_name or "us-east-1"
            )

        self.iam_client = self.session.client("iam")
        self.account_id = self._get_account_id()
        self.errors: list[dict] = []

    def _get_account_id(self) -> Optional[str]:
        """Get the AWS account ID."""
        try:
            sts = self.session.client("sts")
            return sts.get_caller_identity()["Account"]
        except ClientError as e:
            logger.warning(f"Could not get account ID: {e}")
            return None

    def _handle_client_error(self, error: ClientError, operation: str) -> None:
        """
        Handle boto3 ClientError exceptions.

        Args:
            error: The ClientError exception
            operation: Description of the operation that failed
        """
        error_code = error.response.get("Error", {}).get("Code", "Unknown")
        error_message = error.response.get("Error", {}).get("Message", "Unknown error")

        error_info = {
            "operation": operation,
            "error_code": error_code,
            "error_message": error_message
        }
        self.errors.append(error_info)

        if error_code == "AccessDenied":
            logger.warning(f"Access denied for {operation}: {error_message}")
        else:
            logger.error(f"Error in {operation}: {error_code} - {error_message}")

    def _paginate(self, method_name: str, result_key: str, **kwargs) -> list:
        """
        Handle pagination for IAM API calls.

        Args:
            method_name: Name of the IAM client method
            result_key: Key in the response containing results
            **kwargs: Arguments to pass to the API call

        Returns:
            List of all results across all pages
        """
        results = []
        paginator = self.iam_client.get_paginator(method_name)

        try:
            for page in paginator.paginate(**kwargs):
                results.extend(page.get(result_key, []))
        except ClientError as e:
            self._handle_client_error(e, f"paginate_{method_name}")

        return results

    def enumerate_all(self) -> dict:
        """
        Enumerate all IAM resources.

        Returns:
            Dictionary containing users, roles, policies, and any errors
        """
        logger.info("Starting full IAM enumeration")

        return {
            "account_id": self.account_id,
            "users": self.enumerate_users(),
            "roles": self.enumerate_roles(),
            "policies": self.enumerate_customer_managed_policies(),
            "errors": self.errors
        }

    # =========================================================================
    # User Enumeration
    # =========================================================================

    def enumerate_users(self) -> list[dict]:
        """
        Enumerate all IAM users with their policies.

        Returns:
            List of user dictionaries with attached and inline policies
        """
        logger.info("Enumerating IAM users")
        users = []

        try:
            raw_users = self._paginate("list_users", "Users")
        except Exception as e:
            logger.error(f"Failed to list users: {e}")
            return users

        for user in raw_users:
            try:
                user_name = user.get("UserName") or user.get("Name")
                if not user_name:
                    logger.warning(f"Skipping user with missing name. Keys: {list(user.keys())}")
                    continue

                logger.debug(f"Processing user: {user_name}")

                user_data = {
                    "user_name": user_name,
                    "user_id": user.get("UserId") or user.get("Id"),
                    "arn": user.get("Arn"),
                    "path": user.get("Path", "/"),
                    "create_date": user.get("CreateDate"),
                    "attached_policies": self._get_user_attached_policies(user_name),
                    "inline_policies": self._get_user_inline_policies(user_name),
                    "groups": self._get_user_groups(user_name),
                    "group_policies": []
                }

                # Get policies inherited from groups
                for group in user_data["groups"]:
                    group_policies = {
                        "group_name": group["group_name"],
                        "attached_policies": self._get_group_attached_policies(group["group_name"]),
                        "inline_policies": self._get_group_inline_policies(group["group_name"])
                    }
                    user_data["group_policies"].append(group_policies)

                users.append(user_data)
            except Exception as e:
                logger.warning(f"Skipping user due to error: {e}. User data: {user}")

        logger.info(f"Enumerated {len(users)} users")
        return users

    def _get_user_attached_policies(self, user_name: str) -> list[dict]:
        """Get managed policies attached to a user."""
        policies = []
        try:
            raw_policies = self._paginate(
                "list_attached_user_policies",
                "AttachedPolicies",
                UserName=user_name
            )
            for policy in raw_policies:
                try:
                    policy_arn = policy.get("PolicyArn") or policy.get("Arn")
                    policy_name = policy.get("PolicyName") or policy.get("Name")
                    if not policy_arn or not policy_name:
                        logger.warning(f"Skipping attached policy with missing arn/name for user {user_name}")
                        continue
                    policy_detail = self._get_policy_details(policy_arn)
                    policies.append({
                        "policy_name": policy_name,
                        "policy_arn": policy_arn,
                        "policy_document": policy_detail.get("policy_document"),
                        "parsed_policy": policy_detail.get("parsed_policy")
                    })
                except Exception as e:
                    logger.warning(f"Skipping attached policy due to error: {e}")
        except ClientError as e:
            self._handle_client_error(e, f"list_attached_user_policies:{user_name}")

        return policies

    def _get_user_inline_policies(self, user_name: str) -> list[dict]:
        """Get inline policies for a user."""
        policies = []
        try:
            policy_names = self._paginate(
                "list_user_policies",
                "PolicyNames",
                UserName=user_name
            )
            for policy_name in policy_names:
                try:
                    response = self.iam_client.get_user_policy(
                        UserName=user_name,
                        PolicyName=policy_name
                    )
                    policy_doc = response.get("PolicyDocument", {})
                    policies.append({
                        "policy_name": policy_name,
                        "policy_document": policy_doc,
                        "parsed_policy": parse_policy_document(policy_doc)
                    })
                except ClientError as e:
                    self._handle_client_error(e, f"get_user_policy:{user_name}/{policy_name}")

        except ClientError as e:
            self._handle_client_error(e, f"list_user_policies:{user_name}")

        return policies

    def _get_user_groups(self, user_name: str) -> list[dict]:
        """Get groups a user belongs to."""
        groups = []
        try:
            raw_groups = self._paginate(
                "list_groups_for_user",
                "Groups",
                UserName=user_name
            )
            for group in raw_groups:
                try:
                    group_name = group.get("GroupName") or group.get("Name")
                    if not group_name:
                        logger.warning(f"Skipping group with missing name for user {user_name}")
                        continue
                    groups.append({
                        "group_name": group_name,
                        "group_id": group.get("GroupId") or group.get("Id"),
                        "arn": group.get("Arn")
                    })
                except Exception as e:
                    logger.warning(f"Skipping group due to error: {e}")
        except ClientError as e:
            self._handle_client_error(e, f"list_groups_for_user:{user_name}")

        return groups

    # =========================================================================
    # Group Policy Enumeration
    # =========================================================================

    def _get_group_attached_policies(self, group_name: str) -> list[dict]:
        """Get managed policies attached to a group."""
        policies = []
        try:
            raw_policies = self._paginate(
                "list_attached_group_policies",
                "AttachedPolicies",
                GroupName=group_name
            )
            for policy in raw_policies:
                try:
                    policy_arn = policy.get("PolicyArn") or policy.get("Arn")
                    policy_name = policy.get("PolicyName") or policy.get("Name")
                    if not policy_arn or not policy_name:
                        logger.warning(f"Skipping attached policy with missing arn/name for group {group_name}")
                        continue
                    policy_detail = self._get_policy_details(policy_arn)
                    policies.append({
                        "policy_name": policy_name,
                        "policy_arn": policy_arn,
                        "policy_document": policy_detail.get("policy_document"),
                        "parsed_policy": policy_detail.get("parsed_policy")
                    })
                except Exception as e:
                    logger.warning(f"Skipping attached policy due to error: {e}")
        except ClientError as e:
            self._handle_client_error(e, f"list_attached_group_policies:{group_name}")

        return policies

    def _get_group_inline_policies(self, group_name: str) -> list[dict]:
        """Get inline policies for a group."""
        policies = []
        try:
            policy_names = self._paginate(
                "list_group_policies",
                "PolicyNames",
                GroupName=group_name
            )
            for policy_name in policy_names:
                try:
                    response = self.iam_client.get_group_policy(
                        GroupName=group_name,
                        PolicyName=policy_name
                    )
                    policy_doc = response.get("PolicyDocument", {})
                    policies.append({
                        "policy_name": policy_name,
                        "policy_document": policy_doc,
                        "parsed_policy": parse_policy_document(policy_doc)
                    })
                except ClientError as e:
                    self._handle_client_error(e, f"get_group_policy:{group_name}/{policy_name}")

        except ClientError as e:
            self._handle_client_error(e, f"list_group_policies:{group_name}")

        return policies

    # =========================================================================
    # Role Enumeration
    # =========================================================================

    def enumerate_roles(self) -> list[dict]:
        """
        Enumerate all IAM roles with trust policies and attached policies.

        Returns:
            List of role dictionaries with policies
        """
        logger.info("Enumerating IAM roles")
        roles = []

        try:
            raw_roles = self._paginate("list_roles", "Roles")
        except Exception as e:
            logger.error(f"Failed to list roles: {e}")
            return roles

        for role in raw_roles:
            try:
                role_name = role.get("RoleName") or role.get("Name")
                if not role_name:
                    logger.warning(f"Skipping role with missing name. Keys: {list(role.keys())}")
                    continue

                logger.debug(f"Processing role: {role_name}")

                # Trust policy is returned URL-encoded
                trust_policy_raw = role.get("AssumeRolePolicyDocument", {})
                if isinstance(trust_policy_raw, str):
                    trust_policy_raw = unquote(trust_policy_raw)

                role_data = {
                    "role_name": role_name,
                    "role_id": role.get("RoleId") or role.get("Id"),
                    "arn": role.get("Arn"),
                    "path": role.get("Path", "/"),
                    "create_date": role.get("CreateDate"),
                    "description": role.get("Description", ""),
                    "max_session_duration": role.get("MaxSessionDuration", 3600),
                    "trust_policy": trust_policy_raw,
                    "parsed_trust_policy": parse_policy_document(trust_policy_raw),
                    "attached_policies": self._get_role_attached_policies(role_name),
                    "inline_policies": self._get_role_inline_policies(role_name),
                    "is_service_role": self._is_service_role(trust_policy_raw),
                    "assumable_by": self._extract_assumable_principals(trust_policy_raw)
                }

                roles.append(role_data)
            except Exception as e:
                logger.warning(f"Skipping role due to error: {e}. Role data: {role}")

        logger.info(f"Enumerated {len(roles)} roles")
        return roles

    def _get_role_attached_policies(self, role_name: str) -> list[dict]:
        """Get managed policies attached to a role."""
        policies = []
        try:
            raw_policies = self._paginate(
                "list_attached_role_policies",
                "AttachedPolicies",
                RoleName=role_name
            )
            for policy in raw_policies:
                try:
                    policy_arn = policy.get("PolicyArn") or policy.get("Arn")
                    policy_name = policy.get("PolicyName") or policy.get("Name")
                    if not policy_arn or not policy_name:
                        logger.warning(f"Skipping attached policy with missing arn/name for role {role_name}")
                        continue
                    policy_detail = self._get_policy_details(policy_arn)
                    policies.append({
                        "policy_name": policy_name,
                        "policy_arn": policy_arn,
                        "policy_document": policy_detail.get("policy_document"),
                        "parsed_policy": policy_detail.get("parsed_policy")
                    })
                except Exception as e:
                    logger.warning(f"Skipping attached policy due to error: {e}")
        except ClientError as e:
            self._handle_client_error(e, f"list_attached_role_policies:{role_name}")

        return policies

    def _get_role_inline_policies(self, role_name: str) -> list[dict]:
        """Get inline policies for a role."""
        policies = []
        try:
            policy_names = self._paginate(
                "list_role_policies",
                "PolicyNames",
                RoleName=role_name
            )
            for policy_name in policy_names:
                try:
                    response = self.iam_client.get_role_policy(
                        RoleName=role_name,
                        PolicyName=policy_name
                    )
                    policy_doc = response.get("PolicyDocument", {})
                    policies.append({
                        "policy_name": policy_name,
                        "policy_document": policy_doc,
                        "parsed_policy": parse_policy_document(policy_doc)
                    })
                except ClientError as e:
                    self._handle_client_error(e, f"get_role_policy:{role_name}/{policy_name}")

        except ClientError as e:
            self._handle_client_error(e, f"list_role_policies:{role_name}")

        return policies

    def _is_service_role(self, trust_policy: dict) -> bool:
        """Check if the role is a service-linked role."""
        parsed = parse_policy_document(trust_policy)
        for statement in parsed.get("statements", []):
            principals = statement.get("principals", {})
            services = principals.get("Service", [])
            if services:
                return True
        return False

    def _extract_assumable_principals(self, trust_policy: dict) -> dict:
        """
        Extract principals that can assume this role.

        Returns:
            Dict with AWS accounts, services, and federated principals
        """
        result = {
            "aws_accounts": [],
            "aws_users_roles": [],
            "services": [],
            "federated": [],
            "anyone": False
        }

        parsed = parse_policy_document(trust_policy)
        for statement in parsed.get("statements", []):
            if statement.get("effect") != "Allow":
                continue

            principals = statement.get("principals", {})

            # Check for wildcard principal
            aws_principals = principals.get("AWS", [])
            if "*" in aws_principals:
                result["anyone"] = True

            for principal in aws_principals:
                if principal == "*":
                    continue
                elif ":root" in principal:
                    # Account-level trust
                    account_id = principal.split(":")[4] if ":" in principal else principal
                    if account_id not in result["aws_accounts"]:
                        result["aws_accounts"].append(account_id)
                elif ":user/" in principal or ":role/" in principal:
                    result["aws_users_roles"].append(principal)
                elif principal.isdigit():
                    # Just an account ID
                    result["aws_accounts"].append(principal)

            # Service principals
            for service in principals.get("Service", []):
                if service not in result["services"]:
                    result["services"].append(service)

            # Federated principals
            for federated in principals.get("Federated", []):
                if federated not in result["federated"]:
                    result["federated"].append(federated)

        return result

    # =========================================================================
    # Customer Managed Policy Enumeration
    # =========================================================================

    def enumerate_customer_managed_policies(self) -> list[dict]:
        """
        Enumerate all customer-managed IAM policies.

        Returns:
            List of policy dictionaries with their statements
        """
        logger.info("Enumerating customer-managed policies")
        policies = []

        try:
            # Scope=Local returns only customer-managed policies
            raw_policies = self._paginate(
                "list_policies",
                "Policies",
                Scope="Local"
            )
        except Exception as e:
            logger.error(f"Failed to list policies: {e}")
            return policies

        for policy in raw_policies:
            try:
                # Handle both "PolicyArn" and "Arn" keys
                policy_arn = policy.get("PolicyArn") or policy.get("Arn")
                policy_name = policy.get("PolicyName") or policy.get("Name")

                if not policy_arn:
                    logger.warning(f"Skipping policy with missing ARN. Keys: {list(policy.keys())}")
                    continue
                if not policy_name:
                    logger.warning(f"Skipping policy {policy_arn} with missing name")
                    continue

                logger.debug(f"Processing policy: {policy_name}")

                policy_detail = self._get_policy_details(policy_arn)

                policy_data = {
                    "policy_name": policy_name,
                    "policy_id": policy.get("PolicyId") or policy.get("Id"),
                    "arn": policy_arn,
                    "path": policy.get("Path", "/"),
                    "default_version_id": policy.get("DefaultVersionId"),
                    "attachment_count": policy.get("AttachmentCount", 0),
                    "is_attachable": policy.get("IsAttachable", True),
                    "create_date": policy.get("CreateDate"),
                    "update_date": policy.get("UpdateDate"),
                    "policy_document": policy_detail.get("policy_document"),
                    "parsed_policy": policy_detail.get("parsed_policy"),
                    "attached_to": self._get_policy_attachments(policy_arn)
                }

                policies.append(policy_data)
            except Exception as e:
                logger.warning(f"Skipping policy due to error: {e}. Policy data: {policy}")

        logger.info(f"Enumerated {len(policies)} customer-managed policies")
        return policies

    def _get_policy_details(self, policy_arn: str) -> dict:
        """
        Get the policy document for a managed policy.

        Args:
            policy_arn: ARN of the policy

        Returns:
            Dict with policy_document and parsed_policy
        """
        result = {"policy_document": None, "parsed_policy": None}

        try:
            # Get the policy to find default version
            policy_response = self.iam_client.get_policy(PolicyArn=policy_arn)
            default_version = policy_response["Policy"]["DefaultVersionId"]

            # Get the policy version document
            version_response = self.iam_client.get_policy_version(
                PolicyArn=policy_arn,
                VersionId=default_version
            )
            policy_doc = version_response["PolicyVersion"]["Document"]

            result["policy_document"] = policy_doc
            result["parsed_policy"] = parse_policy_document(policy_doc)

        except ClientError as e:
            self._handle_client_error(e, f"get_policy_version:{policy_arn}")

        return result

    def _get_policy_attachments(self, policy_arn: str) -> dict:
        """
        Get entities that a policy is attached to.

        Args:
            policy_arn: ARN of the policy

        Returns:
            Dict with users, roles, and groups the policy is attached to
        """
        attachments = {
            "users": [],
            "roles": [],
            "groups": []
        }

        try:
            response = self.iam_client.list_entities_for_policy(PolicyArn=policy_arn)

            for u in response.get("PolicyUsers", []):
                user_name = u.get("UserName") or u.get("Name")
                if user_name:
                    attachments["users"].append({
                        "user_name": user_name,
                        "user_id": u.get("UserId") or u.get("Id")
                    })

            for r in response.get("PolicyRoles", []):
                role_name = r.get("RoleName") or r.get("Name")
                if role_name:
                    attachments["roles"].append({
                        "role_name": role_name,
                        "role_id": r.get("RoleId") or r.get("Id")
                    })

            for g in response.get("PolicyGroups", []):
                group_name = g.get("GroupName") or g.get("Name")
                if group_name:
                    attachments["groups"].append({
                        "group_name": group_name,
                        "group_id": g.get("GroupId") or g.get("Id")
                    })

        except ClientError as e:
            self._handle_client_error(e, f"list_entities_for_policy:{policy_arn}")

        return attachments

    # =========================================================================
    # Utility Methods
    # =========================================================================

    def get_account_authorization_details(self) -> dict:
        """
        Get comprehensive IAM data using GetAccountAuthorizationDetails.

        This is more efficient than individual calls for full enumeration.

        Returns:
            Dict with all IAM data
        """
        logger.info("Getting account authorization details")
        result = {
            "users": [],
            "groups": [],
            "roles": [],
            "policies": []
        }

        try:
            paginator = self.iam_client.get_paginator("get_account_authorization_details")

            for page in paginator.paginate():
                result["users"].extend(page.get("UserDetailList", []))
                result["groups"].extend(page.get("GroupDetailList", []))
                result["roles"].extend(page.get("RoleDetailList", []))
                result["policies"].extend(page.get("Policies", []))

        except ClientError as e:
            self._handle_client_error(e, "get_account_authorization_details")

        return result

    def get_credential_report(self) -> Optional[dict]:
        """
        Generate and retrieve the IAM credential report.

        Returns:
            Credential report data or None if unavailable
        """
        try:
            # Generate the report
            self.iam_client.generate_credential_report()

            # Get the report (may need to wait/retry)
            import time
            for _ in range(10):
                try:
                    response = self.iam_client.get_credential_report()
                    return {
                        "content": response["Content"].decode("utf-8"),
                        "report_format": response.get("ReportFormat"),
                        "generated_time": response.get("GeneratedTime")
                    }
                except ClientError as e:
                    if e.response["Error"]["Code"] == "ReportNotPresent":
                        time.sleep(1)
                        continue
                    raise

        except ClientError as e:
            self._handle_client_error(e, "get_credential_report")

        return None


def enumerate_iam(
    profile_name: Optional[str] = None,
    region_name: Optional[str] = None,
    session: Optional[boto3.Session] = None
) -> dict:
    """
    Convenience function to enumerate all IAM resources.

    Args:
        profile_name: AWS profile name
        region_name: AWS region
        session: Existing boto3 session

    Returns:
        Dictionary with all enumerated IAM data
    """
    enumerator = IAMEnumerator(
        session=session,
        profile_name=profile_name,
        region_name=region_name
    )
    return enumerator.enumerate_all()
