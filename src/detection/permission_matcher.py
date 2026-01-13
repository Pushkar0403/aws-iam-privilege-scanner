"""
Permission Matcher Utility

Provides pattern matching for IAM actions and resources with wildcard support.
"""

import fnmatch
import re
from typing import Optional


def action_matches(action_pattern: str, target_action: str) -> bool:
    """
    Check if an IAM action matches a pattern (with wildcard support).

    Args:
        action_pattern: The pattern to match against (e.g., "iam:*", "s3:Get*")
        target_action: The action to check (e.g., "iam:CreateUser")

    Returns:
        True if the action matches the pattern
    """
    # Normalize to lowercase for comparison
    pattern = action_pattern.lower()
    action = target_action.lower()

    # Full wildcard
    if pattern == "*":
        return True

    # Service wildcard (e.g., "iam:*")
    if pattern.endswith(":*"):
        service = pattern[:-2]
        return action.startswith(service + ":")

    # Pattern with wildcards
    if "*" in pattern or "?" in pattern:
        return fnmatch.fnmatch(action, pattern)

    # Exact match
    return pattern == action


def resource_matches(resource_pattern: str, target_resource: str) -> bool:
    """
    Check if an IAM resource matches a pattern (with wildcard support).

    Args:
        resource_pattern: The pattern to match against (e.g., "arn:aws:iam::*:user/*")
        target_resource: The resource ARN to check

    Returns:
        True if the resource matches the pattern
    """
    # Full wildcard
    if resource_pattern == "*":
        return True

    # Pattern with wildcards
    if "*" in resource_pattern or "?" in resource_pattern:
        return fnmatch.fnmatch(target_resource, resource_pattern)

    # Exact match
    return resource_pattern == target_resource


def has_action(
    parsed_policy: dict,
    target_action: str,
    effect: str = "Allow",
    resource_pattern: Optional[str] = None
) -> bool:
    """
    Check if a parsed policy grants a specific action.

    Args:
        parsed_policy: Policy parsed by policy_parser
        target_action: The action to look for
        effect: "Allow" or "Deny"
        resource_pattern: Optional resource pattern to match

    Returns:
        True if the policy grants the action
    """
    for statement in parsed_policy.get("statements", []):
        if statement.get("effect") != effect:
            continue

        # Check actions
        actions = statement.get("actions", [])
        action_matched = any(action_matches(a, target_action) for a in actions)

        # Check NotAction (inverse logic)
        not_actions = statement.get("not_actions", [])
        if not_actions and not action_matched:
            # NotAction means all actions EXCEPT these
            action_matched = not any(action_matches(a, target_action) for a in not_actions)

        if not action_matched:
            continue

        # Check resources if specified
        if resource_pattern:
            resources = statement.get("resources", [])
            not_resources = statement.get("not_resources", [])

            if resources:
                resource_matched = any(
                    resource_matches(r, resource_pattern) for r in resources
                )
            elif not_resources:
                resource_matched = not any(
                    resource_matches(r, resource_pattern) for r in not_resources
                )
            else:
                resource_matched = True

            if not resource_matched:
                continue

        return True

    return False


def has_any_action(
    parsed_policy: dict,
    target_actions: list[str],
    effect: str = "Allow"
) -> list[str]:
    """
    Check which of the target actions are granted by a policy.

    Args:
        parsed_policy: Policy parsed by policy_parser
        target_actions: List of actions to look for
        effect: "Allow" or "Deny"

    Returns:
        List of matched actions
    """
    matched = []
    for action in target_actions:
        if has_action(parsed_policy, action, effect):
            matched.append(action)
    return matched


def has_all_actions(
    parsed_policy: dict,
    target_actions: list[str],
    effect: str = "Allow"
) -> bool:
    """
    Check if a policy grants ALL specified actions.

    Args:
        parsed_policy: Policy parsed by policy_parser
        target_actions: List of actions that must all be present
        effect: "Allow" or "Deny"

    Returns:
        True if all actions are granted
    """
    return all(has_action(parsed_policy, a, effect) for a in target_actions)


def get_all_granted_actions(parsed_policy: dict, effect: str = "Allow") -> set[str]:
    """
    Extract all actions granted by a policy.

    Note: This returns the action patterns, not expanded actions.

    Args:
        parsed_policy: Policy parsed by policy_parser
        effect: "Allow" or "Deny"

    Returns:
        Set of action patterns
    """
    actions = set()
    for statement in parsed_policy.get("statements", []):
        if statement.get("effect") == effect:
            actions.update(statement.get("actions", []))
    return actions


def has_dangerous_resource_scope(
    parsed_policy: dict,
    action: str,
    self_arn: Optional[str] = None
) -> dict:
    """
    Check if an action can affect resources beyond the principal itself.

    Args:
        parsed_policy: Policy parsed by policy_parser
        action: The action to check
        self_arn: ARN of the principal (to check if they can only affect themselves)

    Returns:
        Dict with 'can_affect_others' bool and 'resources' list
    """
    result = {"can_affect_others": False, "resources": [], "is_wildcard": False}

    for statement in parsed_policy.get("statements", []):
        if statement.get("effect") != "Allow":
            continue

        actions = statement.get("actions", [])
        if not any(action_matches(a, action) for a in actions):
            continue

        resources = statement.get("resources", [])
        result["resources"].extend(resources)

        for resource in resources:
            if resource == "*":
                result["can_affect_others"] = True
                result["is_wildcard"] = True
            elif self_arn and not resource_matches(resource, self_arn):
                result["can_affect_others"] = True

    return result


def extract_resource_type(resource_arn: str) -> Optional[str]:
    """
    Extract the resource type from an ARN.

    Args:
        resource_arn: The ARN to parse

    Returns:
        Resource type string (e.g., "user", "role", "policy")
    """
    if resource_arn == "*":
        return "*"

    # ARN format: arn:partition:service:region:account:resource
    parts = resource_arn.split(":")
    if len(parts) < 6:
        return None

    resource = parts[5]

    # Handle resource formats like "user/name" or "role/name"
    if "/" in resource:
        return resource.split("/")[0]

    return resource


def is_self_only_resource(
    resource_pattern: str,
    principal_name: str,
    principal_type: str = "user"
) -> bool:
    """
    Check if a resource pattern only allows affecting the principal itself.

    Args:
        resource_pattern: The resource ARN pattern
        principal_name: Name of the principal
        principal_type: "user" or "role"

    Returns:
        True if the resource can only affect the principal itself
    """
    if resource_pattern == "*":
        return False

    # Check for patterns like "arn:aws:iam::*:user/${aws:username}"
    if "${aws:username}" in resource_pattern and principal_type == "user":
        return True

    # Check for explicit self-reference
    expected_suffix = f"{principal_type}/{principal_name}"
    if resource_pattern.endswith(expected_suffix):
        # Could still be wildcard account
        if "::*:" not in resource_pattern:
            return True

    return False


def get_conditions_for_action(parsed_policy: dict, target_action: str) -> list[dict]:
    """
    Get all conditions that apply to a specific action.

    Args:
        parsed_policy: Policy parsed by policy_parser
        target_action: The action to get conditions for

    Returns:
        List of condition objects
    """
    conditions = []

    for statement in parsed_policy.get("statements", []):
        if statement.get("effect") != "Allow":
            continue

        actions = statement.get("actions", [])
        if any(action_matches(a, target_action) for a in actions):
            conditions.extend(statement.get("conditions", []))

    return conditions


def is_action_effectively_denied(
    allow_policies: list[dict],
    deny_policies: list[dict],
    target_action: str,
    resource: str = "*"
) -> bool:
    """
    Check if an action is effectively denied by explicit deny statements.

    Args:
        allow_policies: List of parsed policies with Allow statements
        deny_policies: List of parsed policies with Deny statements
        target_action: The action to check
        resource: The resource to check

    Returns:
        True if the action is explicitly denied
    """
    # Check if any deny policy blocks the action
    for policy in deny_policies:
        if has_action(policy, target_action, "Deny", resource):
            return True

    return False
