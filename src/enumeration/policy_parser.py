"""
Policy Parser Utility

Parses AWS IAM policy documents and extracts Actions, Resources, and Conditions.
"""

import json
from typing import Any


def parse_policy_document(policy_document: str | dict) -> dict:
    """
    Parse an IAM policy document and extract structured information.

    Args:
        policy_document: Policy document as JSON string or dict

    Returns:
        Parsed policy with extracted statements
    """
    if isinstance(policy_document, str):
        try:
            policy_document = json.loads(policy_document)
        except json.JSONDecodeError:
            return {"error": "Invalid JSON in policy document", "statements": []}

    if not isinstance(policy_document, dict):
        return {"error": "Policy document is not a valid object", "statements": []}

    version = policy_document.get("Version", "2012-10-17")
    statements = policy_document.get("Statement", [])

    # Ensure statements is a list
    if isinstance(statements, dict):
        statements = [statements]

    parsed_statements = []
    for statement in statements:
        parsed_statements.append(parse_statement(statement))

    return {
        "version": version,
        "statements": parsed_statements
    }


def parse_statement(statement: dict) -> dict:
    """
    Parse a single policy statement and extract its components.

    Args:
        statement: A single policy statement dict

    Returns:
        Parsed statement with normalized fields
    """
    return {
        "sid": statement.get("Sid", ""),
        "effect": statement.get("Effect", "Allow"),
        "actions": normalize_to_list(statement.get("Action", [])),
        "not_actions": normalize_to_list(statement.get("NotAction", [])),
        "resources": normalize_to_list(statement.get("Resource", [])),
        "not_resources": normalize_to_list(statement.get("NotResource", [])),
        "principals": parse_principal(statement.get("Principal")),
        "not_principals": parse_principal(statement.get("NotPrincipal")),
        "conditions": parse_conditions(statement.get("Condition", {}))
    }


def normalize_to_list(value: Any) -> list:
    """
    Normalize a value to a list.

    AWS policies allow both single strings and lists for Actions/Resources.

    Args:
        value: String, list, or None

    Returns:
        List of values
    """
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return value
    return []


def parse_principal(principal: Any) -> dict:
    """
    Parse the Principal or NotPrincipal element.

    Args:
        principal: Principal value (string, dict, or "*")

    Returns:
        Normalized principal dict
    """
    if principal is None:
        return {}

    if principal == "*":
        return {"AWS": ["*"]}

    if isinstance(principal, str):
        return {"AWS": [principal]}

    if isinstance(principal, dict):
        normalized = {}
        for key, value in principal.items():
            normalized[key] = normalize_to_list(value)
        return normalized

    return {}


def parse_conditions(conditions: dict) -> list:
    """
    Parse condition block into a structured list.

    Args:
        conditions: Condition dict from policy statement

    Returns:
        List of parsed condition objects
    """
    if not conditions or not isinstance(conditions, dict):
        return []

    parsed = []
    for operator, condition_block in conditions.items():
        if isinstance(condition_block, dict):
            for key, value in condition_block.items():
                parsed.append({
                    "operator": operator,
                    "key": key,
                    "values": normalize_to_list(value)
                })

    return parsed


def extract_all_actions(parsed_policy: dict) -> set:
    """
    Extract all actions from a parsed policy.

    Args:
        parsed_policy: Output from parse_policy_document

    Returns:
        Set of all actions in the policy
    """
    actions = set()
    for statement in parsed_policy.get("statements", []):
        actions.update(statement.get("actions", []))
        actions.update(statement.get("not_actions", []))
    return actions


def extract_all_resources(parsed_policy: dict) -> set:
    """
    Extract all resources from a parsed policy.

    Args:
        parsed_policy: Output from parse_policy_document

    Returns:
        Set of all resources in the policy
    """
    resources = set()
    for statement in parsed_policy.get("statements", []):
        resources.update(statement.get("resources", []))
        resources.update(statement.get("not_resources", []))
    return resources


def get_allow_statements(parsed_policy: dict) -> list:
    """
    Get only Allow statements from a parsed policy.

    Args:
        parsed_policy: Output from parse_policy_document

    Returns:
        List of Allow statements
    """
    return [
        s for s in parsed_policy.get("statements", [])
        if s.get("effect") == "Allow"
    ]


def get_deny_statements(parsed_policy: dict) -> list:
    """
    Get only Deny statements from a parsed policy.

    Args:
        parsed_policy: Output from parse_policy_document

    Returns:
        List of Deny statements
    """
    return [
        s for s in parsed_policy.get("statements", [])
        if s.get("effect") == "Deny"
    ]


def has_wildcard_action(parsed_policy: dict) -> bool:
    """
    Check if policy contains wildcard actions (*).

    Args:
        parsed_policy: Output from parse_policy_document

    Returns:
        True if any statement has wildcard action
    """
    for statement in parsed_policy.get("statements", []):
        if statement.get("effect") == "Allow":
            for action in statement.get("actions", []):
                if action == "*" or action.endswith(":*"):
                    return True
    return False


def has_wildcard_resource(parsed_policy: dict) -> bool:
    """
    Check if policy contains wildcard resources (*).

    Args:
        parsed_policy: Output from parse_policy_document

    Returns:
        True if any Allow statement has wildcard resource
    """
    for statement in parsed_policy.get("statements", []):
        if statement.get("effect") == "Allow":
            if "*" in statement.get("resources", []):
                return True
    return False
