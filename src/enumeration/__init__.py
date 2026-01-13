"""
IAM Enumeration Module

Provides functionality to enumerate AWS IAM users, roles, and policies.
"""

from .iam_enumerator import (
    IAMEnumerator,
    IAMEnumerationError,
    enumerate_iam,
)
from .policy_parser import (
    parse_policy_document,
    parse_statement,
    extract_all_actions,
    extract_all_resources,
    get_allow_statements,
    get_deny_statements,
    has_wildcard_action,
    has_wildcard_resource,
)

__all__ = [
    # Main enumerator
    "IAMEnumerator",
    "IAMEnumerationError",
    "enumerate_iam",
    # Policy parsing utilities
    "parse_policy_document",
    "parse_statement",
    "extract_all_actions",
    "extract_all_resources",
    "get_allow_statements",
    "get_deny_statements",
    "has_wildcard_action",
    "has_wildcard_resource",
]
