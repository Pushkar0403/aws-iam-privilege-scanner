"""
Reporting Module

Generates reports in JSON, HTML, and Console formats.
"""

from .report_generator import (
    ReportGenerator,
    ReportFormat,
    generate_report,
)
from .json_reporter import (
    JSONReporter,
    generate_json_report,
)
from .html_reporter import (
    HTMLReporter,
    generate_html_report,
)
from .console_reporter import (
    ConsoleReporter,
    print_console_report,
)

__all__ = [
    # Main generator
    "ReportGenerator",
    "ReportFormat",
    "generate_report",
    # JSON
    "JSONReporter",
    "generate_json_report",
    # HTML
    "HTMLReporter",
    "generate_html_report",
    # Console
    "ConsoleReporter",
    "print_console_report",
]
