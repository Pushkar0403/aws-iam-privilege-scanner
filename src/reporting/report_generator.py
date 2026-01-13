"""
Report Generator

Main interface for generating reports in various formats.
"""

import logging
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional, Union

from rich.console import Console

from src.scoring import ScoringResult

from .json_reporter import JSONReporter
from .html_reporter import HTMLReporter
from .console_reporter import ConsoleReporter

logger = logging.getLogger(__name__)


class ReportFormat(Enum):
    """Available report formats."""
    JSON = "json"
    HTML = "html"
    CONSOLE = "console"
    ALL = "all"


class ReportGenerator:
    """
    Generates privilege escalation scan reports in multiple formats.

    Supports JSON (for SIEM integration), HTML (for sharing/viewing),
    and Console (for interactive use).
    """

    def __init__(
        self,
        scoring_result: ScoringResult,
        output_dir: Optional[Union[str, Path]] = None
    ):
        """
        Initialize the report generator.

        Args:
            scoring_result: Scored findings from RiskScorer
            output_dir: Directory for output files (default: ./reports)
        """
        self.result = scoring_result
        self.output_dir = Path(output_dir) if output_dir else Path("./reports")

        # Ensure output directory exists
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # Generate timestamp for filenames
        self.timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        self.account_id = scoring_result.account_id or "unknown"

    def generate(
        self,
        format: ReportFormat = ReportFormat.ALL,
        dark_theme: bool = False,
        verbose: bool = False,
        console: Optional[Console] = None
    ) -> dict:
        """
        Generate reports in the specified format(s).

        Args:
            format: Report format(s) to generate
            dark_theme: Use dark theme for HTML
            verbose: Verbose console output
            console: Optional Rich console for output

        Returns:
            Dict with paths to generated files and/or data
        """
        results = {
            "timestamp": datetime.utcnow().isoformat(),
            "account_id": self.account_id,
            "formats_generated": [],
            "files": {},
            "data": {},
        }

        if format in (ReportFormat.JSON, ReportFormat.ALL):
            json_result = self._generate_json()
            results["files"]["json"] = str(json_result["path"])
            results["data"]["json"] = json_result["data"]
            results["formats_generated"].append("json")

        if format in (ReportFormat.HTML, ReportFormat.ALL):
            html_result = self._generate_html(dark_theme=dark_theme)
            results["files"]["html"] = str(html_result["path"])
            results["formats_generated"].append("html")

            # Also generate dark theme version if generating all
            if format == ReportFormat.ALL and not dark_theme:
                html_dark = self._generate_html(dark_theme=True)
                results["files"]["html_dark"] = str(html_dark["path"])

        if format in (ReportFormat.CONSOLE, ReportFormat.ALL):
            self._print_console(verbose=verbose, console=console)
            results["formats_generated"].append("console")

        logger.info(f"Generated reports: {', '.join(results['formats_generated'])}")

        return results

    def _generate_json(self) -> dict:
        """Generate JSON report."""
        filename = f"iam_scan_{self.account_id}_{self.timestamp}.json"
        output_path = self.output_dir / filename

        reporter = JSONReporter(self.result)
        data = reporter.generate()
        reporter.save(output_path)

        logger.info(f"JSON report saved to: {output_path}")

        return {
            "path": output_path,
            "data": data,
        }

    def _generate_html(self, dark_theme: bool = False) -> dict:
        """Generate HTML report."""
        theme_suffix = "_dark" if dark_theme else ""
        filename = f"iam_scan_{self.account_id}_{self.timestamp}{theme_suffix}.html"
        output_path = self.output_dir / filename

        reporter = HTMLReporter(self.result, dark_theme=dark_theme)
        reporter.save(output_path)

        logger.info(f"HTML report saved to: {output_path}")

        return {
            "path": output_path,
        }

    def _print_console(
        self,
        verbose: bool = False,
        console: Optional[Console] = None
    ) -> None:
        """Print console report."""
        reporter = ConsoleReporter(self.result, console=console)
        reporter.print_report(verbose=verbose)

    def generate_json(self, output_path: Optional[Union[str, Path]] = None) -> Path:
        """
        Generate JSON report only.

        Args:
            output_path: Custom output path (optional)

        Returns:
            Path to generated file
        """
        if output_path:
            path = Path(output_path)
        else:
            filename = f"iam_scan_{self.account_id}_{self.timestamp}.json"
            path = self.output_dir / filename

        reporter = JSONReporter(self.result)
        reporter.save(path)

        return path

    def generate_html(
        self,
        output_path: Optional[Union[str, Path]] = None,
        dark_theme: bool = False
    ) -> Path:
        """
        Generate HTML report only.

        Args:
            output_path: Custom output path (optional)
            dark_theme: Use dark theme

        Returns:
            Path to generated file
        """
        if output_path:
            path = Path(output_path)
        else:
            theme_suffix = "_dark" if dark_theme else ""
            filename = f"iam_scan_{self.account_id}_{self.timestamp}{theme_suffix}.html"
            path = self.output_dir / filename

        reporter = HTMLReporter(self.result, dark_theme=dark_theme)
        reporter.save(path)

        return path

    def print_console(
        self,
        verbose: bool = False,
        console: Optional[Console] = None
    ) -> None:
        """
        Print console report only.

        Args:
            verbose: Include detailed output
            console: Optional Rich console
        """
        reporter = ConsoleReporter(self.result, console=console)
        reporter.print_report(verbose=verbose)

    def get_json_data(self) -> dict:
        """
        Get report data as dictionary without saving to file.

        Returns:
            Report data dictionary
        """
        reporter = JSONReporter(self.result)
        return reporter.generate()

    def get_html_string(self, dark_theme: bool = False) -> str:
        """
        Get HTML report as string without saving to file.

        Args:
            dark_theme: Use dark theme

        Returns:
            HTML string
        """
        reporter = HTMLReporter(self.result, dark_theme=dark_theme)
        return reporter.generate()


def generate_report(
    scoring_result: ScoringResult,
    output_dir: Optional[Union[str, Path]] = None,
    format: ReportFormat = ReportFormat.ALL,
    dark_theme: bool = False,
    verbose: bool = False
) -> dict:
    """
    Convenience function to generate reports.

    Args:
        scoring_result: Scored findings from RiskScorer
        output_dir: Directory for output files
        format: Report format(s) to generate
        dark_theme: Use dark theme for HTML
        verbose: Verbose console output

    Returns:
        Dict with paths to generated files
    """
    generator = ReportGenerator(scoring_result, output_dir)
    return generator.generate(
        format=format,
        dark_theme=dark_theme,
        verbose=verbose
    )
