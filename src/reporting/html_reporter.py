"""
HTML Reporter

Generates professional HTML reports using Jinja2 templates.
"""

from datetime import datetime
from pathlib import Path
from typing import Union, Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from src.scoring import ScoringResult, RemediationEffort


class HTMLReporter:
    """Generates HTML format reports with Jinja2 templates."""

    def __init__(
        self,
        scoring_result: ScoringResult,
        template_dir: Optional[Path] = None,
        dark_theme: bool = False
    ):
        """
        Initialize the HTML reporter.

        Args:
            scoring_result: Scored findings from RiskScorer
            template_dir: Custom template directory
            dark_theme: Use dark theme styling
        """
        self.result = scoring_result
        self.dark_theme = dark_theme

        # Set up Jinja2 environment
        if template_dir is None:
            template_dir = Path(__file__).parent / "templates"

        self.env = Environment(
            loader=FileSystemLoader(str(template_dir)),
            autoescape=select_autoescape(["html", "xml"]),
        )

        # Add custom filters
        self.env.filters["severity_color"] = self._severity_color
        self.env.filters["risk_color"] = self._risk_color
        self.env.filters["effort_badge"] = self._effort_badge

    def _severity_color(self, severity: str) -> str:
        """Get color class for severity level."""
        colors = {
            "critical": "severity-critical",
            "high": "severity-high",
            "medium": "severity-medium",
            "low": "severity-low",
            "info": "severity-info",
        }
        return colors.get(severity.lower(), "severity-info")

    def _risk_color(self, score: float) -> str:
        """Get color class for risk score."""
        if score >= 8:
            return "risk-critical"
        elif score >= 6:
            return "risk-high"
        elif score >= 4:
            return "risk-medium"
        else:
            return "risk-low"

    def _effort_badge(self, effort: str) -> str:
        """Get badge class for remediation effort."""
        badges = {
            "quick_win": "effort-quick",
            "moderate": "effort-moderate",
            "complex": "effort-complex",
            "requires_review": "effort-review",
        }
        return badges.get(effort, "effort-moderate")

    def _prepare_context(self) -> dict:
        """Prepare template context data."""
        # Calculate risk gauge rotation (0-180 degrees)
        risk_score = self.result.account_risk.risk_score
        gauge_rotation = (risk_score / 100) * 180

        # Prepare findings for template
        findings_data = []
        for sf in self.result.prioritized_findings:
            findings_data.append({
                "id": f"{sf.finding.technique_id}-{sf.finding.principal_name}".replace(" ", "-"),
                "rank": sf.priority_rank,
                "risk_score": round(sf.risk_score, 1),
                "risk_normalized": round(sf.risk_score_normalized, 0),
                "severity": sf.finding.severity.value,
                "technique_id": sf.finding.technique_id,
                "technique_name": sf.finding.technique_name,
                "description": sf.finding.description,
                "principal_type": sf.finding.principal_type,
                "principal_name": sf.finding.principal_name,
                "principal_arn": sf.finding.principal_arn,
                "permissions": sf.finding.permissions,
                "attack_path": sf.finding.attack_path,
                "mitre_techniques": sf.finding.mitre_techniques,
                "recommendations": sf.finding.recommendations,
                "source_policies": sf.finding.source_policies,
                "remediation_effort": sf.remediation_effort.value,
                "exploit_complexity": sf.exploit_complexity.value,
                "component_scores": {
                    "base": round(sf.base_severity_score, 1),
                    "exploitability": round(sf.exploitability_score, 1),
                    "blast_radius": round(sf.blast_radius_score, 1),
                    "attack_chain": round(sf.attack_chain_score, 1),
                },
            })

        # Prepare toxic combinations
        toxic_data = []
        for tc in self.result.toxic_combinations:
            toxic_data.append({
                "name": tc.name,
                "description": tc.description,
                "principal_name": tc.principal_name,
                "principal_type": tc.principal_type,
                "techniques": tc.technique_ids,
                "combined_risk": round(tc.combined_risk_score, 1),
                "severity_boost": tc.severity_boost,
            })

        # Prepare quick wins
        quick_wins_data = []
        for sf in self.result.quick_wins[:10]:
            quick_wins_data.append({
                "technique_name": sf.finding.technique_name,
                "principal_name": sf.finding.principal_name,
                "risk_score": round(sf.risk_score, 1),
                "permissions": sf.finding.permissions,
                "recommendations": sf.finding.recommendations[:2],
            })

        # Prepare principal profiles
        principals_data = []
        for p in self.result.principal_profiles[:10]:
            principals_data.append({
                "name": p.principal_name,
                "type": p.principal_type,
                "max_risk": round(p.max_risk_score, 1),
                "avg_risk": round(p.average_risk_score, 1),
                "finding_count": p.finding_count,
                "critical_count": p.critical_count,
                "high_count": p.high_count,
                "toxic_count": len(p.toxic_combinations),
                "rank": p.risk_rank,
            })

        return {
            "report_title": "AWS IAM Privilege Escalation Report",
            "generated_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
            "scan_timestamp": self.result.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "account_id": self.result.account_id or "Unknown",
            "dark_theme": self.dark_theme,

            # Summary metrics
            "security_posture": round(self.result.account_risk.security_posture_score, 0),
            "risk_score": round(self.result.account_risk.risk_score, 0),
            "risk_level": self.result.account_risk.risk_level,
            "gauge_rotation": gauge_rotation,

            # Counts
            "total_findings": self.result.account_risk.total_findings,
            "total_principals": self.result.account_risk.total_principals_at_risk,
            "total_toxic": self.result.account_risk.total_toxic_combinations,
            "quick_win_count": len(self.result.quick_wins),
            "complex_count": len(self.result.complex_fixes),

            # Distributions
            "severity_dist": self.result.account_risk.severity_distribution,
            "risk_dist": self.result.account_risk.risk_distribution,
            "effort_dist": self.result.account_risk.remediation_distribution,

            # Recommendations
            "recommendations": self.result.account_risk.recommendations,

            # Data lists
            "findings": findings_data,
            "toxic_combinations": toxic_data,
            "quick_wins": quick_wins_data,
            "principals": principals_data,
        }

    def generate(self) -> str:
        """
        Generate HTML report.

        Returns:
            HTML string
        """
        template = self.env.get_template("report.html")
        context = self._prepare_context()
        return template.render(**context)

    def save(self, output_path: Union[str, Path]) -> Path:
        """
        Save report to HTML file.

        Args:
            output_path: Path to save the report

        Returns:
            Path to saved file
        """
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        html_content = self.generate()

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        return output_path


def generate_html_report(
    scoring_result: ScoringResult,
    output_path: Union[str, Path],
    dark_theme: bool = False
) -> Path:
    """
    Convenience function to generate HTML report.

    Args:
        scoring_result: Scored findings
        output_path: Path to save file
        dark_theme: Use dark theme

    Returns:
        Path to saved file
    """
    reporter = HTMLReporter(scoring_result, dark_theme=dark_theme)
    return reporter.save(output_path)
