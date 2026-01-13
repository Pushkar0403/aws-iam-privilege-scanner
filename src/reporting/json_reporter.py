"""
JSON Reporter

Generates machine-readable JSON reports for SIEM/automation ingestion.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Optional, Union

from src.scoring import ScoringResult


class JSONReporter:
    """Generates JSON format reports."""

    def __init__(self, scoring_result: ScoringResult):
        """
        Initialize the JSON reporter.

        Args:
            scoring_result: Scored findings from RiskScorer
        """
        self.result = scoring_result

    def generate(self, include_raw_findings: bool = True) -> dict:
        """
        Generate JSON report data.

        Args:
            include_raw_findings: Include full finding details

        Returns:
            Report data as dictionary
        """
        report = {
            "metadata": self._generate_metadata(),
            "summary": self._generate_summary(),
            "account_risk": self.result.account_risk.to_dict(),
            "toxic_combinations": [
                tc.to_dict() for tc in self.result.toxic_combinations
            ],
            "principal_risk_profiles": [
                p.to_dict() for p in self.result.principal_profiles
            ],
            "quick_wins": [
                self._finding_to_json(f) for f in self.result.quick_wins
            ],
        }

        if include_raw_findings:
            report["findings"] = [
                self._finding_to_json(f) for f in self.result.prioritized_findings
            ]

        return report

    def _generate_metadata(self) -> dict:
        """Generate report metadata."""
        return {
            "report_type": "AWS IAM Privilege Escalation Scan",
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "scan_timestamp": self.result.timestamp.isoformat() + "Z",
            "account_id": self.result.account_id,
            "scanner_version": "1.0.0",
            "schema_version": "1.0",
        }

    def _generate_summary(self) -> dict:
        """Generate executive summary."""
        return {
            "security_posture_score": round(
                self.result.account_risk.security_posture_score, 1
            ),
            "risk_score": round(self.result.account_risk.risk_score, 1),
            "risk_level": self.result.account_risk.risk_level,
            "total_findings": self.result.account_risk.total_findings,
            "total_principals_at_risk": self.result.account_risk.total_principals_at_risk,
            "total_toxic_combinations": self.result.account_risk.total_toxic_combinations,
            "severity_breakdown": self.result.account_risk.severity_distribution,
            "risk_distribution": self.result.account_risk.risk_distribution,
            "remediation_breakdown": self.result.account_risk.remediation_distribution,
            "quick_win_count": len(self.result.quick_wins),
            "complex_fix_count": len(self.result.complex_fixes),
        }

    def _finding_to_json(self, scored_finding) -> dict:
        """Convert a scored finding to JSON format."""
        f = scored_finding.finding
        return {
            "id": f"{f.technique_id}-{f.principal_name}",
            "priority_rank": scored_finding.priority_rank,
            "risk_score": round(scored_finding.risk_score, 2),
            "risk_score_normalized": round(scored_finding.risk_score_normalized, 1),
            "technique": {
                "id": f.technique_id,
                "name": f.technique_name,
                "description": f.description,
            },
            "severity": f.severity.value,
            "principal": {
                "type": f.principal_type,
                "name": f.principal_name,
                "arn": f.principal_arn,
            },
            "permissions": f.permissions,
            "attack_path": f.attack_path,
            "mitre_techniques": f.mitre_techniques,
            "affected_resources": f.affected_resources,
            "source_policies": f.source_policies,
            "recommendations": f.recommendations,
            "remediation_effort": scored_finding.remediation_effort.value,
            "exploit_complexity": scored_finding.exploit_complexity.value,
            "component_scores": {
                "base_severity": round(scored_finding.base_severity_score, 2),
                "exploitability": round(scored_finding.exploitability_score, 2),
                "blast_radius": round(scored_finding.blast_radius_score, 2),
                "attack_chain": round(scored_finding.attack_chain_score, 2),
            },
        }

    def save(
        self,
        output_path: Union[str, Path],
        indent: int = 2,
        include_raw_findings: bool = True
    ) -> Path:
        """
        Save report to JSON file.

        Args:
            output_path: Path to save the report
            indent: JSON indentation level
            include_raw_findings: Include full finding details

        Returns:
            Path to saved file
        """
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        report_data = self.generate(include_raw_findings)

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=indent, default=str)

        return output_path

    def to_json_string(self, indent: int = 2) -> str:
        """
        Get report as JSON string.

        Args:
            indent: JSON indentation level

        Returns:
            JSON string
        """
        return json.dumps(self.generate(), indent=indent, default=str)


def generate_json_report(
    scoring_result: ScoringResult,
    output_path: Optional[Union[str, Path]] = None
) -> Union[dict, Path]:
    """
    Convenience function to generate JSON report.

    Args:
        scoring_result: Scored findings
        output_path: Optional path to save file

    Returns:
        Report dict or path to saved file
    """
    reporter = JSONReporter(scoring_result)

    if output_path:
        return reporter.save(output_path)

    return reporter.generate()
