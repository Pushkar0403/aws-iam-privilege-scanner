"""
Console Reporter

Generates colored terminal output using the Rich library.
"""

from typing import Optional

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, BarColumn, TextColumn
from rich.text import Text
from rich.columns import Columns
from rich.tree import Tree
from rich import box

from src.scoring import ScoringResult
from src.detection import Severity


class ConsoleReporter:
    """Generates rich console output for terminal display."""

    # Color mappings
    SEVERITY_COLORS = {
        "critical": "red bold",
        "high": "orange1",
        "medium": "yellow",
        "low": "green",
        "info": "blue",
    }

    RISK_COLORS = {
        "critical": "red",
        "high": "orange1",
        "medium": "yellow",
        "low": "green",
    }

    EFFORT_COLORS = {
        "quick_win": "green",
        "moderate": "yellow",
        "complex": "red",
        "requires_review": "magenta",
    }

    def __init__(
        self,
        scoring_result: ScoringResult,
        console: Optional[Console] = None
    ):
        """
        Initialize the console reporter.

        Args:
            scoring_result: Scored findings from RiskScorer
            console: Optional Rich console instance
        """
        self.result = scoring_result
        self.console = console or Console()

    def print_report(self, verbose: bool = False) -> None:
        """
        Print the complete report to console.

        Args:
            verbose: Include additional details
        """
        self._print_header()
        self._print_summary()
        self._print_severity_distribution()
        self._print_risk_distribution()

        if self.result.toxic_combinations:
            self._print_toxic_combinations()

        self._print_top_findings(limit=10)
        self._print_top_principals(limit=5)

        if self.result.quick_wins:
            self._print_quick_wins(limit=5)

        self._print_recommendations()

        if verbose:
            self._print_all_findings()

    def _print_header(self) -> None:
        """Print report header."""
        header = Text()
        header.append("\n")
        header.append("AWS IAM Privilege Escalation Report\n", style="bold blue")
        header.append(f"Account: {self.result.account_id or 'Unknown'}\n", style="dim")
        header.append(f"Scan Time: {self.result.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}\n", style="dim")

        self.console.print(Panel(header, box=box.DOUBLE))

    def _print_summary(self) -> None:
        """Print executive summary."""
        risk = self.result.account_risk

        # Security posture score with color
        posture_color = "green" if risk.security_posture_score >= 70 else "yellow" if risk.security_posture_score >= 40 else "red"
        risk_color = self.RISK_COLORS.get(risk.risk_level, "white")

        # Create summary table
        table = Table(
            title="Executive Summary",
            box=box.ROUNDED,
            show_header=False,
            title_style="bold cyan"
        )
        table.add_column("Metric", style="bold")
        table.add_column("Value", justify="right")

        table.add_row(
            "Security Posture Score",
            Text(f"{risk.security_posture_score:.0f}/100", style=posture_color)
        )
        table.add_row(
            "Risk Score",
            Text(f"{risk.risk_score:.0f}/100", style=risk_color)
        )
        table.add_row(
            "Risk Level",
            Text(risk.risk_level.upper(), style=f"{risk_color} bold")
        )
        table.add_row("", "")
        table.add_row("Total Findings", str(risk.total_findings))
        table.add_row("Principals at Risk", str(risk.total_principals_at_risk))
        table.add_row(
            "Toxic Combinations",
            Text(str(risk.total_toxic_combinations), style="red" if risk.total_toxic_combinations > 0 else "green")
        )
        table.add_row(
            "Quick Wins Available",
            Text(str(len(self.result.quick_wins)), style="green")
        )

        self.console.print(table)
        self.console.print()

    def _print_severity_distribution(self) -> None:
        """Print severity distribution with progress bars."""
        dist = self.result.account_risk.severity_distribution
        total = max(sum(dist.values()), 1)

        self.console.print("[bold cyan]Severity Distribution[/bold cyan]")

        with Progress(
            TextColumn("[bold]{task.description}[/bold]"),
            BarColumn(bar_width=40),
            TextColumn("{task.fields[count]:>3}"),
            TextColumn("({task.percentage:>5.1f}%)"),
            console=self.console,
            transient=False,
        ) as progress:
            for severity in ["critical", "high", "medium", "low"]:
                count = dist.get(severity, 0)
                color = self.SEVERITY_COLORS.get(severity, "white")
                task = progress.add_task(
                    f"[{color}]{severity.upper():>8}[/{color}]",
                    total=total,
                    count=count
                )
                progress.update(task, completed=count)

        self.console.print()

    def _print_risk_distribution(self) -> None:
        """Print risk score distribution."""
        dist = self.result.account_risk.risk_distribution
        total = max(sum(dist.values()), 1)

        self.console.print("[bold cyan]Risk Score Distribution[/bold cyan]")

        with Progress(
            TextColumn("[bold]{task.description}[/bold]"),
            BarColumn(bar_width=40),
            TextColumn("{task.fields[count]:>3}"),
            TextColumn("({task.percentage:>5.1f}%)"),
            console=self.console,
            transient=False,
        ) as progress:
            risk_ranges = [
                ("critical (8-10)", "red"),
                ("high (6-8)", "orange1"),
                ("medium (4-6)", "yellow"),
                ("low (1-4)", "green"),
            ]
            for range_name, color in risk_ranges:
                count = dist.get(range_name, 0)
                task = progress.add_task(
                    f"[{color}]{range_name:>15}[/{color}]",
                    total=total,
                    count=count
                )
                progress.update(task, completed=count)

        self.console.print()

    def _print_toxic_combinations(self) -> None:
        """Print toxic combinations warnings."""
        self.console.print(Panel(
            "[bold red]TOXIC PERMISSION COMBINATIONS DETECTED[/bold red]",
            box=box.HEAVY
        ))

        for tc in self.result.toxic_combinations:
            tree = Tree(f"[red bold]{tc.name}[/red bold]")
            tree.add(f"[dim]Principal:[/dim] {tc.principal_name} ({tc.principal_type})")
            tree.add(f"[dim]Description:[/dim] {tc.description}")
            tree.add(f"[dim]Combined Risk:[/dim] [red]{tc.combined_risk_score:.1f}/10[/red]")
            tree.add(f"[dim]Techniques:[/dim] {', '.join(tc.technique_ids)}")

            self.console.print(tree)
            self.console.print()

    def _print_top_findings(self, limit: int = 10) -> None:
        """Print top findings by risk score."""
        table = Table(
            title=f"Top {limit} Highest Risk Findings",
            box=box.ROUNDED,
            title_style="bold cyan"
        )

        table.add_column("#", style="dim", width=4)
        table.add_column("Risk", justify="center", width=6)
        table.add_column("Severity", justify="center", width=10)
        table.add_column("Technique", width=30)
        table.add_column("Principal", width=25)
        table.add_column("Effort", justify="center", width=12)

        for i, sf in enumerate(self.result.prioritized_findings[:limit], 1):
            severity = sf.finding.severity.value
            severity_color = self.SEVERITY_COLORS.get(severity, "white")
            effort_color = self.EFFORT_COLORS.get(sf.remediation_effort.value, "white")

            # Risk score color
            if sf.risk_score >= 8:
                risk_style = "red bold"
            elif sf.risk_score >= 6:
                risk_style = "orange1"
            elif sf.risk_score >= 4:
                risk_style = "yellow"
            else:
                risk_style = "green"

            table.add_row(
                str(i),
                Text(f"{sf.risk_score:.1f}", style=risk_style),
                Text(severity.upper(), style=severity_color),
                f"{sf.finding.technique_name}\n[dim]{sf.finding.technique_id}[/dim]",
                f"{sf.finding.principal_name}\n[dim]{sf.finding.principal_type}[/dim]",
                Text(sf.remediation_effort.value.replace("_", " ").title(), style=effort_color),
            )

        self.console.print(table)
        self.console.print()

    def _print_top_principals(self, limit: int = 5) -> None:
        """Print highest risk principals."""
        if not self.result.principal_profiles:
            return

        table = Table(
            title=f"Top {limit} Highest Risk Principals",
            box=box.ROUNDED,
            title_style="bold cyan"
        )

        table.add_column("Rank", style="dim", width=6)
        table.add_column("Principal", width=25)
        table.add_column("Type", width=8)
        table.add_column("Max Risk", justify="center", width=10)
        table.add_column("Findings", justify="center", width=10)
        table.add_column("Critical", justify="center", width=10)
        table.add_column("Toxic", justify="center", width=8)

        for p in self.result.principal_profiles[:limit]:
            if p.max_risk_score >= 8:
                risk_style = "red bold"
            elif p.max_risk_score >= 6:
                risk_style = "orange1"
            else:
                risk_style = "yellow"

            table.add_row(
                f"#{p.risk_rank}",
                p.principal_name,
                p.principal_type,
                Text(f"{p.max_risk_score:.1f}", style=risk_style),
                str(p.finding_count),
                Text(str(p.critical_count), style="red" if p.critical_count > 0 else "dim"),
                Text(str(len(p.toxic_combinations)), style="red bold" if p.toxic_combinations else "dim"),
            )

        self.console.print(table)
        self.console.print()

    def _print_quick_wins(self, limit: int = 5) -> None:
        """Print quick win findings."""
        if not self.result.quick_wins:
            return

        self.console.print(Panel(
            "[bold green]QUICK WINS - Easy Remediation[/bold green]\n"
            "[dim]These can typically be fixed with simple policy changes[/dim]",
            box=box.ROUNDED
        ))

        for i, sf in enumerate(self.result.quick_wins[:limit], 1):
            tree = Tree(f"[green]{i}. {sf.finding.technique_name}[/green]")
            tree.add(f"[dim]Principal:[/dim] {sf.finding.principal_name}")
            tree.add(f"[dim]Permissions:[/dim] {', '.join(sf.finding.permissions)}")
            if sf.finding.recommendations:
                tree.add(f"[dim]Action:[/dim] {sf.finding.recommendations[0]}")

            self.console.print(tree)

        self.console.print()

    def _print_recommendations(self) -> None:
        """Print recommendations."""
        recommendations = self.result.account_risk.recommendations

        if not recommendations:
            return

        self.console.print("[bold cyan]Recommendations[/bold cyan]")

        for i, rec in enumerate(recommendations, 1):
            self.console.print(f"  [bold]{i}.[/bold] {rec}")

        self.console.print()

    def _print_all_findings(self) -> None:
        """Print all findings in detail."""
        self.console.print(Panel(
            "[bold]All Findings Detail[/bold]",
            box=box.DOUBLE
        ))

        for sf in self.result.prioritized_findings:
            self._print_finding_detail(sf)

    def _print_finding_detail(self, sf) -> None:
        """Print detailed view of a single finding."""
        f = sf.finding
        severity_color = self.SEVERITY_COLORS.get(f.severity.value, "white")

        # Header
        self.console.print(f"\n[bold]#{sf.priority_rank} {f.technique_name}[/bold]")
        self.console.print(f"[dim]Technique ID: {f.technique_id}[/dim]")

        # Metrics row
        metrics = Columns([
            Panel(
                Text(f"{sf.risk_score:.1f}/10", justify="center"),
                title="Risk Score",
                width=15
            ),
            Panel(
                Text(f.severity.value.upper(), style=severity_color, justify="center"),
                title="Severity",
                width=15
            ),
            Panel(
                Text(sf.remediation_effort.value.replace("_", " ").title(), justify="center"),
                title="Effort",
                width=15
            ),
        ])
        self.console.print(metrics)

        # Details
        self.console.print(f"\n[bold]Principal:[/bold] {f.principal_name} ({f.principal_type})")
        self.console.print(f"[bold]ARN:[/bold] {f.principal_arn}")
        self.console.print(f"\n[bold]Description:[/bold]\n{f.description}")
        self.console.print(f"\n[bold]Permissions:[/bold] {', '.join(f.permissions)}")

        # Attack path
        self.console.print(f"\n[bold]Attack Path:[/bold]")
        for line in f.attack_path.split("\n"):
            self.console.print(f"  {line}")

        # Recommendations
        if f.recommendations:
            self.console.print(f"\n[bold]Recommendations:[/bold]")
            for rec in f.recommendations:
                self.console.print(f"  {rec}")

        self.console.print("-" * 60)


def print_console_report(
    scoring_result: ScoringResult,
    verbose: bool = False
) -> None:
    """
    Convenience function to print console report.

    Args:
        scoring_result: Scored findings
        verbose: Include detailed output
    """
    reporter = ConsoleReporter(scoring_result)
    reporter.print_report(verbose=verbose)
