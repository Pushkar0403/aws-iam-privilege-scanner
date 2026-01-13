#!/usr/bin/env python3
"""
AWS IAM Privilege Escalation Scanner

A tool to identify potential privilege escalation paths in AWS IAM configurations.
"""

import argparse
import logging
import sys
from datetime import datetime
from pathlib import Path

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, ProfileNotFound
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.table import Table
from rich.text import Text
from rich import box

from src.enumeration import IAMEnumerator
from src.detection import detect_escalation_paths, Severity
from src.scoring import calculate_risk_scores, RiskScorer
from src.reporting import ReportGenerator, ReportFormat

# Version
__version__ = "1.0.0"

# Exit codes
EXIT_SUCCESS = 0
EXIT_CRITICAL_FINDINGS = 1
EXIT_ERROR = 2

# Console for rich output
console = Console()

# Configure logging
logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


BANNER = r"""
[bold blue]
  _____ ___  __  __   ____       _       _____
 |_   _|_ _||  \/  | |  _ \ _ __(_)_   _| ____|___  ___
   | |  | | | |\/| | | |_) | '__| \ \ / /  _| / __|/ __|
   | |  | | | |  | | |  __/| |  | |\ V /| |___\__ \ (__
   |_| |___||_|  |_| |_|   |_|  |_| \_/ |_____|___/\___|
  _____                _       _   _               ____
 | ____|___  ___ __ _| | __ _| |_(_) ___  _ __   / ___|  ___ __ _ _ __  _ __   ___ _ __
 |  _| / __|/ __/ _` | |/ _` | __| |/ _ \| '_ \  \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 | |___\__ \ (_| (_| | | (_| | |_| | (_) | | | |  ___) | (_| (_| | | | | | | |  __/ |
 |_____|___/\___\__,_|_|\__,_|\__|_|\___/|_| |_| |____/ \___\__,_|_| |_|_| |_|\___|_|
[/bold blue]
"""


def print_banner():
    """Print the application banner."""
    console.print(BANNER)
    console.print(f"[dim]Version {__version__} | AWS IAM Security Assessment Tool[/dim]")
    console.print()


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="iam-priv-scanner",
        description="AWS IAM Privilege Escalation Scanner - Identify potential privilege escalation paths",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                              # Scan with default profile
  %(prog)s --profile production         # Use specific AWS profile
  %(prog)s --format console --verbose   # Detailed console output only
  %(prog)s --dry-run                    # Validate credentials only
  %(prog)s --skip-roles --skip-policies # Fast scan (users only)
        """
    )

    # AWS Configuration
    aws_group = parser.add_argument_group("AWS Configuration")
    aws_group.add_argument(
        "--profile",
        type=str,
        default="default",
        help="AWS profile name (default: default)"
    )
    aws_group.add_argument(
        "--region",
        type=str,
        default=None,
        help="AWS region (optional, IAM is global)"
    )

    # Output Configuration
    output_group = parser.add_argument_group("Output Configuration")
    output_group.add_argument(
        "--output-dir",
        type=str,
        default="./reports",
        help="Directory for report files (default: ./reports)"
    )
    output_group.add_argument(
        "--format",
        type=str,
        choices=["json", "html", "console", "all"],
        default="all",
        help="Report format (default: all)"
    )
    output_group.add_argument(
        "--dark-theme",
        action="store_true",
        help="Enable dark theme for HTML reports"
    )
    output_group.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show detailed console output"
    )

    # Scan Configuration
    scan_group = parser.add_argument_group("Scan Configuration")
    scan_group.add_argument(
        "--skip-roles",
        action="store_true",
        help="Skip role enumeration (faster scan)"
    )
    scan_group.add_argument(
        "--skip-policies",
        action="store_true",
        help="Skip managed policy enumeration"
    )
    scan_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate credentials without running full scan"
    )

    # Misc
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}"
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug logging"
    )

    return parser.parse_args()


def validate_credentials(profile: str, region: str = None) -> dict:
    """
    Validate AWS credentials and return account information.

    Args:
        profile: AWS profile name
        region: AWS region (optional)

    Returns:
        Dict with account info

    Raises:
        SystemExit on credential errors
    """
    console.print("[bold cyan]Validating AWS credentials...[/bold cyan]")

    try:
        session = boto3.Session(
            profile_name=profile,
            region_name=region or "us-east-1"
        )

        # Test credentials with STS
        sts = session.client("sts")
        identity = sts.get_caller_identity()

        account_id = identity["Account"]
        arn = identity["Arn"]
        user_id = identity["UserId"]

        # Try to get account alias
        try:
            iam = session.client("iam")
            aliases = iam.list_account_aliases().get("AccountAliases", [])
            account_alias = aliases[0] if aliases else None
        except ClientError:
            account_alias = None

        console.print(f"  [green]\u2713[/green] Authenticated successfully")
        console.print(f"  [dim]Account:[/dim] {account_id}" + (f" ({account_alias})" if account_alias else ""))
        console.print(f"  [dim]Identity:[/dim] {arn}")
        console.print()

        return {
            "session": session,
            "account_id": account_id,
            "arn": arn,
            "user_id": user_id,
            "account_alias": account_alias,
        }

    except NoCredentialsError:
        console.print("[bold red]Error: No AWS credentials found[/bold red]")
        console.print("\nPlease configure credentials using one of these methods:")
        console.print("  1. AWS CLI: [cyan]aws configure[/cyan]")
        console.print("  2. Environment variables: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY")
        console.print("  3. IAM role (if running on EC2/Lambda)")
        console.print(f"\nProfile specified: [yellow]{profile}[/yellow]")
        sys.exit(EXIT_ERROR)

    except ProfileNotFound:
        console.print(f"[bold red]Error: AWS profile '{profile}' not found[/bold red]")
        console.print("\nAvailable profiles can be listed with: [cyan]aws configure list-profiles[/cyan]")
        console.print("Or create a new profile with: [cyan]aws configure --profile <name>[/cyan]")
        sys.exit(EXIT_ERROR)

    except ClientError as e:
        error_code = e.response.get("Error", {}).get("Code", "Unknown")
        error_message = e.response.get("Error", {}).get("Message", "Unknown error")

        if error_code == "ExpiredToken":
            console.print("[bold red]Error: AWS credentials have expired[/bold red]")
            console.print("\nPlease refresh your credentials:")
            console.print("  - For SSO: [cyan]aws sso login --profile <profile>[/cyan]")
            console.print("  - For MFA: Re-run [cyan]aws sts get-session-token[/cyan]")
        elif error_code == "InvalidClientTokenId":
            console.print("[bold red]Error: Invalid AWS access key[/bold red]")
            console.print("\nPlease verify your credentials are correct.")
        else:
            console.print(f"[bold red]Error: {error_code}[/bold red]")
            console.print(f"  {error_message}")

        sys.exit(EXIT_ERROR)


def run_enumeration(
    session: boto3.Session,
    skip_roles: bool = False,
    skip_policies: bool = False
) -> dict:
    """
    Run IAM enumeration with progress indicator.

    Args:
        session: Boto3 session
        skip_roles: Skip role enumeration
        skip_policies: Skip policy enumeration

    Returns:
        Enumeration results dict
    """
    console.print("[bold cyan]Starting IAM enumeration...[/bold cyan]")

    enumerator = IAMEnumerator(session=session)
    results = {
        "account_id": enumerator.account_id,
        "users": [],
        "roles": [],
        "policies": [],
        "errors": [],
    }

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as progress:
        # Enumerate users
        task1 = progress.add_task("[cyan]Enumerating IAM users...", total=None)
        results["users"] = enumerator.enumerate_users()
        progress.update(task1, completed=100, total=100)
        progress.update(task1, description=f"[green]\u2713 Found {len(results['users'])} users")

        # Enumerate roles
        if not skip_roles:
            task2 = progress.add_task("[cyan]Enumerating IAM roles...", total=None)
            results["roles"] = enumerator.enumerate_roles()
            progress.update(task2, completed=100, total=100)
            progress.update(task2, description=f"[green]\u2713 Found {len(results['roles'])} roles")
        else:
            console.print("  [yellow]Skipping role enumeration[/yellow]")

        # Enumerate policies
        if not skip_policies:
            task3 = progress.add_task("[cyan]Enumerating managed policies...", total=None)
            results["policies"] = enumerator.enumerate_customer_managed_policies()
            progress.update(task3, completed=100, total=100)
            progress.update(task3, description=f"[green]\u2713 Found {len(results['policies'])} customer policies")
        else:
            console.print("  [yellow]Skipping policy enumeration[/yellow]")

    # Collect errors
    results["errors"] = enumerator.errors

    if results["errors"]:
        console.print(f"  [yellow]Encountered {len(results['errors'])} permission errors during enumeration[/yellow]")

    console.print()
    return results


def run_detection(enumeration_data: dict) -> object:
    """
    Run privilege escalation detection.

    Args:
        enumeration_data: Results from enumeration

    Returns:
        DetectionResult object
    """
    console.print("[bold cyan]Analyzing for privilege escalation paths...[/bold cyan]")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("[cyan]Running detection rules...", total=None)
        results = detect_escalation_paths(enumeration_data)
        progress.update(task, description=f"[green]\u2713 Detection complete")

    console.print(f"  Found [bold]{len(results.findings)}[/bold] potential escalation paths")
    console.print()

    return results


def run_scoring(detection_results, enumeration_data: dict) -> object:
    """
    Run risk scoring on findings.

    Args:
        detection_results: Results from detection
        enumeration_data: Original enumeration data

    Returns:
        ScoringResult object
    """
    console.print("[bold cyan]Calculating risk scores...[/bold cyan]")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("[cyan]Scoring findings...", total=None)
        scorer = RiskScorer(detection_results, enumeration_data)
        results = scorer.score_all()
        progress.update(task, description=f"[green]\u2713 Scoring complete")

    console.print(f"  Security Posture Score: [bold]{results.account_risk.security_posture_score:.0f}/100[/bold]")
    console.print(f"  Risk Level: [bold {get_risk_color(results.account_risk.risk_level)}]{results.account_risk.risk_level.upper()}[/bold {get_risk_color(results.account_risk.risk_level)}]")
    console.print()

    return results


def get_risk_color(risk_level: str) -> str:
    """Get Rich color for risk level."""
    colors = {
        "critical": "red",
        "high": "orange1",
        "medium": "yellow",
        "low": "green",
    }
    return colors.get(risk_level, "white")


def print_summary(scoring_results) -> None:
    """Print summary to console."""
    risk = scoring_results.account_risk

    # Summary panel
    summary_text = Text()
    summary_text.append("Security Posture: ", style="bold")
    posture_color = "green" if risk.security_posture_score >= 70 else "yellow" if risk.security_posture_score >= 40 else "red"
    summary_text.append(f"{risk.security_posture_score:.0f}/100\n", style=posture_color)

    summary_text.append("Risk Level: ", style="bold")
    summary_text.append(f"{risk.risk_level.upper()}\n", style=get_risk_color(risk.risk_level))

    summary_text.append(f"\nTotal Findings: {risk.total_findings}\n")
    summary_text.append(f"Principals at Risk: {risk.total_principals_at_risk}\n")
    summary_text.append(f"Toxic Combinations: ", style="bold")
    summary_text.append(f"{risk.total_toxic_combinations}\n", style="red" if risk.total_toxic_combinations > 0 else "green")
    summary_text.append(f"Quick Wins Available: ", style="bold")
    summary_text.append(f"{len(scoring_results.quick_wins)}\n", style="green")

    console.print(Panel(summary_text, title="[bold]Scan Summary[/bold]", box=box.ROUNDED))

    # Severity distribution
    if risk.severity_distribution:
        table = Table(title="Severity Distribution", box=box.SIMPLE)
        table.add_column("Severity", style="bold")
        table.add_column("Count", justify="right")

        severity_colors = {
            "critical": "red",
            "high": "orange1",
            "medium": "yellow",
            "low": "green",
        }

        for severity in ["critical", "high", "medium", "low"]:
            count = risk.severity_distribution.get(severity, 0)
            if count > 0:
                color = severity_colors.get(severity, "white")
                table.add_row(
                    Text(severity.upper(), style=color),
                    str(count)
                )

        console.print(table)
        console.print()

    # Top findings
    if scoring_results.prioritized_findings:
        table = Table(title="Top 5 Highest Risk Findings", box=box.SIMPLE)
        table.add_column("#", style="dim", width=4)
        table.add_column("Risk", justify="center", width=6)
        table.add_column("Severity", width=10)
        table.add_column("Technique", width=30)
        table.add_column("Principal", width=25)

        severity_colors = {
            "critical": "red",
            "high": "orange1",
            "medium": "yellow",
            "low": "green",
        }

        for i, sf in enumerate(scoring_results.prioritized_findings[:5], 1):
            sev = sf.finding.severity.value
            risk_style = "red bold" if sf.risk_score >= 8 else "orange1" if sf.risk_score >= 6 else "yellow"

            table.add_row(
                str(i),
                Text(f"{sf.risk_score:.1f}", style=risk_style),
                Text(sev.upper(), style=severity_colors.get(sev, "white")),
                sf.finding.technique_name,
                sf.finding.principal_name
            )

        console.print(table)
        console.print()


def generate_reports(
    scoring_results,
    output_dir: str,
    format: str,
    dark_theme: bool,
    verbose: bool
) -> dict:
    """
    Generate reports in specified formats.

    Args:
        scoring_results: Scored findings
        output_dir: Output directory
        format: Report format
        dark_theme: Use dark theme
        verbose: Verbose output

    Returns:
        Dict with file paths
    """
    console.print("[bold cyan]Generating reports...[/bold cyan]")

    # Map format string to enum
    format_map = {
        "json": ReportFormat.JSON,
        "html": ReportFormat.HTML,
        "console": ReportFormat.CONSOLE,
        "all": ReportFormat.ALL,
    }
    report_format = format_map.get(format, ReportFormat.ALL)

    generator = ReportGenerator(scoring_results, output_dir=output_dir)
    results = generator.generate(
        format=report_format,
        dark_theme=dark_theme,
        verbose=verbose,
        console=console
    )

    # Print generated file locations
    if results["files"]:
        console.print("\n[bold green]Reports generated:[/bold green]")
        for fmt, path in results["files"].items():
            console.print(f"  [dim]{fmt}:[/dim] {path}")

    console.print()
    return results


def main():
    """Main entry point for the IAM Privilege Escalation Scanner."""
    # Parse arguments
    args = parse_arguments()

    # Configure debug logging
    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)
        logging.getLogger("botocore").setLevel(logging.WARNING)
        logging.getLogger("urllib3").setLevel(logging.WARNING)

    # Print banner
    print_banner()

    # Validate credentials
    creds = validate_credentials(args.profile, args.region)

    # Dry run - just validate credentials
    if args.dry_run:
        console.print(Panel(
            "[bold green]Dry run successful![/bold green]\n\n"
            "Credentials are valid. Run without --dry-run to perform full scan.",
            box=box.ROUNDED
        ))
        sys.exit(EXIT_SUCCESS)

    try:
        # Record start time
        start_time = datetime.now()

        # Run enumeration
        enumeration_data = run_enumeration(
            session=creds["session"],
            skip_roles=args.skip_roles,
            skip_policies=args.skip_policies
        )

        # Check if we have any data to analyze
        total_principals = len(enumeration_data["users"]) + len(enumeration_data["roles"])
        if total_principals == 0:
            console.print("[yellow]Warning: No IAM users or roles found to analyze.[/yellow]")
            console.print("This may indicate insufficient permissions or an empty account.")
            sys.exit(EXIT_SUCCESS)

        # Run detection
        detection_results = run_detection(enumeration_data)

        # Run scoring
        scoring_results = run_scoring(detection_results, enumeration_data)

        # Print summary
        print_summary(scoring_results)

        # Generate reports (skip if console only)
        if args.format != "console":
            generate_reports(
                scoring_results,
                output_dir=args.output_dir,
                format=args.format,
                dark_theme=args.dark_theme,
                verbose=args.verbose
            )
        elif args.verbose:
            # Print detailed console report
            from src.reporting import ConsoleReporter
            reporter = ConsoleReporter(scoring_results, console=console)
            reporter.print_report(verbose=True)

        # Calculate duration
        duration = datetime.now() - start_time
        console.print(f"[dim]Scan completed in {duration.total_seconds():.1f} seconds[/dim]")

        # Determine exit code
        critical_count = scoring_results.account_risk.severity_distribution.get("critical", 0)
        if critical_count > 0:
            console.print(f"\n[bold red]Found {critical_count} CRITICAL severity findings requiring immediate attention.[/bold red]")
            sys.exit(EXIT_CRITICAL_FINDINGS)
        else:
            console.print("\n[bold green]Scan completed successfully.[/bold green]")
            sys.exit(EXIT_SUCCESS)

    except ClientError as e:
        error_code = e.response.get("Error", {}).get("Code", "Unknown")
        error_message = e.response.get("Error", {}).get("Message", "Unknown error")

        if error_code == "AccessDenied":
            console.print(f"\n[bold red]Access Denied:[/bold red] {error_message}")
            console.print("\nThe scanner requires the following IAM permissions:")
            console.print("  - iam:ListUsers, iam:ListRoles, iam:ListPolicies")
            console.print("  - iam:GetUserPolicy, iam:GetRolePolicy, iam:GetPolicy")
            console.print("  - iam:ListAttachedUserPolicies, iam:ListAttachedRolePolicies")
            console.print("  - iam:ListUserPolicies, iam:ListRolePolicies")
            console.print("  - iam:GetPolicyVersion")
            console.print("\nConsider attaching the [cyan]SecurityAudit[/cyan] managed policy.")
        else:
            console.print(f"\n[bold red]AWS Error ({error_code}):[/bold red] {error_message}")

        sys.exit(EXIT_ERROR)

    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user.[/yellow]")
        sys.exit(EXIT_ERROR)

    except Exception as e:
        console.print(f"\n[bold red]Unexpected error:[/bold red] {str(e)}")
        if args.debug:
            console.print_exception()
        else:
            console.print("[dim]Run with --debug for full traceback[/dim]")
        sys.exit(EXIT_ERROR)


if __name__ == "__main__":
    main()
