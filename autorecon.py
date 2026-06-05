import argparse
import sys

from rich.console import Console

from core.target import validate_target

console = Console()


def main():
    parser = argparse.ArgumentParser(
        description="AutoRecon SEGRED - Automated Reconnaissance Framework"
    )

    parser.add_argument(
        "--target",
        required=True,
        help="Target IP address, domain or URL"
    )

    parser.add_argument(
        "--output",
        default="reports/output",
        help="Output directory for generated reports"
    )

    mode_group = parser.add_mutually_exclusive_group()

    mode_group.add_argument(
        "--passive-only",
        action="store_true",
        help="Run only passive reconnaissance modules"
    )

    mode_group.add_argument(
        "--active-only",
        action="store_true",
        help="Run only active scanning modules"
    )

    profile_group = parser.add_mutually_exclusive_group()

    profile_group.add_argument(
        "--fast",
        action="store_true",
        help="Run a faster scan profile"
    )

    profile_group.add_argument(
        "--full",
        action="store_true",
        help="Run a more complete scan profile"
    )

    parser.add_argument(
        "--no-cve",
        action="store_true",
        help="Skip CVE correlation"
    )

    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the HTML report"
    )

    args = parser.parse_args()

    try:
        target_info = validate_target(args.target)
    except ValueError:
        console.print(f"[bold red]Invalid target:[/bold red] {args.target}")
        console.print("[red]Please provide a valid IP address, domain or URL.[/red]")
        sys.exit(1)

    console.print("[bold green]AutoRecon SEGRED started[/bold green]")
    console.print(f"Target: [bold cyan]{args.target}[/bold cyan]")
    console.print(f"Target type: [bold cyan]{target_info.target_type}[/bold cyan]")
    console.print(f"Normalized target: [bold cyan]{target_info.normalized_target}[/bold cyan]")
    console.print(f"Active scan allowed: [bold cyan]{'Yes' if target_info.active_scan_allowed else 'No'}[/bold cyan]")
    console.print(f"Passive reconnaissance recommended: [bold cyan]{'Yes' if target_info.passive_recon_recommended else 'No'}[/bold cyan]")
    console.print(f"Output directory: [bold cyan]{args.output}[/bold cyan]")

    for note in target_info.notes:
        console.print(f"[yellow]Note: {note}[/yellow]")

    if args.passive_only:
        console.print("[yellow]Mode: Passive reconnaissance only[/yellow]")
    elif args.active_only:
        console.print("[yellow]Mode: Active scanning only[/yellow]")
    else:
        console.print("[yellow]Mode: Full reconnaissance workflow[/yellow]")

    if args.fast:
        console.print("[blue]Scan profile: Fast[/blue]")
    elif args.full:
        console.print("[blue]Scan profile: Full[/blue]")
    else:
        console.print("[blue]Scan profile: Normal[/blue]")

    if args.no_cve:
        console.print("[red]CVE lookup: Disabled[/red]")
    else:
        console.print("[green]CVE lookup: Enabled[/green]")

    if args.no_browser:
        console.print("[yellow]Browser auto-open: Disabled[/yellow]")
    else:
        console.print("[green]Browser auto-open: Enabled[/green]")


if __name__ == "__main__":
    main()