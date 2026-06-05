import argparse
from rich.console import Console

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

    console.print("[bold green]AutoRecon SEGRED started[/bold green]")
    console.print(f"Target: [bold cyan]{args.target}[/bold cyan]")
    console.print(f"Output directory: [bold cyan]{args.output}[/bold cyan]")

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