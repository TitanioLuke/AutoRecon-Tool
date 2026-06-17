import argparse
import sys

from rich.console import Console
from rich.table import Table

from core.config import config
from core.logger import logger
from core.target import validate_target
from modules.cve_lookup import run_cve_lookup
from modules.dir_enum import run_dir_enum
from modules.nmap_scan import run_nmap_scan
from modules.passive_recon import run_passive_recon
from modules.report_generator import generate_report
from modules.risk_score import calculate_risk
from modules.web_detect import run_web_detect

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
        default=config.output_dir,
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
        logger.error("Invalid target provided: %s", args.target)
        sys.exit(1)

    # Enforce config security gates
    if target_info.is_private and not config.allow_private_targets:
        console.print("[bold red]Error:[/bold red] Private targets are disabled (ALLOW_PRIVATE_TARGETS=false).")
        sys.exit(1)
    if target_info.is_public and not config.allow_public_targets and not args.passive_only:
        console.print("[yellow]Warning:[/yellow] Active scanning of public targets is disabled by config.")
        console.print("[yellow]Switching to passive-only mode.[/yellow]")
        logger.warning("Public target — forcing passive-only (ALLOW_PUBLIC_TARGETS=false)")
        args.passive_only = True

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

    # --- Passive recon ---
    passive_result = None
    run_passive = not args.active_only

    if run_passive:
        console.print("\n[bold green]Running passive reconnaissance...[/bold green]")
        try:
            passive_result = run_passive_recon(target_info)

            if passive_result.dns:
                dns = passive_result.dns
                if dns.a:
                    console.print(f"  A records:  {', '.join(dns.a)}")
                if dns.ptr:
                    console.print(f"  PTR:        {dns.ptr}")
                if dns.mx:
                    console.print(f"  MX records: {', '.join(dns.mx)}")
                if dns.ns:
                    console.print(f"  NS records: {', '.join(dns.ns)}")

            if passive_result.whois_info:
                w = passive_result.whois_info
                if w.registrar:
                    console.print(f"  Registrar:  {w.registrar}")
                if w.creation_date:
                    console.print(f"  Created:    {w.creation_date}")
                if w.expiration_date:
                    console.print(f"  Expires:    {w.expiration_date}")
                if w.org:
                    console.print(f"  Org:        {w.org}")

            if passive_result.subdomains:
                console.print(f"  Subdomains: {', '.join(passive_result.subdomains)}")

        except Exception as e:
            console.print(f"[yellow]Passive recon warning:[/yellow] {e}")

    # --- Nmap scan ---
    run_active = not args.passive_only and target_info.active_scan_allowed

    if not run_active:
        if args.passive_only:
            console.print("\n[yellow]Skipping Nmap scan (passive-only mode).[/yellow]")
        else:
            console.print("\n[yellow]Skipping Nmap scan (active scan not allowed for this target type).[/yellow]")
            console.print("[yellow]Use --passive-only or switch to a private/lab target.[/yellow]")
    else:
        if args.fast:
            profile = "fast"
        elif args.full:
            profile = "full"
        else:
            profile = "normal"

        console.print(f"\n[bold green]Running Nmap scan[/bold green] (profile: {profile})...")

        try:
            nmap_result = run_nmap_scan(target_info, profile=profile)

            console.print(f"[green]Scan complete.[/green] XML: {nmap_result.xml_path}")
            console.print(f"[green]Results saved.[/green] JSON: {nmap_result.json_path}")

            for host in nmap_result.hosts:
                console.print(f"\n[bold]Host:[/bold] {host.address}"
                               + (f" ({host.hostname})" if host.hostname else "")
                               + f"  [state: {host.state}]")
                if host.os_match:
                    console.print(f"  OS: {host.os_match}")

                if host.services:
                    table = Table(show_header=True, header_style="bold magenta")
                    table.add_column("Port", style="cyan", width=8)
                    table.add_column("Proto", width=6)
                    table.add_column("Service", width=14)
                    table.add_column("Product / Version")

                    for svc in host.services:
                        version_str = " ".join(filter(None, [svc.product, svc.version, svc.extrainfo]))
                        table.add_row(str(svc.port), svc.protocol, svc.service, version_str)

                    console.print(table)
                else:
                    console.print("  [yellow]No open ports found.[/yellow]")

        except EnvironmentError as e:
            console.print(f"[bold red]Error:[/bold red] {e}")
            sys.exit(1)
        except RuntimeError as e:
            console.print(f"[bold red]Nmap error:[/bold red] {e}")
            sys.exit(1)

    # --- Web detection ---
    web_result = None
    if not args.passive_only:
        console.print("\n[bold green]Running web detection...[/bold green]")
        try:
            web_result = run_web_detect(target_info)
            if web_result:
                console.print(f"  URL:         {web_result.url}  [{web_result.status_code}]")
                if web_result.title:
                    console.print(f"  Title:       {web_result.title}")
                if web_result.server:
                    console.print(f"  Server:      {web_result.server}")
                if web_result.redirect_url:
                    console.print(f"  Redirect:    {web_result.redirect_url}")
                if web_result.technologies:
                    names = ", ".join(t.name for t in web_result.technologies)
                    console.print(f"  Technologies: {names}")
            else:
                console.print("  [yellow]No web service found.[/yellow]")
        except Exception as e:
            console.print(f"[yellow]Web detect warning:[/yellow] {e}")

    # --- Directory enumeration ---
    dir_result = None
    if run_active:
        console.print("\n[bold green]Running directory enumeration...[/bold green]")
        try:
            dir_result = run_dir_enum(target_info)
            console.print(f"  Checked {dir_result.checked} paths — found {len(dir_result.found)}")
            if dir_result.found:
                table = Table(show_header=True, header_style="bold magenta")
                table.add_column("Path", style="cyan")
                table.add_column("Status", width=8)
                table.add_column("Size", width=10)
                table.add_column("Redirect")
                for r in dir_result.found:
                    table.add_row(r.path, str(r.status_code), str(r.size), r.redirect_to or "")
                console.print(table)
        except Exception as e:
            console.print(f"[yellow]Dir enum warning:[/yellow] {e}")

    # --- CVE lookup ---
    cve_result = None
    nmap_result = locals().get("nmap_result")
    if nmap_result and not args.no_cve:
        console.print("\n[bold green]Running CVE lookup...[/bold green]")
        try:
            cve_result = run_cve_lookup(nmap_result)
            console.print(f"  Services checked: {cve_result.services_checked}")
            console.print(f"  CVEs found: {cve_result.total_cves}")
            for sc in cve_result.service_cves:
                console.print(f"\n  [bold]{sc.product} {sc.version}[/bold] (port {sc.port}):")
                for cve in sc.cves:
                    color = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "blue"}.get(cve.severity, "white")
                    score_str = f"CVSS {cve.cvss_score}" if cve.cvss_score else "no score"
                    console.print(f"    [{color}]{cve.cve_id}[/{color}] [{score_str}] {cve.severity}")
        except Exception as e:
            console.print(f"[yellow]CVE lookup warning:[/yellow] {e}")

    # --- Risk scoring ---
    risk_result = None
    try:
        risk_result = calculate_risk(nmap_result, cve_result)
        color = {"CRITICAL": "bold red", "HIGH": "yellow", "MEDIUM": "blue", "LOW": "green"}.get(risk_result.level, "white")
        console.print(f"\n[bold]Risk Score:[/bold] [{color}]{risk_result.score}/10 — {risk_result.level}[/{color}]")
        for factor in risk_result.factors:
            console.print(f"  • {factor}")
    except Exception as e:
        console.print(f"[yellow]Risk score warning:[/yellow] {e}")

    # --- Report generation ---
    console.print("\n[bold green]Generating HTML report...[/bold green]")
    try:
        report_path = generate_report(
            target_info,
            nmap_result=nmap_result,
            passive_result=passive_result,
            web_result=web_result,
            dir_result=dir_result,
            cve_result=cve_result,
            risk_result=risk_result,
            output_dir=args.output,
            open_browser=not args.no_browser,
        )
        console.print(f"[green]Report saved:[/green] {report_path}")
    except Exception as e:
        console.print(f"[bold red]Report error:[/bold red] {e}")


if __name__ == "__main__":
    main()