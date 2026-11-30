from __future__ import annotations

import asyncio
import csv
import json
from pathlib import Path
from typing import Optional

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from mailcheck.copy_linter import lint_copy
from mailcheck.dns_auditor import InvalidDomainError, audit_domain_dns
from mailcheck.models import AuditReport
from mailcheck.resolver import AsyncDNSResolver, DNSResolverProtocol
from mailcheck.scorer import build_audit_report

app = typer.Typer(
    name="mailcheck",
    help="Cold outreach deliverability auditor, copy linter, bulk CSV scanner, and FastAPI server.",
    no_args_is_help=True,
)
console = Console()


def _status_badge(status: str) -> str:
    colors = {
        "pass": "[bold green]PASS[/bold green]",
        "warn": "[bold yellow]WARN[/bold yellow]",
        "fail": "[bold red]FAIL[/bold red]",
        "missing": "[bold red]MISSING[/bold red]",
        "skipped": "[dim]SKIPPED[/dim]",
    }
    return colors.get(status, status)


def _render_report(report: AuditReport) -> None:
    grade_color = "green" if report.grade in ("A", "B") else "yellow" if report.grade == "C" else "red"
    header = (
        f"[bold]Domain:[/bold] {report.domain or 'Copy-Only'}\n"
        f"[bold]Overall Score:[/bold] [{grade_color}]{report.overall_score}/100 (Grade {report.grade})[/{grade_color}]"
    )
    if report.dns_score is not None:
        header += f"  |  [bold]DNS:[/bold] {report.dns_score}/100"
    if report.copy_score is not None:
        header += f"  |  [bold]Copy:[/bold] {report.copy_score}/100"

    console.print(Panel(header, title="Mailcheck Ops Audit", border_style=grade_color))

    if report.critical_blockers:
        console.print("[bold red]Critical Blockers:[/bold red]")
        for b in report.critical_blockers:
            console.print(f"  • [red]{b}[/red]")

    if report.dns is not None:
        table = Table(title="DNS Authentication & Posture", show_header=True, header_style="bold cyan")
        table.add_column("Check", style="bold")
        table.add_column("Status")
        table.add_column("Details")

        d = report.dns
        table.add_row("MX", _status_badge(d.mx.status), d.mx.details)
        table.add_row(
            "SPF",
            _status_badge(d.spf.status),
            f"Lookups: {d.spf.lookup_count}/{d.spf.max_lookups} | All: {d.spf.all_qualifier or 'none'}",
        )
        table.add_row("DKIM", _status_badge(d.dkim.status), d.dkim.details)
        table.add_row(
            "DMARC",
            _status_badge(d.dmarc.status),
            f"Policy: {d.dmarc.policy or 'none'} | pct={d.dmarc.pct}% | rua={len(d.dmarc.rua)}",
        )
        table.add_row("MTA-STS", _status_badge(d.mta_sts.status), d.mta_sts.details)
        table.add_row("TLS-RPT", _status_badge(d.tls_rpt.status), d.tls_rpt.details)
        table.add_row("BIMI", _status_badge(d.bimi.status), d.bimi.details)
        listed = [x.list_name for x in d.dnsbl.listings if x.status == "listed"]
        table.add_row(
            "DNSBL",
            _status_badge(d.dnsbl.status),
            f"Listed on: {', '.join(listed)}" if listed else "Clean / passive check complete",
        )
        console.print(table)

    if report.copy_lint is not None:
        c = report.copy_lint
        copy_table = Table(title="Email Copy Lint", show_header=True, header_style="bold magenta")
        copy_table.add_column("Metric", style="bold")
        copy_table.add_column("Value")
        copy_table.add_row("Copy Score", f"{c.score}/100")
        copy_table.add_row("ALL-CAPS Ratio", f"{c.caps_ratio:.1%}")
        copy_table.add_row("Links Found", f"{c.link_count} (shorteners: {len(c.shortener_links)})")
        copy_table.add_row("HTML/Text Ratio", str(c.html_to_text_ratio))
        copy_table.add_row(
            "Spam Triggers",
            ", ".join(f"{t.phrase} ({t.location})" for t in c.triggers) if c.triggers else "None detected",
        )
        console.print(copy_table)

    if report.fixes:
        fix_table = Table(title="Actionable Fixes", show_header=True, header_style="bold yellow")
        fix_table.add_column("Priority")
        fix_table.add_column("Category")
        fix_table.add_column("Fix & Copy-Paste DNS Record")
        for f in report.fixes:
            detail = f"{f.title}\n[dim]{f.description}[/dim]"
            if f.dns_record_type and f.dns_value:
                detail += f"\n[cyan]{f.dns_record_type} {f.dns_host or '@'} -> {f.dns_value}[/cyan]"
            fix_table.add_row(f.priority.upper(), f.category, detail)
        console.print(fix_table)


@app.command()
def audit(
    target: str = typer.Argument(..., help="Domain, email address, or URL to audit"),
    selector: Optional[str] = typer.Option(None, "--selector", "-s", help="Custom DKIM selector"),
    subject: Optional[str] = typer.Option(None, "--subject", help="Email subject line to lint"),
    body: Optional[str] = typer.Option(None, "--body", help="Email body text/HTML to lint"),
    body_file: Optional[Path] = typer.Option(None, "--body-file", help="Path to email body file"),
    dnsbl: bool = typer.Option(True, "--dnsbl/--no-dnsbl", help="Check domain against passive DNSBLs"),
    json_output: bool = typer.Option(False, "--json", help="Output structured JSON"),
) -> None:
    """Audit a sending domain's DNS posture and optional email copy."""
    resolved_body = body_file.read_text(encoding="utf-8") if body_file else body

    async def _run(resolver: DNSResolverProtocol) -> AuditReport:
        dns_res = await audit_domain_dns(target, resolver, selector=selector, check_dnsbl=dnsbl)
        copy_res = (
            lint_copy(subject=subject or "", body=resolved_body or "")
            if (subject is not None or resolved_body is not None)
            else None
        )
        return build_audit_report(dns=dns_res, copy_lint=copy_res)

    try:
        report = asyncio.run(_run(AsyncDNSResolver()))
    except InvalidDomainError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        _render_report(report)


@app.command()
def lint(
    subject: str = typer.Option("", "--subject", help="Email subject line"),
    body: str = typer.Option("", "--body", help="Email body text/HTML"),
    body_file: Optional[Path] = typer.Option(None, "--body-file", help="Path to email body file"),
    json_output: bool = typer.Option(False, "--json", help="Output structured JSON"),
) -> None:
    """Lint outreach email subject and body for spam triggers without DNS queries."""
    resolved_body = body_file.read_text(encoding="utf-8") if body_file else body
    copy_res = lint_copy(subject=subject, body=resolved_body)
    report = build_audit_report(copy_lint=copy_res)
    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        _render_report(report)


def run_bulk_audit(
    csv_path: Path,
    resolver: DNSResolverProtocol,
    output_path: Optional[Path] = None,
    concurrency: int = 10,
    check_dnsbl: bool = True,
) -> list[AuditReport]:
    rows: list[tuple[str, str | None]] = []
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames and "domain" in [f.strip().lower() for f in reader.fieldnames]:
            for row in reader:
                norm = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
                if norm.get("domain"):
                    rows.append((norm["domain"], norm.get("selector") or None))
        else:
            fh.seek(0)
            for line in fh:
                val = line.strip().split(",")[0].strip()
                if val and val.lower() != "domain":
                    rows.append((val, None))

    async def _run() -> list[AuditReport]:
        sem = asyncio.Semaphore(concurrency)

        async def one(domain: str, sel: str | None) -> AuditReport:
            async with sem:
                dns_res = await audit_domain_dns(domain, resolver, selector=sel, check_dnsbl=check_dnsbl)
                return build_audit_report(dns=dns_res)

        return list(await asyncio.gather(*(one(d, s) for d, s in rows)))

    reports = asyncio.run(_run())

    if output_path is not None:
        if output_path.suffix.lower() == ".json":
            output_path.write_text(
                json.dumps([r.model_dump() for r in reports], indent=2),
                encoding="utf-8",
            )
        else:
            with output_path.open("w", encoding="utf-8", newline="") as out_fh:
                writer = csv.writer(out_fh)
                writer.writerow(["domain", "overall_score", "grade", "mx", "spf", "spf_lookups", "dkim", "dmarc", "blockers"])
                for r in reports:
                    assert r.dns is not None
                    writer.writerow([
                        r.domain,
                        r.overall_score,
                        r.grade,
                        r.dns.mx.status,
                        r.dns.spf.status,
                        r.dns.spf.lookup_count,
                        r.dns.dkim.status,
                        r.dns.dmarc.status,
                        "; ".join(r.critical_blockers),
                    ])

    return reports


@app.command()
def bulk(
    csv_file: Path = typer.Argument(..., exists=True, readable=True, help="CSV file with 'domain' column"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Export results to .csv or .json"),
    concurrency: int = typer.Option(10, "--concurrency", "-c", min=1, max=50),
    dnsbl: bool = typer.Option(True, "--dnsbl/--no-dnsbl"),
) -> None:
    """Audit multiple domains concurrently from a CSV file."""
    try:
        reports = run_bulk_audit(
            csv_file, AsyncDNSResolver(), output_path=output, concurrency=concurrency, check_dnsbl=dnsbl
        )
    except InvalidDomainError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    table = Table(title=f"Bulk Audit Summary ({len(reports)} domains)", header_style="bold cyan")
    table.add_column("Domain", style="bold")
    table.add_column("Score")
    table.add_column("Grade")
    table.add_column("MX")
    table.add_column("SPF")
    table.add_column("DKIM")
    table.add_column("DMARC")
    for r in reports:
        assert r.dns is not None
        table.add_row(
            r.domain or "",
            str(r.overall_score),
            r.grade,
            r.dns.mx.status,
            f"{r.dns.spf.status} ({r.dns.spf.lookup_count}/10)",
            r.dns.dkim.status,
            r.dns.dmarc.status,
        )
    console.print(table)
    if output:
        console.print(f"[green]Exported report to {output}[/green]")


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host"),
    port: int = typer.Option(8000, "--port", "-p", help="Bind port"),
) -> None:
    """Start the FastAPI microservice for n8n /audit integrations."""
    uvicorn.run("mailcheck.api:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    app()
