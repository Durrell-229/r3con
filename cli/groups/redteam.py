"""Red-team CLI group: engagements, recon, attack surface, payloads, ATT&CK, OPSEC."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.panel import Panel
from rich.table import Table
from rich import box

from .helpers import console, section, info, warn, ok, show_findings

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from modules.redteam.payloads import ENCODERS as PAYLOAD_ENCODERS


def _load_engagement(value):
    from modules.redteam.scope import load_engagement
    try:
        return load_engagement(value)
    except FileNotFoundError as exc:
        raise click.ClickException(str(exc))


def _emit(payload, as_json):
    if as_json:
        click.echo(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
        return True
    return False


def _warn_unbound(engagement):
    if engagement is None:
        warn("No engagement bound. Run only against systems you are authorized to test.")


@click.group()
def redteam():
    """🎯 Red Team - engagement scope, recon, attack surface, payloads, ATT&CK, OPSEC."""


# --------------------------------------------------------------------- scope
@click.group("scope")
def scope_group():
    """Manage engagement scope and rules of engagement."""


@scope_group.command("new")
@click.option("--name", required=True, help="Engagement name (used as the file name).")
@click.option("--client", default="", help="Client / organization.")
@click.option("--authorized-by", default="", help="Person or entity that signed the RoE.")
@click.option("--start", "start_date", default="", help="Start date (YYYY-MM-DD).")
@click.option("--end", "end_date", default="", help="End date (YYYY-MM-DD).")
@click.option("--in-scope", multiple=True, help="In-scope domain, URL, IP or CIDR (repeatable).")
@click.option("--out-of-scope", multiple=True, help="Out-of-scope entry (repeatable).")
@click.option("--action", "actions", multiple=True, help="Allowed action (recon, webprobe, ...).")
@click.option("--notes", default="", help="Free-form notes.")
@click.option("--json", "as_json", is_flag=True)
def scope_new(name, client, authorized_by, start_date, end_date, in_scope, out_of_scope, actions, notes, as_json):
    """Create and persist a new engagement."""
    from modules.redteam.scope import Engagement
    if not in_scope:
        raise click.ClickException("at least one --in-scope entry is required")
    engagement = Engagement(
        name=name, client=client, authorized_by=authorized_by,
        start_date=start_date, end_date=end_date,
        in_scope=list(in_scope), out_of_scope=list(out_of_scope),
        allowed_actions=list(actions) or ["recon", "webprobe"], notes=notes,
    )
    warning = engagement.expiry_warning()
    path = engagement.save()
    if _emit({"path": str(path), "engagement": engagement.to_dict(), "warning": warning}, as_json):
        return
    section("ENGAGEMENT CREATED")
    ok("Saved to %s" % path)
    if warning:
        warn(warning)
    console.print("  [dim]Use --engagement %s on recon/web commands.[/]" % path)


@scope_group.command("list")
@click.option("--json", "as_json", is_flag=True)
def scope_list(as_json):
    """List stored engagements."""
    from modules.redteam.scope import list_engagements
    items = list_engagements()
    if _emit([{"path": item["path"], **item["engagement"].to_dict()} for item in items], as_json):
        return
    section("ENGAGEMENTS")
    if not items:
        info("No engagement stored yet. Create one with: dark-eye redteam scope new --name ...")
        return
    table = Table(box=box.SIMPLE, show_header=True, header_style="bold cyan")
    for column in ("Name", "Client", "Window", "In scope", "Path"):
        table.add_column(column)
    for item in items:
        engagement = item["engagement"]
        table.add_row(
            engagement.name, engagement.client or "-",
            "%s → %s" % (engagement.start_date or "?", engagement.end_date or "?"),
            str(len(engagement.in_scope)), item["path"],
        )
    console.print(table)


@scope_group.command("show")
@click.argument("name")
@click.option("--json", "as_json", is_flag=True)
def scope_show(name, as_json):
    """Show an engagement definition."""
    engagement = _load_engagement(name)
    if _emit(engagement.to_dict(), as_json):
        return
    section("ENGAGEMENT %s" % engagement.name)
    table = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    table.add_column(style="dim cyan", width=18)
    table.add_column(style="bold white")
    table.add_row("Client", engagement.client or "-")
    table.add_row("Authorized by", engagement.authorized_by or "-")
    table.add_row("Window", "%s → %s" % (engagement.start_date or "?", engagement.end_date or "?"))
    table.add_row("Actions", ", ".join(engagement.allowed_actions) or "-")
    table.add_row("In scope", "\n".join(engagement.in_scope) or "-")
    table.add_row("Out of scope", "\n".join(engagement.out_of_scope) or "-")
    if engagement.notes:
        table.add_row("Notes", engagement.notes)
    console.print(Panel(table, title="[bold]Rules of engagement[/]", border_style="cyan"))
    warning = engagement.expiry_warning()
    if warning:
        warn(warning)


@scope_group.command("check")
@click.argument("target")
@click.option("--engagement", required=True, help="Engagement name or JSON path.")
@click.option("--action", default="recon")
@click.option("--json", "as_json", is_flag=True)
def scope_check(target, engagement, action, as_json):
    """Check whether a target is inside the engagement scope."""
    from modules.redteam.scope import ScopeViolation, ensure_authorized
    loaded = _load_engagement(engagement)
    try:
        warnings = ensure_authorized(loaded, target, action)
        allowed, reason = loaded.scope_reason(target)
    except ScopeViolation as exc:
        allowed, reason, warnings = False, str(exc), []
    payload = {"target": target, "allowed": allowed, "reason": reason, "warnings": warnings}
    if _emit(payload, as_json):
        return
    (ok if allowed else warn)(reason)
    for message in warnings:
        warn(message)
    if not allowed:
        raise click.exceptions.Exit(2)


@scope_group.command("delete")
@click.argument("name")
def scope_delete(name):
    """Delete a stored engagement."""
    from modules.redteam.scope import delete_engagement
    if delete_engagement(name):
        ok("Deleted engagement %r." % name)
    else:
        raise click.ClickException("engagement not found: %s" % name)


# ---------------------------------------------------------------------- recon
@redteam.command("recon")
@click.argument("target")
@click.option("--engagement", default=None, help="Engagement name or JSON path (enables scope enforcement).")
@click.option("--ports", default="default", help="Comma-separated ports, or 'default'.")
@click.option("--timeout", default=1.0, type=float, show_default=True)
@click.option("--concurrency", default=100, type=int, show_default=True)
@click.option("--subdomains", is_flag=True, help="Also brute-force a built-in subdomain wordlist.")
@click.option("--no-ports", is_flag=True, help="Skip the TCP port scan.")
@click.option("--json", "as_json", is_flag=True)
@click.option("--output", type=click.Path(dir_okay=False, writable=True), default=None)
def recon_command(target, engagement, ports, timeout, concurrency, subdomains, no_ports, as_json, output):
    """DNS + ports + HTTP/TLS reconnaissance (authorized targets only)."""
    from modules.redteam.recon import run_recon
    from modules.redteam.scope import ScopeViolation
    loaded = _load_engagement(engagement)
    _warn_unbound(loaded)
    port_list = None
    if ports and ports.lower() not in ("default", "all"):
        try:
            port_list = [int(item) for item in ports.split(",") if item.strip()]
        except ValueError:
            raise click.ClickException("--ports must be a comma-separated list of integers")
    try:
        result = run_recon(
            target, engagement=loaded, ports=port_list, scan_ports=not no_ports,
            enumerate_subdomains=subdomains, timeout=timeout, concurrency=concurrency,
        )
    except ScopeViolation as exc:
        raise click.ClickException(str(exc))
    if output:
        Path(output).write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        info("JSON written to %s" % output)
    if _emit(result, as_json):
        return
    section("RECON %s" % result["target"])
    for message in result.get("warnings", []):
        warn(message)
    table = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    table.add_column(style="dim cyan", width=16)
    table.add_column(style="bold white")
    table.add_row("Addresses", ", ".join(result["resolved"].get("addresses") or ["-"]))
    table.add_row("Reverse DNS", result["resolved"].get("reverse") or "-")
    table.add_row("Open ports", ", ".join(str(item["port"]) for item in result["ports"]) or "none")
    if result.get("http"):
        table.add_row("HTTP", "%s %s" % (result["http"].get("status"), result["http"].get("server") or ""))
    if result.get("tls"):
        table.add_row("TLS", result["tls"].get("protocol") or result["tls"].get("error") or "-")
    table.add_row("Subdomains", str(len(result.get("subdomains") or [])))
    console.print(Panel(table, title="[bold]Reconnaissance[/]", border_style="cyan"))
    records = {key: value for key, value in (result.get("dns") or {}).items() if not key.startswith("_") and value}
    if records:
        console.print("[bold]DNS records[/]")
        for key, values in records.items():
            console.print("  [cyan]%s[/] %s" % (key, ", ".join(values)))
    show_findings(result.get("findings", []))


# ------------------------------------------------------------------------ web
@redteam.command("web")
@click.argument("url")
@click.option("--engagement", default=None, help="Engagement name or JSON path.")
@click.option("--path", "extra_paths", multiple=True, help="Additional path to check (repeatable).")
@click.option("--timeout", default=8.0, type=float, show_default=True)
@click.option("--json", "as_json", is_flag=True)
@click.option("--output", type=click.Path(dir_okay=False, writable=True), default=None)
def web_command(url, engagement, extra_paths, timeout, as_json, output):
    """Non-destructive web attack-surface checks (headers, CORS, paths, TLS)."""
    from modules.redteam.scope import ScopeViolation
    from modules.redteam.webprobe import probe
    loaded = _load_engagement(engagement)
    _warn_unbound(loaded)
    try:
        result = probe(url, engagement=loaded, extra_paths=extra_paths, timeout=timeout)
    except ScopeViolation as exc:
        raise click.ClickException(str(exc))
    if output:
        Path(output).write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        info("JSON written to %s" % output)
    if _emit(result, as_json):
        return
    section("WEB PROBE %s" % result.get("url", url))
    for message in result.get("warnings", []):
        warn(message)
    if result.get("error"):
        warn(result["error"])
        return
    console.print("  [dim]HTTP status:[/] %s" % result.get("http_status"))
    show_findings(result.get("findings", []))


# ------------------------------------------------------------------- payloads
@click.group("payloads")
def payloads_group():
    """Payload library, encoders and WAF-bypass variants."""


@payloads_group.command("list")
@click.option("--category", default=None)
@click.option("--json", "as_json", is_flag=True)
def payloads_list(category, as_json):
    """List payload categories or the payloads of one category."""
    from modules.redteam import payloads
    if _emit({"categories": payloads.list_categories()} if not category else payloads.get_payloads(category), as_json):
        return
    if not category:
        section("PAYLOAD CATEGORIES")
        table = Table(box=box.SIMPLE, header_style="bold cyan")
        table.add_column("Category")
        table.add_column("Entries", justify="right")
        table.add_column("CWE")
        for name in payloads.list_categories():
            entries = payloads.get_payloads(name)
            table.add_row(name, str(len(entries)), ", ".join(entries[0].get("cwe", [])))
        console.print(table)
        return
    section("PAYLOADS · %s" % category)
    table = Table(box=box.SIMPLE, header_style="bold cyan")
    table.add_column("Name")
    table.add_column("Context")
    table.add_column("Payload")
    table.add_column("Note")
    for item in payloads.get_payloads(category):
        table.add_row(item["name"], item["context"], item["payload"], item["note"])
    console.print(table)


@payloads_group.command("search")
@click.argument("query")
@click.option("--json", "as_json", is_flag=True)
def payloads_search(query, as_json):
    """Search payloads by name, category or content."""
    from modules.redteam import payloads
    results = payloads.search_payloads(query)
    if _emit(results, as_json):
        return
    section("PAYLOAD SEARCH · %s" % query)
    if not results:
        info("No payload matched.")
        return
    for item in results:
        console.print("  [cyan]%-28s[/] [dim]%s[/] %s" % (item["category"], item["context"], item["payload"]))


@payloads_group.command("show")
@click.argument("category")
@click.option("--encoder", type=click.Choice(PAYLOAD_ENCODERS), default="raw", show_default=True)
@click.option("--canary", default="dE7x", show_default=True)
@click.option("--canary-port", default=8080, type=int, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def payloads_show(category, encoder, canary, canary_port, as_json):
    """Render the payloads of a category with an encoder."""
    from modules.redteam import payloads
    try:
        rendered = payloads.render(category, encoder=encoder, canary=canary, canary_port=canary_port)
    except KeyError as exc:
        raise click.ClickException(str(exc))
    if _emit(rendered, as_json):
        return
    section("PAYLOADS · %s · %s" % (category, encoder))
    for item in rendered:
        console.print("  [bold]%s[/] [dim](%s)[/]" % (item["name"], item["context"]))
        console.print("    [green]%s[/]" % item["payload"])
        console.print("    [dim]%s[/]" % item["note"])


@payloads_group.command("generate")
@click.argument("category")
@click.option("--encoder", default="raw", show_default=True)
@click.option("--canary", default="dE7x", show_default=True)
@click.option("--output", required=True, type=click.Path(dir_okay=False, writable=True))
def payloads_generate(category, encoder, canary, output):
    """Write a wordlist for one payload category."""
    from modules.redteam import payloads
    try:
        entries = payloads.wordlist(category, encoder=encoder, canary=canary)
    except (KeyError, ValueError) as exc:
        raise click.ClickException(str(exc))
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(entries) + "\n", encoding="utf-8")
    ok("%d payload(s) written to %s" % (len(entries), path))


@payloads_group.command("variants")
@click.argument("payload")
def payloads_variants(payload):
    """Show WAF-bypass encodings of a payload."""
    from modules.redteam import payloads
    section("WAF BYPASS VARIANTS")
    for item in payloads.waf_bypass_variants(payload):
        console.print("  [cyan]%-18s[/] %s" % (item["technique"], item["payload"]))


# ---------------------------------------------------------------------- mitre
@click.group("mitre")
def mitre_group():
    """MITRE ATT&CK lookup and coverage."""


@mitre_group.command("matrix")
@click.option("--json", "as_json", is_flag=True)
def mitre_matrix(as_json):
    """Show the embedded ATT&CK matrix."""
    from modules.redteam import mitre
    matrix = mitre.matrix()
    if _emit(matrix, as_json):
        return
    section("MITRE ATT&CK MATRIX")
    for tactic, name in mitre.TACTICS:
        techniques = matrix.get(tactic, [])
        if not techniques:
            continue
        console.print("[bold cyan]%s[/]" % name)
        for item in techniques:
            console.print("  [green]%s[/] %s" % (item["id"], item["name"]))
        console.print()


@mitre_group.command("search")
@click.argument("query")
@click.option("--json", "as_json", is_flag=True)
def mitre_search(query, as_json):
    """Search techniques by id, name or tactic."""
    from modules.redteam import mitre
    results = mitre.search(query)
    if _emit(results, as_json):
        return
    section("ATT&CK SEARCH · %s" % query)
    if not results:
        info("No technique matched.")
        return
    table = Table(box=box.SIMPLE, header_style="bold cyan")
    table.add_column("ID")
    table.add_column("Name")
    table.add_column("Tactic")
    for item in results:
        table.add_row(item["id"], item["name"], mitre.tactic_name(item["tactic"]))
    console.print(table)


@mitre_group.command("describe")
@click.argument("technique")
@click.option("--json", "as_json", is_flag=True)
def mitre_describe(technique, as_json):
    """Describe one technique."""
    from modules.redteam import mitre
    data = mitre.technique(technique)
    if not data:
        raise click.ClickException("unknown technique: %s" % technique)
    if _emit(data, as_json):
        return
    section("ATT&CK %s" % data["id"])
    console.print("  [bold]%s[/]" % data["name"])
    console.print("  Tactic: [cyan]%s[/]" % mitre.tactic_name(data["tactic"]))
    console.print("  [dim]%s[/]" % data["url"])


# ---------------------------------------------------------------------- opsec
@redteam.command("opsec")
@click.option("--engagement", default=None, help="Engagement name or JSON path.")
@click.option("--profile", "profile_path", type=click.Path(exists=True, dir_okay=False), default=None,
              help="JSON file with OpsecProfile values.")
@click.option("--json", "as_json", is_flag=True)
def opsec_command(engagement, profile_path, as_json):
    """Audit the engagement OPSEC posture."""
    from modules.redteam.opsec import OpsecProfile, check
    loaded = _load_engagement(engagement)
    profile = OpsecProfile()
    if profile_path:
        profile = OpsecProfile.from_dict(json.loads(Path(profile_path).read_text(encoding="utf-8")))
    result = check(profile, loaded)
    if _emit(result, as_json):
        return
    section("OPSEC POSTURE · %s/100 (grade %s)" % (result["score"], result["grade"]))
    table = Table(box=box.SIMPLE, header_style="bold cyan")
    table.add_column("Control")
    table.add_column("Status")
    table.add_column("Detail")
    style = {"ok": "green", "warn": "yellow", "fail": "red"}
    for item in result["controls"]:
        table.add_row(item["control"], "[%s]%s[/]" % (style[item["status"]], item["status"]), item["detail"])
    console.print(table)
    if result["counts"]["warn"] or result["counts"]["fail"]:
        console.print("[bold]Recommendations[/]")
        for item in result["controls"]:
            if item["status"] != "ok" and item.get("recommendation"):
                console.print("  [yellow]![/] %s" % item["recommendation"])


# --------------------------------------------------------------------- report
@redteam.command("report")
@click.option("--engagement", default=None, help="Engagement name or JSON path.")
@click.option("--findings", "findings_path", type=click.Path(exists=True, dir_okay=False), default=None,
              help="JSON file with a finding list or a result envelope.")
@click.option("--output", required=True, type=click.Path(dir_okay=False, writable=True))
@click.option("--format", "fmt", type=click.Choice(["md", "json"]), default="md", show_default=True)
@click.option("--analyst", default="", help="Analyst name.")
@click.option("--title", default=None)
@click.option("--with-opsec", is_flag=True, help="Include the OPSEC annex.")
def report_command(engagement, findings_path, output, fmt, analyst, title, with_opsec):
    """Build a client-facing red-team report from findings."""
    from modules.redteam.opsec import check
    from modules.redteam.report import build, save
    loaded = _load_engagement(engagement)
    findings = []
    if findings_path:
        payload = json.loads(Path(findings_path).read_text(encoding="utf-8"))
        if isinstance(payload, dict):
            findings = payload.get("findings") or []
        elif isinstance(payload, list):
            findings = payload
        else:
            raise click.ClickException("unsupported findings JSON")
    if not findings:
        warn("No findings loaded; the report will only contain scope and methodology.")
    opsec_result = check(None, loaded) if with_opsec else None
    report = build(loaded, findings, opsec=opsec_result, analyst=analyst, title=title)
    path = save(report, output, fmt=fmt)
    ok("Report written to %s" % path)
    console.print("  [dim]Findings: %d · risk score: %s/100[/]"
                  % (report["summary"]["total"], report["summary"]["risk_score"]))


redteam.add_command(scope_group)
redteam.add_command(payloads_group)
redteam.add_command(mitre_group)
