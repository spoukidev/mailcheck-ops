# Mailcheck Ops — Cold Outreach Deliverability Checker

> **Built to audit client sending domains and email copy before launching automated n8n cold outreach campaigns.** Performs strictly passive DNS authentication checks (zero SMTP pinging), detects SPF 10-lookup `PermError` traps, scores email copy for spam triggers, and exposes both a Rich CLI and a FastAPI `/audit` microservice.

## Core Capabilities

- **Passive DNS Authentication Audit:** Checks `MX`, recursive `SPF` (RFC 7208 10-lookup rule + `+all` / duplicate SPF / circular includes), `DKIM` (custom `--selector` or concurrent probing of 18 provider selectors), `DMARC` (`p=`, `sp=`, `pct=`, `rua=`, `ruf=`), plus V2 `MTA-STS`, `TLS-RPT`, `BIMI`, and passive `DNSBL` blocklist queries.
- **Email Copy Linter:** Scans subject and body against categorized spam-trigger weights (`rules/spam_triggers.json`), ALL-CAPS ratio, URL shorteners, link count, HTML-to-text ratio, and punctuation.
- **0–100 Health Score & A–F Grade:** Combines DNS posture (70%) and copy quality (30%) with critical-blocker caps and copy-paste DNS records.
- **Bulk CSV Auditing:** Concurrent async auditing of domain lists with CSV/JSON export.
- **FastAPI Microservice:** `/audit`, `/audit/bulk`, and `/lint` endpoints designed for direct integration with n8n's `Deliverability Pre-Flight Gate` workflow.

## Architecture

```mermaid
flowchart LR
    C[CLI / CSV / n8n HTTP Node] --> API[Typer CLI or FastAPI /audit]
    API --> DNS[Async DNS Auditor]
    DNS --> SPF[Recursive SPF 10-Lookup Validator]
    DNS --> DKIM[18-Selector DKIM Prober]
    DNS --> DMARC[DMARC / MTA-STS / BIMI / DNSBL]
    API --> LINT[Copy Spam Linter]
    DNS --> SCORE[0-100 Scorer & DNS Fix Generator]
    LINT --> SCORE
```

## One-Command Quickstart

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"

# Audit email copy offline
mailcheck lint --subject "Quick question about workflow ops" --body "Hi Elena, open to a 10-minute chat?"

# Audit a domain (structured JSON for automation)
mailcheck audit google.com --json

# Start the FastAPI microservice for n8n
mailcheck serve --host 0.0.0.0 --port 8000
```

## Offline Deterministic Test Suite

```bash
pytest -v
```
