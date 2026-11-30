from __future__ import annotations

import asyncio
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from mailcheck.copy_linter import lint_copy
from mailcheck.dns_auditor import InvalidDomainError, audit_domain_dns, normalize_domain, validate_domain
from mailcheck.models import AuditReport, BulkAuditReport, CopyLintResult
from mailcheck.resolver import AsyncDNSResolver, DNSResolverProtocol
from mailcheck.scorer import build_audit_report


def _check_domain(value: str) -> str:
    try:
        validate_domain(normalize_domain(value))
    except InvalidDomainError as exc:
        raise ValueError(str(exc)) from exc
    return value


class AuditRequest(BaseModel):
    domain: str = Field(..., min_length=1, description="Sending domain, email address, or URL")
    selector: str | None = Field(default=None, description="Optional custom DKIM selector")
    subject: str | None = Field(default=None, description="Optional outreach email subject line")
    body: str | None = Field(default=None, description="Optional outreach email body text/HTML")
    check_dnsbl: bool = Field(default=True, description="Run passive DNSBL blocklist queries")

    _validate_domain = field_validator("domain")(_check_domain)


class BulkAuditItem(BaseModel):
    domain: str
    selector: str | None = None

    _validate_domain = field_validator("domain")(_check_domain)


class BulkAuditRequest(BaseModel):
    domains: list[BulkAuditItem] = Field(..., min_length=1, max_length=200)
    check_dnsbl: bool = True
    concurrency: int = Field(default=10, ge=1, le=50)


class LintRequest(BaseModel):
    subject: str = ""
    body: str = ""


def get_resolver() -> DNSResolverProtocol:
    return AsyncDNSResolver()


def create_app(resolver_override: DNSResolverProtocol | None = None) -> FastAPI:
    app = FastAPI(
        title="Mailcheck Ops API",
        version="1.0.0",
        description="Cold outreach deliverability auditing microservice for n8n pre-flight gates and CI pipelines.",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def _resolve_dep() -> DNSResolverProtocol:
        return resolver_override if resolver_override is not None else get_resolver()

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": "1.0.0"}

    @app.post("/audit", response_model=AuditReport)
    async def audit(
        payload: AuditRequest,
        resolver: DNSResolverProtocol = Depends(_resolve_dep),
    ) -> AuditReport:
        dns_res = await audit_domain_dns(
            payload.domain,
            resolver,
            selector=payload.selector,
            check_dnsbl=payload.check_dnsbl,
        )
        copy_res = (
            lint_copy(subject=payload.subject or "", body=payload.body or "")
            if (payload.subject is not None or payload.body is not None)
            else None
        )
        return build_audit_report(dns=dns_res, copy_lint=copy_res)

    @app.post("/audit/bulk", response_model=BulkAuditReport)
    async def audit_bulk(
        payload: BulkAuditRequest,
        resolver: DNSResolverProtocol = Depends(_resolve_dep),
    ) -> BulkAuditReport:
        sem = asyncio.Semaphore(payload.concurrency)

        async def run_one(item: BulkAuditItem) -> AuditReport:
            async with sem:
                dns_res = await audit_domain_dns(
                    item.domain,
                    resolver,
                    selector=item.selector,
                    check_dnsbl=payload.check_dnsbl,
                )
                return build_audit_report(dns=dns_res)

        results = await asyncio.gather(*(run_one(item) for item in payload.domains))
        passed = sum(1 for r in results if r.overall_score >= 80 and not r.critical_blockers)
        return BulkAuditReport(
            total=len(results),
            passed=passed,
            blocked=len(results) - passed,
            results=list(results),
        )

    @app.post("/lint", response_model=CopyLintResult)
    async def lint(payload: LintRequest) -> CopyLintResult:
        return lint_copy(subject=payload.subject, body=payload.body)

    return app


app = create_app()
