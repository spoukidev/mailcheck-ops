from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field


CheckStatus = Literal["pass", "warn", "fail", "missing", "skipped"]
Grade = Literal["A", "B", "C", "D", "F"]


class MXRecordInfo(BaseModel):
    priority: int
    exchange: str


class MXResult(BaseModel):
    status: CheckStatus
    records: list[MXRecordInfo] = Field(default_factory=list)
    details: str


class SPFResult(BaseModel):
    status: CheckStatus
    record: str | None = None
    lookup_count: int = 0
    max_lookups: int = 10
    all_qualifier: str | None = None
    include_chain: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class DKIMSelectorResult(BaseModel):
    selector: str
    status: Literal["valid", "revoked", "missing"]
    record: str | None = None
    key_type: str | None = None


class DKIMResult(BaseModel):
    status: CheckStatus
    found_selectors: list[DKIMSelectorResult] = Field(default_factory=list)
    probed_selectors: list[str] = Field(default_factory=list)
    details: str


class DMARCResult(BaseModel):
    status: CheckStatus
    record: str | None = None
    policy: str | None = None
    subdomain_policy: str | None = None
    pct: int = 100
    rua: list[str] = Field(default_factory=list)
    ruf: list[str] = Field(default_factory=list)
    adkim: str | None = None
    aspf: str | None = None
    warnings: list[str] = Field(default_factory=list)


class AdvancedRecordResult(BaseModel):
    status: CheckStatus
    record: str | None = None
    details: str


class DNSBLListing(BaseModel):
    list_name: str
    status: Literal["clean", "listed", "skipped"]
    reason: str


class DNSBLResult(BaseModel):
    status: CheckStatus
    listings: list[DNSBLListing] = Field(default_factory=list)


class DNSAuditResult(BaseModel):
    domain: str
    mx: MXResult
    spf: SPFResult
    dkim: DKIMResult
    dmarc: DMARCResult
    mta_sts: AdvancedRecordResult
    tls_rpt: AdvancedRecordResult
    bimi: AdvancedRecordResult
    dnsbl: DNSBLResult


class TriggerMatch(BaseModel):
    phrase: str
    category: str
    weight: int
    location: Literal["subject", "body"]


class CopyLintResult(BaseModel):
    score: int
    caps_ratio: float
    link_count: int
    shortener_links: list[str] = Field(default_factory=list)
    html_to_text_ratio: float
    subject_length: int
    exclamation_count: int
    triggers: list[TriggerMatch] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    tips: list[str] = Field(default_factory=list)


class FixRecommendation(BaseModel):
    priority: Literal["critical", "high", "medium", "low"]
    category: str
    title: str
    description: str
    dns_record_type: str | None = None
    dns_host: str | None = None
    dns_value: str | None = None


class AuditReport(BaseModel):
    domain: str | None = None
    overall_score: int
    dns_score: int | None = None
    copy_score: int | None = None
    grade: Grade
    critical_blockers: list[str] = Field(default_factory=list)
    dns: DNSAuditResult | None = None
    copy_lint: CopyLintResult | None = None
    fixes: list[FixRecommendation] = Field(default_factory=list)


class BulkAuditReport(BaseModel):
    total: int
    passed: int
    blocked: int
    results: list[AuditReport]
