from __future__ import annotations

from mailcheck.models import (
    AuditReport,
    CopyLintResult,
    DNSAuditResult,
    FixRecommendation,
    Grade,
)


def score_to_grade(score: int) -> Grade:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def compute_dns_score(dns: DNSAuditResult) -> tuple[int, list[str], list[FixRecommendation]]:
    score = 0
    blockers: list[str] = []
    fixes: list[FixRecommendation] = []

    # 1. MX (15 pts)
    if dns.mx.status == "pass":
        score += 15
    else:
        blockers.append("Missing MX records — domain cannot receive bounce/reply mail.")
        fixes.append(
            FixRecommendation(
                priority="critical",
                category="MX",
                title="Add MX records for your mail provider",
                description="Domains without MX records fail sender verification and cannot process replies or bounces.",
                dns_record_type="MX",
                dns_host="@",
                dns_value="1 aspmx.l.google.com.",
            )
        )

    # 2. SPF (25 pts)
    if dns.spf.status == "pass":
        score += 25
    elif dns.spf.status == "warn":
        score += 17
        fixes.append(
            FixRecommendation(
                priority="medium",
                category="SPF",
                title="Harden SPF policy and reduce DNS lookups",
                description=" ".join(dns.spf.warnings) or "Tighten SPF record to end with '~all' or '-all'.",
                dns_record_type="TXT",
                dns_host="@",
                dns_value="v=spf1 include:_spf.google.com ~all",
            )
        )
    elif dns.spf.status == "fail":
        score += 5
        blockers.extend(dns.spf.errors)
        fixes.append(
            FixRecommendation(
                priority="critical",
                category="SPF",
                title="Fix failing SPF configuration (PermError / +all)",
                description=" ".join(dns.spf.errors),
                dns_record_type="TXT",
                dns_host="@",
                dns_value="v=spf1 include:_spf.google.com -all",
            )
        )
    else:
        fixes.append(
            FixRecommendation(
                priority="high",
                category="SPF",
                title="Publish an SPF TXT record",
                description="No v=spf1 record found. Authorize your sending servers explicitly.",
                dns_record_type="TXT",
                dns_host="@",
                dns_value="v=spf1 include:_spf.google.com ~all",
            )
        )

    # 3. DKIM (25 pts)
    if dns.dkim.status == "pass":
        score += 25
    elif dns.dkim.status == "fail":
        blockers.append(dns.dkim.details)
        fixes.append(
            FixRecommendation(
                priority="critical",
                category="DKIM",
                title="Rotate revoked DKIM key",
                description=dns.dkim.details,
                dns_record_type="TXT",
                dns_host="google._domainkey",
                dns_value="v=DKIM1; k=rsa; p=<YOUR_PUBLIC_KEY>",
            )
        )
    else:
        fixes.append(
            FixRecommendation(
                priority="high",
                category="DKIM",
                title="Enable DKIM signing and publish TXT key",
                description="No active DKIM selector was discovered. Generate a 2048-bit DKIM key in your ESP.",
                dns_record_type="TXT",
                dns_host="google._domainkey",
                dns_value="v=DKIM1; k=rsa; p=<YOUR_2048_BIT_PUBLIC_KEY>",
            )
        )

    # 4. DMARC (25 pts)
    if dns.dmarc.status == "pass":
        score += 25
    elif dns.dmarc.status == "warn":
        score += 15 if dns.dmarc.policy in ("quarantine", "reject") else 12
        fixes.append(
            FixRecommendation(
                priority="medium",
                category="DMARC",
                title="Enforce DMARC policy with aggregate reporting",
                description=" ".join(dns.dmarc.warnings),
                dns_record_type="TXT",
                dns_host="_dmarc",
                dns_value=f"v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@{dns.domain}",
            )
        )
    else:
        fixes.append(
            FixRecommendation(
                priority="high",
                category="DMARC",
                title="Publish a DMARC TXT record",
                description="Google and Yahoo bulk-sender rules require DMARC on sending domains.",
                dns_record_type="TXT",
                dns_host="_dmarc",
                dns_value=f"v=DMARC1; p=none; rua=mailto:dmarc@{dns.domain}",
            )
        )

    # 5. Advanced V2 posture: MTA-STS (4), TLS-RPT (3), BIMI (3) = 10 pts
    if dns.mta_sts.status == "pass":
        score += 4
    else:
        fixes.append(
            FixRecommendation(
                priority="low",
                category="MTA-STS",
                title="Add MTA-STS record for enforced TLS transport",
                description="Optional V2 hardening to prevent SMTP downgrade attacks.",
                dns_record_type="TXT",
                dns_host="_mta-sts",
                dns_value="v=STSv1; id=20260101T000000",
            )
        )

    if dns.tls_rpt.status == "pass":
        score += 3
    if dns.bimi.status == "pass":
        score += 3

    # 6. DNSBL penalty
    listed = [item for item in dns.dnsbl.listings if item.status == "listed"]
    if listed:
        score = max(0, score - 40)
        names = ", ".join(item.list_name for item in listed)
        blockers.append(f"Domain is listed on DNSBL blocklist(s): {names}")
        fixes.append(
            FixRecommendation(
                priority="critical",
                category="DNSBL",
                title="Delist domain from active blocklists",
                description=f"Domain flagged on: {names}. Pause cold outreach immediately and submit delisting.",
            )
        )

    if blockers:
        score = min(score, 49)

    return max(0, min(100, score)), blockers, fixes


def build_audit_report(
    dns: DNSAuditResult | None = None,
    copy_lint: CopyLintResult | None = None,
) -> AuditReport:
    if dns is None and copy_lint is None:
        raise ValueError("At least one of dns or copy_lint must be provided.")

    dns_score: int | None = None
    blockers: list[str] = []
    fixes: list[FixRecommendation] = []

    if dns is not None:
        dns_score, blockers, fixes = compute_dns_score(dns)

    copy_score = copy_lint.score if copy_lint is not None else None

    if copy_lint is not None:
        for tip in copy_lint.tips:
            fixes.append(
                FixRecommendation(
                    priority="medium" if copy_lint.score >= 70 else "high",
                    category="Copy",
                    title="Improve outreach copy deliverability",
                    description=tip,
                )
            )

    if dns_score is not None and copy_score is not None:
        overall = round(dns_score * 0.7 + copy_score * 0.3)
        if blockers:
            overall = min(overall, 49)
    elif dns_score is not None:
        overall = dns_score
    else:
        overall = copy_score or 0

    priority_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    fixes.sort(key=lambda f: priority_rank[f.priority])

    return AuditReport(
        domain=dns.domain if dns else None,
        overall_score=overall,
        dns_score=dns_score,
        copy_score=copy_score,
        grade=score_to_grade(overall),
        critical_blockers=blockers,
        dns=dns,
        copy_lint=copy_lint,
        fixes=fixes,
    )
