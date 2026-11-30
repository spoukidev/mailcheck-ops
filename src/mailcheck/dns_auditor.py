from __future__ import annotations

import asyncio
import re
from urllib.parse import urlparse
from mailcheck.models import (
    AdvancedRecordResult,
    DKIMResult,
    DKIMSelectorResult,
    DMARCResult,
    DNSAuditResult,
    DNSBLListing,
    DNSBLResult,
    MXRecordInfo,
    MXResult,
)
from mailcheck.resolver import DNSResolverProtocol
from mailcheck.spf_validator import validate_spf

COMMON_DKIM_SELECTORS: list[str] = [
    "google",
    "selector1",
    "selector2",
    "default",
    "k1",
    "k2",
    "s1",
    "s2",
    "dkim",
    "mail",
    "zoho",
    "mandrill",
    "pm",
    "amazonses",
    "smtp",
    "m1",
    "resend",
    "postmark",
]

DNSBL_ZONES: list[str] = [
    "dbl.spamhaus.org",
    "multi.uribl.com",
    "dbl.surbl.org",
]

# Spamhaus returns 127.255.255.* when queried via open/public DNS resolvers
SPAMHAUS_RESOLVER_BLOCK_CODES = {"127.255.255.252", "127.255.255.254", "127.255.255.255"}


def normalize_domain(target: str) -> str:
    raw = target.strip().lower()
    if "@" in raw and "://" not in raw:
        raw = raw.split("@", 1)[1]
    elif "://" in raw:
        parsed = urlparse(raw)
        raw = parsed.netloc or parsed.path
    raw = raw.split("/")[0].split(":")[0].rstrip(".")
    return raw


_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


class InvalidDomainError(ValueError):
    """Raised when a target does not normalize to a syntactically valid DNS domain."""


def validate_domain(domain: str) -> str:
    """Return ``domain`` unchanged if it is a valid DNS name, else raise InvalidDomainError.

    Rejects empty input, empty labels (``a..b``), labels over 63 octets, names over
    253 octets and characters that cannot appear in a hostname, so malformed input
    fails cleanly instead of surfacing dnspython exceptions mid-audit.
    """
    if not domain:
        raise InvalidDomainError("Domain is empty after normalization.")
    try:
        ascii_name = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidDomainError(f"Invalid domain {domain!r}: empty or over-long label.") from exc
    if len(ascii_name) > 253:
        raise InvalidDomainError(f"Invalid domain {domain!r}: longer than 253 characters.")
    for label in ascii_name.split("."):
        if not _LABEL_RE.match(label):
            raise InvalidDomainError(f"Invalid domain {domain!r}: bad label {label!r}.")
    return domain


def _parse_tag_value_record(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        piece = part.strip()
        if "=" in piece:
            k, v = piece.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


async def audit_mx(domain: str, resolver: DNSResolverProtocol) -> MXResult:
    mx_rows = await resolver.resolve_mx(domain)
    if not mx_rows:
        return MXResult(status="missing", records=[], details="No MX records found for domain.")
    records = [MXRecordInfo(priority=prio, exchange=ex) for prio, ex in mx_rows]
    return MXResult(
        status="pass",
        records=records,
        details=f"Found {len(records)} MX record(s) (primary: {records[0].exchange}).",
    )


async def audit_dkim(
    domain: str,
    resolver: DNSResolverProtocol,
    custom_selector: str | None = None,
) -> DKIMResult:
    selectors = [custom_selector.strip()] if custom_selector and custom_selector.strip() else list(COMMON_DKIM_SELECTORS)

    async def probe(sel: str) -> DKIMSelectorResult:
        txt_records = await resolver.resolve_txt(f"{sel}._domainkey.{domain}")
        dkim_recs = [r for r in txt_records if "v=dkim1" in r.lower() or "p=" in r.lower()]
        if not dkim_recs:
            return DKIMSelectorResult(selector=sel, status="missing")
        rec = dkim_recs[0]
        tags = _parse_tag_value_record(rec)
        pub_key = tags.get("p", "")
        if pub_key == "":
            return DKIMSelectorResult(selector=sel, status="revoked", record=rec, key_type=tags.get("k"))
        return DKIMSelectorResult(selector=sel, status="valid", record=rec, key_type=tags.get("k", "rsa"))

    probed = await asyncio.gather(*(probe(sel) for sel in selectors))
    found = [item for item in probed if item.status != "missing"]
    valid = [item for item in found if item.status == "valid"]
    revoked = [item for item in found if item.status == "revoked"]

    if valid:
        status = "pass"
        details = f"Valid DKIM public key found for selector(s): {', '.join(s.selector for s in valid)}."
    elif revoked:
        status = "fail"
        details = f"Revoked DKIM key (empty p=) found for selector(s): {', '.join(s.selector for s in revoked)}."
    else:
        status = "missing"
        details = f"No DKIM TXT record found across {len(selectors)} probed selector(s)."

    return DKIMResult(
        status=status,
        found_selectors=found,
        probed_selectors=selectors,
        details=details,
    )


async def audit_dmarc(domain: str, resolver: DNSResolverProtocol) -> DMARCResult:
    txt_records = await resolver.resolve_txt(f"_dmarc.{domain}")
    dmarc_recs = [r.strip() for r in txt_records if r.strip().lower().startswith("v=dmarc1")]
    if not dmarc_recs:
        return DMARCResult(status="missing", warnings=["No _dmarc TXT record found."])

    rec = dmarc_recs[0]
    tags = _parse_tag_value_record(rec)
    policy = tags.get("p", "").lower() or None
    sp = tags.get("sp", "").lower() or None
    pct = int(tags["pct"]) if tags.get("pct", "").isdigit() else 100
    rua = [u.strip() for u in tags.get("rua", "").split(",") if u.strip()]
    ruf = [u.strip() for u in tags.get("ruf", "").split(",") if u.strip()]

    warnings: list[str] = []
    if policy == "none":
        warnings.append("DMARC policy is 'p=none' (monitoring only). Upgrade to 'quarantine' or 'reject'.")
    elif policy not in ("quarantine", "reject"):
        warnings.append("DMARC policy tag 'p=' is missing or invalid.")
    if not rua:
        warnings.append("No aggregate reporting address ('rua=') configured in DMARC.")
    if pct < 100:
        warnings.append(f"DMARC percentage is pct={pct}%; set pct=100 for full enforcement.")

    if policy in ("quarantine", "reject") and not warnings:
        status = "pass"
    elif policy in ("none", "quarantine", "reject"):
        status = "warn"
    else:
        status = "fail"

    return DMARCResult(
        status=status,
        record=rec,
        policy=policy,
        subdomain_policy=sp,
        pct=pct,
        rua=rua,
        ruf=ruf,
        adkim=tags.get("adkim"),
        aspf=tags.get("aspf"),
        warnings=warnings,
    )


async def audit_advanced_records(
    domain: str, resolver: DNSResolverProtocol
) -> tuple[AdvancedRecordResult, AdvancedRecordResult, AdvancedRecordResult]:
    mta_txt, tls_txt, bimi_txt = await asyncio.gather(
        resolver.resolve_txt(f"_mta-sts.{domain}"),
        resolver.resolve_txt(f"_smtp._tls.{domain}"),
        resolver.resolve_txt(f"default._bimi.{domain}"),
    )

    mta_rec = next((r for r in mta_txt if "v=stsv1" in r.lower()), None)
    mta_sts = AdvancedRecordResult(
        status="pass" if mta_rec else "missing",
        record=mta_rec,
        details="MTA-STS policy record present." if mta_rec else "Optional _mta-sts TXT record not configured.",
    )

    tls_rec = next((r for r in tls_txt if "v=tlsrptv1" in r.lower()), None)
    tls_rpt = AdvancedRecordResult(
        status="pass" if tls_rec else "missing",
        record=tls_rec,
        details="TLS-RPT reporting record present." if tls_rec else "Optional _smtp._tls TXT record not configured.",
    )

    bimi_rec = next((r for r in bimi_txt if "v=bimi1" in r.lower()), None)
    bimi = AdvancedRecordResult(
        status="pass" if bimi_rec else "missing",
        record=bimi_rec,
        details="BIMI brand indicator record present." if bimi_rec else "Optional default._bimi TXT record not configured.",
    )

    return mta_sts, tls_rpt, bimi


async def audit_dnsbl(domain: str, resolver: DNSResolverProtocol, enabled: bool = True) -> DNSBLResult:
    if not enabled:
        return DNSBLResult(
            status="skipped",
            listings=[DNSBLListing(list_name=z, status="skipped", reason="DNSBL checks disabled") for z in DNSBL_ZONES],
        )

    async def check_zone(zone: str) -> DNSBLListing:
        ips = await resolver.resolve_a(f"{domain}.{zone}")
        if not ips:
            return DNSBLListing(list_name=zone, status="clean", reason="Not listed")
        if any(ip in SPAMHAUS_RESOLVER_BLOCK_CODES for ip in ips):
            return DNSBLListing(
                list_name=zone,
                status="skipped",
                reason=f"Resolver query blocked by {zone} ({ips[0]}); skipped to avoid false positive.",
            )
        return DNSBLListing(list_name=zone, status="listed", reason=f"Listed ({', '.join(ips)})")

    listings = await asyncio.gather(*(check_zone(z) for z in DNSBL_ZONES))
    if any(item.status == "listed" for item in listings):
        status = "fail"
    elif all(item.status == "skipped" for item in listings):
        status = "skipped"
    else:
        status = "pass"
    return DNSBLResult(status=status, listings=listings)


async def audit_domain_dns(
    target: str,
    resolver: DNSResolverProtocol,
    selector: str | None = None,
    check_dnsbl: bool = True,
) -> DNSAuditResult:
    domain = validate_domain(normalize_domain(target))
    mx, spf, dkim, dmarc, advanced, dnsbl = await asyncio.gather(
        audit_mx(domain, resolver),
        validate_spf(domain, resolver),
        audit_dkim(domain, resolver, custom_selector=selector),
        audit_dmarc(domain, resolver),
        audit_advanced_records(domain, resolver),
        audit_dnsbl(domain, resolver, enabled=check_dnsbl),
    )
    mta_sts, tls_rpt, bimi = advanced
    return DNSAuditResult(
        domain=domain,
        mx=mx,
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        mta_sts=mta_sts,
        tls_rpt=tls_rpt,
        bimi=bimi,
        dnsbl=dnsbl,
    )
