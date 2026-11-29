from __future__ import annotations

from mailcheck.dns_auditor import audit_domain_dns, normalize_domain
from tests.conftest import MockDNSResolver


def test_normalize_domain_handles_emails_and_urls() -> None:
    assert normalize_domain("Alice@AcmeRobotics.EXAMPLE") == "acmerobotics.example"
    assert normalize_domain("https://sub.domain.example:8443/path") == "sub.domain.example"


async def test_audit_healthy_domain_passes_all_checks(healthy_resolver: MockDNSResolver) -> None:
    res = await audit_domain_dns("sales@acmerobotics.example", healthy_resolver)
    assert res.domain == "acmerobotics.example"
    assert res.mx.status == "pass"
    assert res.spf.status == "pass"
    assert res.dkim.status == "pass"
    assert res.dkim.found_selectors[0].selector == "google"
    assert res.dmarc.status == "pass"
    assert res.mta_sts.status == "pass"
    assert res.tls_rpt.status == "pass"
    assert res.bimi.status == "pass"
    assert res.dnsbl.status == "pass"


async def test_audit_revoked_dkim_and_custom_selector() -> None:
    resolver = MockDNSResolver(
        txt={
            "custom._domainkey.demo.example": ["v=DKIM1; k=rsa; p="],
        }
    )
    res = await audit_domain_dns("demo.example", resolver, selector="custom", check_dnsbl=False)
    assert res.dkim.status == "fail"
    assert res.dkim.found_selectors[0].status == "revoked"
    assert res.dnsbl.status == "skipped"


async def test_dnsbl_handles_spamhaus_resolver_block_without_false_positive() -> None:
    resolver = MockDNSResolver(
        a={
            "clean.example.dbl.spamhaus.org": ["127.255.255.254"],
            "burned.example.multi.uribl.com": ["127.0.0.2"],
        }
    )
    clean_res = await audit_domain_dns("clean.example", resolver)
    assert clean_res.dnsbl.status == "pass"
    assert any(l.list_name == "dbl.spamhaus.org" and l.status == "skipped" for l in clean_res.dnsbl.listings)

    burned_res = await audit_domain_dns("burned.example", resolver)
    assert burned_res.dnsbl.status == "fail"
    assert any(l.list_name == "multi.uribl.com" and l.status == "listed" for l in burned_res.dnsbl.listings)
