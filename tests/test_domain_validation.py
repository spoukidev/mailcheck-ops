from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from mailcheck.api import create_app
from mailcheck.cli import app as cli_app
from mailcheck.dns_auditor import InvalidDomainError, audit_domain_dns, validate_domain
from tests.conftest import MockDNSResolver

BAD_TARGETS = ["a..b.example", "x" * 64 + ".example", "   ", "user@", "exa mple.example", "a." * 130 + "example"]


@pytest.mark.parametrize("target", BAD_TARGETS)
async def test_audit_rejects_malformed_domains(target: str) -> None:
    with pytest.raises(InvalidDomainError):
        await audit_domain_dns(target, MockDNSResolver())


def test_validate_domain_accepts_real_world_names() -> None:
    for name in ["acmerobotics.example", "mail-1.sub.example", "_dmarc.example", "b\u00fccher.example", "localhost"]:
        assert validate_domain(name) == name


def test_api_returns_422_for_malformed_domains(healthy_resolver: MockDNSResolver) -> None:
    client = TestClient(create_app(resolver_override=healthy_resolver))

    single = client.post("/audit", json={"domain": "a..b.example"})
    assert single.status_code == 422

    bulk = client.post("/audit/bulk", json={"domains": [{"domain": "acmerobotics.example"}, {"domain": "   "}]})
    assert bulk.status_code == 422

    ok = client.post("/audit", json={"domain": "Alice@AcmeRobotics.example"})
    assert ok.status_code == 200
    assert ok.json()["dns"]["domain"] == "acmerobotics.example"


def test_cli_audit_reports_malformed_domain_without_traceback() -> None:
    result = CliRunner().invoke(cli_app, ["audit", "a..b.example", "--no-dnsbl"])
    assert result.exit_code == 2
    assert "Invalid domain" in result.output
