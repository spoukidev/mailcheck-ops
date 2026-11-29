from __future__ import annotations

import shutil
from pathlib import Path
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from mailcheck.api import create_app
from mailcheck.cli import app as cli_app, run_bulk_audit
from mailcheck.copy_linter import lint_copy
from mailcheck.dns_auditor import audit_domain_dns
from mailcheck.scorer import build_audit_report
from tests.conftest import MockDNSResolver


async def test_scorer_grade_a_and_critical_blocker_cap(healthy_resolver: MockDNSResolver) -> None:
    dns_res = await audit_domain_dns("acmerobotics.example", healthy_resolver)
    copy_res = lint_copy(
        subject="Quick question about workflow ops",
        body="Hi Elena, open to a quick 10-minute walkthrough next Tuesday?",
    )
    report = build_audit_report(dns=dns_res, copy_lint=copy_res)
    assert report.overall_score == 100
    assert report.grade == "A"
    assert report.critical_blockers == []

    # Missing domain with +all and DNSBL listing must be capped below 50 (Grade F)
    bad_resolver = MockDNSResolver(
        mx={"bad.example": [(1, "mail.bad.example")]},
        txt={
            "bad.example": ["v=spf1 +all"],
            "google._domainkey.bad.example": ["v=DKIM1; k=rsa; p=ABC123"],
            "_dmarc.bad.example": ["v=DMARC1; p=reject; rua=mailto:dmarc@bad.example"],
        },
        a={"bad.example.dbl.spamhaus.org": ["127.0.1.2"]},
    )
    bad_dns = await audit_domain_dns("bad.example", bad_resolver)
    bad_report = build_audit_report(dns=bad_dns)
    assert bad_report.overall_score <= 49
    assert bad_report.grade == "F"
    assert len(bad_report.critical_blockers) >= 2


def test_fastapi_endpoints_offline_with_mock_resolver(healthy_resolver: MockDNSResolver) -> None:
    app = create_app(resolver_override=healthy_resolver)
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    audit = client.post(
        "/audit",
        json={
            "domain": "acmerobotics.example",
            "subject": "Quick question",
            "body": "Hi Elena, would love to connect.",
        },
    )
    assert audit.status_code == 200
    body = audit.json()
    assert body["overall_score"] == 100
    assert body["grade"] == "A"

    bulk = client.post(
        "/audit/bulk",
        json={"domains": [{"domain": "acmerobotics.example"}, {"domain": "missing.example"}]},
    )
    assert bulk.status_code == 200
    bulk_data = bulk.json()
    assert bulk_data["total"] == 2
    assert bulk_data["passed"] == 1
    assert bulk_data["blocked"] == 1

    lint_resp = client.post("/lint", json={"subject": "ACT NOW FREE GIFT!!!", "body": "Click http://bit.ly/x"})
    assert lint_resp.status_code == 200
    assert lint_resp.json()["score"] < 70


def test_cli_lint_and_bulk_csv_export(healthy_resolver: MockDNSResolver) -> None:
    runner = CliRunner()
    result = runner.invoke(
        cli_app,
        ["lint", "--subject", "ACT NOW!!!", "--body", "Guaranteed ROI http://bit.ly/offer", "--json"],
    )
    assert result.exit_code == 0
    assert '"overall_score":' in result.stdout

    work_dir = Path(__file__).parent / "_tmp_bulk"
    work_dir.mkdir(exist_ok=True)
    try:
        in_csv = work_dir / "domains.csv"
        out_csv = work_dir / "report.csv"
        in_csv.write_text("domain,selector\nacmerobotics.example,google\nmissing.example,\n", encoding="utf-8")

        reports = run_bulk_audit(in_csv, healthy_resolver, output_path=out_csv, check_dnsbl=False)
        assert len(reports) == 2
        assert out_csv.exists()
        content = out_csv.read_text(encoding="utf-8")
        assert "acmerobotics.example,100,A" in content
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
