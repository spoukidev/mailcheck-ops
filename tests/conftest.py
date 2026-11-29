from __future__ import annotations

import pytest


class MockDNSResolver:
    """Offline deterministic DNS resolver for unit and API tests."""

    def __init__(
        self,
        txt: dict[str, list[str]] | None = None,
        mx: dict[str, list[tuple[int, str]]] | None = None,
        a: dict[str, list[str]] | None = None,
    ) -> None:
        self.txt = {k.lower(): v for k, v in (txt or {}).items()}
        self.mx = {k.lower(): v for k, v in (mx or {}).items()}
        self.a = {k.lower(): v for k, v in (a or {}).items()}

    async def resolve_txt(self, name: str) -> list[str]:
        return list(self.txt.get(name.lower(), []))

    async def resolve_mx(self, domain: str) -> list[tuple[int, str]]:
        return list(self.mx.get(domain.lower(), []))

    async def resolve_a(self, name: str) -> list[str]:
        return list(self.a.get(name.lower(), []))


@pytest.fixture
def healthy_resolver() -> MockDNSResolver:
    return MockDNSResolver(
        mx={"acmerobotics.example": [(1, "aspmx.l.google.com")]},
        txt={
            "acmerobotics.example": ["v=spf1 include:_spf.google.com ~all"],
            "_spf.google.com": ["v=spf1 ip4:209.85.128.0/17 ~all"],
            "google._domainkey.acmerobotics.example": ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"],
            "_dmarc.acmerobotics.example": ["v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@acmerobotics.example"],
            "_mta-sts.acmerobotics.example": ["v=STSv1; id=20260101"],
            "_smtp._tls.acmerobotics.example": ["v=TLSRPTv1; rua=mailto:tls@acmerobotics.example"],
            "default._bimi.acmerobotics.example": ["v=BIMI1; l=https://acmerobotics.example/logo.svg"],
        },
        a={},
    )
