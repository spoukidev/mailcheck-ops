from __future__ import annotations

from typing import Protocol
import dns.asyncresolver
import dns.exception
import dns.resolver


class DNSResolverProtocol(Protocol):
    async def resolve_txt(self, name: str) -> list[str]:
        ...

    async def resolve_mx(self, domain: str) -> list[tuple[int, str]]:
        ...

    async def resolve_a(self, name: str) -> list[str]:
        ...


class AsyncDNSResolver:
    """Strictly passive async DNS resolver using dnspython (no SMTP connections)."""

    def __init__(self, timeout: float = 4.0, lifetime: float = 6.0) -> None:
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.timeout = timeout
        self._resolver.lifetime = lifetime

    async def resolve_txt(self, name: str) -> list[str]:
        try:
            answers = await self._resolver.resolve(name, "TXT")
            records: list[str] = []
            for rdata in answers:
                joined = "".join(
                    part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
                    for part in getattr(rdata, "strings", [rdata.to_text()])
                )
                records.append(joined)
            return records
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            return []

    async def resolve_mx(self, domain: str) -> list[tuple[int, str]]:
        try:
            answers = await self._resolver.resolve(domain, "MX")
            results = [(int(rdata.preference), str(rdata.exchange).rstrip(".")) for rdata in answers]
            return sorted(results, key=lambda item: item[0])
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            return []

    async def resolve_a(self, name: str) -> list[str]:
        try:
            answers = await self._resolver.resolve(name, "A")
            return [rdata.to_text() for rdata in answers]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            return []
