from __future__ import annotations

from mailcheck.spf_validator import validate_spf
from tests.conftest import MockDNSResolver


async def test_spf_valid_within_limit_ignores_ip4_ip6() -> None:
    resolver = MockDNSResolver(
        txt={
            "good.example": [
                "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:esp.example -all"
            ],
            "esp.example": ["v=spf1 a mx ip4:198.51.100.1 ~all"],
        }
    )
    res = await validate_spf("good.example", resolver)
    assert res.status == "pass"
    assert res.lookup_count == 3  # include:esp.example + a + mx
    assert res.all_qualifier == "-all"
    assert res.errors == []


async def test_spf_exact_10_lookups_passes_with_warning() -> None:
    includes = " ".join(f"include:s{i}.example" for i in range(1, 11))
    txt = {"ten.example": [f"v=spf1 {includes} ~all"]}
    for i in range(1, 11):
        txt[f"s{i}.example"] = ["v=spf1 ip4:192.0.2.1 ~all"]

    res = await validate_spf("ten.example", MockDNSResolver(txt=txt))
    assert res.lookup_count == 10
    assert res.status == "warn"
    assert res.errors == []


async def test_spf_exceeds_10_lookups_fails_permerror() -> None:
    includes = " ".join(f"include:s{i}.example" for i in range(1, 12))
    txt = {"eleven.example": [f"v=spf1 {includes} ~all"]}
    for i in range(1, 12):
        txt[f"s{i}.example"] = ["v=spf1 ip4:192.0.2.1 ~all"]

    res = await validate_spf("eleven.example", MockDNSResolver(txt=txt))
    assert res.lookup_count == 11
    assert res.status == "fail"
    assert any("limit of 10" in err for err in res.errors)


async def test_spf_circular_include_and_plus_all_and_duplicate() -> None:
    resolver = MockDNSResolver(
        txt={
            "broken.example": [
                "v=spf1 include:loop.example +all",
                "v=spf1 include:_spf.google.com ~all",
            ],
            "loop.example": ["v=spf1 include:broken.example ~all"],
        }
    )
    res = await validate_spf("broken.example", resolver)
    assert res.status == "fail"
    assert any("Multiple SPF records" in err for err in res.errors)
    assert any("Circular SPF" in err for err in res.errors)
    assert any("+all" in err for err in res.errors)


class _CountingResolver(MockDNSResolver):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.txt_queries = 0

    async def resolve_txt(self, name: str) -> list[str]:
        self.txt_queries += 1
        return await super().resolve_txt(name)


async def test_spf_stops_resolving_includes_after_lookup_limit() -> None:
    # Each level fans out to 5 fresh includes: without a cap this tree would trigger thousands of queries.
    txt: dict[str, list[str]] = {}
    for depth in range(6):
        for node in range(5**depth):
            name = "root.example" if depth == 0 else f"d{depth}-{node}.example"
            children = " ".join(f"include:d{depth + 1}-{node * 5 + c}.example" for c in range(5))
            txt[name] = [f"v=spf1 {children} ~all"]

    resolver = _CountingResolver(txt=txt)
    res = await validate_spf("root.example", resolver)

    assert res.status == "fail"
    assert res.lookup_count > 10
    assert any("limit of 10" in err for err in res.errors)
    assert any("Stopped following" in w for w in res.warnings)
    assert resolver.txt_queries <= 11  # root record + at most 10 followed includes
    assert len(res.include_chain) <= 10


async def test_spf_include_target_without_record_is_permerror() -> None:
    resolver = MockDNSResolver(
        txt={
            "dangling.example": ["v=spf1 include:gone.example redirect=alsogone.example"],
            "gone.example": ["google-site-verification=abc"],
        }
    )
    res = await validate_spf("dangling.example", resolver)
    assert res.status == "fail"
    assert any("include target 'gone.example'" in err for err in res.errors)
    assert any("redirect target 'alsogone.example'" in err for err in res.errors)


async def test_spf_more_than_two_void_lookups_is_reported() -> None:
    resolver = MockDNSResolver(
        txt={"void.example": ["v=spf1 include:v1.example include:v2.example include:v3.example ~all"]}
    )
    res = await validate_spf("void.example", resolver)
    assert res.status == "fail"
    assert any("3 void DNS lookups" in err for err in res.errors)


async def test_spf_two_void_lookups_not_flagged_as_void_limit() -> None:
    resolver = MockDNSResolver(txt={"void2.example": ["v=spf1 include:v1.example include:v2.example ~all"]})
    res = await validate_spf("void2.example", resolver)
    assert not any("void DNS lookups" in err for err in res.errors)
