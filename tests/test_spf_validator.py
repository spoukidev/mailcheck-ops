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
