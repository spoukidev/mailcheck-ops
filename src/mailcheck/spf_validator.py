from __future__ import annotations

import re
from mailcheck.models import SPFResult
from mailcheck.resolver import DNSResolverProtocol

_LOOKUP_MECHANISMS = ("include", "a", "mx", "ptr", "exists")
_NON_LOOKUP_MECHANISMS = ("ip4", "ip6", "all")
_MAX_DNS_LOOKUPS = 10  # RFC 7208 section 4.6.4
_MAX_VOID_LOOKUPS = 2  # RFC 7208 section 4.6.4


def _extract_spf_records(txt_records: list[str]) -> list[str]:
    return [r.strip() for r in txt_records if r.strip().lower().startswith("v=spf1")]


def _parse_mechanism(token: str) -> tuple[str, str, str]:
    """Return (qualifier, name, value) for an SPF token."""
    qualifier = "+"
    raw = token.strip()
    if raw and raw[0] in ("+", "-", "~", "?"):
        qualifier = raw[0]
        raw = raw[1:]

    if "=" in raw:
        key, val = raw.split("=", 1)
        return qualifier, key.lower(), val
    if ":" in raw:
        key, val = raw.split(":", 1)
        return qualifier, key.lower(), val
    if "/" in raw:
        key, val = raw.split("/", 1)
        return qualifier, key.lower(), val
    return qualifier, raw.lower(), ""


async def validate_spf(domain: str, resolver: DNSResolverProtocol) -> SPFResult:
    """Recursively audit SPF record for RFC 7208 10-DNS-lookup limit and misconfigurations."""
    root_txt = await resolver.resolve_txt(domain)
    spf_records = _extract_spf_records(root_txt)

    if not spf_records:
        return SPFResult(status="missing", errors=["No v=spf1 TXT record found."])

    warnings: list[str] = []
    errors: list[str] = []
    if len(spf_records) > 1:
        errors.append(
            f"Multiple SPF records detected ({len(spf_records)}). RFC 7208 permits only one v=spf1 record (PermError)."
        )

    root_record = spf_records[0]
    lookup_count = 0
    include_chain: list[str] = []
    all_qualifier: str | None = None
    visited: set[str] = {domain.lower()}
    truncated = False
    void_lookups = 0

    async def walk(current_domain: str, record: str, is_root: bool) -> None:
        nonlocal lookup_count, all_qualifier, truncated, void_lookups
        tokens = record.split()[1:]  # skip v=spf1

        for token in tokens:
            if not token:
                continue
            qualifier, mech, val = _parse_mechanism(token)

            if mech == "all":
                if is_root:
                    all_qualifier = f"{qualifier}all"
                    if qualifier == "+":
                        errors.append("SPF ends with '+all', allowing any server on the internet to spoof your domain.")
                    elif qualifier == "?":
                        warnings.append("SPF ends with '?all' (neutral). Prefer '~all' or '-all'.")
                continue

            if mech in ("ip4", "ip6", "exp"):
                continue

            if mech == "ptr":
                lookup_count += 1
                warnings.append("Deprecated 'ptr' mechanism used; replace with explicit ip4/ip6 or include.")
                continue

            if mech in ("a", "mx", "exists"):
                lookup_count += 1
                continue

            if mech in ("include", "redirect"):
                lookup_count += 1
                target = val.strip().lower()
                if not target or "%{" in target:
                    if "%{" in target:
                        warnings.append(f"Macro expression in {mech}:{val} cannot be statically expanded.")
                    continue
                if target in visited:
                    errors.append(f"Circular SPF {mech} loop detected referencing '{target}'.")
                    continue
                if lookup_count > _MAX_DNS_LOOKUPS:
                    # A real SPF evaluator stops with PermError here (RFC 7208 4.6.4). Stop resolving
                    # so a hostile record tree cannot make us issue unbounded DNS queries.
                    truncated = True
                    continue

                visited.add(target)
                include_chain.append(target)
                nested_txt = await resolver.resolve_txt(target)
                if not nested_txt:
                    void_lookups += 1
                nested_spf = _extract_spf_records(nested_txt)
                if not nested_spf:
                    # RFC 7208 5.2 / 6.1: an include or redirect target without an SPF record is a PermError.
                    errors.append(f"SPF {mech} target '{target}' has no v=spf1 record (PermError).")
                    continue
                await walk(target, nested_spf[0], False)
                continue

            if re.match(r"^[a-z0-9_-]+$", mech) and mech not in _NON_LOOKUP_MECHANISMS and mech not in _LOOKUP_MECHANISMS:
                warnings.append(f"Unrecognized SPF token '{token}'.")

    await walk(domain, root_record, True)

    if lookup_count > _MAX_DNS_LOOKUPS:
        errors.append(f"SPF requires {lookup_count} DNS lookups, exceeding the RFC 7208 limit of 10 (PermError).")
        if truncated:
            warnings.append(
                "Stopped following include/redirect targets after the 10-lookup limit; "
                "the real lookup count may be higher."
            )
    elif lookup_count >= 8:
        warnings.append(f"SPF uses {lookup_count}/10 DNS lookups — close to PermError limit.")

    if void_lookups > _MAX_VOID_LOOKUPS:
        errors.append(
            f"SPF include/redirect targets produced {void_lookups} void DNS lookups, "
            f"exceeding the RFC 7208 limit of {_MAX_VOID_LOOKUPS} (PermError)."
        )

    if all_qualifier is None:
        warnings.append("SPF record has no explicit 'all' mechanism; consider ending with '~all' or '-all'.")

    status = "fail" if errors else "warn" if warnings else "pass"
    return SPFResult(
        status=status,
        record=root_record,
        lookup_count=lookup_count,
        max_lookups=_MAX_DNS_LOOKUPS,
        all_qualifier=all_qualifier,
        include_chain=include_chain,
        warnings=warnings,
        errors=errors,
    )
