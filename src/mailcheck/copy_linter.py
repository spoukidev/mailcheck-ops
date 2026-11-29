from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse
from mailcheck.models import CopyLintResult, TriggerMatch

_DEFAULT_RULES_PATH = Path(__file__).resolve().parents[2] / "rules" / "spam_triggers.json"


@lru_cache(maxsize=2)
def load_spam_rules(rules_path: str | None = None) -> dict:
    path = Path(rules_path) if rules_path else _DEFAULT_RULES_PATH
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _strip_html(text: str) -> str:
    return re.sub(r"<[^>]+>", " ", text)


def _compute_caps_ratio(text: str) -> float:
    words = re.findall(r"[A-Za-z]{2,}", text)
    if not words:
        return 0.0
    # Count characters in ALL-CAPS words >= 3 chars (skipping 2-letter abbreviations like US/OK)
    total_alpha = sum(len(w) for w in words)
    all_caps_chars = sum(len(w) for w in words if len(w) >= 3 and w.isupper())
    return round(all_caps_chars / max(1, total_alpha), 3)


def lint_copy(subject: str = "", body: str = "", rules_path: str | None = None) -> CopyLintResult:
    rules = load_spam_rules(rules_path)
    thresholds = rules["thresholds"]
    shorteners = set(rules["url_shorteners"])
    categories = rules["categories"]

    plain_body = _strip_html(body)
    combined_plain = f"{subject} {plain_body}".strip()

    triggers: list[TriggerMatch] = []
    seen_keys: set[tuple[str, str]] = set()
    penalty = 0

    for location, text_block in (("subject", subject.lower()), ("body", plain_body.lower())):
        for category, spec in categories.items():
            weight = int(spec["weight"])
            for phrase in spec["phrases"]:
                pattern = re.compile(r"(?<!\w)" + re.escape(phrase.lower()) + r"(?!\w)")
                if pattern.search(text_block):
                    key = (phrase.lower(), location)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        triggers.append(
                            TriggerMatch(
                                phrase=phrase,
                                category=category,
                                weight=weight,
                                location=location,
                            )
                        )
                        penalty += weight + (3 if location == "subject" else 0)

    caps_ratio = _compute_caps_ratio(combined_plain)
    urls = re.findall(r"https?://[^\s<>\"')]+", body, flags=re.IGNORECASE)
    shortener_links: list[str] = []
    for url in urls:
        host = urlparse(url).netloc.lower().lstrip("www.")
        if host in shorteners:
            shortener_links.append(url)

    html_tag_chars = len(body) - len(re.sub(r"<[^>]+>", "", body))
    plain_len = max(1, len(re.sub(r"\s+", "", plain_body)))
    html_to_text_ratio = round(html_tag_chars / plain_len, 2) if html_tag_chars > 0 else 0.0
    exclamation_count = combined_plain.count("!")

    warnings: list[str] = []
    tips: list[str] = []

    if triggers:
        warnings.append(f"Detected {len(triggers)} spam-trigger phrase(s).")
        tips.append("Replace promotional or urgency phrases with neutral, conversational language.")

    if caps_ratio > thresholds["max_caps_ratio"]:
        penalty += 15
        warnings.append(f"High ALL-CAPS ratio ({caps_ratio:.0%} > {thresholds['max_caps_ratio']:.0%}).")
        tips.append("Write subject and body in normal sentence case.")

    if len(urls) > thresholds["max_links"]:
        penalty += 10
        warnings.append(f"Excessive link count ({len(urls)} > {thresholds['max_links']}).")
        tips.append("Keep cold outreach emails to at most 1-2 clean links (ideally 0 in first touch).")

    if shortener_links:
        penalty += 15 * len(shortener_links)
        warnings.append(f"URL shortener link(s) detected: {', '.join(shortener_links)}")
        tips.append("Remove URL shorteners (bit.ly, tinyurl, etc.); spam filters heavily penalize masked links.")

    if html_to_text_ratio > thresholds["max_html_to_text_ratio"]:
        penalty += 12
        warnings.append(f"Heavy HTML markup ratio ({html_to_text_ratio} > {thresholds['max_html_to_text_ratio']}).")
        tips.append("Send cold outreach as plain text or minimal lightweight HTML.")

    if len(subject) > thresholds["max_subject_length"]:
        penalty += 6
        warnings.append(f"Subject line is long ({len(subject)} chars > {thresholds['max_subject_length']}).")
        tips.append("Keep cold email subject lines concise (under 60 characters).")

    if exclamation_count > thresholds["max_exclamations"]:
        penalty += 8
        warnings.append(f"Excessive exclamation marks ({exclamation_count}).")
        tips.append("Use periods instead of exclamation marks in B2B outreach.")

    score = max(0, min(100, 100 - penalty))
    return CopyLintResult(
        score=score,
        caps_ratio=caps_ratio,
        link_count=len(urls),
        shortener_links=shortener_links,
        html_to_text_ratio=html_to_text_ratio,
        subject_length=len(subject),
        exclamation_count=exclamation_count,
        triggers=triggers,
        warnings=warnings,
        tips=tips,
    )
