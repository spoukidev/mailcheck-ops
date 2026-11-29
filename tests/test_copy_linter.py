from __future__ import annotations

from mailcheck.copy_linter import lint_copy


def test_clean_b2b_outreach_scores_high() -> None:
    res = lint_copy(
        subject="Quick question about Acme workflow ops",
        body="Hi Elena, noticed your team scaled webhook integrations this quarter. Open to a 10-minute chat?",
    )
    assert res.score >= 95
    assert res.triggers == []
    assert res.shortener_links == []
    assert res.exclamation_count == 0


def test_spam_heavy_email_flags_triggers_caps_shortener_and_html() -> None:
    res = lint_copy(
        subject="URGENT ACT NOW FREE GIFT 100% FREE!!!",
        body=(
            "<html><body><table><tr><td><div><span><b>GUARANTEED RESULTS!</b></span></div>"
            "Click <a href='http://bit.ly/deal'>here</a> and https://tinyurl.com/offer "
            "https://example.com/1 https://example.com/2</td></tr></table></body></html>"
        ),
    )
    assert res.score < 40
    assert len(res.triggers) >= 3
    assert len(res.shortener_links) == 2
    assert res.caps_ratio > 0.2
    assert res.exclamation_count >= 3
    assert len(res.tips) >= 3
