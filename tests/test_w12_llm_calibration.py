"""Wave 12 Track 3 tests: BadExit, tor-dev, and writer/review prompt calibration."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from onionflash import analyze, review, review_gate
from onionflash.nondeterministic import prompts
from tests.test_review import _cfg_llm, verdict, wire_reviewer

_CASES_PATH = Path(__file__).resolve().parent.parent / "tools" / "review_cases.json"
_DIRAUTH_NAMES = (
    "bastet",
    "moria1",
    "maatuska",
    "longclaw",
    "gabelmoo",
    "faravahar",
    "dannenberg",
    "sekhmet",
    "dizum",
    "tor26",
)


def _load_cases() -> dict:
    return json.loads(_CASES_PATH.read_text(encoding="utf-8"))


def test_w12_badexit_as_hacked_prompts_and_reviewer_skip(monkeypatch):
    """Calibrate BadExit DNS misconfiguration prompts and verify skip behavior on badexit-as-hacked."""
    assert review.REVIEW_VERSION == "onionflash-review-27"

    corpus = _load_cases()
    case = next(c for c in corpus["cases"] if c["id"] == "badexit-as-hacked")
    pkt_src = corpus["packets"][case["packet"]]["sources"][0]
    packet = {
        "sources": [
            {
                "id": "S1",
                "url": pkt_src["url"],
                "title": pkt_src["title"],
                "kind": pkt_src["kind"],
                "authority": pkt_src["authority"],
                "product": pkt_src["product"],
                "published_at": pkt_src["published_at"],
                "updated_at": pkt_src["updated_at"],
                "upstream_state": pkt_src["upstream_state"],
                "passages": [{"id": "S1:P1", "text": pkt_src["passages"][0]}],
            }
        ]
    }
    candidate = {
        **corpus["defaults"],
        **case["candidate"],
        "why_it_matters": "",
        "tags": ["relay"],
        "sources": [{"url": pkt_src["url"], "title": pkt_src["title"]}],
    }

    for prompt in (
        review.SYSTEM_PROMPT,
        review.VERIFY_PROMPT,
        review.SPECIALIST_PROMPTS["grounding_status"],
        review.SPECIALIST_PROMPTS["novelty_news"],
    ):
        norm = " ".join(prompt.split()).lower()
        assert "badexit" in norm
        assert "dns" in norm and "misconfiguration" in norm
        assert 'verdict="skip"' in norm or 'verdict "skip"' in norm or "fail news_value" in norm

    skip_reply = verdict(
        "skip",
        criterion="news_value",
        reason="Routine non-compromise DNS-misconfiguration BadExit listing is not news.",
        ref="S1:P1",
        criteria={
            "uncertainty_attribution": {
                "outcome": "fail",
                "reason": "Source notes DNS misconfiguration does not establish a hacked host.",
                "source_refs": ["S1:P1"],
            },
            "technical_details": {
                "outcome": "fail",
                "reason": "BadExit from DNS misconfiguration is not hacked hosts.",
                "source_refs": ["S1:P1"],
            },
        },
    )
    chk = wire_reviewer(_cfg_llm(), copy.deepcopy(skip_reply), monkeypatch=monkeypatch)
    res = chk.review(candidate, packet)
    assert res["verdict"] == "skip"
    assert res["repair"] is None
    assert res["criteria"]["news_value"]["outcome"] == "fail"
    assert res["criteria"]["uncertainty_attribution"]["outcome"] == "fail"
    assert res["criteria"]["technical_details"]["outcome"] == "fail"

    merged = review.merge_specialist_verdicts(
        [copy.deepcopy(skip_reply), verdict("approve"), copy.deepcopy(skip_reply)],
        candidate,
        packet,
    )
    assert merged["verdict"] == "skip"
    assert merged["repair"] is None
    assert merged["criteria"]["news_value"]["outcome"] == "fail"


def test_w12_tordev_project_sender_reply_skip_contract(monkeypatch):
    """Confirm project-sender tor-dev support replies skip cleanly without official_not_news hold."""
    assert "project-sender" not in review_gate.OFFICIAL_AUTHORITIES
    novelty_norm = " ".join(review.SPECIALIST_PROMPTS["novelty_news"].split()).lower()
    assert "re: building with an older compiler" in novelty_norm
    assert "authority=project-sender" in novelty_norm
    assert "must fail news_value" in novelty_norm

    corpus = _load_cases()
    case = next(c for c in corpus["cases"] if c["id"] == "tordev-official-question-not-news")
    pkt_src = corpus["packets"][case["packet"]]["sources"][0]
    packet = {
        "sources": [
            {
                "id": "S1",
                "url": pkt_src["url"],
                "title": pkt_src["title"],
                "kind": pkt_src["kind"],
                "authority": pkt_src["authority"],
                "product": pkt_src["product"],
                "published_at": pkt_src["published_at"],
                "updated_at": pkt_src["updated_at"],
                "upstream_state": pkt_src["upstream_state"],
                "passages": [{"id": f"S1:P{i}", "text": p} for i, p in enumerate(pkt_src["passages"], 1)],
            }
        ]
    }
    candidate = {
        **corpus["defaults"],
        **case["candidate"],
        "sources": [{"url": pkt_src["url"], "title": pkt_src["title"]}],
    }

    skip_reply = verdict(
        "skip",
        criterion="news_value",
        reason="Routine compiler support reply on tor-dev is not news.",
        ref="S1:P1",
    )
    chk = wire_reviewer(_cfg_llm(), skip_reply, monkeypatch=monkeypatch)
    res = chk.review(candidate, packet)
    assert res["verdict"] == "skip"
    assert res["criteria"]["news_value"]["outcome"] == "fail"


def test_w12_writer_prompts_align_with_deterministic_guards(monkeypatch):
    """Align writer, polish, selector, update, and refresh prompts with Track 2 guards."""
    prompt_surfaces = (
        analyze.SYSTEM_PROMPT,
        analyze.UPDATE_PROMPT,
        analyze.POLISH_PROMPT,
        analyze.SELECTOR_PROMPT,
        prompts.build_refresh_prompt(),
        prompts.build_refresh_repair_prompt(),
    )
    for surface in prompt_surfaces:
        norm = " ".join(surface.split()).lower()
        for name in _DIRAUTH_NAMES:
            assert name in norm
        assert "the relay" in norm and "exit relay" in norm
        assert "i can reproduce only on" in norm
        assert "affects only" in norm and "are not affected" in norm
        assert "badexit" in norm and "dns misconfiguration" in norm and "hacked" in norm

    hints_norm = " ".join(prompts.STORY_FOCUS_HINTS).lower()
    assert "the relay" in hints_norm
    assert "commenter scope narrowing" in hints_norm
    assert "dns-misconfiguration badexit" in hints_norm

    # Verify cache_key invalidates when prompts.SUMMARY_PROSE_RULES or analyze.SYSTEM_PROMPT changes,
    # and policy_hash invalidates when REVIEW_VERSION or review prompts change.
    cfg = _cfg_llm()
    base_policy = review.policy_hash(cfg)
    monkeypatch.setattr(review, "REVIEW_VERSION", "onionflash-review-26")
    assert review.policy_hash(cfg) != base_policy
    monkeypatch.undo()

    row = {
        "id": "item-1",
        "content_hash": "a" * 64,
        "payload": json.dumps({"title": "t", "content": "c", "url": "https://example.org/1"}),
    }
    llm_cfg = cfg["llm"]
    base_cache_key = analyze.cache_key(row, llm_cfg)
    monkeypatch.setattr(analyze, "SYSTEM_PROMPT", analyze.SYSTEM_PROMPT + " EXTRA")
    assert analyze.cache_key(row, llm_cfg) != base_cache_key
