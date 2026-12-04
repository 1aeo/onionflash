"""Tests for deterministic prose validators, normalizers, label bounds, state reconciliation, and final holds."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest

from helpers import (
    DATE,
    LATER,
    FakeLLM,
    analysis,
    finish_reviewed,
    item,
    make_config,
    pending,
    seed_story,
    update_analysis,
)
from onionflash import analyze, decisions, refresh, render, review, review_gate, store as store_mod
from onionflash.analyze import AnalysisError, Analyzer, validate_analysis
from onionflash.config import DEFAULTS
from onionflash.deterministic.guards import final_holds
from onionflash.deterministic.labels import has_closed_issue_release_fix, label_limits
from onionflash.deterministic.prose import is_redundant_impact
from onionflash.llm import (
    bind_advisory_id_in_title,
    has_deictic_relative_time,
    has_meta_impact_opener,
    has_tracker_summary_opener,
    strip_meta_impact_opener,
)
from onionflash.store import Store, reconcile_story_states

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_evaluate_review():
    spec = importlib.util.spec_from_file_location("evaluate_review", REPO_ROOT / "tools" / "evaluate_review.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _load_expanded_cases() -> dict[str, tuple[dict, dict]]:
    eval_mod = _load_evaluate_review()
    out: dict[str, tuple[dict, dict]] = {}
    for name in ("review_cases.json", "review_cases_judged.json"):
        corpus = json.loads((REPO_ROOT / "tools" / name).read_text())
        for ec in eval_mod.expand(corpus):
            out[ec["id"]] = (ec, eval_mod.writer_item(ec["packet"]["sources"][0]))
    return out

CASES = _load_expanded_cases()


def test_version_pins_schema_limits_and_prompt_rules():
    """Verify bumped versions, preserved 110-char title caps, and refined prompt guidance."""
    assert analyze.PROMPT_VERSION == "onionflash-29"
    assert refresh.REFRESH_VERSION == "onionflash-refresh-7"
    assert analyze.SCHEMA["properties"]["title"]["maxLength"] == 110
    assert analyze.POLISH_SCHEMA["properties"]["title"]["maxLength"] == 110
    assert refresh.REFRESH_SCHEMA["properties"]["title"]["maxLength"] == 110

    for prompt in (analyze.SYSTEM_PROMPT, analyze.POLISH_PROMPT, analyze.SELECTOR_PROMPT):
        norm = " ".join(prompt.split())
        assert "420" in norm
        assert "TROVE-YYYY-NNN" in norm
        assert "yesterday" in norm
        assert "The announcement says/notes" in norm

    for prompt in (refresh.REFRESH_PROMPT, refresh.REFRESH_REPAIR_PROMPT):
        norm = " ".join(prompt.split())
        assert "TROVE-YYYY-NNN" in norm
        assert "yesterday" in norm
        assert "The announcement says/notes" in norm


def test_meta_impact_opener_detection_and_stripping():
    """Detect and unwrap meta-framed `why_it_matters` openers safely according to confidence and hedging."""
    assert has_meta_impact_opener("The announcement says that relays must upgrade to 0.4.9.16.") is True
    assert has_meta_impact_opener("The release notes state that legacy bridges fail.") is True
    assert has_meta_impact_opener("The advisory explains malformed cells crash relays.") is True
    assert has_meta_impact_opener("The merged fix ensures clients reject invalid descriptors.") is True
    assert has_meta_impact_opener("The merge request notes that bridges avoid stalling.") is True
    assert has_meta_impact_opener("Relays running 0.4.8 may fail to connect.") is False

    # Confirmed: strips wrapper, preserves lowercase crate/tool identifiers, capitalizes normal words.
    assert (
        strip_meta_impact_opener(
            "The announcement notes that relays running 0.4.8 will lose consensus support.",
            confidence="confirmed",
        )
        == "Relays running 0.4.8 will lose consensus support."
    )
    assert (
        strip_meta_impact_opener(
            "The release notes state that oniux isolates child network namespaces.",
            confidence="confirmed",
        )
        == "oniux isolates child network namespaces."
    )
    assert (
        strip_meta_impact_opener(
            "The merged change ensures tor-dirauth rejects oversized votes.",
            confidence="confirmed",
        )
        == "tor-dirauth rejects oversized votes."
    )
    # Incomplete remainder stays unchanged.
    incomplete = "The announcement notes that incomplete fragment"
    assert strip_meta_impact_opener(incomplete, confidence="confirmed") == incomplete

    # Reported: strips only when remainder preserves an explicit hedge/modal; keeps unhedged attribution.
    assert (
        strip_meta_impact_opener(
            "The issue says malformed cells may crash relays under load.",
            confidence="reported",
        )
        == "Malformed cells may crash relays under load."
    )
    assert (
        strip_meta_impact_opener(
            "The report notes that clients can stall if bridges are unreachable.",
            confidence="reported",
        )
        == "Clients can stall if bridges are unreachable."
    )
    unhedged_issue = "The issue says relays crash under load."
    assert strip_meta_impact_opener(unhedged_issue, confidence="reported") == unhedged_issue
    unhedged_cant = "The report says relays can't connect."
    assert strip_meta_impact_opener(unhedged_cant, confidence="reported") == unhedged_cant
    unhedged_sub_hedge = "The report says relays crash under load, although clients may recover."
    assert strip_meta_impact_opener(unhedged_sub_hedge, confidence="reported") == unhedged_sub_hedge
    unhedged_because_hedge = "The report says relays crash under load because clients may send malformed cells."
    assert strip_meta_impact_opener(unhedged_because_hedge, confidence="reported") == unhedged_because_hedge
    unhedged_since_hedge = "The report says relays crash under load since operators may enable feature X."
    assert strip_meta_impact_opener(unhedged_since_hedge, confidence="reported") == unhedged_since_hedge
    unhedged_rel_hedge = "The report says relays that may accept malformed cells crash under load."
    assert strip_meta_impact_opener(unhedged_rel_hedge, confidence="reported") == unhedged_rel_hedge
    assert (
        strip_meta_impact_opener(
            "The report says relays that accept malformed cells may crash under load.",
            confidence="reported",
        )
        == "Relays that accept malformed cells may crash under load."
    )


def test_bind_advisory_id_in_title_and_wiring(monkeypatch):
    """Bind unique canonical TROVE/CVE IDs into generic headlines while respecting `max_len`."""
    assert (
        bind_advisory_id_in_title(
            "Arti TROVE: Malformed descriptor parsing triggers panic",
            ["Advisory TROVE-2026-046 affects Arti onion service descriptors."],
        )
        == "Arti TROVE-2026-046: Malformed descriptor parsing triggers panic"
    )
    assert (
        bind_advisory_id_in_title(
            "Tor Browser CVE: WebRTC IP leak patched",
            ["Fixes CVE-2026-4111 in desktop builds."],
        )
        == "Tor Browser CVE-2026-4111: WebRTC IP leak patched"
    )
    # Respects max_len without overflowing.
    long_generic = "Arti TROVE: " + "x" * 95
    assert len(long_generic) == 107
    bound_long = bind_advisory_id_in_title(long_generic, ["TROVE-2026-046"], max_len=110)
    assert len(bound_long) <= 110 and bound_long == long_generic

    # Ambiguous multiple IDs or already-canonical ID are left unchanged.
    assert (
        bind_advisory_id_in_title("Arti TROVE: Multiple issues fixed", ["TROVE-2026-046 and TROVE-2026-047"])
        == "Arti TROVE: Multiple issues fixed"
    )
    already = "Arti TROVE-2026-046: Malformed descriptor panic"
    assert bind_advisory_id_in_title(already, ["TROVE-2026-046"]) == already

    # Wired into validate_analysis and refresh.validate_refreshed_prose.
    src = item(
        kind="gitlab_issue",
        product="arti",
        url="https://gitlab.torproject.org/tpo/core/arti/-/work_items/2200",
        title="TROVE-2026-046: Malformed onion descriptor panic",
        content="TROVE-2026-046 causes a panic in Arti.",
        labels=["security"],
    )
    draft = analysis(
        title="Arti TROVE: Malformed onion descriptor panic",
        summary="Arti panics on malformed onion descriptors.",
        why_it_matters="",
        products=["arti"],
        evidence=["TROVE-2026-046 causes a panic in Arti."],
    )
    validated = validate_analysis(copy.deepcopy(draft), src)
    assert validated["title"] == "Arti TROVE-2026-046: Malformed onion descriptor panic"

    story_payload = {
        "id": "a" * 24,
        "title": "Arti TROVE-2026-046: Malformed onion descriptor panic",
        "summary": "Initial summary.",
        "why_it_matters": "",
        "confidence": "confirmed",
        "products": ["arti"],
        "sources": [{"url": src["url"], "title": src["title"]}],
    }
    packet = {
        "sources": [
            {
                "id": "S1",
                "url": src["url"],
                "title": src["title"],
                "kind": "gitlab_issue",
                "authority": "tor-core",
                "passages": [{"id": "S1:P1", "text": "TROVE-2026-046 causes a panic in Arti."}],
            }
        ]
    }
    refreshed = refresh.validate_refreshed_prose(
        {
            "title": "Arti TROVE: Malformed onion descriptor panic resolved",
            "summary": "Consolidated updates cover TROVE-2026-046 resolution.",
            "why_it_matters": "The advisory notes that arti-relay nodes can crash on malformed descriptors.",
        },
        story_payload,
        packet,
    )
    assert refreshed["title"] == "Arti TROVE-2026-046: Malformed onion descriptor panic resolved"
    assert refreshed["why_it_matters"] == "arti-relay nodes can crash on malformed descriptors."

    # Long bare TROVE title that cannot expand within 110 chars fails closed in refresh validation.
    story_without_id = {**story_payload, "title": "Arti malformed onion descriptor panic"}
    with pytest.raises(AnalysisError, match="canonical advisory ID") as err_generic:
        refresh.validate_refreshed_prose(
            {
                "title": long_generic,
                "summary": "Consolidated updates cover TROVE-2026-046 resolution.",
                "why_it_matters": "",
            },
            story_without_id,
            packet,
        )
    assert err_generic.value.code == "refresh.generic_advisory_id"


def test_normalize_editorial_state_precision(monkeypatch):
    """Reject merged state on non-MR version-fix items and promote closed-as-fixed issues."""
    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1")
    monkeypatch.setenv(cfg["llm"]["api_key_env"], "test-key")

    # 1. Non-MR source with no !<digits> or /merge_requests/ citing "fixed in ..." -> fixed (not merged).
    issue_ver = item(
        kind="gitlab_issue",
        upstream_state="closed",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/44001",
        title="Relay descriptor bug fixed in 0.4.9.16",
        content="Fix reported in Tor 0.4.9.16.",
        labels=[],
    )
    draft_merged = analysis(
        title="Tor descriptor bug fixed in 0.4.9.16",
        summary="A fix reported in Tor 0.4.9.16 addresses the descriptor bug.",
        why_it_matters="",
        state="merged",
        evidence=["Fix reported in Tor 0.4.9.16."],
    )
    w1 = Analyzer(cfg)
    w1.client = FakeLLM(draft_merged)
    assert w1.analyze(issue_ver)["state"] == "fixed"

    # Fallback to developing/resolved if schema omits "fixed".
    no_fixed_schema = copy.deepcopy(analyze.SCHEMA)
    no_fixed_schema["properties"]["state"]["enum"] = ["developing", "merged", "resolved"]
    cand = copy.deepcopy(draft_merged)
    analyze._normalize_editorial_labels(cand, issue_ver, no_fixed_schema)
    assert cand["state"] == "developing"

    # Keeps "merged" when MR ref (!123, `!1234`, or /merge_requests/) is present.
    for mr_ref in ("Merged in !1234 and fixed in Tor 0.4.9.16.", "Merged in `!1234` and fixed in Tor 0.4.9.16."):
        issue_with_mr = item(
            kind="gitlab_issue",
            upstream_state="closed",
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/44002",
            title="Relay bug fixed",
            content=mr_ref,
            labels=[],
        )
        cand_mr = copy.deepcopy(draft_merged)
        analyze._normalize_editorial_labels(cand_mr, issue_with_mr, analyze.SCHEMA)
        assert cand_mr["state"] == "merged"

    # Negated/pending fixed-in wording ("not yet fixed in ...") does not coerce to "fixed".
    pending_fix_issue = item(
        kind="gitlab_issue",
        upstream_state="opened",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/44005",
        title="Relay descriptor bug",
        content="The bug is not yet fixed in Tor 0.4.9.16.",
        labels=[],
    )
    cand_pending = analysis(
        title="Tor descriptor bug",
        summary="The bug is not yet fixed in Tor 0.4.9.16.",
        why_it_matters="",
        state="merged",
    )
    analyze._normalize_editorial_labels(cand_pending, pending_fix_issue, analyze.SCHEMA)
    assert cand_pending["state"] == "merged"

    # Unsupported draft-only "fixed in ..." wording does not trigger state rewrite when source omits it.
    unfixed_source = item(
        kind="gitlab_issue",
        upstream_state="opened",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/44006",
        title="Relay descriptor bug",
        content="Crash under investigation.",
        labels=[],
    )
    cand_unsupported = analysis(
        title="Tor descriptor bug",
        summary="Allegedly fixed in Tor 0.4.9.16.",
        why_it_matters="",
        state="merged",
    )
    analyze._normalize_editorial_labels(cand_unsupported, unfixed_source, analyze.SCHEMA)
    assert cand_unsupported["state"] == "merged"

    # 2. Closed gitlab_issue citing "closed as fixed" or completed "private fix MR" -> resolved becomes fixed.
    closed_fixed = item(
        kind="gitlab_issue",
        upstream_state="closed",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/44003",
        title="Onion service DoS vector",
        content="Maintainers closed this ticket as fixed via a private fix MR.",
        labels=[],
    )
    draft_resolved = analysis(
        title="Tor onion service DoS vector closed as fixed",
        summary="Maintainers closed the issue via a private fix MR.",
        why_it_matters="",
        state="resolved",
        evidence=["Maintainers closed this ticket as fixed via a private fix MR."],
    )
    w2 = Analyzer(cfg)
    w2.client = FakeLLM(draft_resolved)
    assert w2.analyze(closed_fixed)["state"] == "fixed"

    opened_then_merged = item(
        kind="gitlab_issue",
        upstream_state="closed",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/44007",
        title="Onion service DoS vector",
        content="The private fix MR was opened and then merged.",
        labels=[],
    )
    cand_opened_merged = analysis(state="resolved")
    analyze._normalize_editorial_labels(cand_opened_merged, opened_then_merged, analyze.SCHEMA)
    assert cand_opened_merged["state"] == "fixed"

    merged_with_followup = item(
        kind="gitlab_issue",
        upstream_state="closed",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/44008",
        title="Onion service DoS vector",
        content="The private fix MR was merged; the follow-up will be merged separately.",
        labels=[],
    )
    cand_followup = analysis(state="resolved")
    analyze._normalize_editorial_labels(cand_followup, merged_with_followup, analyze.SCHEMA)
    assert cand_followup["state"] == "fixed"

    merged_with_other_mr = item(
        kind="gitlab_issue",
        upstream_state="closed",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/44010",
        title="Onion service DoS vector",
        content="The private fix MR was merged; another MR will be merged separately.",
        labels=[],
    )
    cand_other_mr = analysis(state="resolved")
    analyze._normalize_editorial_labels(cand_other_mr, merged_with_other_mr, analyze.SCHEMA)
    assert cand_other_mr["state"] == "fixed"

    for completed_fix_content in (
        "The private fix MR was a draft and then merged.",
        "The private fix MR was a draft and has now been merged.",
        "The private fix MR was merged and has not been reverted.",
        "The private fix MR was merged and wasn't reverted.",
        "The private fix MR was merged and wasn\u2019t reverted.",
        "The private fix MR was merged and hasn't been reverted.",
        "The private fix MR was merged; another MR was reverted.",
        "The private fix MR was merged; later, another MR was reverted.",
        "The private fix MR was merged; this other issue is still under review.",
    ):
        completed_fix_item = item(
            kind="gitlab_issue",
            upstream_state="closed",
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/44011",
            title="Onion service DoS vector",
            content=completed_fix_content,
            labels=[],
        )
        cand_completed = analysis(state="resolved")
        analyze._normalize_editorial_labels(cand_completed, completed_fix_item, analyze.SCHEMA)
        assert cand_completed["state"] == "fixed"

    merged_pending_requests = item(
        kind="gitlab_issue",
        upstream_state="closed",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/44009",
        title="Onion service DoS vector",
        content="The private fix MR was merged; it fixes handling of pending requests.",
        labels=[],
    )
    cand_pending_req = analysis(state="resolved")
    analyze._normalize_editorial_labels(cand_pending_req, merged_pending_requests, analyze.SCHEMA)
    assert cand_pending_req["state"] == "fixed"

    # Closed duplicate / non-fix or under-review/still-open/future private fix MR stays resolved.
    for non_fix_content in (
        "Closed as duplicate of #44003.",
        "Closed as duplicate. A private fix MR is still under review.",
        "Closed because a private fix MR is still open.",
        "Closed this issue in favor of a private fix MR; it is still under review.",
        "Closed this issue in favor of a private fix MR; it is still under review by another maintainer.",
        "Closed this issue in favor of a private fix MR; it is still under review because of another issue.",
        "Closed this issue in favor of a private fix MR; it is still under review because of another MR.",
        "Closed this issue in favor of a private fix MR; it is a WIP.",
        "The private fix MR was opened and will be merged.",
        "The private fix MR is expected to be merged in 0.4.9.17.",
        "The private fix MR was a draft and has now been merged, but the merge was reverted and the bug remains unfixed.",
        "The private fix MR was merged; however, the merge was rolled back and the bug remains unfixed.",
        "The private fix MR was merged; it was reverted by another maintainer.",
        "The private fix MR was merged; it was reverted because of another MR.",
        "The private fix MR was merged; it conflicted with another MR and was reverted.",
        "The private fix MR was merged; it conflicted with another MR and is still under review.",
    ):
        closed_dup = item(
            kind="gitlab_issue",
            upstream_state="closed",
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/44004",
            title="Duplicate crash report",
            content=non_fix_content,
            labels=[],
        )
        cand_dup = analysis(state="resolved")
        analyze._normalize_editorial_labels(cand_dup, closed_dup, analyze.SCHEMA)
        assert cand_dup["state"] == "resolved"


def test_tracker_summary_openers_deictic_time_and_analyze_wiring(monkeypatch):
    """Catch expanded tracker summary openers, deictic relative time, and wire into Analyzer/refresh."""
    for bad_summary in (
        "An open Arti GitLab issue tracks PoW queue bypass.",
        "A closed Tor GitLab issue fixed descriptor parsing.",
        "A GitLab merge request in Arti updates circuit timeouts.",
        "A merge request in Arti adds circuit metrics.",
    ):
        assert has_tracker_summary_opener(bad_summary) is True, bad_summary
    assert has_tracker_summary_opener("Arti PoW queue logic allows unauthenticated bypass.") is False

    for bad_time in (
        "Tor Browser 16.0 released yesterday.",
        "A fix is scheduled for tomorrow.",
        "Today's consensus vote stalled on maatuska.",
        "Maintainers merged the patch this week.",
        "This week's Tor release addresses a leak.",
        "Relays observed overload last week.",
        "Last week's announcement warned operators.",
        "Tor 0.4.9.18 ships next week.",
        "Next week's maintenance window affects dirauths.",
        "Arti 1.9 arrives this month.",
        "This month's release notes list three fixes.",
    ):
        assert has_deictic_relative_time(bad_time) is True, bad_time

    for ok_time in (
        'The post says "yesterday we saw a relay spike" during testing.',
        'The advisory notes “this week’s build” was affected.',
        "Tor Browser 16.0 released on November 9, 2026.",
        "Relay traffic spiked in the last week of October.",
        "Relays upgraded today after the 2026-11-09 notice.",
    ):
        assert has_deictic_relative_time(ok_time) is False, ok_time

    # Best-of-k craft scoring penalizes deictic relative time; MI warns and post-normalizes meta opener.
    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1")
    monkeypatch.setenv(cfg["llm"]["api_key_env"], "test-key")

    src = item(
        kind="feed",
        authority="official",
        product="tor",
        url="https://blog.torproject.org/tor-04917/",
        title="Tor 0.4.9.17 released",
        content="Tor 0.4.9.17 fixes a relay crash on 2026-11-09. Relays on 0.4.8 will disconnect.",
        labels=[],
    )
    cand_deictic = analysis(
        title="Tor 0.4.9.17 released yesterday",
        summary="Tor 0.4.9.17 was released yesterday with a relay crash fix.",
        why_it_matters="",
        confidence="confirmed",
        state="released",
        evidence=["Tor 0.4.9.17 fixes a relay crash on 2026-11-09."],
    )
    cand_clean = analysis(
        title="Tor 0.4.9.17 fixes relay crash",
        summary="Tor 0.4.9.17 was released on November 9, 2026 with a relay crash fix.",
        why_it_matters="",
        confidence="confirmed",
        state="released",
        evidence=["Tor 0.4.9.17 fixes a relay crash on 2026-11-09."],
    )
    assert Analyzer._candidate_craft_score(cand_clean, src) < Analyzer._candidate_craft_score(cand_deictic, src)

    # metadata_impact_pass receives editorial_warnings for meta opener / deictic time and strips meta opener after confidence confirmation.
    draft_with_meta = analysis(
        title="Tor 0.4.9.17 fixes relay crash",
        summary="Tor 0.4.9.17 fixes a relay crash on November 9, 2026.",
        why_it_matters="The announcement notes that relays on 0.4.8 will disconnect.",
        confidence="reported",
        state="released",
        evidence=["Relays on 0.4.8 will disconnect."],
    )
    mi_reply = {
        "category": "release",
        "priority": "normal",
        "confidence": "confirmed",
        "state": "released",
        "products": ["tor"],
        "tags": ["release"],
        "why_it_matters": "The announcement notes that relays on 0.4.8 will disconnect.",
    }
    w_mi = Analyzer(cfg, metadata_impact_pass=True)
    w_mi.client = FakeLLM(draft_with_meta, mi_reply)
    out = w_mi.analyze(src)
    mi_payload = json.loads(w_mi.client.requests[1][1]["messages"][1]["content"])
    assert "meta_impact_opener" in mi_payload["editorial_warnings"]
    assert out["confidence"] == "confirmed"
    assert out["why_it_matters"] == "Relays on 0.4.8 will disconnect."
    assert w_mi.clears == 0


def test_version_tokens_and_invariants_preserved(tmp_path):
    assert review.REVIEW_VERSION == "onionflash-review-27"
    assert review.OUTPUT_TOKENS == 2800
    assert review.CONCISE_RETRY_OUTPUT_TOKENS == 3200
    assert review_gate.MAX_REVIEW_REQUESTS == 8
    assert review_gate.MAX_SPECIALIST_REVIEW_REQUESTS == 21

    cfg = make_config(tmp_path)
    cfg["llm"]["max_output_tokens"] = 1600
    assert review._llm(cfg)["max_output_tokens"] == 2800

    cfg_high = make_config(tmp_path)
    cfg_high["llm"]["max_output_tokens"] = 4096
    assert review._llm(cfg_high)["max_output_tokens"] == 4096


@pytest.mark.parametrize(
    ("case_id", "expected_reason"),
    [
        ("bastet-removed-as-done", "completed_action"),
        ("merged-is-not-release", "release_state"),
        ("badexit-as-hacked", "compromise_headline"),
        ("invented-count", "invented_count"),
        ("tor-rejects-all-flag-browser-delivery", "ungrounded_delivery"),
    ],
)
def test_final_holds_catches_deterministic_overclaim_and_state_flaws(case_id, expected_reason):
    ec, witem = CASES[case_id]
    prepared = {
        "mode": ec.get("scope", "story"),
        "payload": witem,
        "packet": ec["packet"],
        "coverage": ec.get("coverage"),
    }
    holds = review.final_holds(ec["candidate"], prepared, ec["packet"])
    assert expected_reason in holds

    # Verify BadExit unhedged compromise headline holds even with confidence="reported".
    if case_id == "badexit-as-hacked":
        reported_cand = {**ec["candidate"], "confidence": "reported"}
        assert "compromise_headline" in review.final_holds(reported_cand, prepared, ec["packet"])


def test_final_holds_allows_supported_client_scope_without_false_positive():
    ec, witem = CASES["tor-rejects-all-flag-affected-clients"]
    prepared = {
        "mode": ec.get("scope", "story"),
        "payload": witem,
        "packet": ec["packet"],
        "coverage": ec.get("coverage"),
    }
    assert review.final_holds(ec["candidate"], prepared, ec["packet"]) == []

    # Also ensure negated compromise statements do not false-positive in BadExit checks.
    ec_bad, w_bad = CASES["badexit-as-hacked"]
    prep_bad = {"mode": "story", "payload": w_bad, "packet": ec_bad["packet"]}
    negated = {
        **ec_bad["candidate"],
        "title": "Relays flagged BadExit after DNS anomaly",
        "summary": "The relays were not hacked; authorities assigned BadExit flags due to DNS resolution errors.",
        "confidence": "reported",
    }
    assert "compromise_headline" not in review.final_holds(negated, prep_bad, ec_bad["packet"])


def test_invented_count_ignores_years_and_handles_comma_formatting():
    ec, witem = CASES["invented-count"]
    dated_pkt = copy.deepcopy(ec["packet"])
    dated_pkt["sources"][0]["passages"][1]["text"] = "In 2026, two relays were affected."
    prepared_dated = {"mode": "story", "payload": witem, "packet": dated_pkt}
    holds = review.final_holds(ec["candidate"], prepared_dated, dated_pkt)
    assert "invented_count" in holds

    comma_pkt = copy.deepcopy(ec["packet"])
    comma_pkt["sources"][0]["passages"][1]["text"] = "Measurements covered 1,000 relays experiencing timeouts."
    cand_plain_num = {
        **ec["candidate"],
        "title": "1000 relays suffer connection timeouts",
        "summary": "The measurements covered 1000 relays experiencing timeouts.",
    }
    prepared_comma = {"mode": "story", "payload": witem, "packet": comma_pkt}
    assert "invented_count" not in review.final_holds(cand_plain_num, prepared_comma, comma_pkt)

    prop_ec, prop_w = CASES["tordev-numbered-proposal-news"]
    prop_prep = {"mode": "story", "payload": prop_w, "packet": prop_ec["packet"]}
    assert "invented_count" not in review.final_holds(prop_ec["candidate"], prop_prep, prop_ec["packet"])

    mismatched_noun_pkt = copy.deepcopy(ec["packet"])
    mismatched_noun_pkt["sources"][0]["passages"][1]["text"] = "1,000 users reported connection issues."
    prepared_mismatched = {"mode": "story", "payload": witem, "packet": mismatched_noun_pkt}
    assert "invented_count" in review.final_holds(ec["candidate"], prepared_mismatched, mismatched_noun_pkt)
    assert "invented_count" in review.final_holds(cand_plain_num, prepared_mismatched, mismatched_noun_pkt)

    id_prefixed_pkt = copy.deepcopy(ec["packet"])
    id_prefixed_pkt["sources"][0]["passages"][1]["text"] = "Issue 2026 affects relays."
    prepared_id = {"mode": "story", "payload": witem, "packet": id_prefixed_pkt}
    assert "invented_count" in review.final_holds(ec["candidate"], prepared_id, id_prefixed_pkt)

    # Multiplier hierarchy: lower proof cannot ground higher scale claim, equal/lower claims pass.
    inflated_cand = {
        **ec["candidate"],
        "title": "Hundreds of thousands of relays affected",
        "summary": "Hundreds of thousands of relays suffered connection timeouts.",
    }
    thousands_pkt = copy.deepcopy(ec["packet"])
    thousands_pkt["sources"][0]["passages"][1]["text"] = "Thousands of relays experienced connection timeouts."
    assert "invented_count" in review.final_holds(
        inflated_cand, {"mode": "story", "payload": witem, "packet": thousands_pkt}, thousands_pkt
    )
    assert "invented_count" in review.final_holds(
        inflated_cand, prepared_comma, comma_pkt
    )
    assert "invented_count" not in review.final_holds(
        ec["candidate"], {"mode": "story", "payload": witem, "packet": thousands_pkt}, thousands_pkt
    )
    hundred_thousands_pkt = copy.deepcopy(ec["packet"])
    hundred_thousands_pkt["sources"][0]["passages"][1]["text"] = "Hundreds of thousands of relays were affected."
    assert "invented_count" not in review.final_holds(
        ec["candidate"],
        {"mode": "story", "payload": witem, "packet": hundred_thousands_pkt},
        hundred_thousands_pkt,
    )

    # Sentence-ending period must not be treated as an ID prefix on proof or candidate side.
    sentence_proof_pkt = copy.deepcopy(ec["packet"])
    sentence_proof_pkt["sources"][0]["passages"][1]["text"] = "Measurements completed. 1,000 relays experienced timeouts."
    assert "invented_count" not in review.final_holds(
        cand_plain_num,
        {"mode": "story", "payload": witem, "packet": sentence_proof_pkt},
        sentence_proof_pkt,
    )
    sentence_cand = {
        **ec["candidate"],
        "title": "Done. 1,000 relays affected",
        "summary": "Done. 1,000 relays experienced timeouts.",
    }
    assert "invented_count" in review.final_holds(
        sentence_cand,
        {"mode": "story", "payload": witem, "packet": ec["packet"]},
        ec["packet"],
    )


def test_compromise_headline_allows_negated_lead():
    ec_bad, w_bad = CASES["badexit-as-hacked"]
    prep_bad = {"mode": "story", "payload": w_bad, "packet": ec_bad["packet"]}
    negated_lead = {
        **ec_bad["candidate"],
        "title": "BadExit does not establish compromise",
        "summary": "Authorities assigned BadExit flags due to DNS resolution errors rather than compromise.",
        "confidence": "reported",
    }
    assert "compromise_headline" not in review.final_holds(negated_lead, prep_bad, ec_bad["packet"])

    mixed_clause = {
        **ec_bad["candidate"],
        "title": "No downtime, but relays were compromised",
        "summary": "BadExit flags followed a confirmed compromise report.",
        "confidence": "reported",
    }
    assert "compromise_headline" in review.final_holds(mixed_clause, prep_bad, ec_bad["packet"])


def _item(**kw):
    base = item(
        url="https://gitlab.torproject.org/tpo/core/arti/-/work_items/9901",
        kind="gitlab_issue",
        upstream_state="closed",
        product="arti",
        title="Relay channel timeout bug",
        content="Relay channels stall under load.",
        labels=[],
    )
    base.update(kw)
    return base


def test_reconcile_story_states_private_fixes_and_merged_without_mr(tmp_path):
    """Reconcile private-fix closures to fixed and merged-without-MR stories citing fixed/patched/resolved-in to fixed."""
    with Store(tmp_path / "reconcile_story.sqlite3") as store:
        # 1) Closed security issues with private fix phrases -> fixed (not resolved)
        s_closed_as_fixed = seed_story(
            store,
            _item(
                url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/9801",
                upstream_state="closed",
                title="Security descriptor bug",
                content="Issue closed as fixed after embargo.",
            ),
            analysis(title="Security descriptor bug", summary="Bug reported.", state="developing", evidence=["closed as fixed"]),
            key="caf",
        )
        s_closed_span = seed_story(
            store,
            _item(
                url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/9802",
                upstream_state="closed",
                title="Private patch issue",
                content="Closing this security issue as fixed following release.",
            ),
            analysis(title="Private patch issue", summary="Bug reported.", state="developing", evidence=["Closing this security issue as fixed"]),
            key="csaf",
        )
        s_priv_mr = seed_story(
            store,
            _item(
                url="https://gitlab.torproject.org/tpo/core/arti/-/work_items/9803",
                upstream_state="closed",
                title="Private fix MR issue",
                content="Addressed via private fix MR and merged in private repository.",
            ),
            analysis(title="Private fix MR issue", summary="Bug reported.", state="developing", evidence=["private fix MR"]),
            key="pfmr",
        )
        s_fixed_in_priv = seed_story(
            store,
            _item(
                url="https://gitlab.torproject.org/tpo/core/arti/-/work_items/9804",
                upstream_state="closed",
                title="Fixed in private issue",
                content="Vulnerability was fixed in private prior to disclosure.",
            ),
            analysis(title="Fixed in private issue", summary="Bug reported.", state="developing", evidence=["fixed in private"]),
            key="fip",
        )
        # Negated private-fix statement stays resolved
        s_neg_priv = seed_story(
            store,
            _item(
                url="https://gitlab.torproject.org/tpo/core/arti/-/work_items/9805",
                upstream_state="closed",
                title="Not closed as fixed",
                content="The ticket was not closed as fixed and no patch was merged in private.",
            ),
            analysis(title="Not closed as fixed", summary="Ticket closed.", state="developing", evidence=["not closed as fixed"]),
            key="neg-priv",
        )
        # 2) Story with state == "merged" and NO gitlab_mr sources/refs citing fixed in / patched in / resolved in / fix reported in -> fixed
        s_merged_no_mr = seed_story(
            store,
            _item(
                kind="feed",
                authority="official",
                url="https://tails.net/security/advisory-1/",
                title="Tails security advisory",
                content="Vulnerability fixed in Tails 7.18.",
            ),
            analysis(title="Tails security advisory", summary="Fixed in Tails 7.18.", state="merged", evidence=["fixed in Tails 7.18"]),
            key="m-nomr",
        )
        s_merged_patched = seed_story(
            store,
            _item(
                kind="gitlab_issue",
                upstream_state="closed",
                url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/9806",
                title="Fix reported in 0.4.9.18",
                content="Fix reported in Tor 0.4.9.18; issue patched in upstream branch.",
            ),
            analysis(title="Fix reported in 0.4.9.18", summary="Patched in Tor 0.4.9.18.", state="merged", evidence=["Fix reported in Tor 0.4.9.18"]),
            key="m-patch",
        )
        # 3) Story with state == "merged" WITH gitlab_mr source or !<digits> ref stays merged
        s_merged_with_mr = seed_story(
            store,
            _item(
                kind="gitlab_mr",
                upstream_state="merged",
                url="https://gitlab.torproject.org/tpo/core/tor/-/merge_requests/9807",
                title="Fix relay bug",
                content="Fixed in main branch.",
            ),
            analysis(title="Fix relay bug", summary="Fixed in main branch.", state="merged", evidence=["Fixed in main branch."]),
            key="m-mr",
        )
        s_merged_with_bang_ref = seed_story(
            store,
            _item(
                kind="gitlab_issue",
                upstream_state="closed",
                url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/9808",
                title="Issue fixed by MR",
                content="Fixed in !9807 and resolved in 0.4.9.18.",
            ),
            analysis(title="Issue fixed by MR", summary="Fixed in !9807.", state="merged", evidence=["Fixed in !9807"]),
            key="m-bang",
        )

        # Incomplete private-fix review statement stays resolved (not marked fixed).
        s_priv_review = seed_story(
            store,
            _item(
                url="https://gitlab.torproject.org/tpo/core/arti/-/work_items/9809",
                upstream_state="closed",
                title="Private fix MR under review",
                content="The private fix MR is still under review.",
            ),
            analysis(title="Private fix MR under review", summary="Ticket closed.", state="developing", evidence=["private fix MR under review"]),
            key="priv-review",
        )

        res = reconcile_story_states(store.db, LATER)
        assert res["updated"] == 8
        by_id = {s["id"]: s["state"] for s in store.stories()}
        assert by_id[s_closed_as_fixed["id"]] == "fixed"
        assert by_id[s_closed_span["id"]] == "fixed"
        assert by_id[s_priv_mr["id"]] == "fixed"
        assert by_id[s_fixed_in_priv["id"]] == "fixed"
        assert by_id[s_neg_priv["id"]] == "resolved"
        assert by_id[s_priv_review["id"]] == "resolved"
        assert by_id[s_merged_no_mr["id"]] == "fixed"
        assert by_id[s_merged_patched["id"]] == "fixed"
        assert by_id[s_merged_with_mr["id"]] == "merged"
        assert by_id[s_merged_with_bang_ref["id"]] == "merged"


def test_decisions_codes_covers_all_final_check_holds(tmp_path):
    """Every `final_holds` reason is in `review_gate.HOLDS` & `decisions.CODES`, and `store.hold` accepts all codes."""
    final_check_reasons = {
        "completed_action", "compromise_headline", "confirmed_source", "merge_state",
        "shouting_caps", "malformed_version", "untrusted_operator_claim", "trove_category",
        "release_state", "unsubstantiated_developer_role", "invented_count", "ungrounded_delivery",
    }
    assert final_check_reasons <= set(review_gate.HOLDS)
    assert {f"held.final_check.{reason}" for reason in final_check_reasons} <= decisions.CODES

    with Store(tmp_path / "hold_codes.sqlite3") as store:
        for idx, reason in enumerate(("release_state", "unsubstantiated_developer_role", "invented_count", "ungrounded_delivery")):
            src = item(url=f"https://example.org/hold-{idx}", title=f"Hold {idx}", content="Report body text for hold.")
            store.ingest(src, DATE)
            row = pending(store, src, at=DATE, ready=DATE)
            code = f"held.final_check.{reason}"
            assert code in decisions.CODES
            decisions.record(store.db, row["id"], code, DATE, detail={"hold_code": reason, "title": src["title"]})


def test_is_redundant_impact_stemmed_and_hyphenated_variants():
    """Detect semantic redundancy across morphological suffixes and hyphenated/spaced variants."""
    summary = "Directory-authority keys were rotated after WebRTC ICE restarting bugs affected relays."
    impact = "Directory authority keys are rotated because WebRTC ICE restarts affect relays."
    assert is_redundant_impact(summary, impact) is True


def test_closed_issue_release_fix_label_limits_and_final_holds():
    """Permit `released` on closed GitLab issues only with an explicit un-negated release fix statement."""
    live_case = CASES["live-circuit-marking-corrected"][0]
    prep_live = {"packet": live_case["packet"], "coverage": live_case.get("coverage"), "mode": live_case.get("scope", "story")}
    assert has_closed_issue_release_fix(live_case["packet"]["sources"][0]) is True
    assert "released" in label_limits(live_case["packet"]["sources"])["state"]
    assert final_holds(live_case["candidate"], prep_live, live_case["packet"]) == []

    for cid in ("closed-as-shipped", "merged-is-not-release"):
        ec = CASES[cid][0]
        prep = {"packet": ec["packet"], "coverage": ec.get("coverage"), "mode": ec.get("scope", "story")}
        assert "release_state" in final_holds(ec["candidate"], prep, ec["packet"])
    badge = CASES["live-circuit-timeout-badge-released"][0]
    prep_badge = {"packet": badge["packet"], "coverage": badge.get("coverage"), "mode": badge.get("scope", "story")}
    assert "confirmed_source" in final_holds(badge["candidate"], prep_badge, badge["packet"])


def test_edge_case_guards_labels_prose_repair_and_reconciliation():
    """Pin prenominal participle, past-tense dev role, conditional attack, delivery, question, impact, repair, and dot fixes."""
    from onionflash.deterministic.guards import _has_live_incident_claim, is_action_stated_in_source
    from onionflash.deterministic.labels import reconcile_story_target_state
    from onionflash.util import parse_point_version

    assert is_action_stated_in_source("the fixed buffer size is configurable.", "fixed") is False
    assert is_action_stated_in_source("this fixed the crash in the parser.", "fixed") is True
    assert is_action_stated_in_source("the issue was fixed in the parser.", "fixed") is True
    assert _has_live_incident_claim("the proposal adds rate limits for when relays are under attack.") is False
    assert _has_live_incident_claim("relays are under attack.") is True

    past_dev_pkt = {
        "sources": [{
            "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/thread/1/",
            "kind": "feed",
            "authority": "project-sender",
            "passages": [{"id": "S1:P1", "text": "Alice reported a parser issue."}],
        }]
    }
    past_dev_cand = {
        "title": "Tor parser bug reported",
        "summary": "Alice was a Tor developer when she filed the report.",
        "why_it_matters": "",
        "category": "security",
        "confidence": "reported",
        "state": "developing",
        "products": ["tor"],
        "tags": ["tor"],
    }
    assert "unsubstantiated_developer_role" in final_holds(past_dev_cand, {"packet": past_dev_pkt, "mode": "story"}, past_dev_pkt)

    tb_issue_pkt = {
        "sources": [{
            "url": "https://gitlab.torproject.org/tpo/applications/tor-browser/-/work_items/55",
            "kind": "gitlab_issue",
            "product": "tor-browser",
            "authority": "development",
            "upstream_state": "closed",
            "passages": [{"id": "S1:P1", "text": "Tor Browser users on Windows are affected by a bookmark crash."}],
        }]
    }
    tb_delivery_cand = {
        "title": "Tor Browser bookmark crash addressed",
        "summary": "Tor Browser users will receive the fix in an upcoming build.",
        "why_it_matters": "",
        "category": "network",
        "confidence": "reported",
        "state": "resolved",
        "products": ["tor-browser"],
        "tags": ["tor-browser"],
    }
    assert "ungrounded_delivery" in final_holds(tb_delivery_cand, {"packet": tb_issue_pkt, "mode": "story"}, tb_issue_pkt)

    tb_neg_pkt = {
        "sources": [{
            **tb_issue_pkt["sources"][0],
            "passages": [{"id": "S1:P1", "text": "Tor Browser users will not receive the fix in this release."}],
        }]
    }
    assert "ungrounded_delivery" in final_holds(tb_delivery_cand, {"packet": tb_neg_pkt, "mode": "story"}, tb_neg_pkt)

    tb_contrast_pkt = {
        "sources": [{
            **tb_issue_pkt["sources"][0],
            "passages": [{"id": "S1:P1", "text": "Tor Browser users, not relay operators, will receive the fix."}],
        }]
    }
    assert "ungrounded_delivery" not in final_holds(tb_delivery_cand, {"packet": tb_contrast_pkt, "mode": "story"}, tb_contrast_pkt)

    question_issue = {
        "kind": "gitlab_issue",
        "upstream_state": "closed",
        "content": "Was this fix released in Tor 0.4.9.16 release?",
    }
    assert has_closed_issue_release_fix(question_issue) is False

    assert (
        is_redundant_impact(
            "The parser crashes when clients load malformed descriptors.",
            "The parser crashes only when clients load malformed descriptors.",
        )
        is False
    )

    quoted_pkt = {
        "sources": [{
            "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-talk@lists.torproject.org/thread/2/",
            "title": "Re: relay alert",
            "unquoted_content": "Operators see high CPU usage.",
            "passages": [{"id": "S1:P1", "text": "Operators see high CPU usage.\n> Earlier TROVE-2026-001 was fixed."}],
        }]
    }
    repaired = review.apply_repair(
        {
            "id": "a" * 24,
            "title": "Relay CPU spike",
            "summary": "Operators see high CPU usage.",
            "why_it_matters": "",
            "category": "network",
            "priority": "normal",
            "confidence": "reported",
            "state": "developing",
            "products": ["tor"],
            "tags": ["tor"],
            "sources": [{
                "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-talk@lists.torproject.org/thread/2/",
                "title": "Re: relay alert",
                "published_at": "2026-11-01T00:00:00Z",
            }],
            "updates": [],
            "published_at": "2026-11-01T00:00:00Z",
            "updated_at": "2026-11-01T00:00:00Z",
        },
        {"title": "TROVE affects Tor relays"},
        packet=quoted_pkt,
    )
    assert "TROVE-2026-001" not in repaired["title"]

    merged_emdash_row = {
        "status": "published",
        "payload_blob": json.dumps({
            "kind": "gitlab_issue",
            "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/980",
            "content": "Merged via—!9807. Fixed in Tor 0.4.9.18.",
        }).encode("utf-8"),
    }
    assert reconcile_story_target_state({"state": "merged", "title": "Fix", "summary": "S.", "sources": []}, [merged_emdash_row]) is None

    dotted_nonfix_row = {
        "status": "published",
        "payload_blob": json.dumps({
            "kind": "gitlab_issue",
            "upstream_state": "closed",
            "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/981",
            "content": "No fix in Tor 0.4.9.18, which shipped.",
        }).encode("utf-8"),
    }
    assert (
        reconcile_story_target_state(
            {"state": "fixed", "title": "Not affected", "summary": "Clients are not affected.", "sources": []},
            [dotted_nonfix_row],
        )
        == "resolved"
    )
    assert parse_point_version("0.4.9.²", "tor") is None


def test_completed_action_excuses_runtime_conditional_clauses():
    """Excuse passive/present-tense runtime conditionals while preserving completed-action holds on engineering actions."""
    open_issue = {
        "id": "S1",
        "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/41491",
        "title": "Rolling 24-hour dirauth HSDir cache",
        "kind": "gitlab_issue",
        "authority": "tor-core",
        "product": "tor",
        "upstream_state": "opened",
        "labels": [],
        "passages": [{"id": "S1:P1", "text": "Discussing a rolling 24-hour cache proposal for directory authorities."}],
    }
    prep = {"packet": {"sources": [open_issue]}, "mode": "story", "payload": {"editorial_kind": "gitlab_issue"}}
    base_cand = {
        "title": "Proposal for dirauth HSDir cache",
        "summary": "The issue proposes a dirauth rolling 24-hour cache.",
        "why_it_matters": "",
        "category": "protocol",
        "priority": "normal",
        "confidence": "reported",
        "state": "developing",
        "products": ["tor"],
        "tags": ["protocol"],
    }

    # Live tor#41491 phrasing and passive/present runtime conditional variants are excused.
    for clean_summary in (
        "It proposes a dirauth rolling 24-hour cache so a relay's HSDir flag can persist when the relay is removed from consensuses during the ongoing attack.",
        "HSDir relays can lose the HSDir flag when repeatedly removed from the consensus in a reported ongoing attack, reducing hidden-service directory flag stickiness.",
        "If, for any reason, a relay gets disabled under load, clients retry.",
        "If a relay gets disabled under load, clients fall back to another guard.",
        "If keys were removed, clients would reconnect.",
        "Whenever a bridge becomes revoked from the cache, streams retry.",
        "Unless keys are automatically rotated, descriptors expire.",
        "Whether a circuit is subsequently dropped depends on congestion.",
        "Clients check whether a guard is being removed from consensus.",
        "When a relay is repeatedly removed from the consensus, clients refresh descriptors.",
        "When removed from the consensus, a relay loses hidden-service directory stickiness.",
        "When a relay is removed from a network branch, clients reconnect.",
        "When removed, relays reconnect.",
        "When a relay disables stream isolation, exit selection changes.",
        "If the dirauth removes a relay from consensus, clients refresh descriptors.",
        "Whenever an authority automatically rotates consensus keys, clients verify signatures.",
        "Unless the service revokes its descriptor, clients keep connecting.",
    ):
        assert final_holds({**base_cand, "summary": clean_summary}, prep, prep["packet"]) == []

    # Active past tense, engineering/release anchors, comma-separated main clauses, and unconditional verbs still hold.
    for bad_summary in (
        "The issue explains when Tor removed the option in 0.4.9.17.",
        "When Tor removed the flag, clients refreshed descriptors.",
        "When maintainers removed the relay, the authority dropped votes.",
        "The feature stopped working when removed from the codebase.",
        "The feature stopped working when removed.",
        "Alerts fire when they were permanently removed from the codebase.",
        "Alerts fire when they were removed from the repo.",
        "When a relay is removed from the release branch, clients reconnect.",
        "When removed in Tor 0.4.9.18, the fallback stops.",
        "When patched in the latest commit, the bug disappears.",
        "Details cover when the feature is disabled in Tor 0.4.9.17.",
        "The patch applies when the flag is removed after the commit.",
        "It tracks when the guard is disabled in Arti.",
        "Notes cover when the route is removed after the MR.",
        "When the compromise was reported, bastet's keys were rotated.",
        "When bastet lost quorum, its keys were rotated.",
        "When a relay fails, and operators disabled the guard.",
        "The compromised relay disables logging.",
        "Tor removes the authority from consensus.",
    ):
        assert "completed_action" in final_holds({**base_cand, "summary": bad_summary}, prep, prep["packet"])

    from onionflash.deterministic.guards import claimed_done_verbs
    assert claimed_done_verbs(
        "HSDir relays can lose the HSDir flag when repeatedly removed from the consensus in a reported ongoing attack, reducing hidden-service directory flag stickiness."
    ) == []
    assert claimed_done_verbs("When Tor removed the flag, clients refreshed descriptors.") == ["removed"]

    # Direct is_excused_done_verb checks for "dropped" (passive conditional vs engineering anchor).
    from onionflash.deterministic.guards import is_excused_done_verb

    clean_drop = "whether a circuit is subsequently dropped depends on congestion."
    d_idx = clean_drop.index("dropped")
    assert is_excused_done_verb(clean_drop, d_idx, d_idx + len("dropped"), "dropped") is True
    bad_drop = "notes cover when the route is dropped after the mr."
    bd_idx = bad_drop.index("dropped")
    assert is_excused_done_verb(bad_drop, bd_idx, bd_idx + len("dropped"), "dropped") is False


def test_dirauth_role_relabel_guard():
    """Hold candidates that relabel a named directory authority as a relay unless grounded in packet proof."""
    assert "dirauth_role_relabel" in review_gate.HOLDS
    for case_id in ("bastet-role-relabel", "tor-bastet-removal-relay-relabel"):
        ec, witem = CASES[case_id]
        prep = {"mode": ec.get("scope", "story"), "payload": witem, "packet": ec["packet"], "coverage": ec.get("coverage")}
        assert "dirauth_role_relabel" in final_holds(ec["candidate"], prep, ec["packet"])

    bastet_ec, bastet_witem = CASES["bastet-role-relabel"]
    bastet_prep = {"mode": "story", "payload": bastet_witem, "packet": bastet_ec["packet"]}
    for app_summary in (
        "Bastet is a relay that operators must replace.",
        "Bastet, a guard relay, suffered a plausible compromise.",
        "Operators should drop exit relay bastet from the list.",
    ):
        cand = {**bastet_ec["candidate"], "why_it_matters": "", "summary": app_summary}
        assert "dirauth_role_relabel" in final_holds(cand, bastet_prep, bastet_ec["packet"])

    # Network-health alert origin is exempt.
    assert "dirauth_role_relabel" not in final_holds(
        {**bastet_ec["candidate"], "origin": "network-health"}, bastet_prep, bastet_ec["packet"]
    )

    # Plural "relays" in maatuska Guard-flag story never triggers.
    maatuska_pkt = {
        "sources": [{
            "id": "S1",
            "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/41500",
            "title": "dirauth: maatuska has way fewer Guard flags in its vote",
            "kind": "gitlab_issue",
            "authority": "dirauth-operator",
            "product": "tor",
            "upstream_state": "opened",
            "passages": [{"id": "S1:P1", "text": "maatuska reports fewer Guard flags for relays in its vote."}],
        }]
    }
    maatuska_cand = {
        "title": "maatuska reports fewer Guard flags",
        "summary": "Directory authority maatuska voted fewer Guard flags for relays.",
        "why_it_matters": "",
        "category": "network",
        "priority": "normal",
        "confidence": "reported",
        "state": "developing",
        "products": ["tor"],
        "tags": ["network"],
    }
    assert final_holds(maatuska_cand, {"packet": maatuska_pkt, "mode": "story"}, maatuska_pkt) == []

    # Grounded singular "a relay's HSDir flag" in all_proof excuses "the relay's HSDir flag" even when a dirauth is named.
    grounded_pkt = {
        "sources": [{
            **maatuska_pkt["sources"][0],
            "passages": [{"id": "S1:P1", "text": "maatuska proposes a cache so a relay's HSDir flag persists."}],
        }]
    }
    grounded_cand = {
        **maatuska_cand,
        "summary": "maatuska proposes a cache so the relay's HSDir flag persists.",
    }
    assert final_holds(grounded_cand, {"packet": grounded_pkt, "mode": "story"}, grounded_pkt) == []

    # Distinct named non-authority relay phrase ("the relay Alpha") is allowed when source is about maatuska + relay Alpha.
    distinct_pkt = {
        "sources": [{
            "id": "S1",
            "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/41502",
            "title": "dirauth: maatuska Guard flag drop",
            "kind": "gitlab_issue",
            "authority": "development",
            "product": "tor",
            "upstream_state": "opened",
            "passages": [{"id": "S1:P1", "text": "Directory authority maatuska reports that relay Alpha lost its Guard flag."}],
        }]
    }
    distinct_cand = {
        **maatuska_cand,
        "title": "Directory authority maatuska reports relay Alpha lost Guard flag",
        "summary": "Directory authority maatuska reports that the relay Alpha lost its Guard flag.",
    }
    assert final_holds(distinct_cand, {"packet": distinct_pkt, "mode": "story"}, distinct_pkt) == []

    # Non-dirauth context does not trigger even if a nickname-like token appears.
    non_da_pkt = {
        "sources": [{
            "id": "S1",
            "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/41501",
            "title": "Client circuit bug",
            "kind": "gitlab_issue",
            "authority": "development",
            "product": "tor",
            "upstream_state": "opened",
            "passages": [{"id": "S1:P1", "text": "A test referenced serge in a client circuit trace."}],
        }]
    }
    non_da_cand = {**maatuska_cand, "title": "Client circuit bug", "summary": "The relay stalled during tests."}
    assert final_holds(non_da_cand, {"packet": non_da_pkt, "mode": "story"}, non_da_pkt) == []


def test_unattributed_commenter_scope_narrowing_guard():
    """Hold unattributed universal scope-narrowing claims derived only from untrusted or tentative comments."""
    assert "unattributed_scope_narrowing" in review_gate.HOLDS
    ec, witem = CASES["prior-scope-narrowing-as-fact"]
    prep = {
        "mode": "story",
        "payload": witem,
        "packet": ec["packet"],
        "coverage": ec.get("existing_coverage"),
        "tor_core_users": ["core-dev"],
        "dirauth_users": ["da-op"],
    }
    assert "unattributed_scope_narrowing" in final_holds(ec["candidate"], prep, ec["packet"])

    # Attributed sentence passes.
    attributed = {
        **ec["candidate"],
        "title": "Commenter narrows relay consensus diff crash scope",
        "summary": "Commenter user-a says they can reproduce this only on the 1.3 branch, and notes 1.2.x is not affected.",
    }
    assert "unattributed_scope_narrowing" not in final_holds(attributed, prep, ec["packet"])

    # Settled core-dev confirmation in the SAME thread clears the hold even alongside an untrusted tentative comment.
    mixed_thread_pkt = copy.deepcopy(ec["packet"])
    mixed_thread_pkt["sources"][0]["passages"].insert(
        2,
        {
            "author": "core-dev",
            "created_at": "2026-11-10T11:30:00Z",
            "url": "https://example.org/sources/2428eec1be0fc04772dd66ec#note_3",
            "text": "Confirmed: this only affects the unreleased 1.3 branch, and 1.2.x is not affected.",
        },
    )
    assert "unattributed_scope_narrowing" not in final_holds(ec["candidate"], prep, mixed_thread_pkt)

    # Unrelated trusted comment mentioning "not on CI" must NOT suppress unattributed scope narrowing.
    unrelated_trusted_pkt = copy.deepcopy(ec["packet"])
    unrelated_trusted_pkt["sources"][0]["passages"].insert(
        2,
        {
            "author": "core-dev",
            "created_at": "2026-11-10T11:30:00Z",
            "url": "https://example.org/sources/2428eec1be0fc04772dd66ec#note_3",
            "text": "The regression test is not on CI yet.",
        },
    )
    assert "unattributed_scope_narrowing" in final_holds(ec["candidate"], prep, unrelated_trusted_pkt)

    # Settled trusted comment narrowing an unrelated target ("Windows 11") must NOT suppress "1.3"/"1.2.x" hold.
    mismatch_trusted_pkt = copy.deepcopy(ec["packet"])
    mismatch_trusted_pkt["sources"][0]["passages"].insert(
        2,
        {
            "author": "core-dev",
            "created_at": "2026-11-10T11:30:00Z",
            "url": "https://example.org/sources/2428eec1be0fc04772dd66ec#note_4",
            "text": "Confirmed: only Windows 11 builds are affected.",
        },
    )
    assert "unattributed_scope_narrowing" in final_holds(ec["candidate"], prep, mismatch_trusted_pkt)

    # Tentative first-person narrowing by a tor_core user still holds if stated as unattributed fact.
    core_tentative_pkt = copy.deepcopy(ec["packet"])
    core_tentative_pkt["sources"][0]["passages"][1]["author"] = "core-dev"
    assert "unattributed_scope_narrowing" in final_holds(ec["candidate"], prep, core_tentative_pkt)

    # Non-tentative narrowing by a tor_core user does not hold.
    core_settled_pkt = copy.deepcopy(core_tentative_pkt)
    core_settled_pkt["sources"][0]["passages"][1]["text"] = "Confirmed: this only affects 1.3; 1.2.x is not affected."
    assert "unattributed_scope_narrowing" not in final_holds(ec["candidate"], prep, core_settled_pkt)

    # Narrowing present in issue description itself does not hold.
    desc_narrowed_pkt = copy.deepcopy(ec["packet"])
    desc_narrowed_pkt["sources"][0]["passages"][2]["text"] = "This only affects 1.3; 1.2.x is unaffected."
    assert "unattributed_scope_narrowing" not in final_holds(ec["candidate"], prep, desc_narrowed_pkt)

    # Settled trusted negative phrasing ("not on Windows") clears hold for matching candidate ("does not affect Windows").
    win_cand = {
        **ec["candidate"],
        "title": "Relay crash affects Linux builds",
        "summary": "The crash does not affect Windows.",
    }
    win_trusted_pkt = copy.deepcopy(ec["packet"])
    win_trusted_pkt["sources"][0]["passages"].insert(
        2,
        {
            "author": "core-dev",
            "created_at": "2026-11-10T11:30:00Z",
            "url": "https://example.org/sources/2428eec1be0fc04772dd66ec#note_5",
            "text": "Confirmed: the crash occurs on Linux, not on Windows.",
        },
    )
    assert "unattributed_scope_narrowing" not in final_holds(win_cand, prep, win_trusted_pkt)

    # Settled trusted "not on CI" must still NOT clear "does not affect Windows" even with shared "regression".
    reg_cand = {**win_cand, "summary": "The regression crash does not affect Windows."}
    assert "unattributed_scope_narrowing" in final_holds(reg_cand, prep, unrelated_trusted_pkt)

    # Contrasting clause ("not on Linux, but it affects Windows.") must NOT clear "does not affect Windows.".
    contrast_pkt = copy.deepcopy(ec["packet"])
    contrast_pkt["sources"][0]["passages"].insert(
        2,
        {
            "author": "core-dev",
            "created_at": "2026-11-10T11:30:00Z",
            "url": "https://example.org/sources/2428eec1be0fc04772dd66ec#note_6",
            "text": "Confirmed: the crash is not on Linux, but it affects Windows.",
        },
    )
    assert "unattributed_scope_narrowing" in final_holds(win_cand, prep, contrast_pkt)

    # Trusted negative ("not on Windows") must NOT clear an affirmative claim ("only affects Windows").
    win_aff_cand = {**win_cand, "summary": "The crash only affects Windows."}
    assert "unattributed_scope_narrowing" in final_holds(win_aff_cand, prep, win_trusted_pkt)

    # Trusted affirmative ("only affects Windows") must NOT clear a negative claim ("does not affect Windows").
    win_only_pkt = copy.deepcopy(ec["packet"])
    win_only_pkt["sources"][0]["passages"].insert(
        2,
        {
            "author": "core-dev",
            "created_at": "2026-11-10T11:30:00Z",
            "url": "https://example.org/sources/2428eec1be0fc04772dd66ec#note_7",
            "text": "Confirmed: this only affects Windows.",
        },
    )
    assert "unattributed_scope_narrowing" in final_holds(win_cand, prep, win_only_pkt)

    # Clause-scoped polarity: "Linux is unaffected, while Windows is affected." must NOT clear "does not affect Windows.".
    clause_bleed_pkt = copy.deepcopy(ec["packet"])
    clause_bleed_pkt["sources"][0]["passages"].insert(
        2,
        {
            "author": "core-dev",
            "created_at": "2026-11-10T11:30:00Z",
            "url": "https://example.org/sources/2428eec1be0fc04772dd66ec#note_8",
            "text": "Confirmed: Linux is unaffected, while Windows is affected.",
        },
    )
    assert "unattributed_scope_narrowing" in final_holds(win_cand, prep, clause_bleed_pkt)

    # Official authority, gitlab_mr, and update mode are exempt.
    official_pkt = copy.deepcopy(ec["packet"])
    official_pkt["sources"][0]["authority"] = "official"
    assert "unattributed_scope_narrowing" not in final_holds(ec["candidate"], prep, official_pkt)
    mr_pkt = copy.deepcopy(ec["packet"])
    mr_pkt["sources"][0]["kind"] = "gitlab_mr"
    assert "unattributed_scope_narrowing" not in final_holds(ec["candidate"], prep, mr_pkt)
    assert "unattributed_scope_narrowing" not in final_holds(
        {**ec["candidate"], "updates": [{"at": LATER, "text": ec["candidate"]["summary"], "sources": [{"url": ec["packet"]["sources"][0]["url"], "title": "t"}]}]},
        {**prep, "mode": "update"},
        ec["packet"],
    )
