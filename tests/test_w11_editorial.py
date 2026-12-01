"""Tests for Wave 11 editorial tightness, deterministic prose/state guards, and refresh repair."""

from __future__ import annotations

import copy
import json

import pytest

from helpers import (
    DATE,
    LATER,
    ApprovingReviewer,
    FakeLLM,
    analysis,
    item,
    make_note,
    pending,
    seed_story,
    update_analysis,
    verdict,
    finish_reviewed,
)
from onionflash import analyze, llm, refresh, render, review
from onionflash.analyze import AnalysisError, Analyzer, cache_key, validate_analysis
from onionflash.config import DEFAULTS
from onionflash.llm import (
    bind_advisory_id_in_title,
    has_deictic_relative_time,
    has_meta_impact_opener,
    has_tracker_summary_opener,
    strip_meta_impact_opener,
)
from onionflash.store import Store
from onionflash.util import after


def _seed_refreshable(store: Store, *, slug: str = "editorial-story", title: str | None = None, confidence: str = "confirmed") -> dict:
    base_title = title or f"Arti {slug} connection stall"
    base_item = item(
        url=f"https://example.org/{slug}/base",
        title=base_title,
        content=f"Verified base content for {slug}.",
    )
    seeded = seed_story(
        store,
        base_item,
        analysis(
            title=base_title,
            summary=f"Verified base content for {slug}.",
            why_it_matters="",
            confidence=confidence,
            evidence=[f"Verified base content for {slug}."],
        ),
    )
    for idx in range(1, 4):
        ts = after(idx * 3600, DATE)
        upd_item = item(
            url=f"https://example.org/{slug}/upd/{idx}",
            title=f"Milestone {idx}",
            content=f"Milestone {idx} details for {slug}.",
            published_at=ts,
            updated_at=ts,
        )
        row = pending(store, upd_item, at=ts, ready=ts, target=seeded["id"])
        finish_reviewed(
            store,
            row,
            update_analysis(update=f"Milestone {idx} verified progress.", evidence=[upd_item["content"]]),
            cache_key(row, DEFAULTS["llm"]),
            ts,
        )
    return store.refresh_candidates(limit=5)[0]


def test_version_pins_schema_limits_and_prompt_rules():
    """Verify bumped versions, preserved 110-char title caps, and refined prompt guidance."""
    assert analyze.PROMPT_VERSION == "onionflash-29"
    assert refresh.REFRESH_VERSION == "onionflash-refresh-6"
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


def test_refresh_deictic_repair_and_revise_mixed_hold_fallback_repair(tmp_path, monkeypatch):
    """Trigger 1-shot repair for deictic time, missing/rejected `revise` repairs, and mixed-criteria holds."""
    cfg = {**DEFAULTS, "llm": {**DEFAULTS["llm"], "base_url": "https://llm.example/v1", "api_key_env": "REF_TEST_KEY"}}
    monkeypatch.setenv("REF_TEST_KEY", "test-secret")
    policy = review.policy_hash(cfg)

    with Store(tmp_path / "editorial_refresh.sqlite3") as store:
        # 1. Deictic relative time on initial refresh synthesize triggers 1-shot repair before verification.
        c_time = _seed_refreshable(store, slug="deictic-time")
        ref_time = refresh.StoryRefresher(cfg)
        ref_time.client = FakeLLM(
            {
                "title": "Arti connection stall update",
                "summary": "Maintainers investigated the connection stall yesterday across milestones.",
                "why_it_matters": "",
            },
            {
                "title": "Arti connection stall update",
                "summary": "Maintainers investigated the connection stall on November 9, 2026 across milestones.",
                "why_it_matters": "",
            },
        )
        out_time = refresh.refresh_story(store, c_time, ref_time, ApprovingReviewer(), LATER, policy_hash=policy)
        assert out_time["status"] == "refreshed"
        assert len(ref_time.client.bodies) == 2

        # 2. Round 1 `revise` with missing/empty repair invokes 1-shot repair -> Round 2 approves.
        c_empty_rev = _seed_refreshable(store, slug="empty-revise")
        ref_empty_rev = refresh.StoryRefresher(cfg)
        ref_empty_rev.client = FakeLLM(
            {
                "title": "Arti empty-revise connection stall",
                "summary": "Initial refreshed summary needing tightening.",
                "why_it_matters": "",
            },
            {
                "title": "Arti empty-revise connection stall",
                "summary": "Repaired refreshed summary grounded in verified milestones.",
                "why_it_matters": "",
            },
        )

        class _EmptyReviseThenApprove:
            calls = 0

            def review(self, cand_pub, _pkt, **_kw):
                self.calls += 1
                if self.calls == 1:
                    return {
                        "criteria": {
                            **{c: {"reason": "Supported.", "source_refs": ["S1:P1"], "outcome": "pass"} for c in review.CRITERIA},
                            "source_support": {"reason": "Tighten wording.", "source_refs": ["S1:P1"], "outcome": "fail"},
                        },
                        "verdict": "revise",
                        "same_story": None,
                        "repair": None,
                    }
                return verdict("approve")

        rev_empty = _EmptyReviseThenApprove()
        out_empty = refresh.refresh_story(store, c_empty_rev, ref_empty_rev, rev_empty, LATER, policy_hash=policy)
        assert out_empty["status"] == "refreshed"
        assert rev_empty.calls == 2
        assert len(ref_empty_rev.client.bodies) == 2

        # 3. Round 1 `revise` whose inline repair fails `_check_prose_invariants` (>110 chars) falls back to 1-shot repair.
        c_bad_inline = _seed_refreshable(store, slug="bad-inline-revise")
        ref_bad_inline = refresh.StoryRefresher(cfg)
        ref_bad_inline.client = FakeLLM(
            {
                "title": "Arti bad-inline-revise stall",
                "summary": "Initial refreshed summary.",
                "why_it_matters": "",
            },
            {
                "title": "Arti bad-inline-revise stall updated",
                "summary": "Repaired summary after inline revise exceeded limits.",
                "why_it_matters": "",
            },
        )

        class _BadInlineThenApprove:
            calls = 0

            def review(self, cand_pub, _pkt, **_kw):
                self.calls += 1
                if self.calls == 1:
                    return verdict(
                        "revise",
                        criterion="source_support",
                        reason="Fix headline.",
                        repair={"title": "R" * 111},
                    )
                return verdict("approve")

        rev_bad_inline = _BadInlineThenApprove()
        out_bad_inline = refresh.refresh_story(store, c_bad_inline, ref_bad_inline, rev_bad_inline, LATER, policy_hash=policy)
        assert out_bad_inline["status"] == "refreshed"
        assert rev_bad_inline.calls == 2
        assert len(ref_bad_inline.client.bodies) == 2

        # 4. Round 1 `hold` with mixed `source_support` + `new_information` invokes 1-shot repair -> Round 2 approves.
        c_mixed = _seed_refreshable(store, slug="mixed-hold")
        ref_mixed = refresh.StoryRefresher(cfg)
        ref_mixed.client = FakeLLM(
            {
                "title": "Arti mixed-hold connection stall",
                "summary": "Initial summary with minor factual gap.",
                "why_it_matters": "",
            },
            {
                "title": "Arti mixed-hold connection stall",
                "summary": "Repaired summary covering all verified milestones accurately.",
                "why_it_matters": "",
            },
        )

        class _MixedHoldThenApprove:
            calls = 0

            def review(self, cand_pub, _pkt, **_kw):
                self.calls += 1
                if self.calls == 1:
                    return {
                        "criteria": {
                            **{c: {"reason": "Supported.", "source_refs": ["S1:P1"], "outcome": "pass"} for c in review.CRITERIA},
                            "source_support": {"reason": "Drop unsupported clause.", "source_refs": ["S1:P1"], "outcome": "fail"},
                            "new_information": {"reason": "Include milestone 3 update.", "source_refs": ["S1:P1"], "outcome": "fail"},
                        },
                        "verdict": "hold",
                        "same_story": None,
                        "repair": None,
                    }
                return verdict("approve")

        rev_mixed = _MixedHoldThenApprove()
        out_mixed = refresh.refresh_story(store, c_mixed, ref_mixed, rev_mixed, LATER, policy_hash=policy)
        assert out_mixed["status"] == "refreshed"
        assert rev_mixed.calls == 2
        assert len(ref_mixed.client.bodies) == 2

        # 5. Round 1 `hold` with empty failed criteria fails closed without invoking repair.
        c_no_criteria = _seed_refreshable(store, slug="no-failed-criteria")
        ref_no_criteria = refresh.StoryRefresher(cfg)
        ref_no_criteria.client = FakeLLM(
            {
                "title": "Arti no-failed-criteria stall",
                "summary": "Initial summary.",
                "why_it_matters": "",
            },
        )

        class _EmptyCriteriaHold:
            calls = 0

            def review(self, cand_pub, _pkt, **_kw):
                self.calls += 1
                return {
                    "criteria": {
                        c: {"reason": "Supported.", "source_refs": ["S1:P1"], "outcome": "pass"}
                        for c in review.CRITERIA
                    },
                    "verdict": "hold",
                    "same_story": None,
                    "repair": None,
                }

        rev_fb = _EmptyCriteriaHold()
        out_fb = refresh.refresh_story(store, c_no_criteria, ref_no_criteria, rev_fb, LATER, policy_hash=policy)
        assert out_fb == {"story_id": c_no_criteria["story_id"], "status": "held", "reason": "review_hold"}
        assert rev_fb.calls == 1
        assert len(ref_no_criteria.client.bodies) == 1

        # 6. Long generic TROVE headline in refresh triggers 1-shot repair before verification.
        c_trove = _seed_refreshable(store, slug="trove-long", title="Arti TROVE-2026-046: Malformed descriptor panic")
        ref_trove = refresh.StoryRefresher(cfg)
        ref_trove.client = FakeLLM(
            {
                "title": "Arti TROVE: " + "x" * 95,
                "summary": "Consolidated updates cover TROVE-2026-046 resolution.",
                "why_it_matters": "",
            },
            {
                "title": "Arti TROVE-2026-046: Malformed descriptor panic triaged",
                "summary": "Consolidated updates cover TROVE-2026-046 triage.",
                "why_it_matters": "",
            },
        )
        out_trove = refresh.refresh_story(store, c_trove, ref_trove, ApprovingReviewer(), LATER, policy_hash=policy)
        assert out_trove["status"] == "refreshed"
        assert len(ref_trove.client.bodies) == 2
