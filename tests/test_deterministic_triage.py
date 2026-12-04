"""Tests for deterministic pre-draft triage, housekeeping rules, cooldowns, and MR/spec filtering."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest

from helpers import (
    DATE,
    LATER,
    TOR_WORK_ITEM_URL,
    Reviewer,
    Writer,
    add_coverage,
    analysis,
    decision_codes,
    editorial_act,
    finish_reviewed,
    item,
    item_row,
    make_config,
    make_note,
    pending,
    run_gate,
    seed_source_story,
    seed_story,
    tag,
    update_analysis,
    verdict,
)
from onionflash import decisions, editorial, review_gate, util
from onionflash.deterministic.sources import effective_authority
from onionflash.deterministic.triage import (
    evaluate_metrics_alerts_skip,
    evaluate_pre_draft_skip,
    evaluate_recency_skip,
    evaluate_tpa_team_skip,
    is_housekeeping_item,
    low_signal_mr_or_spec_skip,
)
from onionflash.store import REQUEUE_SKIPPED_COOLDOWN_SECONDS, Store
from onionflash.util import after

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


def _queue_ready(witem: dict, *, item_id: str) -> dict:
    out = {"source_id": "test", **witem, "id": item_id}
    if out.get("public_comments"):
        out["public_comments"] = [
            {
                "id": str(note.get("id") or idx),
                "title": str(note.get("title") or f"Comment {idx}"),
                **note,
            }
            for idx, note in enumerate(out["public_comments"], 1)
        ]
    return out

CASES = _load_expanded_cases()


@pytest.mark.parametrize(
    "case_id",
    [
        "stale-0-4-9-14-cross-cancellation-issue-edit",
        "stale-0-4-9-14-circuit-build-issue-edit",
    ],
)
def test_stale_release_issue_skip_matches_superseded_04914_cases(llm_context, case_id):
    cfg, store = llm_context
    _, witem = CASES[case_id]

    # Without any newer release in DB or coverage, do not skip.
    assert review_gate.stale_release_issue_skip(store.db, witem) is None

    # Coverage dict carrying superseded release 0.4.9.16 skips deterministically.
    cov_04916 = {
        "recent": [{
            "cluster_key": "release:tor:0.4.9.16",
            "products": ["tor"],
            "state": "released",
            "category": "release",
            "title": "Tor 0.4.9.16 released",
        }]
    }
    hit = review_gate.stale_release_issue_skip(store.db, witem, coverage=cov_04916)
    assert hit is not None and hit[0] == "skipped.gate.not_recent"

    # Also detects superseded release directly from SQLite `stories` table during process_item.
    add_coverage(
        store,
        identity="rel-04916",
        cluster_key="release:tor:0.4.9.16",
        title="Tor 0.4.9.16 released",
        summary="Tor 0.4.9.16 stable release.",
        category="release",
        state="released",
        products=["tor"],
    )
    row = pending(store, _queue_ready(witem, item_id=f"stale-{case_id}"))
    writer = Writer(analysis())
    out = run_gate(cfg, store, row, writer=writer, checker=Reviewer(verdict()))
    assert out["status"] == "ignored"
    assert writer.calls == []
    dl = store.db.execute("SELECT code FROM decision_log WHERE item_id=?", (row["id"],)).fetchone()
    assert dl is not None and dl["code"] == "skipped.gate.not_recent"


def test_stale_release_issue_skip_preserves_reopened_high_severity_and_cve(llm_context):
    _, store = llm_context
    add_coverage(
        store,
        identity="rel-04916",
        cluster_key="release:tor:0.4.9.16",
        title="Tor 0.4.9.16 released",
        category="release",
        state="released",
        products=["tor"],
    )
    base = copy.deepcopy(CASES["stale-0-4-9-14-cross-cancellation-issue-edit"][1])

    # High-severity security label is never skipped.
    high_sec = {**base, "labels": ["Security", "Severity::high"]}
    assert review_gate.stale_release_issue_skip(store.db, high_sec) is None

    # Reopened / regression statement is never skipped.
    reopened = {
        **base,
        "public_comments": [{"author": "arma", "body": "Reopened: regression in 0.4.9.15 still broken."}],
    }
    assert review_gate.stale_release_issue_skip(store.db, reopened) is None

    # Named CVE / TROVE identifier is never skipped.
    with_cve = {**base, "content": f"{base.get('content', '')}\nAssigned CVE-2026-4411."}
    assert review_gate.stale_release_issue_skip(store.db, with_cve) is None

    # Negated fix statements such as "Not fixed in Tor 0.4.9.14" are never skipped.
    negated_wontfix = item(
        kind="gitlab_issue",
        upstream_state="closed",
        title="Circuit issue in 0.4.9.14",
        content="Not fixed in Tor 0.4.9.14; closing as won't fix.",
        labels=[],
    )
    assert review_gate.stale_release_issue_skip(store.db, negated_wontfix) is None


@pytest.mark.parametrize(
    "case_id",
    [
        "incremental-arti-relay-drain-rate-merge",
        "incremental-arti-relay-begin-hostname-merge",
    ],
)
def test_low_signal_mr_or_spec_skip_catches_incremental_cases(llm_context, case_id):
    cfg, store = llm_context
    _, witem = CASES[case_id]
    hit = review_gate.low_signal_mr_or_spec_skip(witem)
    assert hit is not None and hit[0] == "skipped.gate.housekeeping"

    row = pending(store, _queue_ready(witem, item_id=f"mr-{case_id}"))
    writer = Writer(analysis())
    out = run_gate(cfg, store, row, writer=writer, checker=Reviewer(verdict()))
    assert out["status"] == "ignored"
    assert writer.calls == []
    dl = store.db.execute("SELECT code FROM decision_log WHERE item_id=?", (row["id"],)).fetchone()
    assert dl is not None and dl["code"] == "skipped.gate.housekeeping"


def test_low_signal_mr_or_spec_skip_preserves_security_breaking_and_normative_props():
    sec_mr = item(
        kind="gitlab_mr",
        product="arti",
        url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3100",
        title="arti-relay: Fix out-of-bounds crash in circuit cell parsing",
        content="Fixes a remote crash and DoS vulnerability in arti-relay reactor handling.",
        labels=[],
        upstream_state="merged",
    )
    assert review_gate.low_signal_mr_or_spec_skip(sec_mr) is None

    default_mr = item(
        kind="gitlab_mr",
        product="arti",
        url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3101",
        title="arti: Enable conflux by default for client circuits",
        content="Changes the default configuration option for client circuits.",
        labels=[],
        upstream_state="merged",
    )
    assert review_gate.low_signal_mr_or_spec_skip(default_mr) is None

    prop372_mr = item(
        kind="gitlab_mr",
        product="torspec",
        url="https://gitlab.torproject.org/tpo/core/torspec/-/merge_requests/420",
        title="Add Proposal 372: Remove extra-info descriptors",
        content="Merges prop#372 into torspec. Removes extra-info descriptor publication from the protocol.",
        labels=[],
        upstream_state="merged",
    )
    assert review_gate.low_signal_mr_or_spec_skip(prop372_mr) is None


@pytest.mark.parametrize(
    "case_id",
    [
        "unchanged-existing-update",
        "update-repeats-prior-update",
        "update-official-dos-response-already-covered",
        "update-official-release-only-repeat",
    ],
)
def test_repeats_covered_update_skips_duplicate_updates(case_id):
    ec, witem = CASES[case_id]
    cov = ec.get("existing_coverage") or {}
    prior = cov.get("prior_story") if isinstance(cov, dict) else None
    if prior is None:
        prior = ec.get("candidate")
    hit = review_gate.repeats_covered_update(witem, prior, candidate=ec.get("candidate"))
    assert hit is not None and hit[0] == "skipped.gate.no_new_content"


def test_repeats_covered_update_preserves_new_dos_developments():
    ec, witem = CASES["update-official-dos-response-beyond-release"]
    prior = ec["existing_coverage"]["prior_story"]
    assert review_gate.repeats_covered_update(witem, prior, candidate=ec["candidate"]) is None


def test_locked_story_is_not_bypassed_by_deterministic_repeat_skip(llm_context):
    cfg, store = llm_context
    unlocked = seed_source_story(
        store,
        item(
            url="https://example.org/unlocked-target",
            title="Protocol crash",
            content="The Tor protocol handler crashes when parsing malformed cells.",
        ),
        analysis(
            title="Protocol crash",
            summary="The Tor protocol handler crashes when parsing malformed cells.",
            evidence=["The Tor protocol handler crashes when parsing malformed cells."],
        ),
    )
    urow_ts = unlocked["published_at"]
    unlocked_followup = pending(
        store,
        item(
            url="https://example.org/unlocked-followup",
            title="Protocol crash",
            content="The Tor protocol handler crashes when parsing malformed cells.",
            labels=[],
            published_at=urow_ts,
            updated_at=urow_ts,
        ),
        target=unlocked["id"],
    )
    out_unlocked = run_gate(
        cfg, store, unlocked_followup, writer=Writer(update_analysis()), checker=Reviewer(verdict(update=True))
    )
    assert out_unlocked["status"] == "ignored"
    assert "skipped.gate.no_new_content" in decision_codes(store, unlocked_followup["id"])

    target = seed_source_story(
        store,
        item(
            url="https://example.org/locked-target",
            title="Protocol crash",
            content="The Tor protocol handler crashes when parsing malformed cells.",
        ),
        analysis(
            title="Protocol crash",
            summary="The Tor protocol handler crashes when parsing malformed cells.",
            evidence=["The Tor protocol handler crashes when parsing malformed cells."],
        ),
    )
    row_ts = target["published_at"]
    editorial_act(editorial.correct, store, target["id"], {"priority": "normal"}, reason="Hold for edit", observed=row_ts)
    followup = pending(
        store,
        item(
            url="https://example.org/locked-followup",
            title="Protocol crash",
            content="The Tor protocol handler crashes when parsing malformed cells.",
            labels=[],
            published_at=row_ts,
            updated_at=row_ts,
        ),
        target=target["id"],
    )
    out = run_gate(cfg, store, followup, writer=Writer(update_analysis()), checker=Reviewer(verdict(update=True)))
    assert out["status"] == "locked"


def test_prerelease_cluster_key_does_not_raise_or_supersede():
    _, witem = CASES["stale-0-4-9-14-cross-cancellation-issue-edit"]
    cov_alpha = {
        "recent": [{
            "cluster_key": "release:tor:0.4.9.1-alpha",
            "products": ["tor"],
            "state": "released",
            "category": "release",
            "title": "Tor 0.4.9.16-alpha released",
            "summary": "Prerelease Tor 0.4.9.16-alpha for testing.",
        }]
    }
    assert review_gate._parse_point_version("0.4.9.1-alpha", "tor") is None
    assert review_gate.stale_release_issue_skip(None, witem, coverage=cov_alpha) is None

    cov_04915 = {
        "recent": [{
            "cluster_key": "release:tor:0.4.9.15",
            "products": ["tor"],
            "state": "released",
            "category": "release",
            "title": "Tor 0.4.9.15 released",
        }]
    }
    prerelease_repro = item(
        kind="gitlab_issue",
        upstream_state="closed",
        title="Relay crash in 0.4.9.14",
        content="Fixed in Tor 0.4.9.14, though a user notes it reproduces in Tor 0.4.9.16-alpha.",
        labels=[],
    )
    assert review_gate.stale_release_issue_skip(None, prerelease_repro, coverage=cov_04915) is None


def test_low_signal_spec_skip_preserves_rfc2119_normative_clarifications():
    normative_must = item(
        kind="gitlab_mr",
        product="torspec",
        url="https://gitlab.torproject.org/tpo/core/torspec/-/merge_requests/510",
        title="Clarify relay handshake requirements",
        content="Clarification: clients MUST reject handshake messages with unknown extensions.",
        labels=[],
        upstream_state="merged",
    )
    assert review_gate.low_signal_mr_or_spec_skip(normative_must) is None

    normative_should = item(
        kind="gitlab_mr",
        product="torspec",
        url="https://gitlab.torproject.org/tpo/core/torspec/-/merge_requests/511",
        title="Clarify padding cell guidance",
        content="Clarification: relays SHOULD send padding cells on idle circuits.",
        labels=[],
        upstream_state="merged",
    )
    assert review_gate.low_signal_mr_or_spec_skip(normative_should) is None

    normative_recommended = item(
        kind="gitlab_mr",
        product="torspec",
        url="https://gitlab.torproject.org/tpo/core/torspec/-/merge_requests/512",
        title="Clarify padding cell guidance",
        content="Clarification: this relay padding behavior is RECOMMENDED.",
        labels=[],
        upstream_state="merged",
    )
    assert review_gate.low_signal_mr_or_spec_skip(normative_recommended) is None

    editorial_only = item(
        kind="gitlab_mr",
        product="torspec",
        url="https://gitlab.torproject.org/tpo/core/torspec/-/merge_requests/513",
        title="Clarify padding section headings",
        content="Editorial reorganization fixing typos so readers should find section titles clearer.",
        labels=[],
        upstream_state="merged",
    )
    hit = review_gate.low_signal_mr_or_spec_skip(editorial_only)
    assert hit is not None and hit[0] == "skipped.gate.housekeeping"


def test_repeats_covered_update_preserves_negations_and_reopenings():
    prior = {
        "id": "vuln-1",
        "title": "Component X vulnerability reported",
        "summary": "Issue says component X is vulnerable to malformed input.",
        "state": "developing",
        "sources": [{"url": "https://example.org/x", "title": "Component X issue"}],
    }
    negation_update = item(
        url="https://example.org/x",
        title="Component X vulnerability reported",
        content="Maintainer clarified component X is not vulnerable.",
    )
    assert review_gate.repeats_covered_update(negation_update, prior) is None

    prior_neg = {
        **prior,
        "summary": "Maintainer clarified component X is not vulnerable to malformed input.",
    }
    reversal_update = item(
        url="https://example.org/x",
        title="Component X vulnerability reported",
        content="Follow-up testing shows component X is vulnerable to malformed input.",
    )
    assert review_gate.repeats_covered_update(reversal_update, prior_neg) is None

    prior_bridge_neg = {
        **prior,
        "title": "Bridge connection behavior",
        "summary": "The bridge connection mechanism is not experiencing packet losses.",
    }
    bridge_reversal = item(
        url="https://example.org/x",
        title="Bridge connection behavior",
        content="The bridge connection mechanism is experiencing packet losses.",
    )
    assert review_gate.repeats_covered_update(bridge_reversal, prior_bridge_neg) is None

    neg_body_pos_comment = item(
        kind="gitlab_issue",
        url="https://example.org/x",
        title="Component X vulnerability reported",
        content="Maintainer clarified component X is not vulnerable to malformed input.",
        public_comments=[{"author": "maintainer", "body": "Component X is vulnerable to malformed input."}],
    )
    assert review_gate.repeats_covered_update(neg_body_pos_comment, prior_neg) is None

    two_sent_prior = {
        **prior,
        "title": "Bridge and transport status",
        "summary": (
            "The bridge connection mechanism is not experiencing packet losses. "
            "The transport handshake mechanism is not experiencing connection failures."
        ),
    }
    two_sent_reversal = item(
        url="https://example.org/x",
        title="Bridge and transport status",
        content=(
            "The bridge connection mechanism is experiencing packet losses. "
            "The transport handshake mechanism is not experiencing connection failures."
        ),
    )
    assert review_gate.repeats_covered_update(two_sent_reversal, two_sent_prior) is None

    two_sent_added_neg = item(
        url="https://example.org/x",
        title="Bridge and transport status",
        content=(
            "The bridge connection mechanism is not experiencing packet losses. "
            "The transport handshake mechanism is not experiencing connection failures."
        ),
    )
    assert review_gate.repeats_covered_update(two_sent_added_neg, two_sent_reversal | {"id": "vuln-1", "summary": two_sent_reversal["content"]}) is None

    exact_neg_repeat = item(
        url="https://example.org/x",
        title="Bridge connection behavior",
        content="The bridge connection mechanism is not experiencing packet losses.",
    )
    hit = review_gate.repeats_covered_update(exact_neg_repeat, prior_bridge_neg)
    assert hit is not None and hit[0] == "skipped.gate.no_new_content"

    three_stage_prior = {
        **prior,
        "title": "Bridge connection behavior",
        "summary": "The bridge connection mechanism is not experiencing packet losses.",
        "updates": [{"at": "2026-11-09T12:00:00Z", "text": "The bridge connection mechanism is experiencing packet losses."}],
    }
    assert review_gate.repeats_covered_update(exact_neg_repeat, three_stage_prior) is None

    new_title_update = item(
        url="https://example.org/x",
        title="Guard selection failures now affect 500 relays",
        content="Issue says component X is vulnerable to malformed input.",
    )
    assert review_gate.repeats_covered_update(new_title_update, prior) is None

    new_non_num_title = item(
        url="https://example.org/x",
        title="Guard selection regression triggers circuit stalls",
        content="Issue says component X is vulnerable to malformed input.",
    )
    assert review_gate.repeats_covered_update(new_non_num_title, prior) is None

    reopened = item(
        kind="gitlab_issue",
        upstream_state="opened",
        url="https://example.org/x",
        title="Component X vulnerability reported",
        content="Issue says component X is vulnerable to malformed input.",
    )
    assert review_gate.repeats_covered_update(reopened, {**prior, "state": "fixed"}) is None


def test_housekeeping_filters_internal_helper_moves_mock_stubs_and_scaffolds_safely():
    """Filter obvious internal helper/stub/scaffold chores while never filtering security/DoS/protocol/capability MRs."""
    chores = [
        "Extract helper functions between internal modules",
        "tor-netdoc: Move internal helper functions out of parser module",
        "Add mock client stub for internal harness",
        "Add dummy stub for transport metrics",
        "Scaffold prep for future directory module",
        "Initial scaffold for internal state machine",
    ]
    for title in chores:
        res = util.is_housekeeping_item({
            "kind": "gitlab_mr",
            "upstream_state": "merged",
            "title": title,
            "content": "Internal code organization without behavior changes.",
            "labels": [],
            "url": "https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/4100",
        })
        assert res == ("skipped.gate.housekeeping", "Routine internal refactor or TODO cleanup item"), title

    protected = [
        ("Extract helper functions to fix crash in descriptor parser", "Fixes null pointer crash."),
        ("Add mock stub and fix DoS memory exhaustion in smux", "Bounds smux streams to stop DoS."),
        ("Scaffold prep for new security mitigation against circuit flood", "Addresses denial of service."),
        ("Extract helper functions and enable experimental DoS defense by default", "Changes default behavior."),
        ("Extract dirauth voting helper to fix consensus quorum anomaly", "Directory authority voting fix."),
    ]
    for title, content in protected:
        res = util.is_housekeeping_item({
            "kind": "gitlab_mr",
            "upstream_state": "merged",
            "title": title,
            "content": content,
            "labels": [],
            "url": "https://gitlab.torproject.org/tpo/core/tor/-/merge_requests/4101",
        })
        assert res is None, title


def _item(**kw):
    base = item(
        url="https://gitlab.torproject.org/tpo/core/arti/-/work_items/9901",
        kind="gitlab_issue",
        authority="development",
        labels=[],
        upstream_state="opened",
    )
    base.update(kw)
    return base


def test_housekeeping_broadening_and_false_positive_guards():
    """Filter checklists, version bumps, empty security-tracking meta-issues, nightly CI, cargo/submodule fixups, SemVer meta, and netdoc cleanups safely."""
    should_skip = [
        _item(title="Arti December release checklist", content="Checklist:\n- [ ] Bump versions\n- [ ] Tag release"),
        _item(title="Version bumps for Arti 1.9.0 release", content="Bump crate versions ahead of tagging."),
        _item(kind="gitlab_mr", title="Bump versions for Tor 0.4.9.18 release", content="Preparing version numbers."),
        _item(
            title="Private security patch tracking for Arti 1.9.0 release",
            content="",
        ),
        _item(
            title="Private security patch tracking for Tor 0.4.9.18 release",
            content="Placeholder issue for private security patch tracking for 0.4.9.18 release. None yet.",
        ),
        _item(title="CI jobs run only on nightly", content="Move slow test jobs to nightly schedule."),
        _item(title="Nightly CI runner image update", content="Refresh CI image tag."),
        _item(title="Scheduled CI cleanup", content="Trim old scheduled CI matrix entries."),
        _item(title="Run cargo-semver-checks in GitLab CI", content="Add nightly CI check."),
        _item(title="Fixup cargo features in tor-chanmgr", content="Adjust Cargo.toml feature flags for workspace build."),
        _item(title="Invalid submodule ref in build tree", content="Fix submodule pointer."),
        _item(title="Update submodule docs ref", content="Advance submodule ref to latest commit."),
        _item(title="Clarify SemVer policy wording in README", content="Question about documentation wording for SemVer policy."),
        _item(title="Convert parse2 netdoc elements", content="Internal netdoc parser cleanup tracking issue."),
    ]
    for entry in should_skip:
        res = is_housekeeping_item(entry)
        assert res is not None and res[0] == "skipped.gate.housekeeping", entry["title"]

    must_protect = [
        # Private security tracking with concrete TROVE, CVE, vuln mechanism, or advisory details must NEVER skip.
        _item(
            title="Private security patch tracking for Arti 1.9.0 release",
            content="Tracks TROVE-2026-046 descriptor parsing bug.",
        ),
        _item(
            title="Private security patch tracking for Tor 0.4.9.18 release",
            content="Includes patch for CVE-2026-54321.",
        ),
        _item(
            title="Private security patch tracking for Arti 1.9.0 release",
            content="Addresses a use-after-free in onion service descriptor cache.",
        ),
        _item(
            title="Private security patch tracking for Arti 1.9.0 release",
            content="Advisory details: malformed cell triggers an assertion abort in relay daemon.",
        ),
        # Vulnerability / exploit / crash / DoS descriptions must NEVER skip even with chore titles.
        _item(title="Fixup cargo features", content="Fixes UAF in buffer handling when feature X is enabled."),
        _item(title="Version bumps for release", content="Fixes heap overflow in cell decoder."),
        _item(title="Nightly CI check", content="Uncovered out-of-bounds read in parser."),
        _item(title="SemVer policy check", content="Mitigates authentication bypass in RPC socket."),
        _item(title="Invalid submodule ref", content="Prevents denial of service on relay handshake."),
        _item(title="Parse2 netdoc elements", content="Resolves key compromise risk in descriptor verification."),
        _item(title="Arti December release checklist", content="Blocks crash in circuit padding."),
        # Protected kinds, authorities, labels, IDs, releases.
        _item(title="Arti December release checklist", content="Tracks TROVE-2026-099."),
        _item(title="Version bumps for release", content="Covers CVE-2026-99999."),
        _item(kind="hackerone", authority="hackerone", title="Release checklist", content="HackerOne report."),
        _item(
            title="Arti December release checklist",
            author="arma",
            labels=["dirauth"],
            content="Authority coordination.",
        ),
        tag(title="arti-1.9.0", content="Release notes:\n- Fix circuit padding bug."),
        _item(
            kind="feed",
            authority="official",
            title="Arti 1.9.0 release notes",
            content="Release notes for Arti 1.9.0.",
        ),
        # SemVer breaking release / spec change must NEVER skip.
        _item(
            title="SemVer policy for Arti 2.0 breaking release",
            content="Breaking release and tor-spec protocol update.",
        ),
        # cargo-semver-checks flagging breaking API change must NEVER skip.
        _item(
            title="cargo-semver-checks reports public API breaking change",
            content="Requires major version bump due to public API removal.",
        ),
        # Build/feature fixups with runtime fixes and netdoc parser bug reports must NEVER skip.
        _item(
            title="Fixup cargo features",
            content="Fixes a connection timeout when feature X is enabled.",
        ),
        _item(
            title="parse2 rejects valid netdoc elements",
            content="Valid documents are rejected after upgrade.",
        ),
    ]
    for entry in must_protect:
        assert is_housekeeping_item(entry) is None, entry["title"]


def test_skipped_requeue_cooldown_housekeeping_and_escalations(tmp_path):
    """Suppress housekeeping and within-cooldown skipped items unless a material escalation fires."""
    assert REQUEUE_SKIPPED_COOLDOWN_SECONDS == 7 * 86400
    cfg = make_config(tmp_path)
    with Store(cfg["storage"]["database"]) as store:
        # 1) Housekeeping item previously ignored stays ignored even after > 7 days.
        hk = _item(
            url="https://gitlab.torproject.org/tpo/core/arti/-/work_items/9910",
            title="Arti December release checklist",
            content="Step 1: bump versions.",
            published_at=DATE,
            updated_at=DATE,
        )
        assert store.ingest(hk, DATE) is True
        with store.db:
            store.db.execute("UPDATE items SET status='ignored' WHERE id=?", (hk["id"],))
            decisions.record(store.db, hk["id"], "skipped.gate.housekeeping", DATE)
        after_10d = after(10 * 86400, DATE)
        hk_upd = {**hk, "content": "Step 2: tag release.", "updated_at": after_10d}
        assert store.ingest(hk_upd, after_10d) is False
        hk_row = item_row(store, hk["id"])
        assert hk_row["status"] == "ignored"
        assert hk_row["last_seen"] == after_10d
        assert json.loads(hk_row["payload"])["content"] == "Step 2: tag release."

        # 2) Non-housekeeping item skipped with skipped.review.news_value:
        #    suppressed within 7 days (even across intermediate suppressed updates), re-queued after 7 days.
        minor = _item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/9911",
            title="Minor relay logging format tweak",
            content="Adjust log formatting in relay module.",
            published_at=DATE,
            updated_at=DATE,
        )
        assert store.ingest(minor, DATE) is True
        with store.db:
            store.db.execute("UPDATE items SET status='ignored' WHERE id=?", (minor["id"],))
            decisions.record(store.db, minor["id"], "skipped.review.news_value", DATE)

        day3 = after(3 * 86400, DATE)
        minor_d3 = {**minor, "content": "Adjust log formatting in relay module (typo fix).", "updated_at": day3}
        assert store.ingest(minor_d3, day3) is False
        row_d3 = item_row(store, minor["id"])
        assert row_d3["status"] == "ignored" and row_d3["last_seen"] == day3
        assert json.loads(row_d3["payload"])["content"] == minor_d3["content"]

        # State transition WITHOUT new MR/SHA/release mention stays suppressed within 7 days.
        day4 = after(4 * 86400, DATE)
        minor_d4 = {**minor_d3, "upstream_state": "closed", "content": minor_d3["content"] + " Closed.", "updated_at": day4}
        assert store.ingest(minor_d4, day4) is False
        assert item_row(store, minor["id"])["status"] == "ignored"

        # After 7 days from original skip anchor (despite day-4 suppressed update), new edit re-queues.
        day8 = after(8 * 86400, DATE)
        minor_d8 = {**minor_d4, "content": "Substantive update after cooldown.", "updated_at": day8}
        assert store.ingest(minor_d8, day8) is True
        assert item_row(store, minor["id"])["status"] == "pending"

        # 3) Material escalation signals immediately re-queue within 7 days.
        escalations = [
            ("cve", lambda base: {**base, "content": base["content"] + " Assigned CVE-2026-7777.", "updated_at": day3}),
            ("trove", lambda base: {**base, "content": base["content"] + " Tracked as TROVE-2026-011.", "updated_at": day3}),
            ("label", lambda base: {**base, "labels": ["severity::high"], "updated_at": day3}),
            ("security-label", lambda base: {**base, "labels": ["Security"], "updated_at": day3}),
            ("authority", lambda base: {**base, "author": "nickm", "updated_at": day3}),
            ("dirauth-note", lambda base: {
                **base,
                "public_comments": [make_note(555, "Authority impact confirmed.", author="arma", created_at=day3, url=base["url"])],
                "dirauth_notes": [{"id": "gid://gitlab/Note/555", "author": "arma", "created_at": day3}],
                "updated_at": day3,
            }),
            ("state-mr", lambda base: {
                **base,
                "upstream_state": "closed",
                "content": base["content"] + " Fixed by !1234.",
                "updated_at": day3,
            }),
            ("state-sha", lambda base: {
                **base,
                "upstream_state": "closed",
                "content": base["content"] + " Fixed by commit 1a2b3c4d.",
                "updated_at": day3,
            }),
            ("state-release", lambda base: {
                **base,
                "upstream_state": "closed",
                "content": base["content"] + " Released in Tor 0.4.9.18.",
                "updated_at": day3,
            }),
        ]
        for idx, (label, mutator) in enumerate(escalations, 1):
            base = _item(
                url=f"https://gitlab.torproject.org/tpo/core/tor/-/work_items/992{idx}",
                title=f"Candidate {label}",
                content="Initial non-urgent report.",
                published_at=DATE,
                updated_at=DATE,
            )
            assert store.ingest(base, DATE) is True
            with store.db:
                store.db.execute("UPDATE items SET status='ignored' WHERE id=?", (base["id"],))
                decisions.record(store.db, base["id"], "skipped.review.news_value", DATE)
            escalated = mutator(base)
            assert store.ingest(escalated, day3) is True, label
            assert item_row(store, base["id"])["status"] == "pending", label

        # 4) Cooldown prefers decided_at when last_seen is older (item collected 10d before being skipped).
        delayed = _item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/9930",
            title="Delayed skip evaluation",
            content="Collected earlier.",
            published_at=DATE,
            updated_at=DATE,
        )
        assert store.ingest(delayed, DATE) is True
        decided_d10 = after(10 * 86400, DATE)
        with store.db:
            store.db.execute("UPDATE items SET status='ignored' WHERE id=?", (delayed["id"],))
            decisions.record(store.db, delayed["id"], "skipped.review.news_value", decided_d10)
        day11 = after(11 * 86400, DATE)
        assert store.ingest({**delayed, "content": "Minor tweak 1d after skip.", "updated_at": day11}, day11) is False
        assert item_row(store, delayed["id"])["status"] == "ignored"

        # 5) Ordinary housekeeping edits stay ignored, while author-only escalation re-queues immediately.
        hk_plain = {**hk_upd, "content": "Step 3: minor checklist wording.", "updated_at": day11}
        assert store.ingest(hk_plain, day11) is False
        assert item_row(store, hk["id"])["status"] == "ignored"
        hk_escalated = {**hk_plain, "author": "nickm", "updated_at": after(60, day11)}
        assert store.ingest(hk_escalated, after(60, day11)) is True
        assert item_row(store, hk["id"])["status"] == "pending"


@pytest.mark.parametrize(
    "case_id",
    [
        "incremental-arti-sendme-wake-merge",
        "arti-sendme-stream-wake-shell",
        "incremental-torspec-congestion-control-section",
        "live-spec-proposal-merge-corrected",
    ],
)
def test_low_signal_mr_or_spec_skip_preserves_real_fixes_and_proposals(case_id):
    """Recalibrated filter preserves real protocol bugfixes (arti!4576) and substantive specs (torspec!475)."""
    _, witem = CASES[case_id]
    assert low_signal_mr_or_spec_skip(witem) is None


def test_housekeeping_honors_custom_dirauth_and_tor_core_users():
    """Custom `dirauth_users` and `tor_core_users` protect matching items from triage skips."""
    da_item = item(
        kind="gitlab_issue",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/991",
        author="custom-da",
        title="Arti December release checklist for IPv6 OrPort",
        content="Checklist for IPv6 OrPort migration.",
        labels=[],
    )
    assert is_housekeeping_item(da_item) is not None
    assert is_housekeeping_item(da_item, dirauth_users={"custom-da"}) is None

    old_core_item = item(
        kind="gitlab_issue",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/993",
        author="random-reporter",
        authority="development",
        published_at="2025-01-01T00:00:00Z",
        updated_at="2026-11-10T00:00:00Z",
        title="Long-standing relay descriptor issue",
        content="Old report body.",
        labels=[],
        public_comments=[{
            "id": "note-1",
            "author": "custom-core",
            "created_at": "2026-11-10T00:00:00Z",
            "body": "Authority voting quorum degraded during check.",
        }],
    )
    row = {"id": "ex", "last_seen": "2026-11-11T00:00:00Z"}
    assert effective_authority({**old_core_item, "author": "custom-core"}) == "development"
    assert effective_authority({**old_core_item, "author": "custom-core"}, tor_core_users={"custom-core"}) == "tor-core"
    assert evaluate_recency_skip(None, row, old_core_item) == ("2026-11-10T00:00:00Z", "non_material_old_issue")
    assert evaluate_recency_skip(None, row, old_core_item, tor_core_users={"custom-core"}) is None


def test_stale_release_issue_skip_ignores_other_product_versions_in_coverage():
    """Do not treat another product's higher version in a mixed release summary as superseding Tor coverage."""
    tor_issue = item(
        kind="gitlab_issue",
        product="tor",
        upstream_state="closed",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/994",
        title="Relay assertion bug",
        content="Fixed in Tor 0.4.9.14 release.",
        labels=[],
    )
    mixed_cov = {
        "recent": [{
            "cluster_key": "release:tor:0.4.9.14",
            "products": ["tor", "orbot"],
            "state": "released",
            "category": "release",
            "title": "Tor 0.4.9.14 shipped alongside Orbot 0.4.9.16",
            "summary": "Tor 0.4.9.14 shipped alongside Orbot 0.4.9.16.",
        }]
    }
    assert review_gate.stale_release_issue_skip(None, tor_issue, coverage=mixed_cov) is None
    empty_prod_cov = {
        "recent": [{
            "cluster_key": "release:other:1.0",
            "products": [],
            "state": "released",
            "category": "release",
            "title": "Orbot 0.4.9.16 released",
            "summary": "Orbot 0.4.9.16 maintenance release.",
        }]
    }
    assert review_gate.stale_release_issue_skip(None, tor_issue, coverage=empty_prod_cov) is None


def _metrics_alert_item(**kw):
    base = item(
        kind="feed",
        authority="community",
        url="https://lists.torproject.org/mailman3/hyperkitty/list/metrics-alerts@lists.torproject.org/thread/MA001/",
        title="[metrics-alerts] Relays per Flag MEDIUM",
        content="Automated anomaly summary.",
        labels=[],
    )
    base.update(kw)
    return base


def _tpa_item(**kw):
    base = item(
        kind="gitlab_issue",
        authority="development",
        url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42999",
        title="Routine TPA task",
        content="Internal sysadmin notes.",
        labels=[],
        upstream_state="opened",
    )
    base.update(kw)
    return base


def test_metrics_alerts_skip_filters_noise_and_preserves_anomalies_and_discussions(llm_context):
    """Filter cron, collector/infra alerts, and LOW/MEDIUM/INFO churn while preserving high-severity anomalies and human threads."""
    cfg, store = llm_context

    noise_cases = [
        ("Cron <onionoo@onionoo-backend-03> /srv/onionoo.torproject.org/onionoo/bin/updateGeoIP", "GeoIP database updated."),
        ("[metrics-alerts] Collector Index Stale", "Collector index has not updated in 3 hours."),
        ("[metrics-alerts] consensus-ns missing from collector.tpo", "Missing consensus-ns for 2026-12-01-12."),
        ("[metrics-alerts] consensus-microdesc missing from collector.tpo", "Missing consensus-microdesc."),
        ("[metrics-alerts] Host Onionperf is not responding", "CRITICAL: Host Onionperf is not responding to health checks."),
        (
            '[metrics-alerts] Exporter job "collector" on collector2.torproject.org:443 is down',
            "[FIRING:1] JobDown (severity = critical)",
        ),
        ("[metrics-alerts] [FIRING:1] HostDown", "severity = critical\nonionoo-backend-03 unreachable."),
        ("[metrics-alerts] [FIRING:1] DiskSpaceLow on metrics-web-01", "Filesystem /srv 95% full. severity = high"),
        ("[metrics-alerts] [FIRING:1] CertExpiringSoon on collector.torproject.org", "Certificate expires in 7 days."),
        ("[metrics-alerts] Systemd unit onionoo.service failed", "systemd unit failed on backend."),
        ("[metrics-alerts] Relays per Flag MEDIUM", "Exit flag count shifted slightly."),
        ("[metrics-alerts] Relays per country MEDIUM", "Thresholds: LOW 5%, MEDIUM 10%, HIGH 25%, CRITICAL 50%."),
        ("[metrics-alerts] Relays per AS MEDIUM", "AS1234 relay count changed."),
        ("[metrics-alerts] Relays per nickname prefix MEDIUM", "Prefix cluster changed."),
        ("[metrics-alerts] Relays per contact string MEDIUM", "Contact group changed."),
        ("[metrics-alerts] Bridges per transport LOW", "obfs4 bridge count minor variance."),
        ("[metrics-alerts] Clients per country INFO", "Daily informational summary."),
        ("[metrics-alerts] [FIRING:1] RelaysPerCountry", "alertname = RelaysPerCountry\nseverity = warning"),
    ]
    for title, content in noise_cases:
        entry = _metrics_alert_item(title=title, content=content)
        hit = evaluate_metrics_alerts_skip(entry)
        assert hit is not None and hit[0] == "skipped.gate.housekeeping", title

    # Must also skip @torproject.org (project-sender) automated alertmail before torproject_new_thread bypass.
    proj_sender_noise = _metrics_alert_item(
        authority="project-sender",
        sender_domain="torproject.org",
        title="Cron <onionoo@onionoo-backend-03> .../updateGeoIP",
        content="Cron output.",
    )
    assert evaluate_pre_draft_skip(store.db, proj_sender_noise, None) == (
        "skipped.gate.housekeeping",
        "Routine metrics-alerts cron notification",
    )

    row = pending(store, _queue_ready(_metrics_alert_item(authority="project-sender", sender_domain="torproject.org"), item_id="ma-noise"))
    writer = Writer(analysis())
    out = run_gate(cfg, store, row, writer=writer, checker=Reviewer(verdict()))
    assert out["status"] == "ignored"
    assert writer.calls == []
    assert "skipped.gate.housekeeping" in decision_codes(store, row["id"])

    allowed_cases = [
        ("[metrics-alerts] Relays per country HIGH", "Relays in IR dropped from 400 to 60 over 2 hours."),
        ("[metrics-alerts] Relays per AS CRITICAL", "Sudden 70% drop in guard and exit bandwidth on AS24940."),
        ("[metrics-alerts] Clients per country MAJOR", "Sharp surge in Snowflake and bridge clients from CN."),
        ("[metrics-alerts] Onion service descriptor traffic EMERGENCY", "Major anomaly in HSDir / onion-service traffic."),
        ("[metrics-alerts] [FIRING:1] ExitRelayBandwidthDrop", "severity = critical\nExit relay bandwidth dropped 45%."),
        (
            "[metrics-alerts] Sudden 40% drop in Tor clients from Iran",
            "Looking at Onionoo and collector.torproject.org data, direct clients dropped sharply while Snowflake surged.",
        ),
        (
            "Re: [metrics-alerts] Relays per country HIGH",
            "Confirmed, hosting outage took 180 relays offline.",
        ),
        (
            "Re: [metrics-alerts] Relays per country MEDIUM",
            "Investigated manually: this is actually a MAJOR censorship block affecting relays and bridges.",
        ),
        (
            "Re: [metrics-alerts] Relays per country MEDIUM",
            "Confirmed a DDoS prevents access to 400 bridges. Operators reproduced the connection failures.",
        ),
        (
            "[metrics-alerts] Relays per country HIGH",
            "A DDoS took 60% of exit relays offline. The collector is down too.",
        ),
        (
            "[metrics-alerts] Collector Index Stale",
            "Triggered while investigating CVE-2026-9999 in directory authority descriptor sync.",
        ),
    ]
    for title, content in allowed_cases:
        entry = _metrics_alert_item(title=title, content=content)
        assert evaluate_metrics_alerts_skip(entry) is None, title
        assert evaluate_pre_draft_skip(store.db, entry, None) is None, title

    protected_metrics_issue = _metrics_alert_item(
        kind="gitlab_issue",
        title="[metrics-alerts] Relays per country MEDIUM",
        content="Security regression affects relay flags.",
        labels=["Security", "Severity::High"],
    )
    assert evaluate_metrics_alerts_skip(protected_metrics_issue) is None
    assert evaluate_pre_draft_skip(store.db, protected_metrics_issue, None) is None


def test_tpa_team_skip_gates_admin_chores_and_preserves_public_outages_and_security(llm_context):
    """Filter routine `tpo/tpa/team` admin chores while preserving concrete public-service outages, security, and valid emergencies."""
    cfg, store = llm_context

    # Live API examples and routine chores -> SKIP.
    should_skip = [
        _tpa_item(url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42922", title="service lifecycles", content="Track service lifecycle inventory."),
        _tpa_item(url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42915", title="ADR-113", content="Architecture decision record."),
        _tpa_item(url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42906", title="disable clamav-freshclam-once.timer", content="Disable systemd timer on hosts."),
        _tpa_item(url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42472", title="Nextcloud OnlyOffice", content="Nextcloud OnlyOffice container maintenance."),
        _tpa_item(url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/41177", title="joker billing", content="Renew domain billing at registrar."),
        _tpa_item(url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42921", title="package: New C-tor release 0.4.9.18", content="Build Debian packages.", labels=["emergency"]),
        _tpa_item(url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42919", title="postfix LDAP account retirement", content="Retire old mail LDAP account."),
        _tpa_item(url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42917", title="Create matrix room", content="Create new team matrix room."),
        _tpa_item(url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42854", title="ticket shredding in RT", content="Configure RT ticket shredding."),
        _tpa_item(title="retire chi-node-02", content="Decommission old host."),
        _tpa_item(title="Document upgrade procedures for Debian", labels=["Kind::Documentation"], content="Update docs."),
        _tpa_item(title="Clean up legacy ansible roles", labels=["Kind::Technical Debt"], content="Technical debt cleanup."),
        _tpa_item(title="Ganeti cluster maintenance", labels=["emergency"], content="Emergency Ganeti node rebalance."),
        _tpa_item(title="Prometheus metrics unavailable", labels=["emergency"], content="Prometheus metrics scraping stopped."),
        _tpa_item(title="Kernel upgrade and reboot on gitlab-01", content="Planned reboot for kernel update; gitlab will be down briefly."),
        _tpa_item(title="GitLab and Onionoo brief downtime", content="Scheduled kernel update during Sunday maintenance window requires a planned reboot."),
        _tpa_item(
            title="Shut down old staging runner",
            content="See https://gitlab.torproject.org/tpo/tpa/team/-/issues/42915 before we shut down old runner.",
        ),
    ]
    for entry in should_skip:
        hit = evaluate_tpa_team_skip(entry)
        assert hit is not None and hit[0] == "skipped.gate.housekeeping", entry["title"]
        assert evaluate_pre_draft_skip(store.db, entry, None) == hit, entry["title"]

    # Even if opened by a tor-core contributor (e.g., anarcat), routine TPA chores must skip at run_gate.
    chore_row = pending(
        store,
        _queue_ready(
            _tpa_item(
                url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42922",
                author="anarcat",
                title="service lifecycles",
                content="Routine service lifecycles update.",
                public_comments=[make_note(10, "Agreed, updating table.", author="groente", url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42922")],
            ),
            item_id="tpa-chore",
        ),
    )
    writer_chore = Writer(analysis())
    out_chore = run_gate(cfg, store, chore_row, writer=writer_chore, checker=Reviewer(verdict()))
    assert out_chore["status"] == "ignored"
    assert writer_chore.calls == []
    assert "skipped.gate.housekeeping" in decision_codes(store, chore_row["id"])

    # Live outage #42824, public-service incidents, security/outage/incident/TROVE/CVE/valid emergency -> ALLOW.
    must_allow = [
        _tpa_item(
            url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42824",
            title="GitLab intemittently and unpredictably unresponse for significant chunk of time",
            content="Users cannot reach gitlab.torproject.org for several minutes.",
        ),
        _tpa_item(title="deb.torproject.org outage", content="Package repository unavailable for users."),
        _tpa_item(title="tails.net expired certificate", content="tails.net unreachable due to expired certificate."),
        _tpa_item(title="Snowflake broker DDoS attack", content="Snowflake degraded; considering reboot of edge node."),
        _tpa_item(title="forum.torproject.org offline", content="Forum down for all users."),
        _tpa_item(title="Investigate compromise on RT server", labels=["Security"], content="Suspected security breach."),
        _tpa_item(title="Service disruption", labels=["Outage"], content="Public service outage."),
        _tpa_item(title="Security incident response", labels=["Incident"], content="Incident tracking."),
        _tpa_item(title="Urgent DNS hijack investigation", labels=["emergency"], content="Public DNS records altered."),
        _tpa_item(title="Nextcloud advisory", content="Patches CVE-2026-8888."),
        _tpa_item(title="Tor infra advisory", content="Tracks TROVE-2026-077."),
        _tpa_item(
            title="GitLab unavailable for all users",
            content="GitLab crashes for all users after a kernel update. A reboot did not restore access.",
        ),
        _tpa_item(
            title="GitLab authentication bypass exposes private repositories",
            content="Unauthenticated users can read private source code.",
        ),
    ]
    for entry in must_allow:
        assert evaluate_tpa_team_skip(entry) is None, entry["title"]
        assert evaluate_pre_draft_skip(store.db, entry, None) is None, entry["title"]

    # Updates on an already-published TPA incident story (existing is not None) must not be skipped.
    existing_story = {"id": "story-tpa-1", "payload": json.dumps({"id": "story-tpa-1", "title": "GitLab outage", "summary": "GitLab was unreachable."})}
    followup_chore_like = _tpa_item(
        url="https://gitlab.torproject.org/tpo/tpa/team/-/issues/42824",
        title="GitLab postmortem and lifecycle follow-up",
        content="Added postmortem timeline after incident resolution.",
    )
    assert evaluate_pre_draft_skip(store.db, followup_chore_like, existing_story) is None
