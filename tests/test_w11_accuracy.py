"""Tests for Wave 11 accuracy hardening, deterministic pre-gates, and truncation recovery."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import threading

import pytest

from onionflash import editorial, review, review_gate
from onionflash.analyze import AnalysisError
from tests.helpers import (
    Reviewer,
    Writer,
    add_coverage,
    analysis,
    approved_result,
    completion,
    editorial_act,
    item,
    item_row,
    job_record,
    make_config,
    pending,
    run_gate,
    saved_audit,
    seed_source_story,
    update_analysis,
    verdict,
    wire_reviewer,
)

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


def _specialist_reply(spec_name: str, *, action: str = "approve", repair=None, ref: str = "S1",
                      update: bool = False, criteria=None):
    crit_map = {
        "grounding_status": "source_support",
        "attribution_scope_advice": "actor_and_action",
        "novelty_news": "news_value",
    }
    return verdict(action, repair=repair, criterion=crit_map[spec_name],
                   ref=ref, update=update, criteria=criteria)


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


class _BudgetPoolReviewer:
    """Thread-safe scripted reviewer exercising `review_gate` parallel initial/verify & main-thread retries."""

    def __init__(self, initial_map=None, verify_seq=(), on_concise=None):
        self.initial_map = dict(initial_map or {})
        self.verify_seq = list(verify_seq)
        self.on_concise = on_concise
        self._lock = threading.Lock()
        self.calls = []

    def review(self, candidate, packet, *, coverage=None, verification=False, issue=None, update=False,
               validation_error=None, specialist=None, tiebreaker=False, on_request=None, concise_retry=False):
        key = ("concise", verification, specialist) if concise_retry else (
            ("verify", None) if verification else ("initial", specialist)
        )
        with self._lock:
            self.calls.append((key, verification, specialist, concise_retry))
            if on_request is not None:
                on_request(1)
            if concise_retry and self.on_concise is not None:
                step = self.on_concise.pop(0)
            elif (verification, specialist) in self.initial_map and not concise_retry:
                step = self.initial_map[(verification, specialist)].pop(0)
            elif verification and not concise_retry:
                step = self.verify_seq.pop(0) if self.verify_seq else "approve"
            elif specialist in self.initial_map and not concise_retry:
                step = self.initial_map[specialist].pop(0)
            else:
                step = "approve"
        if hasattr(on_request, "response_received"):
            on_request.response_received()
        if isinstance(step, Exception):
            raise step
        if isinstance(step, dict):
            return step
        raw = (
            verdict(step, update=update)
            if specialist is None
            else _specialist_reply(specialist, action=step, update=update)
        )
        return review.validate_review(raw, packet, update=update, coverage=coverage)


# ---------------------------------------------------------------------------
# Version pins, LLM output floor, and invariants
# ---------------------------------------------------------------------------


def test_version_tokens_and_invariants_preserved(tmp_path):
    assert review.REVIEW_VERSION == "onionflash-review-26"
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


# ---------------------------------------------------------------------------
# Concise retry recovery on review.truncated
# ---------------------------------------------------------------------------


def test_sequential_reviewer_recovers_with_single_concise_retry(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    cfg["llm"]["base_url"] = "https://llm.example/v1"
    cfg["llm"]["enable_thinking"] = True
    cfg["llm"]["writer_reasoning"] = True
    cfg["llm"]["send_chat_template_kwargs"] = True
    ec, _ = CASES["merged-is-not-release"]
    # Build a packet + clean candidate that passes validation once concise retry returns JSON.
    pkt = copy.deepcopy(ec["packet"])
    cand = {
        **ec["candidate"],
        "title": "Opt-in exit proxying merged on main branch",
        "summary": "An initial implementation of opt-in exit proxying was merged. It remains incomplete and has not been released.",
        "category": "feature",
        "state": "merged",
    }
    reviewer = wire_reviewer(
        cfg,
        completion(verdict(), finish_reason="length"),
        completion(verdict()),
        monkeypatch=monkeypatch,
    )
    charged = []
    out = reviewer.review(cand, pkt, on_request=charged.append)
    assert out["verdict"] == "approve"
    assert len(charged) == 2
    assert len(reviewer.client.bodies) == 2

    retry_body = reviewer.client.bodies[1]
    assert retry_body["max_tokens"] == review.CONCISE_RETRY_OUTPUT_TOKENS
    assert reviewer.client.bodies[0]["chat_template_kwargs"]["enable_thinking"] is True
    assert retry_body["chat_template_kwargs"]["enable_thinking"] is False
    assert review.CONCISE_RETRY_PROMPT in retry_body["messages"][0]["content"]

    # Two consecutive length truncations fail closed without further retries.
    reviewer_double = wire_reviewer(
        cfg,
        completion(verdict(), finish_reason="length"),
        completion(verdict(), finish_reason="length"),
        monkeypatch=monkeypatch,
    )
    double_charges = []
    with pytest.raises(AnalysisError) as err:
        reviewer_double.review(cand, pkt, on_request=double_charges.append)
    assert err.value.code == "review.truncated"
    assert len(double_charges) == 2


def test_reviewer_skips_inline_retry_when_validation_error_or_correction_slot(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    cfg["llm"]["base_url"] = "https://llm.example/v1"
    ec, _ = CASES["merged-is-not-release"]
    pkt = ec["packet"]
    cand = ec["candidate"]

    # validation_error present -> single attempt only.
    rev_val = wire_reviewer(cfg, completion(verdict(), finish_reason="length"), completion(verdict()), monkeypatch=monkeypatch)
    with pytest.raises(AnalysisError) as err_val:
        rev_val.review(cand, pkt, validation_error=review.INCONSISTENT_VERDICT)
    assert err_val.value.code == "review.truncated"
    assert len(rev_val.client.bodies) == 1

    # Correction callback has is_correction=True -> must not exceed its single reserved slot.
    rev_corr = wire_reviewer(cfg, completion(verdict(), finish_reason="length"), completion(verdict()), monkeypatch=monkeypatch)
    rec = {**review_gate.initial_review_state(), "reviews": []}
    rec["request_budget"]["reserved"] = 1
    rec["request_budget"]["validation_reask"] = {
        "trigger": 1, "attempts": [], "response": None, "transport_failed": False,
    }
    counter = review_gate.ReviewRequests(rec, lambda: None).callback(correction=True)
    assert counter.is_correction is True
    with pytest.raises(AnalysisError) as err_corr:
        rev_corr.review(cand, pkt, on_request=counter)
    assert err_corr.value.code == "review.truncated"
    assert len(rev_corr.client.bodies) == 1


def test_parallel_initial_and_verify_truncation_recovers_in_process_item(llm_context):
    cfg, store = llm_context
    row = pending(store, item(url="https://example.org/trunc-p1", title="Relay DNS issue"))
    main_rev = _BudgetPoolReviewer(on_concise=["approve", "approve"])

    def _factory():
        return _BudgetPoolReviewer(
            initial_map={None: [AnalysisError("truncated", code="review.truncated")]},
            verify_seq=[AnalysisError("verify truncated", code="review.truncated")],
        )

    out = run_gate(
        cfg, store, row,
        writer=Writer(analysis()),
        checker=main_rev,
        parallel_verify=True,
        reviewer_factory=_factory,
        specialists=1,
    )
    assert out["status"] == "published"
    audit = saved_audit(store)
    assert audit["request_budget"]["reserved"] == 4
    assert [e["request"] for e in audit["reviews"]] == [3, 4]
    assert item_row(store, row)["status"] == "published"


def test_parallel_specialist_truncation_recovers_and_preserves_evidence(llm_context):
    cfg, store = llm_context
    row = pending(store, item(url="https://example.org/trunc-spec", title="Tor authority update"))
    main_rev = _BudgetPoolReviewer(on_concise=["approve", "approve"])
    recorded_calls = []

    class _RecordingReviewer(_BudgetPoolReviewer):
        def review(self, *args, **kwargs):
            out_val = None
            try:
                out_val = super().review(*args, **kwargs)
                return out_val
            finally:
                recorded_calls.append(self.calls[-1])

    def _factory():
        return _RecordingReviewer(
            initial_map={
                (False, None): [AnalysisError("init trunc", code="review.truncated")],
                (True, "grounding_status"): [
                    AnalysisError("speculative spec trunc", code="review.truncated"),
                    AnalysisError("verify spec trunc", code="review.truncated"),
                ],
                (True, "attribution_scope_advice"): ["approve", "approve"],
                (True, "novelty_news"): ["approve", "approve"],
            },
            on_concise=["approve"],
        )

    out = run_gate(
        cfg, store, row,
        writer=Writer(analysis()),
        checker=main_rev,
        parallel_verify=True,
        reviewer_factory=_factory,
        specialists=len(review.SPECIALISTS),
    )
    assert out["status"] == "published"
    audit = saved_audit(store)
    assert audit["specialists"] == len(review.SPECIALISTS)
    assert len(audit["reviews"]) == 2
    assert audit["request_budget"]["reserved"] == 9
    assert audit["request_budget"]["reserved"] <= review_gate.MAX_SPECIALIST_REVIEW_REQUESTS
    concise_calls = [c for c in recorded_calls if c[3] is True]
    assert any(c[1] is False and c[2] is None for c in concise_calls)
    assert any(c[1] is True and c[2] == "grounding_status" for c in concise_calls)


def test_concise_retry_fails_closed_when_budget_exhausted(llm_context):
    cfg, store = llm_context
    row = pending(store, item(url="https://example.org/trunc-budget", title="Budget cap issue"))
    draft = Writer().analyze(json.loads(row["payload"]))
    published = json.loads(row["payload"])["published_at"]
    prepared = store.prepare_candidate(row, draft, published)

    rec = {**review_gate.initial_review_state(), "reviews": []}
    rec["request_budget"]["reserved"] = review_gate.MAX_REVIEW_REQUESTS
    requests = review_gate.ReviewRequests(rec, lambda: None)

    rev = _BudgetPoolReviewer(on_concise=["approve"])
    res, err = review_gate._concise_worker_retry(
        None,
        rev,
        prepared["candidate"],
        prepared,
        requests,
        is_verify=False,
    )
    assert res is None
    assert isinstance(err, review.ReviewLimitReached)
    assert rec["request_budget"]["reserved"] == review_gate.MAX_REVIEW_REQUESTS


# ---------------------------------------------------------------------------
# Deterministic review_gate pre-gates
# ---------------------------------------------------------------------------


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
        "incremental-arti-sendme-wake-merge",
        "incremental-torspec-congestion-control-section",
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
    target = seed_source_story(store, item(url="https://example.org/locked-target", title="Protocol crash"))
    row_ts = target["published_at"]
    editorial_act(editorial.correct, store, target["id"], {"priority": "normal"}, reason="Hold for edit", observed=row_ts)
    followup = pending(
        store,
        item(url="https://example.org/locked-followup", title="Followup note", published_at=row_ts, updated_at=row_ts),
        target=target["id"],
    )
    out = run_gate(cfg, store, followup, writer=Writer(update_analysis()), checker=Reviewer(verdict(update=True)))
    assert out["status"] == "locked"


# ---------------------------------------------------------------------------
# Deterministic review.final_holds hardening
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# Specialist prompt calibration for subjective cases
# ---------------------------------------------------------------------------


def test_specialist_prompts_calibrate_subjective_distinctions():
    grounding = review.SPECIALIST_PROMPTS["grounding_status"]
    assert "already deployed" in grounding
    assert "confirmed" in grounding and "reported" in grounding
    assert "gitlab_issue" in grounding
    assert "fix prevents" in grounding

    attr = review.SPECIALIST_PROMPTS["attribution_scope_advice"]
    assert "directory authority" in attr.lower()
    assert "Tor Browser" in attr
    assert "affects only" in attr

    novelty = review.SPECIALIST_PROMPTS["novelty_news"]
    assert "measurement" in novelty.lower()
    assert "further releases" in novelty
    assert "re: building with an older compiler" in novelty.lower()


# ---------------------------------------------------------------------------
# Edge-case and review-feedback regressions
# ---------------------------------------------------------------------------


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
        public_comments=[{"author": "maintainer", "body": "Correction: testing shows component X is vulnerable."}],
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


def test_multi_inconsistent_specialist_wave_preserves_concise_retry_request_numbers(llm_context):
    cfg, store = llm_context
    row = pending(store, item(url="https://example.org/wave-retry", title="Wave reask test"))
    draft = Writer().analyze(json.loads(row["payload"]))
    published = json.loads(row["payload"])["published_at"]
    prepared = store.prepare_candidate(row, draft, published)
    cand = prepared["candidate"]
    cand_hash = review_gate.digest(cand)
    rec = {
        **review_gate.initial_review_state(),
        "reviews": [],
        "specialists": len(review.SPECIALISTS),
        "policy_hash": review.policy_hash(cfg),
    }
    rec["request_budget"]["reserved"] = 3  # 3 parallel verify slots consumed requests 1..3
    requests = review_gate.ReviewRequests(rec, lambda: None, specialists=len(review.SPECIALISTS))

    inc0 = review.InconsistentReview(failed_criteria=("source_support",))
    inc1 = review.InconsistentReview(failed_criteria=("actor_and_action",))
    spec_outcomes = [
        (None, AnalysisError("spec trunc", code="review.truncated")),
        (None, inc1),
        (approved_result(prepared["packet"]), None),
    ]

    class _ReaskRetryRev:
        def review(self, candidate, packet, *, coverage=None, verification=False, issue=None, update=False,
                   validation_error=None, specialist=None, tiebreaker=False, on_request=None, concise_retry=False):
            if on_request is not None:
                on_request(1)
            if validation_error is not None:
                if hasattr(on_request, "response_received"):
                    on_request.response_received()
                return approved_result(packet, update=update, coverage=coverage)
            raise inc0

    action, _ = review_gate._resolve_specialist_wave(
        spec_outcomes, [1, 1, 1], cand, prepared, rec, requests,
        base_offset=0, cand_hash=cand_hash, ctx={"mode": "story"},
        reviewer_factory=lambda: _ReaskRetryRev(),
    )
    assert action == "approve"
    # Slot 4 was consumed by specialist 0 concise retry -> sorted [2, 4] and trigger 4.
    assert rec["request_budget"]["inconsistent_requests"] == [2, 4]
    assert rec["request_budget"]["validation_reask"]["trigger"] == 4


def test_single_inconsistent_specialist_wave_preserves_sibling_retry_request_number(llm_context):
    cfg, store = llm_context
    row = pending(store, item(url="https://example.org/single-wave-retry", title="Single wave retry"))
    draft = Writer().analyze(json.loads(row["payload"]))
    published = json.loads(row["payload"])["published_at"]
    prepared = store.prepare_candidate(row, draft, published)
    cand = prepared["candidate"]
    cand_hash = review_gate.digest(cand)
    policy = review.policy_hash(cfg)
    ctx = review_gate._context(prepared, policy)
    rec = {
        **review_gate.initial_review_state(),
        "reviews": [{"stage": "review", "candidate_hash": cand_hash, "request": 1, "result": approved_result(prepared["packet"]), **ctx}],
        "specialists": len(review.SPECIALISTS),
        "policy_hash": policy,
    }
    rec["request_budget"]["reserved"] = 4  # initial slot 1 + 3 parallel verify slots 2..4
    requests = review_gate.ReviewRequests(rec, lambda: None, specialists=len(review.SPECIALISTS))

    inc1 = review.InconsistentReview(failed_criteria=("actor_and_action",))
    spec_outcomes = [
        (None, AnalysisError("spec0 trunc", code="review.truncated")),
        (None, AnalysisError("spec1 trunc", code="review.truncated")),
        (approved_result(prepared["packet"]), None),
    ]

    class _MixedRetryRev:
        def review(self, candidate, packet, *, coverage=None, verification=False, issue=None, update=False,
                   validation_error=None, specialist=None, tiebreaker=False, on_request=None, concise_retry=False):
            if on_request is not None:
                on_request(1)
            if hasattr(on_request, "response_received"):
                on_request.response_received()
            if concise_retry and specialist == "attribution_scope_advice":
                raise inc1
            return approved_result(packet, update=update, coverage=coverage)

    action, _ = review_gate._resolve_specialist_wave(
        spec_outcomes, [1, 1, 1], cand, prepared, rec, requests,
        base_offset=1, cand_hash=cand_hash, ctx=ctx,
        reviewer_factory=lambda: _MixedRetryRev(),
    )
    assert action == "approve"
    rec["approval_key"] = review_gate._approval_key(cand, prepared, policy)
    review_gate.validate_review_state(rec, "approved", cand, prepared)
    by_spec = {s["specialist"]: s["request"] for s in rec["reviews"][-1]["specialists"]}
    assert by_spec == {
        "grounding_status": 5,
        "attribution_scope_advice": 7,
        "novelty_news": 3,
    }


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
