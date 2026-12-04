"""Modularity, policy hash, re-export, and monkeypatch tests for review modules."""

from __future__ import annotations

import copy
import pytest

from helpers import DATE, Reviewer, Writer, analysis, insert_approval, pending, verdict
from onionflash import review, review_gate, review_jobs
from onionflash.nondeterministic import prompts, review_prompts, review_specialists


def test_review_prompts_reexports_and_policy_hash():
    """Verify prompt constants match across modules and policy_hash stays byte-identical."""
    prompt_names = (
        "_SHARED_PREAMBLE",
        "_PERSONAL_ROLE_RULE",
        "_SHARED_VERDICT_RULES",
        "SYSTEM_PROMPT",
        "VERIFY_PROMPT",
        "ROUTING_PROMPT",
        "UPDATE_SYSTEM_PROMPT",
        "UPDATE_VERIFY_PROMPT",
        "SPECIALIST_PROMPTS",
        "NEWS_TIEBREAK_PROMPT",
        "UPDATE_SPECIALIST_PROMPTS",
        "VALIDATION_REASK_PROMPT",
        "CONCISE_RETRY_PROMPT",
        "SPECIALISTS",
        "SPECIALIST_DOMAINS",
    )
    for name in prompt_names:
        from_review = getattr(review, name)
        from_prompts = getattr(prompts, name)
        from_review_prompts = getattr(review_prompts, name)
        assert from_review is from_review_prompts
        assert from_prompts is from_review_prompts
        assert name in review_prompts.__all__
        assert name in prompts.__all__

    cfg = {
        "llm": {
            "base_url": "http://localhost:1234",
            "fallback_base_urls": [],
            "model": "test-model",
            "max_output_tokens": 2048,
            "enable_thinking": False,
            "send_chat_template_kwargs": False,
        },
        "review": {"model": "test-review-model"},
    }
    assert review.REVIEW_VERSION == "onionflash-review-27"
    assert review.policy_hash(cfg) == "9cf417a6ce7e5490635fc2edeeeb9ca1a51405c622b4bd815aaacc8b8656619e"


def test_review_gate_reexports_all_moved_symbols():
    """Verify review_gate re-exports every symbol moved to review_jobs and review_specialists."""
    expected_jobs = {
        "initial_review_state",
        "_new_record",
        "_load_job",
        "_max_review_requests",
        "_carried_requests",
        "status",
        "_valid_timestamp",
        "_valid_saved_draft",
        "reset_review_work",
        "_save",
        "_policy_copies",
        "_valid_item_hashes",
        "_valid_item_fingerprints",
        "_saved_job",
        "_approval_key",
        "_prune",
        "ReviewRequests",
        "_valid_coverage_entry",
        "_cov_key",
        "_new_coverage",
        "_check_approval",
        "approval",
        "approve",
    }
    expected_specialists = {
        "_WorkerRequestObserver",
        "_writer_cache_options",
        "_writer_metadata_impact",
        "_require_specialist_support",
        "_invoke_reviewer",
        "_call_reviewer_worker",
        "_reask_specialist_worker",
        "_specialist_request_numbers",
        "_pending_specialist_wave_data",
        "_finish_specialist_wave",
        "_enter_specialist_budget_hold",
        "_specialist_same_story_consensus",
        "_validated_recovered_specialist_target",
        "_recover_specialist_inconsistency",
        "_run_pending_specialist_reasks",
        "_resume_specialist_reask",
        "_concise_worker_retry",
        "_resolve_specialist_wave",
        "_run_specialist_verify",
        "_parallel_specialist_verify",
        "_sequential_specialist_verify",
        "_parallel_initial_review",
        "_step_specialist_verify",
        "_has_specialist_evidence",
    }
    assert set(review_jobs.__all__) == expected_jobs
    assert set(review_specialists.__all__) == expected_specialists
    for name in expected_jobs:
        assert getattr(review_gate, name) is getattr(review_jobs, name)
    for name in expected_specialists:
        assert getattr(review_gate, name) is getattr(review_specialists, name)


def test_monkeypatch_review_gate_now_iso_and_max_requests_affect_review_jobs(context, monkeypatch):
    """Verify monkeypatching review_gate.now_iso and MAX_REVIEW_REQUESTS takes effect in review_jobs."""
    cfg, store = context
    row = pending(store)
    writer = Writer()
    checker = Reviewer(verdict("hold"), verdict("hold"))
    review_gate.process_item(cfg, store, row, writer, checker, DATE)

    patched_stamp = "2026-12-01T00:00:00Z"
    monkeypatch.setattr(review_gate, "now_iso", lambda: patched_stamp)
    with store.db:
        review_jobs.reset_review_work(store, row["id"])
    updated_at = store.db.execute(
        "SELECT updated_at FROM review_jobs WHERE item_id=?",
        (row["id"],),
    ).fetchone()[0]
    assert updated_at == patched_stamp

    monkeypatch.setattr(review_gate, "MAX_REVIEW_REQUESTS", 3)
    rec = review_jobs._new_record(row)
    assert review_jobs._max_review_requests(rec) == 3
    assert review_jobs.ReviewRequests(rec).max_requests == 3


def test_monkeypatch_review_gate_save_and_max_approvals(context, monkeypatch):
    """Verify monkeypatching review_gate._save and MAX_APPROVALS still controls process_item."""
    cfg, store = context
    insert_approval(store, key="k1", last_used_at="2026-11-01T00:00:00Z")
    insert_approval(store, key="k2", last_used_at="2026-11-02T00:00:00Z")

    orig_save = review_gate._save
    save_calls = []

    def _wrapped_save(*args, **kwargs):
        save_calls.append(args[4])  # stage
        return orig_save(*args, **kwargs)

    monkeypatch.setattr(review_gate, "_save", _wrapped_save)
    monkeypatch.setattr(review_gate, "MAX_APPROVALS", 1)

    row = pending(store)
    result = review_gate.process_item(cfg, store, row, Writer(), Reviewer(verdict(), verdict()), DATE)
    assert result["status"] == "published"
    assert save_calls[0] == "drafted" and save_calls[-1] == "approved"
    assert "review" in save_calls and "verify" in save_calls
    assert store.db.execute("SELECT COUNT(*) FROM review_approvals").fetchone()[0] == 1


class _SpecialistReviewer(Reviewer):
    def review(self, candidate, packet, *, coverage=None, verification=False, issue=None,
               update=False, on_request=None, specialist=None, tiebreaker=False):
        return super().review(
            candidate,
            packet,
            coverage=coverage,
            verification=verification,
            issue=issue,
            update=update,
            on_request=on_request,
        )


def test_monkeypatch_review_gate_specialist_worker_reaches_review_specialists(context, monkeypatch):
    """Verify monkeypatching specialist helpers on review_gate takes effect in review_specialists."""
    cfg, store = context
    row = pending(store)
    orig_worker = review_gate._call_reviewer_worker
    seen_specialists = []

    def _wrapped_worker(reviewer_factory, candidate, prepared, obs, *, is_verify, specialist=None, close_worker=True):
        seen_specialists.append((is_verify, specialist))
        return orig_worker(
            reviewer_factory,
            candidate,
            prepared,
            obs,
            is_verify=is_verify,
            specialist=specialist,
            close_worker=close_worker,
        )

    monkeypatch.setattr(review_gate, "_call_reviewer_worker", _wrapped_worker)

    def _factory():
        return _SpecialistReviewer(verdict())

    result = review_gate.process_item(
        cfg,
        store,
        row,
        Writer(),
        _SpecialistReviewer(verdict()),
        DATE,
        parallel_verify=True,
        reviewer_factory=_factory,
        specialists=3,
    )
    assert result["status"] == "published"
    assert set(seen_specialists) == {
        (False, None),
        (True, "grounding_status"),
        (True, "attribution_scope_advice"),
        (True, "novelty_news"),
    }
