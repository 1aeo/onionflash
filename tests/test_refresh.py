"""Tests for living story refresh observability, `decision_log` payloads, and atomicity."""

from __future__ import annotations

import json

import pytest

from helpers import DATE, LATER, ApprovingReviewer, FakeLLM, analysis, finish_reviewed, item, pending, seed_story, update_analysis, verdict
from onionflash import decisions, editorial, refresh, review
from onionflash.analyze import AnalysisError, cache_key
from onionflash.config import DEFAULTS
from onionflash.store import Store, is_refresh_eligible, story_refresh_hash
from onionflash.util import after


def _seed_refreshable_story(store: Store, *, slug: str = "obs-story", updates: int = 3) -> dict:
    """Create a published story with `updates` real item-backed updates eligible for refresh."""
    base_item = item(
        url=f"https://example.org/{slug}/base",
        title=f"Base story {slug}",
        content=f"Base verified content for {slug}.",
    )
    seeded = seed_story(
        store,
        base_item,
        analysis(
            title=f"Base story {slug}",
            summary=f"Base verified content for {slug}.",
            why_it_matters="",
            evidence=[f"Base verified content for {slug}."],
        ),
    )
    for idx in range(1, updates + 1):
        ts = after(idx * 3600, DATE)
        upd_item = item(
            url=f"https://example.org/{slug}/upd/{idx}",
            title=f"Follow-up milestone {idx}",
            content=f"Milestone {idx} confirms investigation details for {slug}.",
            published_at=ts,
            updated_at=ts,
        )
        row = pending(store, upd_item, at=ts, ready=ts, target=seeded["id"])
        upd_draft = update_analysis(
            update=f"Milestone {idx} added verified investigation progress.",
            evidence=[upd_item["content"]],
        )
        finish_reviewed(store, row, upd_draft, cache_key(row, DEFAULTS["llm"]), ts)
    return store.refresh_candidates(limit=5)[0]


def _refresh_logs(store: Store, story_id: str | None = None) -> list[dict]:
    """Return `decision_log` rows ordered by insertion id, optionally filtered to `story_id`."""
    rows = [
        r
        for r in decisions.list_entries(store.db, "2000-01-01T00:00:00Z", limit=200)["decisions"]
        if str(r["subject"]).startswith("refresh:")
    ]
    rows.reverse()
    if story_id is not None:
        return [r for r in rows if r["story_id"] == story_id]
    return rows


class _ValidRefresher:
    """Deterministic refresher producing grounded, normalized summary prose."""

    def synthesize(self, story_payload, packet):
        """Return valid refreshed prose fields."""
        return {
            "title": f"Refreshed: {story_payload['title']}",
            "summary": "Consolidated updates summarize ongoing verified progress across milestones.",
            "why_it_matters": "",
        }


def test_refresh_observability_logs_all_outcome_codes_and_details(tmp_path, monkeypatch):
    """Record every terminal refresh outcome and structured detail in `decision_log`."""
    db_path = tmp_path / "refresh_obs.sqlite3"
    with Store(db_path) as store:
        # 1) refreshed.summary
        c_ok = _seed_refreshable_story(store, slug="ok-story")
        out_ok = refresh.refresh_story(store, c_ok, _ValidRefresher(), ApprovingReviewer(), LATER)
        assert out_ok["status"] == "refreshed"
        logs_ok = _refresh_logs(store, c_ok["story_id"])
        assert len(logs_ok) == 1
        entry_ok = logs_ok[0]
        assert entry_ok["code"] == "refreshed.summary"
        assert entry_ok["subject"] == f"refresh:{c_ok['story_id']}:{out_ok['update_count']}:{out_ok['refreshed_hash'][:12]}"
        assert entry_ok["detail"] == {
            "title": f"Refreshed: Base story ok-story",
            "update_count": 3,
            "reason": "refreshed",
        }

        # 2) skipped.refresh.ineligible
        fake_nh = {
            "story_id": "a" * 24,
            "payload": {
                "id": "a" * 24,
                "title": "Consensus health incident",
                "summary": "Network outage detected.",
                "why_it_matters": "",
                "category": "network",
                "confidence": "confirmed",
                "state": "ongoing",
                "origin": "network-health",
                "published_at": DATE,
                "updated_at": DATE,
                "products": ["network"],
                "tags": [],
                "sources": [],
                "updates": [{"at": DATE, "text": "x", "sources": []}] * 3,
            },
            "update_count": 3,
            "refreshed_hash": "b" * 64,
        }
        out_inel = refresh.refresh_story(store, fake_nh, _ValidRefresher(), ApprovingReviewer(), LATER)
        assert out_inel == {"story_id": "a" * 24, "status": "skipped", "reason": "ineligible_story"}
        logs_inel = _refresh_logs(store, "a" * 24)
        assert logs_inel[0]["code"] == "skipped.refresh.ineligible"
        assert logs_inel[0]["detail"]["reason"] == "ineligible_story"
        assert logs_inel[0]["detail"]["update_count"] == 3

        # 3) skipped.refresh.missing_sources
        c_miss = _seed_refreshable_story(store, slug="miss-story")
        with store.db:
            store.db.execute("DELETE FROM items")
            store.db.execute("DELETE FROM analyses")
        out_miss = refresh.refresh_story(store, c_miss, _ValidRefresher(), ApprovingReviewer(), LATER)
        assert out_miss["status"] == "skipped" and out_miss["reason"] == "missing_sources"
        logs_miss = _refresh_logs(store, c_miss["story_id"])
        assert logs_miss[0]["code"] == "skipped.refresh.missing_sources"
        assert logs_miss[0]["detail"]["reason"] == "missing_sources"

        # 4) held.refresh.invalid_packet
        c_pkt = _seed_refreshable_story(store, slug="pkt-err")
        with monkeypatch.context() as mp:
            mp.setattr(refresh, "build_story_refresh_packet", lambda *_a, **_kw: (_ for _ in ()).throw(ValueError("bad pkt")))
            out_pkt = refresh.refresh_story(store, c_pkt, _ValidRefresher(), ApprovingReviewer(), LATER)
        assert out_pkt == {"story_id": c_pkt["story_id"], "status": "held", "reason": "invalid_packet"}
        logs_pkt = _refresh_logs(store, c_pkt["story_id"])
        assert logs_pkt[0]["code"] == "held.refresh.invalid_packet"
        assert logs_pkt[0]["detail"]["hold_code"] == "invalid_packet"
        assert logs_pkt[0]["detail"]["reason"] == "invalid_packet"

        # 5) held.refresh.invalid_output (both AnalysisError and ValueError during render)
        c_out1 = _seed_refreshable_story(store, slug="bad-out1")

        class _ErrRefresher:
            """Raise non-retryable refresh output error."""

            def synthesize(self, *_a):
                """Raise AnalysisError for invalid output."""
                raise AnalysisError("Incomplete summary.", code="refresh.incomplete_sentence", retryable=False)

        out_bad1 = refresh.refresh_story(store, c_out1, _ErrRefresher(), ApprovingReviewer(), LATER)
        assert out_bad1 == {"story_id": c_out1["story_id"], "status": "held", "reason": "refresh.incomplete_sentence"}
        logs_bad1 = _refresh_logs(store, c_out1["story_id"])
        assert logs_bad1[0]["code"] == "held.refresh.invalid_output"
        assert logs_bad1[0]["detail"]["hold_code"] == "refresh.incomplete_sentence"

        c_out2 = _seed_refreshable_story(store, slug="bad-out2")
        with monkeypatch.context() as mp:
            real_prepare = refresh.render.prepare_story
            calls = {"n": 0}

            def _fail_second_prepare(*args, **kwargs):
                calls["n"] += 1
                if calls["n"] >= 2:
                    raise ValueError("Malformed rendered story")
                return real_prepare(*args, **kwargs)

            mp.setattr(refresh.render, "prepare_story", _fail_second_prepare)
            out_bad2 = refresh.refresh_story(store, c_out2, _ValidRefresher(), ApprovingReviewer(), LATER)
        assert out_bad2 == {"story_id": c_out2["story_id"], "status": "held", "reason": "invalid_candidate"}
        logs_bad2 = _refresh_logs(store, c_out2["story_id"])
        assert logs_bad2[0]["code"] == "held.refresh.invalid_output"
        assert logs_bad2[0]["detail"]["hold_code"] == "invalid_candidate"

        # 6) skipped.refresh.review_skip
        c_rskip = _seed_refreshable_story(store, slug="rev-skip")

        class _SkipReviewer:
            """Return skip(news_value) on refresh verification."""

            def review(self, *_a, **_kw):
                """Return skip verdict."""
                return verdict("skip", criterion="news_value", reason="Insufficient significance.")

        out_rskip = refresh.refresh_story(store, c_rskip, _ValidRefresher(), _SkipReviewer(), LATER)
        assert out_rskip == {"story_id": c_rskip["story_id"], "status": "skipped", "reason": "review_skip"}
        logs_rskip = _refresh_logs(store, c_rskip["story_id"])
        assert logs_rskip[0]["code"] == "skipped.refresh.review_skip"
        assert logs_rskip[0]["detail"]["verdict"] == "skip"
        assert logs_rskip[0]["detail"]["criteria"] == {"news_value": "fail: Insufficient significance."}

        # 7) held.refresh.review_rejected (both verdict reject with criteria and AnalysisError)
        c_rhold = _seed_refreshable_story(store, slug="rev-hold")

        class _RejectReviewer:
            """Return hold verdict failing source_support."""

            def review(self, *_a, **_kw):
                """Return hold verdict."""
                return verdict("hold", criterion="source_support", reason="Claim exceeds packet text.")

        out_rhold = refresh.refresh_story(store, c_rhold, _ValidRefresher(), _RejectReviewer(), LATER)
        assert out_rhold == {"story_id": c_rhold["story_id"], "status": "held", "reason": "review_hold"}
        logs_rhold = _refresh_logs(store, c_rhold["story_id"])
        assert logs_rhold[0]["code"] == "held.refresh.review_rejected"
        assert logs_rhold[0]["detail"]["verdict"] == "hold"
        assert logs_rhold[0]["detail"]["criteria"] == {"source_support": "fail: Claim exceeds packet text."}

        c_rerr = _seed_refreshable_story(store, slug="rev-err")

        class _ErrReviewer:
            """Raise non-retryable review failure."""

            def review(self, *_a, **_kw):
                """Raise non-retryable review AnalysisError."""
                raise AnalysisError("Invalid JSON from verifier.", code="review.invalid_json", retryable=False)

        out_rerr = refresh.refresh_story(store, c_rerr, _ValidRefresher(), _ErrReviewer(), LATER)
        assert out_rerr == {"story_id": c_rerr["story_id"], "status": "held", "reason": "review.invalid_json"}
        logs_rerr = _refresh_logs(store, c_rerr["story_id"])
        assert logs_rerr[0]["code"] == "held.refresh.review_rejected"
        assert logs_rerr[0]["detail"]["hold_code"] == "review.invalid_json"

        # 8) held.refresh.final_check
        c_fc = _seed_refreshable_story(store, slug="final-chk")

        class _ShoutingRefresher:
            """Return unnormalized shouting caps caught by `final_holds`."""

            def synthesize(self, *_a):
                """Return text failing shouting_caps final hold."""
                return {
                    "title": "CRITICAL RELAY WARNING UPDATE",
                    "summary": "Consolidated updates describe CRITICAL RELAY behavior.",
                    "why_it_matters": "",
                }

        out_fc = refresh.refresh_story(store, c_fc, _ShoutingRefresher(), ApprovingReviewer(), LATER)
        assert out_fc == {"story_id": c_fc["story_id"], "status": "held", "reason": "final_check_shouting_caps"}
        logs_fc = _refresh_logs(store, c_fc["story_id"])
        assert logs_fc[0]["code"] == "held.refresh.final_check"
        assert logs_fc[0]["detail"]["hold_code"] == "shouting_caps"
        assert logs_fc[0]["detail"]["reason"] == "final_check_shouting_caps"

        # 9) skipped.refresh.stale_or_locked (does NOT write story_refreshes)
        c_stale = _seed_refreshable_story(store, slug="stale-lock")
        editorial.correct(
            store.db,
            c_stale["story_id"],
            {"title": "Locked title"},
            reason="Lock before commit",
            expect_hash=editorial.show(store.db, c_stale["story_id"])["hash"],
            observed=LATER,
        )
        out_stale = refresh.refresh_story(store, c_stale, _ValidRefresher(), ApprovingReviewer(), LATER)
        assert out_stale == {"story_id": c_stale["story_id"], "status": "skipped", "reason": "stale_or_locked"}
        assert store.db.execute("SELECT 1 FROM story_refreshes WHERE story_id=?", (c_stale["story_id"],)).fetchone() is None
        logs_stale = _refresh_logs(store, c_stale["story_id"])
        assert logs_stale[0]["code"] == "skipped.refresh.stale_or_locked"
        assert logs_stale[0]["detail"]["reason"] == "stale_or_locked"


def test_record_refresh_status_compat_and_transaction_atomicity(tmp_path, monkeypatch):
    """Preserve legacy `record_refresh_status` calls and roll back `story_refreshes` if decision logging fails."""
    with Store(tmp_path / "refresh_atom.sqlite3") as store:
        cand = _seed_refreshable_story(store, slug="atom-story")
        sid = cand["story_id"]
        h = cand["refreshed_hash"]

        # Legacy keyword-only call without code/reason/extra still works and writes story_refreshes.
        store.record_refresh_status(
            sid,
            update_count=3,
            refreshed_hash=h,
            status="held",
            observed=LATER,
        )
        assert store.db.execute("SELECT status FROM story_refreshes WHERE story_id=?", (sid,)).fetchone()[0] == "held"
        assert _refresh_logs(store, sid) == []

        # Call with code & extra (without explicit title) looks up story title and filters reserved kwargs.
        store.record_refresh_status(
            sid,
            update_count=3,
            refreshed_hash=h,
            status="skipped",
            observed=LATER,
            code="skipped.refresh.missing_sources",
            reason="missing_cited_body",
            extra={"subject": "tampered", "story_id": "tampered", "once": True},
        )
        logs = _refresh_logs(store, sid)
        assert len(logs) == 1
        assert logs[0]["code"] == "skipped.refresh.missing_sources"
        assert logs[0]["story_id"] == sid
        assert logs[0]["detail"]["title"] == "Base story atom-story"
        assert logs[0]["detail"]["reason"] == "missing_cited_body"

        # Atomicity: if record_subject fails inside record_refresh_status or commit_story_refresh, DB changes roll back.
        with store.db:
            store.db.execute("DELETE FROM story_refreshes WHERE story_id=?", (sid,))
        with monkeypatch.context() as mp:
            mp.setattr(decisions, "record_subject", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("boom")))
            with pytest.raises(RuntimeError, match="boom"):
                store.record_refresh_status(
                    sid,
                    update_count=3,
                    refreshed_hash=h,
                    status="held",
                    observed=LATER,
                    code="held.refresh.invalid_packet",
                    reason="invalid_packet",
                )
            assert store.db.execute("SELECT 1 FROM story_refreshes WHERE story_id=?", (sid,)).fetchone() is None

            payload_before = store.db.execute("SELECT payload FROM stories WHERE id=?", (sid,)).fetchone()[0]
            with pytest.raises(RuntimeError, match="boom"):
                store.commit_story_refresh(
                    sid,
                    {
                        "title": "Should rollback title",
                        "summary": "Consolidated rollback check summary sentence.",
                        "why_it_matters": "",
                    },
                    3,
                    story_refresh_hash(json.loads(payload_before)),
                    LATER,
                    base_prose={k: json.loads(payload_before).get(k, "") for k in ("title", "summary", "why_it_matters")},
                )
            assert store.db.execute("SELECT 1 FROM story_refreshes WHERE story_id=?", (sid,)).fetchone() is None
            assert store.db.execute("SELECT payload FROM stories WHERE id=?", (sid,)).fetchone()[0] == payload_before


def test_refresh_v2_constants_and_shared_is_refresh_eligible(tmp_path):
    """Enforce refresh constants and shared `is_refresh_eligible` across candidates and commit."""
    assert refresh.MAX_REFRESHES_PER_RUN == 4
    assert refresh.REFRESH_VERSION == "onionflash-refresh-4"
    assert refresh.REFRESH_SCHEMA["properties"]["title"]["maxLength"] == 110

    base = {
        "id": "a" * 24,
        "title": "Relay operator reports consensus delay",
        "summary": "Initial summary.",
        "why_it_matters": "",
        "state": "developing",
        "updates": [{"at": DATE, "text": "Follow-up detail noted.", "sources": []}],
    }
    assert is_refresh_eligible(base) is False
    assert is_refresh_eligible({**base, "state": ["fixed"]}) is False
    assert is_refresh_eligible({**base, "updates": base["updates"] * 2}) is False
    assert is_refresh_eligible({**base, "updates": base["updates"] * 3}) is True
    assert is_refresh_eligible({**base, "origin": "network-health", "updates": base["updates"] * 3}) is False
    assert is_refresh_eligible({**base, "updates": []}) is False

    # 1+ update state-vs-headline mismatch (without catching already-settled headlines).
    assert is_refresh_eligible({**base, "state": "merged", "title": "Tor issue requests removing old authority"}) is True
    assert is_refresh_eligible({**base, "state": "fixed", "title": "Add guard check for malformed descriptor"}) is True
    assert is_refresh_eligible({**base, "state": "resolved", "title": "Issue asks whether port setting is wrong"}) is True
    assert is_refresh_eligible({**base, "state": "fixed", "title": "Fixed crash that reportedly affected relays"}) is False
    assert is_refresh_eligible({**base, "state": "merged", "title": "Merged patch for reported issue"}) is False
    assert is_refresh_eligible({**base, "state": "released", "title": "Tor 0.4.9.17 released"}) is False

    # 1+ update audit reversal / resolution keywords.
    assert is_refresh_eligible({
        **base,
        "updates": [{"at": DATE, "text": "An audit found C Tor is not affected by the reported flaw.", "sources": []}],
    }) is True
    assert is_refresh_eligible({
        **base,
        "updates": [{"at": DATE, "text": "The issue was closed after maintainers merged the fix.", "sources": []}],
    }) is True
    assert is_refresh_eligible({
        **base,
        "updates": [{"at": DATE, "text": "The issue was not fixed and remains open.", "sources": []}],
    }) is False

    # 2+ updates tracker-opener headline.
    assert is_refresh_eligible({
        **base,
        "title": "Tor issue reports relay assertion",
        "updates": base["updates"] * 2,
    }) is True
    assert is_refresh_eligible({
        **base,
        "title": "An opened Tor Browser issue describes startup crash",
        "updates": base["updates"] * 2,
    }) is True

    # Commit path rejects ineligible stories and accepts 1-update audit-reversal stories.
    with Store(tmp_path / "elig_commit.sqlite3") as store:
        src = item(url="https://example.org/audit-1", title="Zstd vulnerability warning", content="Initial warning body.")
        story = seed_story(store, src, analysis(title="Zstd vulnerability warning", summary="Initial warning body.", evidence=["Initial warning body."]))
        upd = item(url="https://example.org/audit-1/upd", title="Audit result", content="Audit shows Tor is unaffected.", published_at=LATER, updated_at=LATER)
        row = pending(store, upd, at=LATER, ready=LATER, target=story["id"])
        finish_reviewed(store, row, update_analysis(update="An audit found Tor is unaffected.", evidence=[upd["content"]]), cache_key(row, DEFAULTS["llm"]), LATER)
        cands = store.refresh_candidates(limit=5, policy_hash="p" * 64)
        assert [c["story_id"] for c in cands] == [story["id"]]
        out = refresh.refresh_story(store, cands[0], _ValidRefresher(), ApprovingReviewer(), LATER, policy_hash="p" * 64)
        assert out["status"] == "refreshed"
        assert store.db.execute("SELECT policy_hash FROM story_refreshes WHERE story_id=?", (story["id"],)).fetchone()[0] == "p" * 64


def test_policy_hash_migration_and_held_auto_retry(tmp_path):
    """Migrate pre-existing DBs missing `policy_hash`, retry held rows on policy change, and avoid redundant retries."""
    import sqlite3

    db_path = tmp_path / "legacy_sr.sqlite3"
    with Store(db_path) as store:
        cand = _seed_refreshable_story(store, slug="mig-story")
        sid = cand["story_id"]
        h = cand["refreshed_hash"]

    # Downgrade `story_refreshes` table to pre-v2 schema without `policy_hash` and user_version=1.
    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TABLE story_refreshes")
        raw.execute(
            """CREATE TABLE story_refreshes (
                story_id TEXT PRIMARY KEY, last_refreshed_at TEXT NOT NULL,
                update_count INTEGER NOT NULL DEFAULT 0, refreshed_hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'refreshed'
            )"""
        )
        raw.execute(
            "INSERT INTO story_refreshes(story_id,last_refreshed_at,update_count,refreshed_hash,status) VALUES(?,?,?,?,?)",
            (sid, LATER, 3, h, "held"),
        )
        raw.execute("PRAGMA user_version = 1")
        raw.commit()

    with Store(db_path) as store:
        cols = {r[1] for r in store.db.execute("PRAGMA table_info(story_refreshes)").fetchall()}
        assert "policy_hash" in cols
        stored_ph = store.db.execute("SELECT policy_hash FROM story_refreshes WHERE story_id=?", (sid,)).fetchone()[0]
        assert stored_ph == ""

        # Legacy call without policy_hash preserves non-retry when both are ''.
        assert store.refresh_candidates(limit=5) == []

        # Passing current policy_hash auto-retries the held row with '' policy_hash.
        p1 = "1" * 64
        p2 = "2" * 64
        cands = store.refresh_candidates(limit=5, policy_hash=p1)
        assert [c["story_id"] for c in cands] == [sid]

        # Once held again under p1, same p1 + same update_count does NOT retry.
        store.record_refresh_status(sid, update_count=3, refreshed_hash=h, status="held", observed=LATER, policy_hash=p1)
        assert store.refresh_candidates(limit=5, policy_hash=p1) == []

        # Changing policy_hash to p2 auto-retries again.
        assert [c["story_id"] for c in store.refresh_candidates(limit=5, policy_hash=p2)] == [sid]

        # Adding +1 update on a held row under the same policy_hash also triggers auto-retry.
        store.record_refresh_status(sid, update_count=3, refreshed_hash=h, status="held", observed=LATER, policy_hash=p1)
        upd4 = item(url="https://example.org/mig-story/upd/4", title="Milestone 4", content="Milestone 4 confirmed.", published_at=after(4 * 3600, DATE), updated_at=after(4 * 3600, DATE))
        row4 = pending(store, upd4, at=after(4 * 3600, DATE), ready=after(4 * 3600, DATE), target=sid)
        finish_reviewed(store, row4, update_analysis(update="Milestone 4 added details.", evidence=[upd4["content"]]), cache_key(row4, DEFAULTS["llm"]), after(4 * 3600, DATE))
        assert [c["story_id"] for c in store.refresh_candidates(limit=5, policy_hash=p1)] == [sid]


def test_refresh_repair_loop_revise_factual_hold_and_fail_closed(tmp_path, monkeypatch):
    """Exercise 2-round verification repair loop for prose `revise`, factual `hold` via `StoryRefresher.repair`, and unfixable holds."""
    cfg = {**DEFAULTS, "llm": {**DEFAULTS["llm"], "base_url": "https://llm.example/v1", "api_key_env": "REF_KEY"}}
    monkeypatch.setenv("REF_KEY", "test-secret")
    policy = review.policy_hash(cfg)

    with Store(tmp_path / "repair_loop.sqlite3") as store:
        # 1) Round 1 `revise` (prose-only) -> applied and Round 2 approves -> committed with policy_hash.
        c_rev = _seed_refreshable_story(store, slug="revise-ok")

        class _ReviseThenApproveReviewer:
            def __init__(self):
                self.calls = []

            def review(self, cand_pub, pkt, **_kw):
                self.calls.append(cand_pub["summary"])
                if len(self.calls) == 1:
                    return verdict(
                        "revise",
                        criterion="source_support",
                        reason="Tighten summary wording.",
                        repair={"summary": "Verified milestones show ongoing investigation progress."},
                    )
                return verdict("approve")

        rev_reviewer = _ReviseThenApproveReviewer()
        out_rev = refresh.refresh_story(store, c_rev, _ValidRefresher(), rev_reviewer, LATER, policy_hash=policy)
        assert out_rev["status"] == "refreshed"
        assert len(rev_reviewer.calls) == 2
        assert rev_reviewer.calls[1] == "Verified milestones show ongoing investigation progress."
        assert store.db.execute("SELECT policy_hash FROM story_refreshes WHERE story_id=?", (c_rev["story_id"],)).fetchone()[0] == policy

        # 2) Round 1 `revise` attempting label edits is rejected fail-closed.
        c_badrev = _seed_refreshable_story(store, slug="revise-label")

        class _LabelReviseReviewer:
            def review(self, cand_pub, pkt, **_kw):
                return verdict("revise", criterion="status", reason="Change state", repair={"state": "released"})

        out_badrev = refresh.refresh_story(store, c_badrev, _ValidRefresher(), _LabelReviseReviewer(), LATER, policy_hash=policy)
        assert out_badrev == {"story_id": c_badrev["story_id"], "status": "held", "reason": "review_revise"}
        assert store.db.execute("SELECT policy_hash FROM story_refreshes WHERE story_id=?", (c_badrev["story_id"],)).fetchone()[0] == policy

        # 3) Round 1 factual `hold` -> `StoryRefresher.repair()` called once -> Round 2 approves -> committed.
        c_hold_ok = _seed_refreshable_story(store, slug="hold-repair-ok")
        refresher = refresh.StoryRefresher(cfg)
        refresher.client = FakeLLM(
            {
                "title": "Base story hold-repair-ok",
                "summary": "Initial draft with an unsupported detail.",
                "why_it_matters": "",
            },
            {
                "title": "Base story hold-repair-ok",
                "summary": "Repaired summary strictly grounded in verified milestones.",
                "why_it_matters": "",
            },
        )

        class _HoldThenApproveReviewer:
            def __init__(self):
                self.summaries = []

            def review(self, cand_pub, pkt, **_kw):
                self.summaries.append(cand_pub["summary"])
                if len(self.summaries) == 1:
                    return verdict("hold", criterion="source_support", reason="Drop unsupported detail.")
                return verdict("approve")

        hold_ok_reviewer = _HoldThenApproveReviewer()
        out_hold_ok = refresh.refresh_story(store, c_hold_ok, refresher, hold_ok_reviewer, LATER, policy_hash=policy)
        assert out_hold_ok["status"] == "refreshed"
        assert len(refresher.client.bodies) == 2
        repair_payload = json.loads(refresher.client.bodies[1]["messages"][1]["content"])
        assert repair_payload["previous_draft"]["summary"] == "Initial draft with an unsupported detail."
        assert repair_payload["failed_criteria"] == {"source_support": "fail: Drop unsupported detail."}
        assert hold_ok_reviewer.summaries[1] == "Repaired summary strictly grounded in verified milestones."
        assert store.db.execute("SELECT policy_hash FROM story_refreshes WHERE story_id=?", (c_hold_ok["story_id"],)).fetchone()[0] == policy

        # 4) Editorial `hold` (failing `news_value`) must NOT invoke `StoryRefresher.repair()` and stays held.
        c_ed = _seed_refreshable_story(store, slug="hold-editorial")

        class _RepairCountingRefresher(_ValidRefresher):
            repaired = 0

            def repair(self, *_a):
                self.repaired += 1
                return super().synthesize(_a[0], _a[3])

        class _EditorialHoldReviewer:
            def review(self, *_a, **_kw):
                return verdict("hold", criterion="news_value", reason="Not significant enough.")

        ed_refresher = _RepairCountingRefresher()
        out_ed = refresh.refresh_story(store, c_ed, ed_refresher, _EditorialHoldReviewer(), LATER, policy_hash=policy)
        assert out_ed == {"story_id": c_ed["story_id"], "status": "held", "reason": "review_hold"}
        assert ed_refresher.repaired == 0
        assert store.db.execute("SELECT policy_hash FROM story_refreshes WHERE story_id=?", (c_ed["story_id"],)).fetchone()[0] == policy

        # 5) Factual `hold` where Round 2 still holds -> bounded at 2 rounds, fails closed with policy_hash.
        c_unfix = _seed_refreshable_story(store, slug="hold-unfixable")
        unfix_refresher = _RepairCountingRefresher()

        class _AlwaysHoldReviewer:
            calls = 0

            def review(self, *_a, **_kw):
                self.calls += 1
                return verdict("hold", criterion="actor_and_action", reason="Role still unsupported.")

        always_hold = _AlwaysHoldReviewer()
        out_unfix = refresh.refresh_story(store, c_unfix, unfix_refresher, always_hold, LATER, policy_hash=policy)
        assert out_unfix == {"story_id": c_unfix["story_id"], "status": "held", "reason": "review_hold"}
        assert unfix_refresher.repaired == 1
        assert always_hold.calls == 2
        assert store.db.execute("SELECT policy_hash FROM story_refreshes WHERE story_id=?", (c_unfix["story_id"],)).fetchone()[0] == policy

        # 6) Deadline already expired before repair -> skips repair call and records held with policy_hash.
        c_dl = _seed_refreshable_story(store, slug="hold-deadline")
        dl_refresher = _RepairCountingRefresher()
        dl_refresher.clock = lambda: 100.0
        dl_refresher.deadline = 50.0
        out_dl = refresh.refresh_story(store, c_dl, dl_refresher, _AlwaysHoldReviewer(), LATER, policy_hash=policy)
        assert out_dl["status"] == "held"
        assert dl_refresher.repaired == 0
        assert store.db.execute("SELECT policy_hash FROM story_refreshes WHERE story_id=?", (c_dl["story_id"],)).fetchone()[0] == policy


def test_skipped_refresh_retries_once_on_policy_hash_bump_then_waits(tmp_path):
    """Retry `skipped` rows once when `policy_hash` bumps, then wait for another bump or +2 updates."""
    with Store(tmp_path / "skip_retry.sqlite3") as store:
        cand = _seed_refreshable_story(store, slug="skip-retry")
        sid = cand["story_id"]
        h = cand["refreshed_hash"]

        # Recorded skipped under empty/old policy_hash -> does not retry without policy_hash.
        store.record_refresh_status(sid, update_count=3, refreshed_hash=h, status="skipped", observed=LATER, policy_hash="")
        assert store.refresh_candidates(limit=5, policy_hash="") == []

        # Advancing policy_hash to p1 retries the skipped story once.
        p1 = "a" * 64
        p2 = "b" * 64
        assert [c["story_id"] for c in store.refresh_candidates(limit=5, policy_hash=p1)] == [sid]

        # Re-recording skipped with p1 prevents immediate retry under p1.
        store.record_refresh_status(sid, update_count=3, refreshed_hash=h, status="skipped", observed=LATER, policy_hash=p1)
        assert store.refresh_candidates(limit=5, policy_hash=p1) == []

        # Adding +1 update under p1 is still not enough (waits for MIN_NEW_UPDATES_FOR_REFRESH == 2).
        t4 = after(4 * 3600, DATE)
        u4 = item(url="https://example.org/skip-retry/upd/4", title="Milestone 4", content="Milestone 4 details.", published_at=t4, updated_at=t4)
        r4 = pending(store, u4, at=t4, ready=t4, target=sid)
        finish_reviewed(store, r4, update_analysis(update="Milestone 4 added details.", evidence=[u4["content"]]), cache_key(r4, DEFAULTS["llm"]), t4)
        assert store.refresh_candidates(limit=5, policy_hash=p1) == []

        # Another policy_hash bump (p2) retries immediately.
        assert [c["story_id"] for c in store.refresh_candidates(limit=5, policy_hash=p2)] == [sid]

        # Adding a second new update (+2 total since last skip under p1) also retries under p1.
        t5 = after(5 * 3600, DATE)
        u5 = item(url="https://example.org/skip-retry/upd/5", title="Milestone 5", content="Milestone 5 details.", published_at=t5, updated_at=t5)
        r5 = pending(store, u5, at=t5, ready=t5, target=sid)
        finish_reviewed(store, r5, update_analysis(update="Milestone 5 added details.", evidence=[u5["content"]]), cache_key(r5, DEFAULTS["llm"]), t5)
        assert [c["story_id"] for c in store.refresh_candidates(limit=5, policy_hash=p1)] == [sid]


def test_refresh_prose_invariants_sha_tracker_opener_lowercase_and_filler():
    """Enforce refresh title length, 8-char SHA shortening, tracker-opener ban, lowercase guard, and filler impact rejection."""
    sha = "cadcd0d310831ba237fff4c1a39ef51c53b506db"
    url = f"https://gitlab.torproject.org/tpo/core/tor/-/commit/{sha}"
    story_payload = {
        "id": "a" * 24,
        "title": "Tor issue reports relay consensus stall",
        "summary": "Initial summary.",
        "why_it_matters": "",
        "products": ["tor"],
        "sources": [{"url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/1", "title": "Relay consensus stall"}],
    }
    packet = {
        "sources": [
            {
                "id": "S1",
                "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/1",
                "title": "Relay consensus stall",
                "kind": "gitlab_issue",
                "authority": "development",
                "passages": [{"id": "S1:P1", "text": f"Commit {sha} ({url}) triggers stalls on relays."}],
            }
        ]
    }

    for prompt in (refresh.REFRESH_PROMPT, refresh.REFRESH_REPAIR_PROMPT):
        norm = " ".join(prompt.split())
        assert "<= 95" in norm
        assert "oniux" in norm
        assert "8 chars" in norm
        assert "Orbot feed item lists..." in norm

    # Shortens 40-char commit SHAs in title, summary, and why_it_matters while keeping URLs intact.
    cleaned = refresh.validate_refreshed_prose(
        {
            "title": f"Tor commit {sha} triggers relay consensus stalls",
            "summary": f"Testing commit {sha} documented in {url} reproduces the stall.",
            "why_it_matters": f"Relays running commit {sha} may stall under load.",
        },
        story_payload,
        packet,
    )
    assert cleaned["title"] == "Tor commit cadcd0d3 triggers relay consensus stalls"
    assert cleaned["summary"] == f"Testing commit cadcd0d3 documented in {url} reproduces the stall."
    assert cleaned["why_it_matters"] == "Relays running commit cadcd0d3 may stall under load."

    # Rejects > 110 char headline.
    with pytest.raises(AnalysisError, match="Invalid refresh title"):
        refresh.validate_refreshed_prose(
            {"title": "T" * 111, "summary": "Valid complete summary sentence.", "why_it_matters": ""},
            story_payload,
            packet,
        )

    # Rejects tracker openers even when base story had one.
    with pytest.raises(AnalysisError, match="tracker-log"):
        refresh.validate_refreshed_prose(
            {
                "title": "Tor issue reports relay consensus stall",
                "summary": "Valid complete summary sentence.",
                "why_it_matters": "",
            },
            story_payload,
            packet,
        )

    # Rejects filler or incomplete why_it_matters.
    for bad_impact in (
        "This update improves overall security and privacy.",
        "Relays on Tor <= 0.4.8.x",
    ):
        with pytest.raises(AnalysisError):
            refresh.validate_refreshed_prose(
                {
                    "title": "Tor relays encounter consensus stall",
                    "summary": "Valid complete summary sentence.",
                    "why_it_matters": bad_impact,
                },
                story_payload,
                packet,
            )

    # Rejects lowercase-starting headline unless oniux or verbatim source-title token.
    with pytest.raises(AnalysisError, match="capital letter"):
        refresh.validate_refreshed_prose(
            {
                "title": "fixes relay consensus stall in Tor",
                "summary": "Valid complete summary sentence.",
                "why_it_matters": "",
            },
            story_payload,
            packet,
        )

    oniux_res = refresh.validate_refreshed_prose(
        {
            "title": "oniux isolates Tor client processes",
            "summary": "Valid complete summary sentence.",
            "why_it_matters": "",
        },
        {**story_payload, "products": ["oniux"]},
        packet,
    )
    assert oniux_res["title"] == "oniux isolates Tor client processes"

    src_token_pkt = {
        "sources": [
            {
                **packet["sources"][0],
                "title": "tor-netdoc: fix cert parser in v0.4.9.16",
            }
        ]
    }
    tok_res = refresh.validate_refreshed_prose(
        {
            "title": "tor-netdoc: parser handles malformed certs",
            "summary": "Valid complete summary sentence.",
            "why_it_matters": "",
        },
        story_payload,
        src_token_pkt,
    )
    assert tok_res["title"] == "tor-netdoc: parser handles malformed certs"

    ver_res = refresh.validate_refreshed_prose(
        {
            "title": "v0.4.9.16 addresses cert parser failure",
            "summary": "Valid complete summary sentence.",
            "why_it_matters": "",
        },
        story_payload,
        src_token_pkt,
    )
    assert ver_res["title"] == "v0.4.9.16 addresses cert parser failure"

    # Plain alphabetic lowercase words (even when verbatim in a source title) are rejected.
    plain_word_pkt = {
        "sources": [
            {
                **packet["sources"][0],
                "title": "Tor 0.4.9.16 fixes relay consensus stall",
            }
        ]
    }
    with pytest.raises(AnalysisError, match="capital letter"):
        refresh.validate_refreshed_prose(
            {
                "title": "fixes relay consensus stall in Tor",
                "summary": "Valid complete summary sentence.",
                "why_it_matters": "",
            },
            story_payload,
            plain_word_pkt,
        )

    # _check_prose_invariants enforces the 110-char title ceiling even outside schema validation (e.g. reviewer revise).
    with pytest.raises(AnalysisError, match="exceeds public field limit"):
        refresh._check_prose_invariants(
            {"title": "T" * 111, "summary": "Valid complete summary sentence.", "why_it_matters": ""},
            story_payload,
            packet,
        )


def test_refresh_revise_repair_over_110_chars_is_rejected(tmp_path):
    """Reject a reviewer `revise` repair whose refreshed title exceeds 110 characters."""
    with Store(tmp_path / "revise_title_limit.sqlite3") as store:
        cand = _seed_refreshable_story(store, slug="rev-limit")

        class _LongTitleReviseReviewer:
            def review(self, *_a, **_kw):
                return verdict(
                    "revise",
                    criterion="source_support",
                    reason="Expand title.",
                    repair={"title": "R" * 111},
                )

        out = refresh.refresh_story(store, cand, _ValidRefresher(), _LongTitleReviseReviewer(), LATER)
        assert out == {"story_id": cand["story_id"], "status": "held", "reason": "review_revise"}


def test_refresh_story_excuses_resolved_for_closed_issue_prior_state(tmp_path):
    """Allow refreshed prose to retain 'resolved' when prior_state='resolved' and source is closed."""
    with Store(tmp_path / "resolved_refresh.sqlite3") as store:
        issue_url = "https://gitlab.torproject.org/tpo/core/tor/-/work_items/42100"
        base_item = item(
            kind="gitlab_issue",
            upstream_state="closed",
            url=issue_url,
            title="Directory authority voting stall",
            content="Authority voting stalled earlier.",
        )
        seeded = seed_story(
            store,
            base_item,
            analysis(
                title="Directory authority voting stall",
                summary="Authority voting stalled earlier.",
                state="resolved",
                category="directory-authority",
                tags=["directory-authority"],
                evidence=["Authority voting stalled earlier."],
            ),
        )
        for idx in range(1, 4):
            ts = after(idx * 3600, DATE)
            upd_item = item(
                kind="gitlab_issue",
                upstream_state="closed",
                url=f"https://gitlab.torproject.org/tpo/core/tor/-/work_items/{42100 + idx}",
                title=f"Follow-up {idx}",
                content="Done." if idx == 3 else f"Operator diagnostic note {idx}.",
                published_at=ts,
                updated_at=ts,
            )
            row = pending(store, upd_item, at=ts, ready=ts, target=seeded["id"])
            finish_reviewed(
                store,
                row,
                update_analysis(
                    update=f"Diagnostic update {idx} recorded.",
                    state="resolved",
                    evidence=[upd_item["content"]],
                ),
                cache_key(row, DEFAULTS["llm"]),
                ts,
            )

        cand = store.refresh_candidates(limit=5)[0]

        class _ResolvedRefresher:
            def synthesize(self, *_a):
                return {
                    "title": "Resolved directory authority voting stall",
                    "summary": "The directory authority voting stall was resolved after operators checked diagnostics.",
                    "why_it_matters": "",
                }

        res_ok = refresh.refresh_story(store, cand, _ResolvedRefresher(), ApprovingReviewer(), LATER)
        assert res_ok["status"] == "refreshed"

        # Unproven DONE verbs like 'patched' still trigger completed_action hold.
        with store.db:
            store.db.execute("DELETE FROM story_refreshes WHERE story_id=?", (seeded["id"],))

        class _UnprovenPatchedRefresher:
            def synthesize(self, *_a):
                return {
                    "title": "Directory authority voting stall",
                    "summary": "Maintainers patched the authority daemon.",
                    "why_it_matters": "",
                }

        res_hold = refresh.refresh_story(store, cand, _UnprovenPatchedRefresher(), ApprovingReviewer(), LATER)
        assert res_hold == {"story_id": seeded["id"], "status": "held", "reason": "final_check_completed_action"}


def test_refresh_headline_backtick_stripping_handle_rejection_and_priority_calibration(tmp_path):
    """Strip inline title backticks, reject handle-led refresh titles, and calibrate priority in refresh_story."""
    story_payload = {
        "id": "a" * 24,
        "title": "Arti circuit-close metrics updated",
        "summary": "Initial summary.",
        "why_it_matters": "",
        "products": ["arti"],
        "sources": [{"url": "https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3400", "title": "Add `CircuitCloseGuard`"}],
    }
    packet = {
        "sources": [
            {
                "id": "S1",
                "url": "https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3400",
                "title": "Add `CircuitCloseGuard`",
                "kind": "gitlab_mr",
                "authority": "tor-core",
                "upstream_state": "merged",
                "passages": [{"id": "S1:P1", "text": "Merged `CircuitCloseGuard` for circuit-close metrics."}],
            }
        ]
    }

    for prompt in (refresh.REFRESH_PROMPT, refresh.REFRESH_REPAIR_PROMPT):
        norm = " ".join(prompt.split())
        assert "backticks" in norm
        assert "arma reports..." in norm

    # 1. Strips inline Markdown backticks in title while keeping backticks intact inside summary.
    cleaned = refresh.validate_refreshed_prose(
        {
            "title": "Arti merge adds `CircuitCloseGuard` for circuit-close metrics",
            "summary": "The merged Arti change adds `CircuitCloseGuard` for circuit-close metrics.",
            "why_it_matters": "",
        },
        story_payload,
        packet,
    )
    assert cleaned["title"] == "Arti merge adds CircuitCloseGuard for circuit-close metrics"
    assert "`CircuitCloseGuard`" in cleaned["summary"]

    # 2. Rejects handle-led refresh titles while allowing technical crate/symbol/advisory identifiers.
    for handle_title in (
        "arma reports Arti circuit-close metrics update",
        "aayankarmali's merged Arti change adds CircuitCloseGuard",
        "Opara reports Arti circuit-close metrics update",
        "1aeo.com reply offers BEGIN_DIR measurements",
    ):
        with pytest.raises(AnalysisError, match="handle") as err:
            refresh.validate_refreshed_prose(
                {
                    "title": handle_title,
                    "summary": "Valid complete summary sentence.",
                    "why_it_matters": "",
                },
                story_payload,
                packet,
            )
        assert err.value.code == "refresh.handle_led_title"

    for allowed_title in (
        "arti-relay adds CircuitCloseGuard for metrics",
        "tor-netdoc: parser handles malformed certs",
        "hs_address_is_valid validates v3 onion addresses",
        "TROVE-2026-025: Conflux bug can crash relays",
        "CVE-2026-1234 client vulnerability patched",
    ):
        tok_pkt = {
            "sources": [{
                **packet["sources"][0],
                "title": allowed_title,
            }]
        }
        res_ok = refresh.validate_refreshed_prose(
            {
                "title": allowed_title,
                "summary": "Valid complete summary sentence.",
                "why_it_matters": "",
            },
            story_payload,
            tok_pkt,
        )
        assert res_ok["title"] == allowed_title

    # 3. refresh_story preserves existing stored priority unchanged across review and commit
    # (Store.commit_story_refresh is strictly prose-only).
    with Store(tmp_path / "refresh_prio.sqlite3") as store:
        test_item = item(
            kind="gitlab_issue",
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42400",
            title="OpenBSD TLS test SIGSEGV",
            content="The OpenBSD .text TLS test fails with SIGSEGV.",
            labels=[],
        )
        seeded = seed_story(
            store,
            test_item,
            analysis(
                title="OpenBSD TLS test SIGSEGV reported",
                summary="An issue reports a SIGSEGV in an OpenBSD TLS test.",
                priority="critical",
                evidence=[test_item["content"]],
            ),
        )
        for idx in range(1, 4):
            ts = after(idx * 3600, DATE)
            upd = item(
                kind="gitlab_issue",
                url=f"https://gitlab.torproject.org/tpo/core/tor/-/work_items/{42400 + idx}",
                title=f"TLS test note {idx}",
                content=f"Test failure note {idx} in OpenBSD TLS test.",
                published_at=ts,
                updated_at=ts,
            )
            row = pending(store, upd, at=ts, ready=ts, target=seeded["id"])
            finish_reviewed(
                store,
                row,
                update_analysis(update=f"Follow-up {idx} on OpenBSD TLS test.", evidence=[upd["content"]]),
                cache_key(row, DEFAULTS["llm"]),
                ts,
            )
        cand = store.refresh_candidates(limit=5)[0]
        seen_priorities = []

        class _PrioCaptureReviewer:
            def review(self, cand_pub, _pkt, **_kw):
                seen_priorities.append(cand_pub["priority"])
                return verdict("approve")

        class _TestRefresher:
            def synthesize(self, *_a):
                return {
                    "title": "Tor OpenBSD TLS test SIGSEGV remains under review",
                    "summary": "Multiple follow-ups track the OpenBSD TLS test SIGSEGV across test runs.",
                    "why_it_matters": "",
                }

        out = refresh.refresh_story(store, cand, _TestRefresher(), _PrioCaptureReviewer(), LATER)
        assert out["status"] == "refreshed"
        assert seen_priorities == ["critical"]
        assert store.stories()[0]["priority"] == "critical"
