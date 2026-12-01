"""Wave 11 Track 1 tests: chore filter, skipped-item cooldown, dead-item comment exclusion, refresh reserve, and state reconciliation."""

import contextlib
import json

from helpers import (
    DATE, LATER, TOR_WORK_ITEM_URL, FakeClient, Reviewer, Writer, _ClientBase, analysis,
    decision_codes, enrich_with_client, finish_reviewed, gitlab_source, gql_note,
    gql_notes_response, item, item_row, make_config, make_note, patch_cli_pipeline,
    pending, seed_story, tag, update_analysis, verdict,
)
from onionflash import cli, comments, decisions, refresh
from onionflash.analyze import cache_key
from onionflash.store import REQUEUE_SKIPPED_COOLDOWN_SECONDS, Store, reconcile_story_states
from onionflash.transport import Response
from onionflash.util import after, is_housekeeping_item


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


def test_w11_housekeeping_broadening_and_false_positive_guards():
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


def test_w11_skipped_requeue_cooldown_housekeeping_and_escalations(tmp_path):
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


def test_w11_excludes_dead_non_story_items_from_comment_polling(tmp_path):
    """Stop polling standalone skipped/ignored/rejected items while keeping pending, story-linked, and story-cited items active."""
    src = gitlab_source()
    cfg = make_config(tmp_path, sources=[src], comments={"enabled": True})
    with Store(cfg["storage"]["database"]) as store:
        u_ignored = f"{TOR_WORK_ITEM_URL}01"
        u_rejected = f"{TOR_WORK_ITEM_URL}02"
        u_pending = f"{TOR_WORK_ITEM_URL}03"
        u_cited = f"{TOR_WORK_ITEM_URL}04"
        u_story = f"{TOR_WORK_ITEM_URL}05"

        it_ignored = _item(source_id=src["id"], url=u_ignored, title="Skipped standalone", content="Minor issue.", published_at=DATE, updated_at=DATE)
        it_rejected = _item(source_id=src["id"], url=u_rejected, title="Rejected standalone", content="Failed issue.", published_at=DATE, updated_at=DATE)
        it_pending = _item(source_id=src["id"], url=u_pending, title="Pending issue", content="Active issue.", published_at=DATE, updated_at=DATE)
        it_cited = _item(source_id=src["id"], url=u_cited, title="Cited ignored issue", content="Cited in story.", published_at=DATE, updated_at=DATE)
        it_story = _item(source_id=src["id"], url=u_story, title="Linked story issue", content="Story issue.", published_at=DATE, updated_at=DATE)

        for entry in (it_ignored, it_rejected, it_pending, it_cited):
            store.ingest(entry, DATE)
        seed_story(
            store,
            it_story,
            analysis(title="Linked story", summary="Story summary.", evidence=["Story issue."]),
            key="linked-story",
            at=DATE,
        )
        # Cite u_cited inside the story payload even though its items.story_id remains NULL.
        story_row = store.stories()[0]
        story_row["sources"].append({"id": it_cited["id"], "url": u_cited, "title": it_cited["title"], "published_at": DATE})
        with store.db:
            store.db.execute("UPDATE stories SET payload=? WHERE id=?", (json.dumps(story_row), story_row["id"]))
            store.db.execute("UPDATE items SET status='ignored' WHERE id IN (?,?)", (it_ignored["id"], it_cited["id"]))
            store.db.execute("UPDATE items SET status='rejected' WHERE id=?", (it_rejected["id"],))
            decisions.record(store.db, it_ignored["id"], "skipped.review.news_value", DATE)
            decisions.record(store.db, it_rejected["id"], "failed.writer.invalid_output", DATE)
            decisions.record(store.db, it_cited["id"], "skipped.review.new_information", DATE)
            # Pre-seed stale/failed comment_cache entries for ignored & rejected standalone items.
            key = comments._source_key(src)
            store.db.execute("INSERT INTO comment_cache VALUES(?,?,?,?,1,'err')", (it_rejected["id"], key, DATE, DATE))
            store.db.execute("INSERT INTO comment_cache VALUES(?,?,?,?,0,NULL)", (it_ignored["id"], key, DATE, DATE))

        later = after(3600, DATE)
        # merge_cached_comments refuses to schedule fresh check for standalone ignored/rejected, but still schedules for cited.
        comments.merge_cached_comments(store, {**it_ignored, "updated_at": later}, src, later)
        comments.merge_cached_comments(store, {**it_rejected, "updated_at": later}, src, later)
        comments.merge_cached_comments(store, {**it_cited, "updated_at": later}, src, later)

        seen_iids: list[str] = []

        class _TrackingClient(_ClientBase):
            def request(self, _method, _endpoint, **kwargs):
                iid = kwargs["json_body"]["variables"]["iid"]
                seen_iids.append(iid)
                data = gql_notes_response([], iid=iid, as_dict=True)
                return Response(200, json.dumps(data).encode(), {}, "https://gitlab.torproject.org/api/graphql")

        enrich_with_client(cfg, store, _TrackingClient(), later)
        assert "4147301" not in seen_iids
        assert "4147302" not in seen_iids
        assert "4147303" in seen_iids
        assert "4147304" in seen_iids
        assert "4147305" in seen_iids

        # Once the 7-day cooldown elapses, an updated_at bump re-schedules and polls the requested item.
        seen_iids.clear()
        day8 = after(8 * 86400, DATE)
        comments.merge_cached_comments(store, {**it_ignored, "updated_at": day8}, src, day8)
        enrich_with_client(cfg, store, _TrackingClient(), day8)
        assert "4147301" in seen_iids
        assert "4147302" not in seen_iids

        # Escalating an ignored housekeeping item immediately schedules a comment check in merge_cached_comments.
        hk_poll = _item(
            source_id=src["id"],
            url=f"{TOR_WORK_ITEM_URL}06",
            title="Arti December release checklist",
            content="Checklist item.",
            published_at=DATE,
            updated_at=DATE,
        )
        store.ingest(hk_poll, DATE)
        key = comments._source_key(src)
        with store.db:
            store.db.execute("UPDATE items SET status='ignored' WHERE id=?", (hk_poll["id"],))
            decisions.record(store.db, hk_poll["id"], "skipped.gate.housekeeping", DATE)
            store.db.execute("INSERT INTO comment_cache VALUES(?,?,?,?,0,NULL)", (hk_poll["id"], key, DATE, after(1800, DATE)))
        comments.merge_cached_comments(store, {**hk_poll, "updated_at": later}, src, later)
        row_before = store.db.execute("SELECT checked_at, next_fetch_at FROM comment_cache WHERE item_id=?", (hk_poll["id"],)).fetchone()
        assert row_before["next_fetch_at"] > row_before["checked_at"]
        comments.merge_cached_comments(
            store,
            {**hk_poll, "author": "nickm", "updated_at": after(60, later)},
            src,
            after(60, later),
            tor_core_users=("nickm",),
        )
        row_after = store.db.execute("SELECT checked_at, next_fetch_at FROM comment_cache WHERE item_id=?", (hk_poll["id"],)).fetchone()
        assert row_after["next_fetch_at"] <= row_after["checked_at"]


def test_w11_refresh_reserved_slice_runs_when_pending_hits_budget(tmp_path, monkeypatch):
    """Reserve a bounded refresh slice when budget >= 120 and due refreshes exist, running refresh even if budget_reached."""
    assert cli.MAX_CONCURRENT_LLM_ITEMS == 4
    cfg = make_config(tmp_path)
    cfg["sources"] = []
    cfg["collection"]["run_budget_seconds"] = 200  # budget >= 120 -> reserved = min(45, 200*0.2) = 40.0
    cfg["collection"]["analysis_reserve_fraction"] = 0.5
    cfg["llm"]["base_url"] = "https://llm.example/v1"

    with Store(cfg["storage"]["database"]) as store:
        # Seed a refresh-eligible story (3 updates).
        s1 = seed_story(
            store,
            _item(url="https://example.org/ref-story", title="Ongoing relay issue", content="Initial report body."),
            analysis(title="Ongoing relay issue", summary="Initial report body.", evidence=["Initial report body."]),
            key="ref-init",
            at=DATE,
        )
        for idx in range(1, 4):
            ts = after(idx * 3600, DATE)
            upd = _item(
                url=f"https://example.org/ref-story/{idx}",
                title=f"Update {idx}",
                content=f"Update {idx} details.",
                published_at=ts,
                updated_at=ts,
            )
            r = pending(store, upd, at=ts, ready=ts, target=s1["id"])
            finish_reviewed(store, r, update_analysis(update=f"Update {idx} confirmed.", evidence=[upd["content"]]), cache_key(r, cfg["llm"]), ts)

        # Queue 2 pending items.
        for idx in (1, 2):
            store.ingest(_item(url=f"https://example.org/pend-{idx}", title=f"Pending {idx}", content=f"Body {idx}."), LATER)

        # Simulated monotonic clock: starts at 100.0 (run_deadline=300.0, item_deadline=260.0).
        # First item runs at 100.0, then clock jumps to 265.0 (past item_deadline=260.0, BEFORE run_deadline=300.0!).
        clock_val = [100.0]
        monkeypatch.setattr(cli.time, "monotonic", lambda: clock_val[0])
        monkeypatch.setattr(cli, "now_iso", lambda: LATER)
        monkeypatch.setattr(cli, "build", lambda *_a: {})
        def _wrap_client(factory, deadline=None):
            client = factory()
            client.deadline = deadline
            return contextlib.nullcontext(client)

        monkeypatch.setattr(cli, "Analyzer", lambda _cfg, deadline=None: _wrap_client(Writer, deadline))
        monkeypatch.setattr(cli, "Reviewer", lambda _cfg, deadline=None: _wrap_client(Reviewer, deadline))

        processed_items = []
        item_deadlines = []

        def _fake_process(_cfg, _store, row, analyzer_obj, reviewer_obj, *_a, **_kw):
            processed_items.append(row["id"])
            item_deadlines.append((analyzer_obj.deadline, reviewer_obj.deadline))
            clock_val[0] = 265.0
            return {"status": "published", "cache_hit": False}

        refresh_calls = []

        def _fake_refresh(config, st, reviewer, observed, **kwargs):
            refresh_calls.append((kwargs.get("deadline"), reviewer.deadline))
            return {"attempted": 1, "refreshed": 1, "held": 0, "skipped": 0, "calls": 2, "endpoint_failures": 0, "budget_reached": False}

        monkeypatch.setattr(cli, "process_item", _fake_process)
        monkeypatch.setattr(refresh, "refresh_due_stories", _fake_refresh)

        report = cli.run(cfg, store)
        assert len(processed_items) == 1
        assert item_deadlines == [(260.0, 260.0)]
        assert report["budget_reached"] is True
        assert refresh_calls == [(300.0, 300.0)]
        assert report["model_calls"] >= 2


def test_w11_reconcile_story_states_private_fixes_and_merged_without_mr(tmp_path):
    """Reconcile private-fix closures to fixed and merged-without-MR stories citing fixed/patched/resolved-in to fixed."""
    with Store(tmp_path / "reconcile_w11.sqlite3") as store:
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


def test_w11_candidates_pagination_does_not_starve_cited_items(tmp_path):
    """Page through suppressed standalone dead items so eligible story-cited items later in the queue still poll."""
    src = gitlab_source()
    cfg = make_config(tmp_path, sources=[src], comments={"enabled": True})
    key = comments._source_key(src)
    overflow = max(comments.MAX_ISSUES_PER_SOURCE * 4, 100) + 5
    with Store(cfg["storage"]["database"]) as store:
        u_story = f"{TOR_WORK_ITEM_URL}898"
        u_cited = f"{TOR_WORK_ITEM_URL}899"
        it_story = _item(source_id=src["id"], url=u_story, title="Base story", content="Story body.", published_at=DATE, updated_at=DATE)
        it_cited = _item(source_id=src["id"], url=u_cited, title="Cited standalone", content="Cited body.", published_at=DATE, updated_at=DATE)
        store.ingest(it_cited, DATE)
        story_row = seed_story(
            store,
            it_story,
            analysis(title="Base story", summary="Story body.", evidence=["Story body."]),
            key="page-story",
            at=DATE,
        )
        story_row["sources"].append({"id": it_cited["id"], "url": u_cited, "title": it_cited["title"], "published_at": DATE})
        with store.db:
            store.db.execute("UPDATE stories SET payload=? WHERE id=?", (json.dumps(story_row), story_row["id"]))
            store.db.execute("UPDATE items SET status='ignored' WHERE id=?", (it_cited["id"],))
            decisions.record(store.db, it_cited["id"], "skipped.review.new_information", DATE)
            later_req = after(60, DATE)
            store.db.execute("INSERT INTO comment_cache VALUES(?,?,?,?,0,NULL)", (it_cited["id"], key, later_req, later_req))

        for idx in range(overflow):
            hk = _item(
                source_id=src["id"],
                url=f"{TOR_WORK_ITEM_URL}{9000 + idx}",
                title="Arti December release checklist",
                content=f"Checklist step {idx}.",
                published_at=DATE,
                updated_at=DATE,
            )
            store.ingest(hk, DATE)
            with store.db:
                store.db.execute("UPDATE items SET status='ignored' WHERE id=?", (hk["id"],))
                decisions.record(store.db, hk["id"], "skipped.gate.housekeeping", DATE)
                store.db.execute("INSERT INTO comment_cache VALUES(?,?,?,?,0,NULL)", (hk["id"], key, DATE, DATE))

        cands = comments._candidates(store, src, after(120, DATE), key)
        assert any(c["id"] == it_cited["id"] for c in cands)


def test_w11_refresh_reserve_skipped_when_breaker_open(tmp_path, monkeypatch):
    """Do not withhold a refresh time slice from pending_rows once endpoint_failures has tripped the breaker."""
    cfg = make_config(tmp_path)
    cfg["sources"] = [{
        "id": "consensus",
        "kind": "mailman_hyperkitty",
        "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-consensus-health@lists.torproject.org/feed/",
        "authority": "official",
        "enabled": True,
        "alert_format": "consensus",
    }]
    cfg["collection"]["run_budget_seconds"] = 200
    cfg["collection"]["analysis_reserve_fraction"] = 0.5
    cfg["llm"]["base_url"] = "https://llm.example/v1"

    with Store(cfg["storage"]["database"]) as store:
        s1 = seed_story(
            store,
            _item(url="https://example.org/breaker-story", title="Consensus issue", content="Initial body."),
            analysis(title="Consensus issue", summary="Initial body.", evidence=["Initial body."]),
            key="br-init",
            at=DATE,
        )
        for idx in range(1, 4):
            ts = after(idx * 3600, DATE)
            upd = _item(
                url=f"https://example.org/breaker-story/{idx}",
                title=f"Update {idx}",
                content=f"Update {idx} body.",
                published_at=ts,
                updated_at=ts,
            )
            r = pending(store, upd, at=ts, ready=ts, target=s1["id"])
            finish_reviewed(store, r, update_analysis(update=f"Update {idx}.", evidence=[upd["content"]]), cache_key(r, cfg["llm"]), ts)

        for idx in (1, 2):
            store.ingest(_item(url=f"https://example.org/br-pend-{idx}", title=f"Pending {idx}", content=f"Body {idx}."), LATER)

        clock_val = [100.0]
        monkeypatch.setattr(cli.time, "monotonic", lambda: clock_val[0])
        monkeypatch.setattr(cli, "now_iso", lambda: LATER)
        monkeypatch.setattr(cli, "build", lambda *_a: {})
        monkeypatch.setattr(cli, "collect_source", lambda *_a, **_kw: {"items": [], "skipped": 0})
        monkeypatch.setattr(
            cli.doctor,
            "evaluate",
            lambda *_a, **_kw: {
                "incidents_open": 0, "stories_written": 0, "updates_written": 0,
                "held": 0, "dry_run": True, "endpoint_failures": 2,
            },
        )

        def _wrap_client(factory, deadline=None):
            client = factory()
            client.deadline = deadline
            return contextlib.nullcontext(client)

        monkeypatch.setattr(cli, "Analyzer", lambda _cfg, deadline=None: _wrap_client(Writer, deadline))
        monkeypatch.setattr(cli, "Reviewer", lambda _cfg, deadline=None: _wrap_client(Reviewer, deadline))

        processed_items = []
        item_deadlines = []

        def _fake_process(_cfg, _store, row, analyzer_obj, reviewer_obj, *_a, **_kw):
            processed_items.append(row["id"])
            item_deadlines.append((analyzer_obj.deadline, reviewer_obj.deadline))
            clock_val[0] = 265.0
            return {"status": "published", "cache_hit": False}

        refresh_calls = []
        monkeypatch.setattr(cli, "process_item", _fake_process)
        monkeypatch.setattr(refresh, "refresh_due_stories", lambda *_a, **_kw: refresh_calls.append(True))

        report = cli.run(cfg, store)
        assert len(processed_items) == 2
        assert item_deadlines == [(300.0, 300.0), (300.0, 300.0)]
        assert report["budget_reached"] is False
        assert refresh_calls == []
