"""Tests for deterministic collection, authority, TROVE/CVE, and review-gate rules."""

import copy
import json

import pytest

from helpers import (
    DATE, DEFAULTS, LATER, FakeClient, Response, Reviewer, Writer, analysis, decision_codes,
    enrich_with_client, gitlab_source, gql_note, gql_notes_response, insert_approval, item_row,
    list_rss, make_config, make_note, pending, public_dns, run_gate, seed_source_story, source,
    verdict,
)
from onionflash import (
    analyze, candidate as candidate_mod, collect, comments, editorial, llm, rejection, review,
    review_gate, source_packet,
)
from onionflash.schema import CATEGORIES, CONFIDENCES, STATES
from onionflash.store import (
    DIRAUTH_PRIORITY, HACKERONE_PRIORITY, TOR_CORE_PRIORITY, TROVE_PRIORITY,
    TRUSTED_OPERATOR_PRIORITY, ReviewRequired, Store, item_priority,
)
from onionflash.util import (
    DEFAULT_TOR_CORE_USERS, cve_ids, digest, effective_authority, has_dirauth_signal,
    is_dirauth_category_story, is_hackerone_item, is_housekeeping_item,
    is_official_psa_announcement, is_official_release_announcement, is_pt_high_impact,
    is_tor_core_item, is_torproject_new_thread, is_trove_item, item_pt_family,
    mandatory_news_rule, should_confirm_merged_mr, should_confirm_official_feed, story_cluster,
    tor_core_user_set, trove_ids,
)


def _collect_feed(xml_bytes, *, src_url="https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/feed/", trusted_domains=("torproject.org", "1aeo.com")):
    """Parse one RSS feed response offline through `collect.collect_source`."""
    src = source(id="tor-relays", url=src_url, authority="community")

    class _Client:
        """Minimal offline HTTP client yielding a single prepared RSS response."""

        def request(self, _method, url, **_kw):
            """Return the prepared RSS 2.0 response."""
            return Response(200, xml_bytes, {}, url)

    settings = {
        **DEFAULTS["collection"],
        "content_chars": 8000,
        "lookback_days": 14,
        "trusted_sender_domains": list(trusted_domains),
    }
    return collect.collect_source(_Client(), src, {}, settings, "2026-11-10T12:00:00Z")["items"]


def _story_item(**kw):
    """Build a test source item dictionary with minimal defaults."""
    return {
        "id": "example-item",
        "source_id": "tor-issues",
        "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/50001",
        "title": "Minor code cleanup",
        "content": "Routine repository maintenance note with ordinary wording.",
        "published_at": DATE,
        "updated_at": DATE,
        "kind": "gitlab_issue",
        "product": "tor",
        "authority": "development",
        "labels": [],
        **kw,
    }


def _story_draft(**kw):
    """Build a story-mode draft dictionary with matching default evidence."""
    defaults = {
        "title": "Minor cleanup noted",
        "summary": "A GitLab issue records a minor maintenance detail.",
        "why_it_matters": "",
        "category": "network",
        "priority": "normal",
        "confidence": "reported",
        "state": "developing",
        "tags": ["network"],
        "evidence": ["Routine repository maintenance note"],
    }
    return analysis(**{**defaults, **kw})


def test_hyperkitty_rss_email_split_authors_promote_project_and_trusted_senders(monkeypatch):
    """Promote single-author HyperKitty RSS items even when feedparser splits `email` into `authors`."""
    monkeypatch.setattr("onionflash.transport.socket.getaddrinfo", public_dns)
    rss = list_rss(
        {
            "title": "[Tor-relays] Consensus notice",
            "link": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/ABC1/",
            "author": "dev＠torproject.org (dev@torproject.org)",
            "description": "Important update for relay operators.",
        },
        {
            "title": "[Tor-relays] Operator telemetry note",
            "link": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/ABC2/",
            "author": "ops＠1aeo.com (ops@1aeo.com)",
            "description": "Measured exit capacity across family.",
        },
        {
            "title": "[Tor-relays] Mixed external post",
            "link": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/ABC3/",
            "author": "user＠example.com (user@example.com)",
            "description": "External question.",
        },
        list_name="tor-relays",
    )
    items = _collect_feed(rss)
    assert [(i["authority"], i.get("sender_domain")) for i in items] == [
        ("project-sender", "torproject.org"),
        ("trusted-operator", "1aeo.com"),
        ("community", None),
    ]

    multi_author_rss = list_rss(
        {
            "title": "Spoofed dual-author entry",
            "link": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/ABC4/",
            "xml": "<author>dev＠torproject.org (dev@torproject.org)</author><dc:creator>spoof@example.org</dc:creator>",
            "description": "Should stay community when multiple authors appear.",
        },
        list_name="tor-relays",
    )
    assert _collect_feed(multi_author_rss)[0]["authority"] == "community"


def test_gitlab_collection_threads_tor_core_and_authority_precedence(monkeypatch):
    """Promote GitLab contributors to tor-core while respecting hackerone > dirauth > tor-core."""
    records = [
        {
            "iid": 10,
            "web_url": "https://gitlab.torproject.org/tpo/core/tor/-/issues/10",
            "title": "Core contributor performance note",
            "description": "Investigates scheduler latency.",
            "created_at": DATE,
            "updated_at": DATE,
            "labels": [],
            "state": "opened",
            "confidential": False,
            "author": {"username": "gk"},
        },
        {
            "iid": 11,
            "web_url": "https://gitlab.torproject.org/tpo/core/tor/-/issues/11",
            "title": "Authority report from shared handle",
            "description": "Checks consensus timing.",
            "created_at": DATE,
            "updated_at": DATE,
            "labels": [],
            "state": "opened",
            "confidential": False,
            "author": {"username": "linus"},
        },
        {
            "iid": 12,
            "web_url": "https://gitlab.torproject.org/tpo/core/tor/-/issues/12",
            "title": "Custom tor-core user ticket",
            "description": "Custom team handle test.",
            "created_at": DATE,
            "updated_at": DATE,
            "labels": [],
            "state": "opened",
            "confidential": False,
            "author": {"username": "custom_core"},
        },
    ]

    class _Client:
        """Minimal offline HTTP client yielding GitLab issue pages."""

        def request(self, _method, url, **_kw):
            """Return one GitLab JSON page followed by an empty stop page."""
            return Response(200, json.dumps(records if "page=1" in url else []).encode(), {}, url)

    settings = {
        **DEFAULTS["collection"],
        "content_chars": 8000,
        "lookback_days": 14,
        "dirauth_gitlab_users": ["linus"],
        "tor_core_gitlab_users": ["gk", "linus", "custom_core"],
    }
    collected = collect.collect_source(_Client(), gitlab_source(), {}, settings, "2026-11-10T12:00:00Z")["items"]
    assert [entry["authority"] for entry in collected] == ["tor-core", "dirauth-operator", "tor-core"]


def test_trove_cve_extraction_tor_core_and_mandatory_news_predicates():
    """Verify TROVE/CVE extraction, tor-core promotion, release detection, and mandatory rules."""
    assert {"gk", "linus", "shelikhoo", "eta", "arma", "nickm", "dgoulet"} <= set(DEFAULT_TOR_CORE_USERS)
    assert tor_core_user_set([" GK ", ""]) == {"gk"}

    issue = _story_item(
        title="Fix crash (trove-2026-001)",
        content="Tracks CVE-2026-12345 and TROVE-2026-001 mitigation.",
        public_comments=[{"author": "gk", "created_at": DATE, "url": "https://example.org/n/1", "body": "Also CVE-2026-99999 and TROVE-2026-002"}],
        author="outsider",
    )
    assert trove_ids(issue) == ["TROVE-2026-001"]
    assert cve_ids(issue) == ["CVE-2026-12345", "CVE-2026-99999"]
    assert is_trove_item(issue) is True
    assert is_tor_core_item(issue) is True
    assert effective_authority(issue) == "tor-core"
    assert mandatory_news_rule(issue) == "trove"

    comm_trove = _story_item(
        kind="feed",
        authority="community",
        url="https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/M1/",
        title="Question about TROVE-2026-001",
        content="Community member asks about TROVE-2026-001.",
        public_comments=[],
    )
    assert is_trove_item(comm_trove) is False
    assert mandatory_news_rule(comm_trove) is None

    comment_only_trove = _story_item(
        title="Parser crash in relay module",
        content="Details of parser crash.",
        public_comments=[{"author": "outsider", "created_at": DATE, "url": "https://example.org/n/2", "body": "Mentions TROVE-2026-003"}],
        author="outsider",
    )
    assert trove_ids(comment_only_trove) == []
    assert is_trove_item(comment_only_trove) is False

    rel_feed = {
        "kind": "feed",
        "authority": "official",
        "source_id": "tor-announce",
        "url": "https://lists.torproject.org/pipermail/tor-announce/2026/001.html",
        "title": "[tor-announce] New release: Tor 0.4.9.16",
        "content": "Tor 0.4.9.16 release package note.",
    }
    announce_reply = {
        "kind": "feed",
        "authority": "official",
        "source_id": "tor-announce",
        "url": "https://lists.torproject.org/pipermail/tor-announce/2026/003.html",
        "title": "[tor-announce] Re: Scheduled GitLab maintenance",
        "content": "Follow-up reply regarding scheduled maintenance.",
    }
    announce_maint = {
        "kind": "feed",
        "authority": "official",
        "source_id": "tor-announce",
        "url": "https://lists.torproject.org/pipermail/tor-announce/2026/004.html",
        "title": "[tor-announce] Scheduled GitLab maintenance",
        "content": "GitLab will undergo maintenance tomorrow.",
    }
    blog_digest = {
        "kind": "feed",
        "authority": "official",
        "source_id": "tor-blog",
        "url": "https://blog.torproject.org/weekly-digest/",
        "title": "Community digest and monthly roundup",
        "content": "Summary of recent events.",
    }
    assert is_official_release_announcement(rel_feed) is True
    assert mandatory_news_rule(rel_feed) == "release_announcement"
    assert is_official_release_announcement(announce_reply) is False
    assert mandatory_news_rule(announce_reply) is None
    assert is_official_release_announcement(announce_maint) is False
    assert mandatory_news_rule(announce_maint) == "torproject_new_thread"
    assert is_official_release_announcement(blog_digest) is False
    assert mandatory_news_rule(blog_digest) is None

    new_thread = {
        "kind": "feed",
        "authority": "project-sender",
        "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/message/N1/",
        "title": "[tor-dev] Relay schedule",
        "content": "Opening a new discussion thread.",
    }
    reply_thread = {**new_thread, "title": "[tor-dev] Re: Relay schedule"}
    ref_param_blog = {
        **new_thread,
        "authority": "official",
        "url": "https://blog.torproject.org/documentation/?ref=lists.torproject.org",
    }
    list_index = {**new_thread, "url": "https://lists.torproject.org/"}
    assert is_torproject_new_thread(new_thread) is True
    assert mandatory_news_rule(new_thread) == "torproject_new_thread"
    assert is_torproject_new_thread(reply_thread) is False
    assert mandatory_news_rule(reply_thread) is None
    assert is_torproject_new_thread(ref_param_blog) is False
    assert is_torproject_new_thread(list_index) is False


def test_trove_label_limits_analyzer_and_final_holds(tmp_path):
    """Force TROVE category to `security` while keeping valid multi-tag choices and holding mismatches."""
    trove_src = _story_item(
        title="Security advisory TROVE-2026-004",
        content="Verified TROVE-2026-004 relay denial-of-service fix.",
        author="gk",
    )
    limits = llm.label_limits([trove_src])
    assert limits["category"] == ["security"]
    assert set(limits["tags"]) == set(CATEGORIES)

    schema = copy.deepcopy(analyze.SCHEMA)
    llm.apply_label_limits(schema["properties"], limits)
    assert schema["properties"]["category"]["enum"] == ["security"]
    assert "enum" not in schema["properties"]["tags"]
    assert schema["properties"]["tags"]["items"]["enum"] == list(CATEGORIES)

    assert review.within_label_limits({"category": "security", "tags": ["security", "dos"]}, limits) is True
    assert review.within_label_limits({"category": "dos", "tags": ["dos"]}, limits) is False

    cfg = make_config(tmp_path)
    recorded_payloads = []

    class _RecordingAnalyzer(analyze.Analyzer):
        """Stub analyzer capturing bounded payloads sent to `complete`."""

        def complete(self, _prompt, payload, schema_obj, _schema_name):
            """Record bounded payload and assert schema enforces category=security."""
            recorded_payloads.append(payload)
            assert schema_obj["properties"]["category"]["enum"] == ["security"]
            return {
                "publish": True,
                "title": "Security advisory TROVE-2026-004 fixes relay crash",
                "summary": "A Tor advisory addresses TROVE-2026-004 relay crash.",
                "why_it_matters": "",
                "category": "security",
                "priority": "high",
                "confidence": "reported",
                "state": "developing",
                "products": ["tor"],
                "tags": ["security", "dos"],
                "evidence": ["Verified TROVE-2026-004 relay denial-of-service fix."],
            }

    analyzer_inst = _RecordingAnalyzer(cfg)
    analyzer_inst.analyze(trove_src)
    assert recorded_payloads[0]["authority"] == "tor-core"
    assert recorded_payloads[0]["mandatory_news_rule"] == "trove"

    with Store(tmp_path / "trove-hold.sqlite3") as store:
        row = pending(store, trove_src)
        bad_draft = _story_draft(
            title="TROVE-2026-004 relay crash",
            summary="A Tor advisory addresses TROVE-2026-004.",
            category="dos",
            tags=["dos"],
            evidence=["Verified TROVE-2026-004 relay denial-of-service fix."],
        )
        prep = store.prepare_candidate(row, bad_draft, LATER)
        assert prep["packet"]["sources"][0]["mandatory_news_rule"] == "trove"
        assert "trove_category" in review.final_holds(prep["candidate"], prep)

        approve_res = run_gate(cfg, store, row, Writer(bad_draft), Reviewer(verdict(), verdict()), LATER)
        assert approve_res["status"] == "held"
        assert decision_codes(store, row) == ["held.final_check.trove_category"]


def test_store_priority_ranking_and_trove_clustering(tmp_path):
    """Rank TROVE > HackerOne/Dirauth > Tor-core > Trusted-operator, and relate TROVE stories."""
    trove_issue = _story_item(url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/51001", title="Advisory TROVE-2026-010", content="Advisory notice.", author="gk")
    h1_issue = _story_item(url="https://hackerone.com/reports/51002", title="Plain bug", content="Plain text.", authority="hackerone")
    dir_issue = _story_item(url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/51003", title="Plain ticket", content="Plain text.", author="weasel")
    core_issue = _story_item(url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/51004", title="Plain core", content="Plain text.", author="gk")
    trusted_post = _story_item(kind="feed", url="https://lists.torproject.org/m/51005/", authority="trusted-operator", title="Plain op", content="Plain text.")
    dev_issue = _story_item(url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/51006", title="Plain dev", content="Plain text.", author="outsider")

    assert item_priority(trove_issue) == TROVE_PRIORITY + TOR_CORE_PRIORITY
    assert item_priority(h1_issue) == HACKERONE_PRIORITY
    assert item_priority(dir_issue) == DIRAUTH_PRIORITY
    assert item_priority(core_issue) == TOR_CORE_PRIORITY
    assert item_priority(trusted_post) == TRUSTED_OPERATOR_PRIORITY
    assert item_priority(dev_issue) == 0

    with Store(tmp_path / "cluster.sqlite3") as store:
        existing_story = seed_source_story(
            store,
            _story_item(
                url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/51010",
                title="Relay issue for TROVE-2026-020",
                content="Advisory TROVE-2026-020 details.",
            ),
            draft=analysis(
                title="Advisory TROVE-2026-020 fixes relay issue",
                summary="Details for TROVE-2026-020.",
                why_it_matters="",
                category="security",
                tags=["security"],
                evidence=["Advisory TROVE-2026-020 details."],
            ),
        )
        related_ann = {
            "id": "ann-trove",
            "url": "https://blog.torproject.org/trove-2026-020/",
            "title": "Follow-up on TROVE-2026-020",
            "content": "Further background on TROVE-2026-020.",
            "published_at": LATER,
            "updated_at": LATER,
        }
        rel = candidate_mod.related(store.db, {"id": "ann-trove"}, related_ann)
        assert (existing_story["id"], "references TROVE-2026-020") in rel
        assert review_gate._specific_story_overlap(
            {"title": "Story A", "summary": "Fixes TROVE-2026-020.", "products": ["tor"], "sources": []},
            {"title": "Story B", "summary": "Patch for TROVE-2026-020.", "products": ["tor"], "sources": []},
        )

        # commit_candidate rejects unbacked commits even when mandatory_news_rule is present
        trove_row = pending(store, trove_issue)
        good_draft = _story_draft(
            title="Advisory TROVE-2026-010",
            summary="Advisory notice for TROVE-2026-010.",
            category="security",
            tags=["security"],
            evidence=["Advisory notice."],
        )
        prep = store.prepare_candidate(trove_row, good_draft, LATER)
        with pytest.raises(ReviewRequired):
            store.commit_candidate(prep, prep["candidate"], "wk", LATER, approval_key="bad", policy_hash="p")


def test_mandatory_news_bypass_recency_exemption_and_cache_safety(tmp_path):
    """Override `news_value` skips cleanly for mandatory items while preserving duplicate skips and cache safety."""
    cfg = make_config(tmp_path)
    trove_old = _story_item(
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/52001",
        title="Delayed disclosure TROVE-2026-030",
        content="Advisory TROVE-2026-030 disclosed after embargo.",
        published_at="2026-08-01T12:00:00Z",
        updated_at=LATER,
        author="outsider",
    )
    trove_draft = _story_draft(
        title="Delayed disclosure TROVE-2026-030",
        summary="Advisory TROVE-2026-030 addresses an embargoed issue.",
        category="security",
        tags=["security"],
        evidence=["Advisory TROVE-2026-030 disclosed after embargo."],
    )
    rel_ann = {
        "source_id": "tor-announce",
        "kind": "feed",
        "authority": "official",
        "product": "tor",
        "url": "https://lists.torproject.org/pipermail/tor-announce/2026/002.html",
        "title": "[RELEASE] Tor 0.4.9.99 is released",
        "content": "Tor 0.4.9.99 is now available with relay fixes.",
        "published_at": DATE,
        "updated_at": DATE,
    }
    rel_draft = _story_draft(
        title="Tor 0.4.9.99 released",
        summary="Tor 0.4.9.99 is now available with relay fixes.",
        category="release",
        confidence="confirmed",
        state="released",
        tags=["release"],
        evidence=["Tor 0.4.9.99 is now available with relay fixes."],
    )
    new_list_post = {
        "source_id": "tor-dev",
        "kind": "feed",
        "authority": "project-sender",
        "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/message/THREAD1/",
        "title": "[tor-dev] New policy",
        "content": "Opening a project discussion on relay requirements.",
        "published_at": DATE,
        "updated_at": DATE,
    }
    list_draft = _story_draft(
        title="Tor Project developer opens relay policy thread",
        summary="A project sender opens a discussion on relay requirements.",
        evidence=["Opening a project discussion on relay requirements."],
    )

    with Store(tmp_path / "mandatory.sqlite3") as store:
        skip_news = verdict("skip", criterion="news_value")
        # 1. Old TROVE bypasses _not_recent, overrides two news_value skips, and avoids caching a skip receipt
        r_trove = pending(store, trove_old, at=LATER, ready=LATER)
        res_trove = run_gate(cfg, store, r_trove, Writer(trove_draft), Reviewer(skip_news, skip_news), LATER)
        assert res_trove["status"] == "published" and res_trove["review_calls"] == 2
        assert decision_codes(store, r_trove) == ["published.new"]
        assert store.db.execute("SELECT COUNT(*) FROM review_approvals").fetchone()[0] == 0
        # Unbacked mandatory commit still raises ReviewRequired
        bare_row = pending(store, {**trove_old, "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/52999", "id": "bare-trove"}, at=LATER, ready=LATER)
        bare_prep = store.prepare_candidate(bare_row, trove_draft, LATER)
        with pytest.raises(ReviewRequired):
            store.commit_candidate(bare_prep, bare_prep["candidate"], "wk", LATER, approval_key="bad", policy_hash="p")

        # 2. Release announcement overrides verification news_value veto after initial approve
        r_rel = pending(store, rel_ann)
        res_rel = run_gate(cfg, store, r_rel, Writer(rel_draft), Reviewer(verdict(), skip_news), DATE)
        assert res_rel["status"] == "published" and res_rel["review_calls"] == 2

        # 3. Short-subject torproject new thread is mandatory when new_information passes,
        # and stale cached skip receipts are evicted rather than honored
        r_thread = pending(store, new_list_post)
        prep_t = store.prepare_candidate(r_thread, list_draft, DATE)
        insert_approval(store, prep_t, policy=review.policy_hash(cfg), result=skip_news)
        res_thread = run_gate(cfg, store, r_thread, Writer(list_draft), Reviewer(skip_news, verdict()), DATE)
        assert res_thread["status"] == "published" and res_thread["cache_hit"] is False and res_thread["review_calls"] == 2

        # 4. Duplicate new_information fail still skips a mandatory item cleanly
        covered_id = digest(candidate_mod.story_cluster(rel_ann))[:24]
        seed_source_story(store, {**trove_old, "url": "https://example.org/dup-src", "id": "dup-seed", "title": "Covered", "content": "Covered base."})
        new_thread_dup = {
            **new_list_post,
            "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/message/THREAD2/",
            "title": "[tor-dev] Repeat schedule",
        }
        r_dup = pending(store, new_thread_dup)
        res_dup = run_gate(
            cfg,
            store,
            r_dup,
            Writer(list_draft),
            Reviewer(verdict("skip", criterion="new_information", reason=f"Already covered in {covered_id}.")),
            DATE,
        )
        assert res_dup["status"] == "ignored" and res_dup["review_calls"] == 1
        assert decision_codes(store, r_dup) == ["skipped.review.new_information"]


def test_deterministic_pre_llm_skips_and_safety_guards(tmp_path):
    """Skip quoted-only replies, housekeeping, and covered duplicates before LLM calls without false positives."""
    cfg = make_config(tmp_path)
    list_base = "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/"

    with Store(tmp_path / "skips.sqlite3") as store:
        # 1. Quoted-only mailing-list reply
        quoted = _story_item(
            kind="feed",
            authority="community",
            url=list_base + "QONLY1/",
            title="[tor-relays] Re: Consensus changes",
            content="On Sun, Nov 08, 2026 at 12:00 PM, alice wrote:\n\n> Previous message line one.",
        )
        r_q = pending(store, quoted)
        out_q = run_gate(cfg, store, r_q, Writer(), Reviewer(), LATER)
        assert out_q == {"status": "ignored", "writer_calls": 0, "review_calls": 0, "cache_hit": False}
        assert decision_codes(store, r_q) == ["skipped.gate.quoted_only"]

        # 2. Housekeeping pure acknowledgment (even after quoted history) + checklist/bump/typo titles
        ack = _story_item(
            kind="feed",
            authority="community",
            url=list_base + "ACK1/",
            title="[tor-relays] Re: Consensus changes",
            content="Me too, thanks!\n\nOn Sun, Nov 08, 2026, alice wrote:\n> Older text.",
        )
        r_ack = pending(store, ack)
        assert run_gate(cfg, store, r_ack, Writer(), Reviewer(), LATER)["writer_calls"] == 0
        assert decision_codes(store, r_ack) == ["skipped.gate.housekeeping"]

        for idx, title in enumerate((
            "Tor 0.4.9.10 release checklist",
            "chore: version bump Cargo.lock",
            "Minor typo in README guide",
        ), 1):
            hk = _story_item(
                url=f"https://gitlab.torproject.org/tpo/core/tor/-/work_items/5300{idx}",
                title=title,
                content="Routine repository housekeeping steps.",
                author="outsider",
            )
            r_hk = pending(store, hk)
            assert run_gate(cfg, store, r_hk, Writer(), Reviewer(), LATER)["writer_calls"] == 0
            assert decision_codes(store, r_hk) == ["skipped.gate.housekeeping"]

        # Safety: security-labeled chore/CVE/TROVE/torproject_new_thread must NOT skip at housekeeping gate
        sec_chore = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/53099",
            title="chore: fix CVE-2026-44444 in descriptor parser",
            content="Fixes CVE-2026-44444 regression.",
            labels=["Security"],
            author="outsider",
        )
        r_sec = pending(store, sec_chore)
        sec_draft = _story_draft(
            title="Fix for CVE-2026-44444 in descriptor parser",
            summary="Fixes CVE-2026-44444 in the descriptor parser.",
            category="security",
            tags=["security"],
            evidence=["Fixes CVE-2026-44444 regression."],
        )
        assert run_gate(cfg, store, r_sec, Writer(sec_draft), Reviewer(verdict(), verdict()), LATER)["status"] == "published"

        # 3. Covered duplicate GitLab issue skips before LLM calls; "not a duplicate" or uncovered ref does NOT skip
        orig_url = "https://gitlab.torproject.org/tpo/core/tor/-/work_items/54001"
        seed_source_story(
            store,
            _story_item(url=orig_url, title="Descriptor stall fix", content="Tracks #54001 stall fix."),
            draft=_story_draft(title="Descriptor stall fix", summary="Tracks #54001 stall fix.", evidence=["Tracks #54001 stall fix."]),
        )
        dup_issue = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/54002",
            title="Same descriptor crash",
            content="Closing: duplicate of #54001.",
            upstream_state="closed",
            author="outsider",
        )
        r_dup = pending(store, dup_issue)
        out_dup = run_gate(cfg, store, r_dup, Writer(), Reviewer(), LATER)
        assert out_dup == {"status": "ignored", "writer_calls": 0, "review_calls": 0, "cache_hit": False}
        assert decision_codes(store, r_dup) == ["skipped.gate.duplicate_issue"]

        not_dup = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/54003",
            title="Distinct relay parser defect",
            content="Investigated carefully; this is not a duplicate of #54001 and exposes a new crash.",
            author="outsider",
        )
        r_nd = pending(store, not_dup)
        nd_draft = _story_draft(
            title="Distinct relay parser defect",
            summary="Exposes a distinct relay parser defect unrelated to #54001.",
            evidence=["exposes a new crash."],
        )
        assert run_gate(cfg, store, r_nd, Writer(nd_draft), Reviewer(verdict(), verdict()), LATER)["status"] == "published"


def test_narrower_official_not_news_skips_tor_core_project_replies_and_non_dirauth_tickets(tmp_path):
    """Skip non-mandatory `tor-core`, `project-sender` replies, and unrelated dirauth-author issues on `news_value` fail."""
    cfg = make_config(tmp_path)
    skip_news = verdict("skip", criterion="news_value")

    with Store(tmp_path / "narrow.sqlite3") as store:
        # 1. tor-core routine issue failing news_value -> skip cleanly
        core_item = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/55001",
            title="Trim verbose status helper wording",
            content="Trims a minor status helper wording detail for clarity.",
            author="gk",
        )
        r_core = pending(store, core_item)
        out_core = run_gate(
            cfg, store, r_core,
            Writer(_story_draft(evidence=["Trims a minor status helper wording detail for clarity."])),
            Reviewer(skip_news), LATER,
        )
        assert out_core["status"] == "ignored" and out_core["review_calls"] == 1
        assert decision_codes(store, r_core) == ["skipped.review.news_value"]

        # 2. project-sender reply failing news_value -> skip cleanly
        ps_reply = {
            "source_id": "tor-relays",
            "kind": "feed",
            "authority": "project-sender",
            "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/PSREPLY1/",
            "title": "[tor-relays] Re: Monthly check-in",
            "content": "Follow-up reply noting schedule availability.",
            "published_at": DATE,
            "updated_at": DATE,
        }
        r_ps = pending(store, ps_reply)
        out_ps = run_gate(
            cfg, store, r_ps,
            Writer(_story_draft(evidence=["Follow-up reply noting schedule availability."])),
            Reviewer(skip_news), LATER,
        )
        assert out_ps["status"] == "ignored" and out_ps["review_calls"] == 1
        assert decision_codes(store, r_ps) == ["skipped.review.news_value"]

        # 3. dirauth author on non-dirauth-operational issue -> skip cleanly (no hold!)
        non_op_dirauth = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/55002",
            title="Simplify local fixture formatting note",
            content="Simplifies a local fixture formatting note inside test harness.",
            author="linus",
            labels=[],
        )
        r_nonop = pending(store, non_op_dirauth)
        out_nonop = run_gate(
            cfg, store, r_nonop,
            Writer(_story_draft(evidence=["Simplifies a local fixture formatting note inside test harness."])),
            Reviewer(skip_news), LATER,
        )
        assert out_nonop["status"] == "ignored" and out_nonop["review_calls"] == 1
        assert decision_codes(store, r_nonop) == ["skipped.review.news_value"]

        # 4. dirauth-operational issue still holds as official_not_news
        op_dirauth = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/55003",
            title="Authority consensus timing note",
            content="Minor timing observation on consensus vote interval.",
            author="linus",
            labels=["Directory Authority (dirauth)"],
        )
        r_op = pending(store, op_dirauth)
        out_op = run_gate(
            cfg, store, r_op,
            Writer(_story_draft(evidence=["Minor timing observation on consensus vote interval."])),
            Reviewer(skip_news, skip_news), LATER,
        )
        assert out_op["status"] == "held" and out_op["review_calls"] == 2
        assert decision_codes(store, r_op) == ["held.verification.official_not_news"]


def test_comments_compose_and_enrich_recompute_tor_core(tmp_path):
    """Promote and demote `tor-core` via public comments in `_compose` and `enrich_comments`."""
    issue_url = "https://gitlab.torproject.org/tpo/core/tor/-/work_items/56001"
    base = _story_item(
        url=issue_url,
        title="Relay connection scheduling analysis",
        content="Investigates relay scheduler latency.",
        author="outsider",
        public_comments=[],
    )
    core_note = make_note(1, "Confirmed on main relay build.", author="gk", url=issue_url)
    promoted = comments._compose(base, [core_note], LATER, source_key="k1", tor_core_users=["gk"])
    assert promoted["authority"] == "tor-core"

    demoted = comments._compose(promoted, [], LATER, source_key="k1", tor_core_users=["gk"])
    assert demoted["authority"] == "development"

    h1_promoted = comments._compose(
        {**base, "authority": "hackerone"}, [core_note], LATER, source_key="k1", tor_core_users=["gk"]
    )
    assert h1_promoted["authority"] == "hackerone"

    cfg = make_config(tmp_path, sources=[gitlab_source()], comments={"enabled": True})
    cfg["collection"]["tor_core_gitlab_users"] = ["custom_core_dev"]
    gql_reply = gql_notes_response(
        [gql_note("11", "Confirmed core reproduction details.", author="custom_core_dev", iid="56001", url=issue_url)],
        iid="56001",
    )
    with Store(tmp_path / "comments-core.sqlite3") as store:
        store.ingest(dict(base), DATE)
        rep = enrich_with_client(cfg, store, FakeClient([gql_reply]), LATER)
        assert rep["checked"] == 1 and rep["changed"] == 1
        row = store.db.execute("SELECT priority_score, CAST(payload AS BLOB) FROM items WHERE url=?", (issue_url,)).fetchone()
        saved = json.loads(row[1])
        assert saved["authority"] == "tor-core"
        assert row[0] == TOR_CORE_PRIORITY


def test_deterministic_skip_operator_retry_short_quoted_arma_and_security_dup(tmp_path):
    """Honor operator retries, skip <8-char quoted replies & arma chores, and protect security duplicates."""
    cfg = make_config(tmp_path)
    list_base = "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/"

    with Store(tmp_path / "edge-skips.sqlite3") as store:
        # 1. Operator retry bypasses deterministic fast-skip gates
        retry_hk = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/57001",
            title="chore: minor typo check",
            content="Routine wording fix.",
            author="outsider",
        )
        store.ingest(retry_hk, DATE)
        with store.db:
            store.db.execute(
                "UPDATE items SET status='rejected', last_error='Held previously' WHERE id=?",
                (retry_hk["id"],),
            )
        r_hk = item_row(store, retry_hk)
        assert rejection.retry_item(store, retry_hk["id"], r_hk["content_hash"], "Operator wants LLM check")["status"] == "pending"
        retried_row = item_row(store, retry_hk)
        out_retried = run_gate(
            cfg, store, retried_row,
            Writer(_story_draft(evidence=["Routine wording fix."])),
            Reviewer(verdict("skip", criterion="news_value")), LATER,
        )
        assert out_retried["writer_calls"] == 1 and out_retried["review_calls"] == 1
        assert decision_codes(store, retried_row) == ["operator.retried", "skipped.review.news_value"]

        # 2. Quoted list reply with < MIN_EVIDENCE_CHARS of unquoted text skips as quoted_only
        for suffix, short_text in (("QSHORT1/", "+1"), ("QSHORT2/", "ok")):
            short_q = _story_item(
                kind="feed",
                authority="community",
                url=list_base + suffix,
                title="[tor-relays] Re: Consensus timing",
                content=f"{short_text}\n\nOn Sun, Nov 08, 2026 at 12:00 PM, alice wrote:\n> Original detailed post.",
            )
            rq = pending(store, short_q)
            out_q = run_gate(cfg, store, rq, Writer(), Reviewer(), LATER)
            assert out_q == {"status": "ignored", "writer_calls": 0, "review_calls": 0, "cache_hit": False}
            assert decision_codes(store, rq) == ["skipped.gate.quoted_only"]

        # 3. Dirauth author housekeeping (non-operational) skips cleanly; dirauth-operational stays protected
        for idx, title in enumerate((
            "forward-port 0.4.9.12 through 0.4.9.17 changelogs",
            "clean up comments from recent commits",
        ), 1):
            arma_chore = _story_item(
                url=f"https://gitlab.torproject.org/tpo/core/tor/-/merge_requests/5710{idx}",
                title=title,
                content="Merges release branch changelog entries cleanly.",
                author="arma",
                labels=[],
            )
            ra = pending(store, arma_chore)
            assert run_gate(cfg, store, ra, Writer(), Reviewer(), LATER)["writer_calls"] == 0
            assert decision_codes(store, ra) == ["skipped.gate.housekeeping"]

        arma_op = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/merge_requests/57199",
            title="clean up comments in consensus vote parser",
            content="Updates dirauth consensus voting comments.",
            author="arma",
            labels=[],
        )
        rop = pending(store, arma_op)
        assert run_gate(
            cfg, store, rop,
            Writer(_story_draft(evidence=["Updates dirauth consensus voting comments."])),
            Reviewer(verdict(), verdict()), LATER,
        )["status"] == "published"

        # 4. Duplicate issue guards: vulnerability wording & Security label do NOT fast-skip; status::duplicate DOES skip
        orig_url = "https://gitlab.torproject.org/tpo/core/tor/-/work_items/57201"
        seed_source_story(
            store,
            _story_item(url=orig_url, title="Relay crash handling", content="Tracks #57201 relay crash."),
            draft=_story_draft(title="Relay crash handling", summary="Tracks #57201 relay crash.", evidence=["Tracks #57201 relay crash."]),
        )
        vuln_dup = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/57202",
            title="Relay cell crash report",
            content="Closing: duplicate of #57201 after reproducing NULL pointer dereference.",
            upstream_state="closed",
            author="outsider",
        )
        r_vuln = pending(store, vuln_dup)
        assert run_gate(
            cfg, store, r_vuln,
            Writer(_story_draft(evidence=["NULL pointer dereference."])),
            Reviewer(verdict(), verdict()), LATER,
        )["status"] == "published"

        sec_label_dup = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/57203",
            title="Duplicate security ticket",
            content="See #57201.",
            labels=["Security", "status::duplicate"],
            upstream_state="closed",
            author="outsider",
        )
        r_sec_dup = pending(store, sec_label_dup)
        assert run_gate(
            cfg, store, r_sec_dup,
            Writer(_story_draft(evidence=["See #57201."])),
            Reviewer(verdict(), verdict()), LATER,
        )["status"] == "published"

        status_dup = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/57204",
            title="Repeated build flag report",
            content="Same question as #57201.",
            labels=["status::duplicate"],
            upstream_state="closed",
            author="outsider",
        )
        r_status_dup = pending(store, status_dup)
        assert run_gate(cfg, store, r_status_dup, Writer(), Reviewer(), LATER)["writer_calls"] == 0
        assert decision_codes(store, r_status_dup) == ["skipped.gate.duplicate_issue"]


def test_mandatory_revise_verification_paths_and_legacy_review_job_compat(tmp_path):
    """Approve mandatory revise->skip(news_value) with refs, hold empty refs or new_information, and tolerate legacy jobs."""
    cfg = make_config(tmp_path)
    base_thread = {
        "source_id": "tor-dev",
        "kind": "feed",
        "authority": "project-sender",
        "title": "[tor-dev] Relay advisory discussion",
        "content": "Project sender announces new relay measurement guidance.",
        "published_at": DATE,
        "updated_at": DATE,
    }
    draft = _story_draft(
        title="Project announces relay measurement guidance",
        summary="A project sender outlines updated relay measurement guidance.",
        evidence=["Project sender announces new relay measurement guidance."],
    )
    revise_v = verdict("revise", repair={"summary": "Revised relay measurement guidance from project sender."})
    skip_nv = verdict("skip", criterion="news_value")
    skip_nv_no_refs = verdict("skip", criterion="news_value", criteria={"source_support": {"source_refs": []}})
    skip_ni = verdict("skip", criterion="new_information")

    with Store(tmp_path / "mandatory-revise.sqlite3") as store:
        # 1. revise -> verification skip(news_value) with source_refs auto-approves mandatory thread
        r1 = pending(store, {**base_thread, "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/message/MR1/"})
        res1 = run_gate(cfg, store, r1, Writer(draft), Reviewer(revise_v, skip_nv), DATE)
        assert res1["status"] == "published" and res1["review_calls"] == 2
        assert decision_codes(store, r1) == ["published.new"]

        # 2. revise -> verification skip(news_value) with empty source_refs holds (model_hold)
        r2 = pending(store, {**base_thread, "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/message/MR2/"})
        res2 = run_gate(cfg, store, r2, Writer(draft), Reviewer(revise_v, skip_nv_no_refs), DATE)
        assert res2["status"] == "held" and res2["review_calls"] == 2
        assert decision_codes(store, r2) == ["held.verification.model_hold"]

        # 3. revise -> verification skip(new_information) disagrees with initial revise -> disagreed_news hold
        r3 = pending(store, {**base_thread, "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/message/MR3/"})
        res3 = run_gate(cfg, store, r3, Writer(draft), Reviewer(revise_v, skip_ni), DATE)
        assert res3["status"] == "held" and res3["review_calls"] == 2
        assert decision_codes(store, r3) == ["held.verification.disagreed_news"]

        # 4. Legacy review_jobs row lacking `tor_core_users` in envelope/prepared runs cleanly without damaged_job
        r4 = pending(store, _story_item(url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/58001", author="outsider"))
        run_gate(cfg, store, r4, Writer(draft), Reviewer(revise_v, verdict("hold")), LATER)
        job_row = store.db.execute("SELECT envelope_json, record_json FROM review_jobs WHERE item_id=?", (r4["id"],)).fetchone()
        env_obj = json.loads(job_row[0])
        rec_obj = json.loads(job_row[1])
        env_obj.pop("tor_core_users", None)
        rec_obj["prepared"].pop("tor_core_users", None)
        rec_obj["reviews"] = rec_obj["reviews"][:1]
        rec_obj["request_budget"]["reserved"] = 1
        rec_obj.pop("outcome", None)
        rec_obj.pop("hold_code", None)
        rec_obj.pop("hold_reason", None)
        with store.db:
            store.db.execute("UPDATE items SET status='pending', attempts=0 WHERE id=?", (r4["id"],))
            store.db.execute(
                "UPDATE review_jobs SET stage='verify', envelope_json=?, record_json=? WHERE item_id=?",
                (json.dumps(env_obj), json.dumps(rec_obj), r4["id"]),
            )
        assert review_gate.approval(cfg, store, r4["id"])["eligible"] is False
        requeued = item_row(store, r4)
        res4 = run_gate(cfg, store, requeued, Writer(draft), Reviewer(verdict(), verdict()), LATER)
        assert res4["status"] == "published"


def test_review_gate_duplicate_ack_guards_and_receiptless_approval_resume(tmp_path):
    """Protect contraction denials, source_content refs, Security acks, and receiptless approval resume."""
    cfg = make_config(tmp_path)
    with Store(tmp_path / "duplicate-guards.sqlite3") as store:
        orig_url = "https://gitlab.torproject.org/tpo/core/tor/-/work_items/59001"
        seed_source_story(
            store,
            _story_item(url=orig_url, title="Covered relay bug", content="Tracks #59001 relay bug."),
            draft=_story_draft(title="Covered relay bug", summary="Tracks #59001 relay bug.", evidence=["Tracks #59001 relay bug."]),
        )
        # 1. Contraction denial ("isn't a duplicate of #59001") must not fast-skip
        not_dup_contr = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/59002",
            title="Distinct relay regression",
            content="This isn't a duplicate of #59001 and reproduces independently.",
            author="outsider",
        )
        assert review_gate._eval_deterministic_skip(store.db, not_dup_contr, None) is None

        # 2. source_content mentioning covered #59001 outside "duplicate of #99999" must not fast-skip
        dup_uncovered_sc = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/59003",
            title="Unrelated uncovered duplicate",
            content="Duplicate of #99999.",
            source_content="Duplicate of #99999.\nAlso briefly mentions unrelated #59001 in background.",
            author="outsider",
        )
        assert review_gate._eval_deterministic_skip(store.db, dup_uncovered_sc, None) is None

        # 3. Protected label ("Security") with pure-ack body ("Verified.") must not fast-skip
        sec_ack = _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/59004",
            title="Relay key pinning bypass",
            content="Verified.",
            labels=["Security"],
            author="outsider",
        )
        assert review_gate._eval_deterministic_skip(store.db, sec_ack, None) is None

        # 4. Interrupted receiptless `approved` job (at reserved == MAX_REVIEW_REQUESTS) commits with 0 calls
        mand_item = {
            "source_id": "tor-dev",
            "kind": "feed",
            "authority": "project-sender",
            "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/message/RESUME1/",
            "title": "[tor-dev] Guard rotation schedule proposal",
            "content": "Project sender proposes updating guard rotation schedule timing.",
            "published_at": DATE,
            "updated_at": DATE,
        }
        mand_draft = _story_draft(
            title="Project proposes updated guard rotation schedule",
            summary="A project sender proposes updating guard rotation schedule timing.",
            evidence=["Project sender proposes updating guard rotation schedule timing."],
        )
        r_m = pending(store, mand_item)
        # First complete a revise -> verification skip(news_value) flow so we capture the exact valid record
        prep_m = review_gate._prepare(store, cfg, r_m, mand_draft, DATE)
        policy = review.policy_hash(cfg)
        key = review_gate._approval_key(prep_m["candidate"], prep_m, policy)
        run_gate(
            cfg, store, r_m, Writer(mand_draft),
            Reviewer(verdict(), verdict("skip", criterion="news_value")),
            DATE,
        )
        saved_story_id = store.db.execute("SELECT id FROM stories WHERE cluster_key=?", (prep_m["cluster_key"],)).fetchone()[0]
        # Retrieve the committed audit record, remove approval receipt, reset item to pending + stage='approved'
        rec_raw = store.db.execute("SELECT review_record FROM analyses WHERE source_item_id=?", (r_m["id"],)).fetchone()[0]
        rec_obj = json.loads(rec_raw)
        rec_obj["request_budget"]["reserved"] = review_gate.MAX_REVIEW_REQUESTS
        wkey = rec_obj["writer"]["key"]
        with store.db:
            store.db.execute("DELETE FROM stories WHERE id=?", (saved_story_id,))
            store.db.execute("DELETE FROM review_approvals")
            store.db.execute("UPDATE items SET status='pending', story_id=NULL WHERE id=?", (r_m["id"],))
            review_gate._save(
                store, r_m, wkey, policy, "approved", mand_draft, prep_m, rec_obj, DATE,
                prepared_at=DATE, approval_key=key, approval_receipt=None,
            )
        # 5. External URL containing lists.torproject.org in path is never treated as a quoted list reply
        non_archive_quoted = _story_item(
            kind="feed",
            authority="community",
            url="https://example.org/posts/lists.torproject.org",
            title="External post citing quoted archive excerpt",
            content="> Quoted line one.\n> Quoted line two.",
        )
        assert llm.is_quoted_list_post(non_archive_quoted["url"], non_archive_quoted["content"]) is False
        assert review_gate._eval_deterministic_skip(store.db, non_archive_quoted, None) is None

        r_resume = item_row(store, r_m)
        res_resume = run_gate(cfg, store, r_resume, Writer(), Reviewer(), DATE)
        assert res_resume["status"] == "published" and res_resume["review_calls"] == 0 and res_resume["writer_calls"] == 0


def test_security_duplicate_attaches_to_canonical_story_without_duplicating_story(tmp_path):
    """Attach closed `Security`-labeled duplicates via `duplicate_ref` while fast-skipping non-security ones."""
    cfg = make_config(tmp_path)
    orig_url = "https://gitlab.torproject.org/tpo/core/tor/-/work_items/41240"
    dup_sec_url = "https://gitlab.torproject.org/tpo/core/tor/-/work_items/41244"
    dup_plain_url = "https://gitlab.torproject.org/tpo/core/tor/-/work_items/41245"
    with Store(tmp_path / "sec-dup.sqlite3") as store:
        canon = seed_source_story(
            store,
            _story_item(
                url=orig_url,
                labels=["Security"],
                title="Descriptor parser assertion failure",
                content="Tracks #41240 descriptor parser assertion failure.",
            ),
            draft=_story_draft(
                title="Descriptor parser assertion failure",
                summary="Tracks #41240 descriptor parser assertion failure.",
                category="security",
                tags=["security"],
                evidence=["Tracks #41240 descriptor parser assertion failure."],
            ),
        )
        sec_dup = _story_item(
            url=dup_sec_url,
            labels=["Security", "status::duplicate"],
            upstream_state="closed",
            title="Duplicate security report",
            content="Closing as a duplicate of #41240 after triage.",
            author="outsider",
        )
        r_sec = pending(store, sec_dup)
        matched, how = candidate_mod.associate(store.db, r_sec)
        assert matched["id"] == canon["id"] and how == "duplicate_ref"
        out_sec = run_gate(
            cfg, store, r_sec,
            Writer(_story_draft(evidence=["Closing as a duplicate of #41240 after triage."])),
            Reviewer(verdict(), verdict()), LATER,
        )
        assert out_sec["status"] == "published"
        assert len(store.stories()) == 1 and len(store.stories()[0]["updates"]) == 1

        plain_dup = _story_item(
            url=dup_plain_url,
            labels=["status::duplicate"],
            upstream_state="closed",
            title="Plain duplicate report",
            content="Duplicate of #41240.",
            author="outsider",
        )
        r_plain = pending(store, plain_dup)
        assert candidate_mod.associate(store.db, r_plain) == (None, None)
        out_plain = run_gate(cfg, store, r_plain, Writer(), Reviewer(), LATER)
        assert out_plain == {"status": "ignored", "writer_calls": 0, "review_calls": 0, "cache_hit": False}
        assert decision_codes(store, r_plain) == ["skipped.gate.duplicate_issue"]


def test_should_confirm_merged_mr_and_dirauth_category_helpers():
    """Verify `should_confirm_merged_mr` and `is_dirauth_category_story` while keeping `label_limits` enums intact."""
    merged_mr = _story_item(
        kind="gitlab_mr", upstream_state="merged",
        url="https://gitlab.torproject.org/tpo/core/tor/-/merge_requests/1951",
        title="Add circuit rate limiting", content="Merged rate limiting change.",
    )
    open_mr = {**merged_mr, "upstream_state": "opened"}
    issue_src = _story_item(title="Related issue", content="Opened issue.")
    feed_src = _story_item(kind="feed", authority="official", title="Tor 0.4.9.17 released", content="Released.")
    tag_src = _story_item(kind="tag", authority="official", title="tor-0.4.9.17", content="")

    assert should_confirm_merged_mr([merged_mr]) is True
    assert llm.should_confirm_merged_mr([merged_mr, {**merged_mr, "url": merged_mr["url"] + "2"}]) is True
    assert should_confirm_merged_mr([open_mr]) is False
    assert should_confirm_merged_mr([merged_mr, issue_src]) is False
    assert should_confirm_merged_mr([issue_src]) is False
    assert should_confirm_merged_mr([feed_src]) is False
    assert should_confirm_merged_mr([tag_src]) is False
    assert should_confirm_merged_mr([]) is False

    # Existing label_limits enums remain compatible with downstream validation contracts.
    assert llm.label_limits([merged_mr])["confidence"] == CONFIDENCES
    assert llm.label_limits([merged_mr])["state"] == ["merged"]

    dirauth_labeled = _story_item(
        labels=["Directory Authority (dirauth)"],
        title="Authority key schedule update", content="Routine key rotation planning.",
    )
    dirauth_op = _story_item(
        authority="dirauth-operator", author="linus",
        title="Consensus bandwidth weight discrepancy",
        content="Observed discrepancy in consensus vote weights.",
    )
    dirauth_title = _story_item(
        title="Planned IPv4/IPv6 migration for maatuska",
        content="maatuska will migrate to a new dual-stack subnet.",
    )
    dirauth_packet_unit = {
        "kind": "feed", "authority": "project-sender", "labels": [],
        "title": "[tor-relays] Directory authority serge offline for hardware replacement",
        "passages": [{"id": "S1:P1", "text": "Bridge authority serge is offline for disk replacement."}],
    }
    assert is_dirauth_category_story([dirauth_labeled]) is True
    assert llm.is_dirauth_category_story([dirauth_op]) is True
    assert is_dirauth_category_story([dirauth_title]) is True
    assert is_dirauth_category_story([dirauth_packet_unit]) is True
    assert all(has_dirauth_signal(item) for item in (dirauth_labeled, dirauth_op, dirauth_title, dirauth_packet_unit))

    # Generic Tor bug with a dirauth commenter and operational words like "offline" without dirauth signals stays False.
    tls_offline_with_dirauth_comment = _story_item(
        authority="dirauth-operator", author="arma",
        title="Tor falls back to OpenSSL default TLS groups when built against OpenSSL 4.x",
        content="Start it offline: tor --DisableNetwork 1; OpenSSL rejects P-224 group lists.",
    )
    assert has_dirauth_signal(tls_offline_with_dirauth_comment) is False
    assert is_dirauth_category_story([tls_offline_with_dirauth_comment]) is False

    # Exclusions: TROVE, CVE, Security/compromise, DoS/DDoS, release/tag, and non-operational chores.
    assert is_dirauth_category_story([{**dirauth_labeled, "mandatory_news_rule": "trove"}]) is False
    assert is_dirauth_category_story([{**dirauth_labeled, "content": "Tracks TROVE-2026-009."}], ) is False
    assert is_dirauth_category_story([{**dirauth_labeled, "content": "Tracks CVE-2026-12345."}], ) is False
    assert is_dirauth_category_story([{**dirauth_labeled, "labels": ["Directory Authority (dirauth)", "Security"]}]) is False
    assert is_dirauth_category_story([_story_item(
        title="dirauth: Remove bastet from list",
        content="Operator reports bastet machine is very plausibly compromised.",
    )]) is False
    assert is_dirauth_category_story([_story_item(
        labels=["Directory Authority (dirauth)"],
        title="Directory authority DDoS mitigation", content="Mitigates DDoS flood against directory authorities.",
    )]) is False
    assert is_dirauth_category_story([_story_item(
        kind="feed", authority="official",
        title="Tor 0.4.9.16 released with directory authority key update",
        content="Tor 0.4.9.16 is now available.",
    )]) is False
    assert is_dirauth_category_story([tag_src]) is False
    assert is_dirauth_category_story([_story_item(
        authority="dirauth-operator", author="weasel",
        title="Minor comment typo in dirvote header",
        content="There is a spelling typo in a code comment inside dirvote.h.",
    )]) is False
    assert is_dirauth_category_story([]) is False


def test_label_limits_blocks_released_for_gitlab_only_and_widens_for_updates():
    """Exclude 'released' on issue/MR-only source packets while allowing updates to released stories."""
    issue = _story_item(kind="gitlab_issue", url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42001")
    mr = _story_item(kind="gitlab_mr", upstream_state="merged", url="https://gitlab.torproject.org/tpo/core/tor/-/merge_requests/901")
    feed = _story_item(kind="feed", authority="official", url="https://blog.torproject.org/tor-0-4-9-16/")
    tag = _story_item(kind="tag", authority="official", url="https://gitlab.torproject.org/tpo/core/tor/-/tags/tor-0.4.9.16")

    expected_non_release_gitlab = [s for s in STATES if s not in {"released", "tagged"}]
    assert llm.label_limits([issue])["state"] == expected_non_release_gitlab
    assert llm.label_limits([mr])["state"] == ["merged"]
    assert llm.label_limits([issue, mr])["state"] == expected_non_release_gitlab
    assert "released" in llm.label_limits([issue, feed])["state"]
    assert llm.label_limits([issue, tag])["state"] == STATES

    widened_from_released = llm.widen_release_state_for_update(llm.label_limits([issue]), {"state": "released", "category": "security"})
    assert widened_from_released["state"] == [s for s in STATES if s != "tagged"]
    unwidened_tagged_rel = llm.widen_release_state_for_update(llm.label_limits([issue]), {"state": "tagged", "category": "release"})
    assert "released" not in unwidened_tagged_rel["state"]
    unwidened = llm.widen_release_state_for_update(llm.label_limits([issue]), {"state": "developing", "category": "security"})
    assert "released" not in unwidened["state"]


@pytest.mark.parametrize("text,expected", [
    ("", None),
    ("   ", None),
    ("Onion-service operators using Arti may see reduced queue efficiency.", None),
    ("The announcement asks relay operators to upgrade to 0.4.9.16.", None),
    ("The fallback affects builds running <= 1.2.3.", None),
    ("after a download would stall forever.", None),
    ("The release of tor-0.4.9.16 added consensus-method 38, which should ease the pressure on the dirauths.", None),
    ("The release addresses low-severity security vulnerabilities, prompting users to upgrade to maintain the security of their Tor implementations.", None),
    ("A client that performs no proof-of-work can evict a queued client that did, defeating the purpose of the priority queue.", None),
    ("Because of #41466 and #41468, the network currently has a lot of <= 0.4.8.x", "incomplete_impact"),
    ("Relays still running <= 0.4.9.", "incomplete_impact"),
    ("Affected deployments on version 0.4.", "incomplete_impact"),
    ("We encourage arti and arti-client users,", "incomplete_impact"),
    ("Looks like a must-fix to me :p", "incomplete_impact"),
    ("Is anyone else experiencing this? Are there any mitigations?", "incomplete_impact"),
    ("This affects relay operators with \"unclosed quotes.", "incomplete_impact"),
    ("This prevents clients from.", "incomplete_impact"),
    ("The change helps protect users' privacy.", "filler_impact"),
    ("This update improves overall security and reliability.", "filler_impact"),
    ("Scope and consequences remain subject to the linked upstream discussion.", "filler_impact"),
])
def test_incomplete_and_filler_impact_detection(text, expected):
    """Catch sentence fragments, mid-version cutoffs, and vague generic filler without blocking specific impacts."""
    assert llm.is_incomplete_or_filler_impact(text) == expected


def test_has_unattributed_advice_catches_invented_directives_and_respects_source_prose():
    """Flag unattributed directives/config assumptions while accepting source-supported guidance."""
    linux_pkt = {
        "sources": [
            {
                "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-announce@lists.torproject.org/message/TB16/",
                "title": "Tor Browser 16.0 released",
                "passages": [
                    "Tor Browser 16.0 has now been published for all platforms.\n> * Bug 43824: Switch modules",
                ],
            },
            {
                "url": "https://blog.torproject.org/new-release-tor-browser-160/",
                "title": "New Release: Tor Browser 16.0",
                "passages": [
                    "If you have been relying on Tor Browser Alpha for support for these devices, we recommend switching over to the stable release channel.",
                    "Fortunately, very few people should be affected, as we currently receive around 200 update checks from this platform a day.",
                    "Most remaining 32-bit users should be able to switch to the 64-bit version unless they are running outdated hardware.",
                ],
            },
        ]
    }
    assert llm.has_unattributed_advice(
        "Tor Browser users on 32-bit x86 Linux are no longer supported and are advised to switch to the 64-bit version.",
        linux_pkt,
    ) is True
    assert llm.has_unattributed_advice(
        "Users should update to the latest version to receive security fixes.",
        linux_pkt,
    ) is True

    tls_item = _story_item(
        title="OpenSSL 4.x uses default TLS group list",
        content="Tor logs a warning and runs with OpenSSL's default group list instead of the chosen list in tortls_openssl.c.",
    )
    assert llm.has_unattributed_advice(
        "Relay operators using OpenSSL 4.x may accept TLS groups that their intended configuration excludes.",
        tls_item,
    ) is True
    assert llm.has_unattributed_advice(
        "Relays accept TLS groups that the chosen list excludes, and clients may negotiate unexpected groups.",
        tls_item,
    ) is False

    official_ask = _story_item(
        kind="feed",
        authority="official",
        url="https://lists.torproject.org/pipermail/tor-announce/2026-November/000999.html",
        title="Security release 0.4.9.15",
        content="This release primarily affects relays so please upgrade as soon as possible.",
    )
    assert llm.has_unattributed_advice(
        "Relay operators are asked to upgrade as soon as possible.",
        official_ask,
    ) is False
    assert llm.has_unattributed_advice(
        "Directory authority operators must configure new keys immediately.",
        official_ask,
    ) is True

    method_pkt = {
        "sources": [
            {
                "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/41500",
                "title": "Consensus method 38",
                "passages": ["The release of tor-0.4.9.16 added consensus-method 38, which should ease pressure on dirauths."],
            }
        ]
    }
    assert llm.has_unattributed_advice(
        "The release of consensus-method 38 is intended to ease pressure on directory authorities.",
        method_pkt,
    ) is False


def test_housekeeping_item_filters_non_security_deps_and_ci_chores_only():
    """Skip non-security dep bumps and CI-only chores while keeping security advisories and commented items."""
    assert is_housekeeping_item(_story_item(
        url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/merge_requests/410",
        title="chore(deps): bump golangci-lint from 1.61.0 to 1.62.0",
        content="Bumps linter dependency in CI configuration.",
        author="dependabot[bot]",
        labels=["dependencies"],
    )) == ("skipped.gate.housekeeping", "Routine non-security dependency update")

    assert is_housekeeping_item(_story_item(
        url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3100",
        title="build(deps): update clap requirement from 4.5.1 to 4.5.2",
        content="Automated dependency update via renovate.",
        author="renovate[bot]",
    )) == ("skipped.gate.housekeeping", "Routine non-security dependency update")

    assert is_housekeeping_item(_story_item(
        url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel/-/work_items/120",
        title="Fix broken goreleaser job",
        content="GitLab CI goreleaser job fails due to deprecated snapshot flag.",
        author="outsider",
    )) == ("skipped.gate.housekeeping", "Routine CI or build pipeline housekeeping item")

    assert is_housekeeping_item(_story_item(
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42100",
        title="ci: pipeline job fails on debian sid runner",
        content="Adjust runner image tag in .gitlab-ci.yml.",
        author="outsider",
    )) == ("skipped.gate.housekeeping", "Routine CI or build pipeline housekeeping item")

    # Protected security / CVE / RUSTSEC / GHSA / commented / operational dirauth items must NEVER skip
    for protected in (
        _story_item(title="chore(deps): bump openssl [security]", content="Fixes security advisory.", author="dependabot[bot]"),
        _story_item(title="build(deps): bump rustls", content="Resolves RUSTSEC-2026-0042 integer overflow.", author="dependabot[bot]"),
        _story_item(title="fix(deps): update zlib", content="Addresses GHSA-abcd-1234-efgh memory corruption.", author="renovate[bot]"),
        _story_item(title="chore(deps): update quinn for CVE-2026-12345", content="Mitigates CVE-2026-12345.", author="dependabot[bot]"),
        _story_item(title="chore(deps): update serde", content="Security patch requested.", labels=["Security"], author="dependabot[bot]"),
        _story_item(title="chore(deps): bump tokio", content="Update tokio.", public_comments=[make_note(body="Hold on, this causes a deadlock.")]),
        _story_item(title="ci: goreleaser job hides panic regression", content="Release panic affecting clients."),
    ):
        assert is_housekeeping_item(protected) is None


def test_pluggable_transport_detection_and_cross_repo_related(tmp_path):
    """Detect PT families, score PT high-impact signals, and link cross-repo PT stories within the 90-day window."""
    sf_issue = _story_item(
        url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/issues/40412",
        title="Broker panic during WebRTC offer handling",
        content="Snowflake broker crashes with nil dereference panic under malformed SDP offers.",
        published_at=DATE, updated_at=DATE,
    )
    assert item_pt_family(sf_issue) == "snowflake"
    assert is_pt_high_impact(sf_issue) is True

    sf_dep_chore = _story_item(
        url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/merge_requests/422",
        title="chore(deps): bump pion/stun dependency",
        content="Routine module version bump for snowflake build.",
        author="dependabot[bot]",
    )
    assert item_pt_family(sf_dep_chore) == "snowflake"
    assert is_pt_high_impact(sf_dep_chore) is False

    wt_item = _story_item(
        url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel/-/issues/88",
        title="WebTunnel nginx websocket handshake stall",
        content="Reverse proxies using nginx hit websocket timeouts.",
    )
    assert item_pt_family(wt_item) == "webtunnel"
    assert is_pt_high_impact(wt_item) is True
    assert item_pt_family(_story_item(
        url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/-/merge_requests/15",
        title="Fix obfs4 handshake timing",
        content="Updates lyrebird handshake state machine.",
    )) == "lyrebird"
    assert item_pt_family(_story_item(
        url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/obfs4proxy/-/issues/42",
        title="Descriptor parsing bug",
        content="Issue in obfs4proxy.",
    )) == "obfs4"
    assert item_pt_family(_story_item(
        url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/conjure/-/issues/9",
        title="Registration timeout",
        content="Conjure station registration fails.",
    )) == "conjure"
    assert item_pt_family(_story_item(title="Routine relay change", content="Unrelated C-Tor relay patch.")) is None

    # Cross-repo PT linking across snowflake, tor-browser, anti-censorship-team, and tails within 90 days
    with Store(tmp_path / "pt_rel.sqlite3") as store:
        sf_story = seed_source_story(
            store,
            sf_issue,
            draft=_story_draft(
                title="Snowflake broker panic during WebRTC offer handling",
                summary="Snowflake broker crashes with nil dereference panic under malformed SDP offers.",
                evidence=["Snowflake broker crashes with nil dereference panic under malformed SDP offers."],
            ),
            at="2026-10-20T00:00:00Z",
        )
        old_sf_story = seed_source_story(
            store,
            _story_item(
                url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/issues/100",
                title="Old Snowflake NAT telemetry note",
                content="Historical telemetry metrics discussion from June.",
                published_at="2026-06-01T00:00:00Z", updated_at="2026-06-01T00:00:00Z",
            ),
            draft=_story_draft(
                title="Old Snowflake NAT telemetry note",
                summary="Historical telemetry metrics discussion from June.",
                evidence=["Historical telemetry metrics discussion from June."],
            ),
            at="2026-06-01T00:00:00Z",
        )
        tb_probe = _story_item(
            url="https://gitlab.torproject.org/tpo/applications/tor-browser/-/work_items/43510",
            title="Update bundled snowflake proxy in Tor Browser 16.0.4",
            content="Pulls in updated snowflake client library for downstream browser users.",
            published_at=DATE, updated_at=DATE,
        )
        rel_map = dict(candidate_mod.related(store.db, {"id": tb_probe["id"], "cluster_key": "url:tb"}, tb_probe))
        assert rel_map.get(sf_story["id"]) == "related snowflake transport"
        assert old_sf_story["id"] not in rel_map


def test_generic_pt_overlap_advice_filler_exceptions_and_pt_outage_protection(tmp_path):
    """Enforce non-generic PT linking, profile-name/concrete-impact/imperative preservation, and PT outage safety."""
    # Generic 'pluggable'/'transport' terms alone do not link unrelated PT stories.
    with Store(tmp_path / "pt_generic.sqlite3") as store:
        pt_story = seed_source_story(
            store,
            _story_item(
                url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel/-/issues/200",
                title="Transport telemetry",
                content="Metrics collection schedule.",
                published_at=DATE, updated_at=DATE,
            ),
            draft=_story_draft(
                title="Transport telemetry",
                summary="Metrics collection schedule.",
                evidence=["Metrics collection schedule."],
                tags=["pluggable-transports"],
            ),
            at=DATE,
        )
        probe = _story_item(
            url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/issues/201",
            title="Pluggable transport deployment",
            content="Status notes for pluggable deployment.",
            published_at=DATE, updated_at=DATE,
        )
        rel_map = dict(candidate_mod.related(store.db, {"id": probe["id"], "cluster_key": "url:probe"}, probe))
        assert pt_story["id"] not in rel_map

    assert llm.is_incomplete_or_filler_impact("Clients must use profile A.") is None
    assert llm.is_incomplete_or_filler_impact("Clients should avoid a.") == "incomplete_impact"
    assert llm.is_incomplete_or_filler_impact(
        "This change improves reliability by preventing startup failures when the state file is missing."
    ) is None
    assert llm.is_incomplete_or_filler_impact("This update improves overall reliability.") == "filler_impact"

    pkt_unquoted_and_passage = {
        "sources": [{
            "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/message/M1/",
            "title": "Relay thread",
            "unquoted_content": "I observed the stall yesterday.",
            "passages": [
                {"id": "S1:P1", "text": "Relay thread header."},
                {"id": "S1:P2", "author": "maintainer", "text": "Operators must configure DisableNetwork=0 explicitly."},
            ],
        }]
    }
    assert llm.has_unattributed_advice("Operators must configure DisableNetwork=0 explicitly.", pkt_unquoted_and_passage) is False

    imp_pkt = _story_item(title="Tor 0.4.9.16", content="If you run a relay, please upgrade to 0.4.9.16.")
    assert llm.has_unattributed_advice("The announcement advises relay operators to upgrade.", imp_pkt) is False
    bare_pkt = _story_item(title="Tor 0.4.9.16", content="Tor 0.4.9.16 has been tagged.")
    assert llm.has_unattributed_advice("The announcement advises relay operators to upgrade.", bare_pkt) is True

    outage_dep = _story_item(
        url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel/-/merge_requests/19",
        title="chore(deps): update websocket dependency",
        content="Restores WebTunnel connectivity during an outage; bridges are unreachable.",
        author="dependabot[bot]",
        labels=["dependencies"],
    )
    assert is_housekeeping_item(outage_dep) is None
    assert is_pt_high_impact(outage_dep) is True

    # Auth-bypass / access-control dependency fixes must never be skipped as housekeeping.
    auth_bypass_dep = _story_item(
        url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/999",
        title="chore(deps): update access-control dependency",
        content="Fixes an authentication bypass that lets unauthenticated clients access restricted onion services.",
    )
    assert is_housekeeping_item(auth_bypass_dep) is None

    # Directive treat + object binding (rejects swapped object, accepts paraphrase).
    treat_src = _story_item(title="Arti note", content="Operators must treat the report as provisional.")
    assert llm.has_unattributed_advice("Operators must treat the report as provisional.", treat_src) is False
    assert llm.has_unattributed_advice("Operators must treat the report as confirmed.", treat_src) is True
    log_src = _story_item(title="Logging note", content="Operators must enable logging.")
    assert llm.has_unattributed_advice("Operators must enable logging.", log_src) is False
    assert llm.has_unattributed_advice("Operators must enable telemetry.", log_src) is True
    log_para = _story_item(title="Logging note", content="Operators must enable relay logs.")
    assert llm.has_unattributed_advice("Operators must enable logging.", log_para) is False

    # Preserve governing platform/audience scope qualifiers (reject broadened drops, keep identical/equivalent scope).
    win_src = _story_item(title="Windows logging note", content="Windows operators must enable logging.")
    assert llm.has_unattributed_advice("Operators must enable logging.", win_src) is True
    assert llm.has_unattributed_advice("Windows operators must enable logging.", win_src) is False
    assert llm.has_unattributed_advice("Operators on Windows must enable logging.", win_src) is False
    assert llm.has_unattributed_advice("Operators must enable logging; Windows users already have logs.", win_src) is True
    non_dir_win = _story_item(title="Windows log info", content="Tor logs warnings when enabled.")
    assert llm.has_unattributed_advice("Operators on Windows must enable logging.", non_dir_win) is True
    sep_win_src = _story_item(title="Separate clause note", content="The Windows tests passed; operators must enable logging.")
    assert llm.has_unattributed_advice("Operators must enable logging.", sep_win_src) is False

    exit_src = _story_item(title="Exit logging note", content="Exit relay operators must enable logging.")
    assert llm.has_unattributed_advice("Relay operators must enable logging.", exit_src) is True
    assert llm.has_unattributed_advice("Exit relay operators must enable logging.", exit_src) is False

    two_sent_relay = _story_item(
        title="Tor 0.4.9.16",
        content="Tor 0.4.9.16 fixes a relay crash. Please upgrade to 0.4.9.16.",
    )
    assert llm.has_unattributed_advice("The announcement asks users to upgrade.", two_sent_relay) is False
    two_sent_win = _story_item(
        title="Tor 0.4.9.16",
        content="Windows builds had a typo.\r\nUpgrade to 0.4.9.16 now.",
    )
    assert llm.has_unattributed_advice("Users are asked to upgrade to 0.4.9.16.", two_sent_win) is False
    assert llm.has_unattributed_advice("The announcement asks users to upgrade.", imp_pkt) is True
    tail_win = _story_item(
        title="Tor 0.4.9.16",
        content="Tor 0.4.9.16 fixes a crash. Please upgrade to 0.4.9.16 on Windows.",
    )
    assert llm.has_unattributed_advice("The announcement asks users to upgrade.", tail_win) is True
    assert llm.has_unattributed_advice("The announcement asks Windows users to upgrade.", tail_win) is False

    # Generic 'pluggable-transports' tag on a non-PT first source must not mask a later Snowflake source.
    assert candidate_mod._story_pt_family({
        "tags": ["pluggable-transports"],
        "sources": [
            {"url": "https://gitlab.torproject.org/tpo/core/tor/-/issues/1", "title": "Core tracking issue"},
            {"url": "https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/issues/42", "title": "Snowflake broker"},
        ],
    }) == "snowflake"


def test_housekeeping_item_skips_test_and_internal_todo_chores_preserving_guards():
    """Skip pure test chores and TODO/internal cleanups deterministically without skipping guarded real issues."""
    test_chores = [
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3201",
            title="Improve default dirauth tests",
            content="Expands test coverage for default directory authority configuration.",
            author="nickm",
        ),
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3202",
            title="tests(netdoc): clean up parser assertions",
            content="Standardizes test helper assertions.",
        ),
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3203",
            title="tor-netdoc: Add unit tests for cert validation",
            content="Covers malformed test vectors in test module.",
        ),
    ]
    for chore in test_chores:
        assert is_housekeeping_item(chore) == ("skipped.gate.housekeeping", "Routine test suite housekeeping item")

    cleanup_chores = [
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3204",
            title="chanmgr: Fix the channel selection TODOs",
            content="Resolves remaining comment TODOs left during trait cleanup.",
            author="nickm",
        ),
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3205",
            title="tor-netdoc: Refactor internal parser traits",
            content="Consolidates internal parser helpers without changing public behavior.",
        ),
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42200",
            title="Clean up internal module scaffolding",
            content="Moves private helper functions between internal files.",
        ),
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3207",
            title="Remove parser TODOs",
            content="Deletes obsolete inline comments in the descriptor parser.",
        ),
    ]
    for chore in cleanup_chores:
        assert is_housekeeping_item(chore) == (
            "skipped.gate.housekeeping",
            "Routine internal refactor or TODO cleanup item",
        )

    non_skips = [
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3208",
            title="Add unit tests and enable IPv6 relay descriptors by default",
            content="Adds test coverage and enables IPv6 relay descriptors.",
        ),
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3209",
            title="Support IPv6 relay descriptors and remove parser TODOs",
            content="Adds IPv6 descriptor support and deletes stale TODO comments.",
        ),
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3210",
            title="Remove parser TODOs",
            content="This also enables IPv6 relay descriptors by default.",
        ),
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42201",
            title="Fix dirauth consensus vote verification crash",
            content="Authorities crash during malformed signature verification in voting.",
            author="arma",
            labels=["Directory Authority (dirauth)"],
        ),
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42202",
            title="Fix dirauth consensus vote verification crash",
            content="Crash occurs when parsing stale signature hashes.",
        ),
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3206",
            title="Add unit tests and fix circuit timeout bug",
            content="Fixes broken circuit build retry timing.",
        ),
        _story_item(
            title="Improve default dirauth tests",
            content="Test improvement.",
            public_comments=[make_note(body="Does this expose a fallback bug?")],
        ),
        _story_item(
            title="Improve default dirauth tests",
            content="Covers CVE-2026-12345 verification.",
        ),
        _story_item(
            title="chanmgr: Fix the channel selection TODOs",
            content="Related to TROVE-2026-001.",
            authority="official",
        ),
        _story_item(
            title="Improve default dirauth tests",
            content="High-severity follow-up.",
            labels=["severity::high"],
        ),
        _story_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42203",
            title="Improve dirauth consensus voting tests",
            content="Tests consensus voting behavior across authorities.",
            author="linus",
            labels=["dirauth"],
        ),
        _story_item(
            url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/merge_requests/511",
            title="Add unit tests for handshake failure",
            content="Covers handshake failure recovery in Snowflake proxy.",
        ),
        {
            "source_id": "tor-dev",
            "kind": "feed",
            "authority": "project-sender",
            "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/message/MSG1/",
            "title": "Improve default dirauth tests",
            "content": "Proposal discussion thread.",
            "published_at": DATE,
            "updated_at": DATE,
        },
    ]
    for item_obj in non_skips:
        assert is_housekeeping_item(item_obj) is None


def test_housekeeping_item_skips_indirect_dep_bumps_and_metrics_guards_preserving_safety():
    """Skip routine indirect dep bumps and internal metrics-guard MRs while protecting real fixes and guards."""
    dep_skips = [
        _story_item(
            kind="gitlab_mr",
            upstream_state="merged",
            url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/merge_requests/520",
            title="build: bumps indirect golang.org/x/sys",
            content="Updates indirect Go module version in go.mod.",
        ),
        _story_item(
            kind="gitlab_mr",
            upstream_state="merged",
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3301",
            title="bump smallvec (indirect)",
            content="Updates Cargo.lock for indirect crate revision.",
        ),
        _story_item(
            kind="gitlab_mr",
            upstream_state="merged",
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3302",
            title="deps: bump serde from 1.0.210 to 1.0.215",
            content="Routine version alignment in Cargo.lock.",
        ),
    ]
    for dep_item in dep_skips:
        assert is_housekeeping_item(dep_item) == ("skipped.gate.housekeeping", "Routine non-security dependency update")

    metrics_skips = [
        _story_item(
            kind="gitlab_mr",
            upstream_state="merged",
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3303",
            title="Add CircuitCloseGuard for metrics",
            content="Adds an internal Drop guard helper to record circuit close counters.",
        ),
        _story_item(
            kind="gitlab_mr",
            upstream_state="merged",
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3304",
            title="tor-circmgr: Add internal metrics counter plumbing",
            content="Internal instrumentation helper without user-facing changes.",
        ),
        _story_item(
            kind="gitlab_mr",
            upstream_state="merged",
            url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3305",
            title="Add Drop guard for channel metrics",
            content="Tracks internal channel lifecycle counts in helper structs.",
        ),
    ]
    for m_item in metrics_skips:
        assert is_housekeeping_item(m_item) == (
            "skipped.gate.housekeeping",
            "Routine internal metrics instrumentation item",
        )

    protected = [
        # Dependency bump with security / runtime fix / behavior change must NOT skip.
        _story_item(
            kind="gitlab_mr",
            title="deps: bump rustls from 0.23.10 to 0.23.18",
            content="Addresses RUSTSEC-2026-0099 TLS handshake bug.",
        ),
        _story_item(
            kind="gitlab_mr",
            title="bump tokio from 1.40.0 to 1.41.0",
            content="Fixes memory leak in circuit task scheduler.",
        ),
        _story_item(
            kind="gitlab_mr",
            title="bump openssl from 3.3.0 to 3.4.0",
            content="Enables TLS 1.3 post-quantum key exchange by default.",
        ),
        # Metrics/guard MRs touching runtime panics, entry guards, Prometheus/MetricsPort, CLI/config, or issues must NOT skip.
        _story_item(
            kind="gitlab_mr",
            title="Add CircuitCloseGuard for metrics",
            content="Prevents panic on double-drop during circuit shutdown.",
        ),
        _story_item(
            kind="gitlab_mr",
            title="Add guard selection metrics helper",
            content="Instruments entry guard selection rotation counts.",
        ),
        _story_item(
            kind="gitlab_mr",
            title="Add CircuitCloseGuard for metrics",
            content="Exposes new MetricsPort prometheus exporter gauge.",
        ),
        _story_item(
            kind="gitlab_mr",
            title="Add internal metrics counter plumbing",
            content="Adds new torrc configuration option for circuit metrics.",
        ),
        _story_item(
            kind="gitlab_mr",
            title="Add metrics gauge for consensus voting",
            content="Updates directory authority consensus metrics.",
        ),
        _story_item(
            kind="gitlab_mr",
            title="Add EntryGuard metrics helper",
            content="Tracks internal EntryGuard state transitions.",
        ),
        _story_item(
            kind="gitlab_mr",
            title="Add internal metrics counter plumbing",
            content="Records entry-guard selection state.",
        ),
        _story_item(
            kind="gitlab_mr",
            title="Add CircuitCloseGuard for metrics",
            content="Prevents a memory leak when circuits close abnormally.",
        ),
        _story_item(
            kind="gitlab_issue",
            title="Add CircuitCloseGuard for metrics",
            content="Issue requesting metrics instrumentation.",
        ),
        _story_item(
            kind="gitlab_mr",
            title="Add CircuitCloseGuard for metrics",
            content="Internal instrumentation.",
            public_comments=[make_note(body="Wait, does this affect circuit close order?")],
        ),
    ]
    for safe_item in protected:
        assert is_housekeeping_item(safe_item) is None


def test_official_psa_standing_and_hackerone_kind_downstream_compatibility(tmp_path):
    """Allow confirmed confidence only on unhedged @torproject.org non-reply [PSA] posts, and support kind='hackerone'."""
    psa_url = "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/PSA1/"
    psa = {
        "id": "psa-1",
        "kind": "feed",
        "authority": "project-sender",
        "sender_domain": "torproject.org",
        "url": psa_url,
        "title": "[tor-relays] [PSA] Tor Relay Operators: Upgrade to 0.4.9.17",
        "content": "Operators running relays on affected platforms should upgrade to 0.4.9.17.",
        "published_at": DATE,
        "updated_at": DATE,
        "product": "tor",
        "labels": [],
    }
    assert is_official_psa_announcement(psa) is True
    assert should_confirm_official_feed(psa) is True
    assert "confirmed" in llm.label_limits([psa])["confidence"]

    non_psa = {**psa, "title": "[tor-relays] Relay bandwidth observations"}
    psa_reply = {**psa, "title": "[tor-relays] Re: [PSA] Tor Relay Operators: Upgrade to 0.4.9.17"}
    psa_prefix_reply = {**psa, "title": "Re: [tor-relays] [PSA] Upgrade"}
    psa_aw_reply = {**psa, "title": "[tor-relays] Aw: [PSA] Upgrade"}
    psa_sv_reply = {**psa, "title": "[tor-relays] Sv: [PSA] Upgrade"}
    psa_numbered_reply = {**psa, "title": "[tor-relays] Re[2]: [PSA] Upgrade"}
    psa_inner_reply = {**psa, "title": "[PSA] Re: Upgrade"}
    psa_trusted = {**psa, "authority": "trusted-operator", "sender_domain": "1aeo.com"}
    psa_other_domain = {**psa, "sender_domain": "example.org"}
    psa_issue = {**psa, "kind": "gitlab_issue"}
    for non_qual in (
        non_psa,
        psa_reply,
        psa_prefix_reply,
        psa_aw_reply,
        psa_sv_reply,
        psa_numbered_reply,
        psa_inner_reply,
        psa_trusted,
        psa_other_domain,
        psa_issue,
    ):
        assert is_official_psa_announcement(non_qual) is False
        assert should_confirm_official_feed(non_qual) is False
        assert "confirmed" not in llm.label_limits([non_qual])["confidence"]

    hedged_psa = {**psa, "title": "[tor-relays] [PSA] Suspected relay mirror compromise"}
    assert is_official_psa_announcement(hedged_psa) is True
    assert should_confirm_official_feed(hedged_psa) is False
    assert "confirmed" not in llm.label_limits([hedged_psa])["confidence"]

    pkt_psa, _ = source_packet.build_packet(
        None,
        psa,
        {"sources": [{"id": psa["id"], "url": psa["url"]}]},
        {"sources": []},
        psa["id"],
    )
    assert pkt_psa["sources"][0]["official_psa"] is True
    assert "confirmed" in llm.label_limits(pkt_psa["sources"])["confidence"]

    pkt_non_psa, _ = source_packet.build_packet(
        None,
        {**non_psa, "id": "non-psa-1"},
        {"sources": [{"id": "non-psa-1", "url": non_psa["url"]}]},
        {"sources": []},
        "non-psa-1",
    )
    assert "official_psa" not in pkt_non_psa["sources"][0]
    assert "confirmed" not in llm.label_limits(pkt_non_psa["sources"])["confidence"]

    # Native kind="hackerone" works across util, store, label_limits, and source_packet.
    h1 = _story_item(
        id="h1-native-1",
        kind="hackerone",
        authority="hackerone",
        url="https://hackerone.com/reports/999001",
        title="Tor Browser 16.0 is released? No, parser flaw",
        content="Disclosed HackerOne report (torproject): https://hackerone.com/reports/999001\nSeverity: high\nState: resolved",
        labels=["hackerone", "severity::high"],
    )
    assert is_hackerone_item(h1) is True
    assert story_cluster(h1).startswith("url:")
    h1_limits = llm.label_limits([h1])
    assert "confirmed" not in h1_limits["confidence"]
    assert "released" not in h1_limits["state"]
    with Store(tmp_path / "h1.sqlite3") as store:
        assert store.ingest(h1, DATE) is True
        [row] = store.pending(5, DATE)
        assert row["priority_score"] >= HACKERONE_PRIORITY
    pkt_h1, _ = source_packet.build_packet(
        None, h1, {"sources": [{"id": h1["id"], "url": h1["url"]}]}, {"sources": []}, h1["id"],
    )
    assert pkt_h1["sources"][0]["kind"] == "hackerone" and pkt_h1["sources"][0]["authority"] == "hackerone"


def test_prose_craft_tracker_handle_capitalization_boilerplate_and_platform_rules():
    """Verify tracker openers, possessive handles, title capitalization, @handle stripping, generic boilerplate, and platform separation."""
    # 1. Broadened tracker openers (titles & summaries) while sparing clean event-first prose.
    for bad_title in (
        "Merged Arti change drops legacy relay field",
        "Merged Tor change updates circuit timeout",
        "Merged Torspec change clarifies descriptor field",
        "Merged Snowflake change bounds broker queue",
        "Opened Tor issue investigates relay crash",
        "Open Arti issue tracks guard selection stall",
        "Arti issue closed: descriptor parser panics",
        "Tor issue closed: consensus vote truncation",
        "Arti issue reports memory leak on bootstrap",
        "Tor issue requests strict TLS checks",
        "Tor issue asks whether relays should enforce limits",
        "Issue author alice says consensus vote fails",
        "Issue by alice investigates descriptor upload",
        "torspec merged a change removing legacy field",
        "Tor GitLab issue tracks relay startup failure",
    ):
        assert llm.has_tracker_opener(bad_title) is True, bad_title

    for good_title in (
        "Tor Browser 16.0 released with security fixes",
        "Tor merges fix for relay descriptor stall",
        "Tor 0.4.9.15 security release fixes relay crash",
        "Directory authority maatuska updates IP addresses",
    ):
        assert llm.has_tracker_opener(good_title) is False, good_title

    for bad_summary in (
        "A merged Tor MR dated 2026-11-10 updates relay timeouts.",
        "A merged Arti MR dated November 12 fixes channel stall.",
        "An opened GitLab issue investigates descriptor crashes.",
        "A Tor GitLab issue opened last week reports circuit failures.",
        "The post says relays dropped connections after restart.",
        "A merged Snowflake change adjusts proxy retry timing.",
        "The merged Arti change updates circuit close counters.",
        "An open GitLab issue tracks WebRTC ICE stalls.",
    ):
        assert llm.has_tracker_summary_opener(bad_summary) is True, bad_summary

    for good_summary in (
        "Tor Browser 16.0 fixes a WebRTC IP leak on desktop.",
        "A mailing-list post describes an ongoing DDoS attack.",
        "The announcement asks relay operators to upgrade to 0.4.9.16.",
    ):
        assert llm.has_tracker_summary_opener(good_summary) is False, good_summary

    # 2. Possessive & bare contributor handles vs exempt software names.
    for bad_handle in (
        "aayankarmali's merged change adds CircuitCloseGuard",
        "nickm's patch fixes descriptor parsing",
        "tla's report flags relay memory leak",
        "john_doe's patch updates circuit timeout",
        "arma reports directory authority vote delay",
        "Opara reports relay descriptor bug",
    ):
        assert llm.has_handle_led_title(bad_handle) is True, bad_handle

    for good_handle in (
        "Tor's consensus votes over 16 MB truncated",
        "Arti's guard selection avoids unreachable bridges",
        "Snowflake's broker bounds offer queue size",
        "Tails's network isolation blocks local leaks",
        "hs_address_is_valid rejects malformed v3 addresses",
    ):
        assert llm.has_handle_led_title(good_handle) is False, good_handle

    # 3. Deterministic title-lead capitalization preserving exact lowercase crate/tool identifiers.
    assert llm.capitalize_title_lead("arti issue reports descriptor bug") == "Arti issue reports descriptor bug"
    assert llm.capitalize_title_lead("torspec merged a change") == "Torspec merged a change"
    assert llm.capitalize_title_lead("onion service PoW queue fix") == "Onion service PoW queue fix"
    for preserved in (
        "oniux isolates Tor client processes",
        "tor-dirauth updates consensus voting",
        "tor-netdoc: parser handles malformed certs",
        "tor-hsservice fixes descriptor upload",
        "tor-rtcompat fixes async timer leak",
        "arti-relay adds descriptor cache metric",
        "obfs4 handshake timing fix",
        "obfs4proxy updates pluggable transport config",
        "lyrebird fixes obfs4 handshake failures",
        "macOS build fixes hardened runtime issue",
    ):
        assert llm.capitalize_title_lead(preserved) == preserved

    # 4. Deterministic @handle stripping preserving emails, URLs, backticks, and commit refs.
    raw = (
        "Reported by @dgoulet, @arma, @gman999, and @HotDogTorFan (@dgoulet's patch). "
        "Keep user@example.org, https://gitlab.torproject.org/@dgoulet, "
        "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/, "
        "tor@cadcd0d3, @alice@mastodon.social, `@dgoulet`, ``@alice``, and `` `@alice` `` intact."
    )
    expected = (
        "Reported by dgoulet, arma, gman999, and HotDogTorFan (dgoulet's patch). "
        "Keep user@example.org, https://gitlab.torproject.org/@dgoulet, "
        "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/, "
        "tor@cadcd0d3, @alice@mastodon.social, `@dgoulet`, ``@alice``, and `` `@alice` `` intact."
    )
    assert llm.strip_at_handles(raw) == expected

    # 5. Generic impact boilerplate vs specific consequences / versions / CVEs.
    assert llm.is_generic_impact_boilerplate(
        "Tor 0.4.9.16 is released.",
        "The announcement asks relay operators to upgrade as soon as possible.",
    ) is True
    assert llm.is_generic_impact_boilerplate(
        "Tor 0.4.9.16 is released.",
        "Relay operators are advised to upgrade immediately to receive the latest security fixes.",
    ) is True
    assert llm.is_generic_impact_boilerplate(
        "Tor 0.4.9.16 is released.",
        "Users should update to the latest version.",
    ) is True
    for specific_wim in (
        "The announcement asks relay operators to upgrade as soon as possible, as Tor 0.4.8 and earlier will no longer work on the network.",
        "The announcement asks relay operators on Windows to upgrade to 0.4.9.16.",
        "Operators should upgrade to mitigate CVE-2026-12345.",
        "Unpatched relays risk crashing on malformed descriptors unless they upgrade.",
        "Tor Browser 16.0 fixes a crash on startup. The announcement asks users to upgrade as soon as possible.",
    ):
        assert llm.is_generic_impact_boilerplate("Summary.", specific_wim) is False, specific_wim

    # 6. Platform component conflation detection.
    tb_pkt = {
        "sources": [{
            "url": "https://blog.torproject.org/tor-browser-16-0/",
            "title": "New Release: Tor Browser 16.0",
            "passages": [
                "Desktop (Windows, macOS, and Linux): Updated Firefox to 140.5.0esr.",
                "Android: Updated GeckoView to 140.5.0 and refreshed UI with Jetpack Compose and Material Design 3.",
            ],
        }]
    }
    assert llm.has_platform_component_conflation(
        "Tor Browser 16.0 updates Firefox 140.5.0esr on Windows, macOS, Linux, and Android.",
        tb_pkt,
    ) is True
    assert llm.has_platform_component_conflation(
        "Tor Browser 16.0 brings Firefox ESR and Material Design 3 to Android.",
        tb_pkt,
    ) is True
    assert llm.has_platform_component_conflation(
        "Tor Browser 16.0 updates Firefox 140.5.0esr for desktop and on Android.",
        tb_pkt,
    ) is True
    assert llm.has_platform_component_conflation(
        "Tor Browser 16.0 brings Jetpack Compose to Windows, macOS, and Linux.",
        tb_pkt,
    ) is True
    for clean_tb in (
        "Tor Browser 16.0 updates Firefox to 140.5.0esr on desktop and GeckoView on Android.",
        "Desktop builds update Firefox to 140.5.0esr, while Android updates GeckoView and Material Design 3.",
        "Tor Browser 16.0 updates Firefox to 140.5.0esr on Windows, macOS, and Linux, and on Android uses GeckoView with Jetpack Compose.",
        "Tor Browser 16.0 updates Firefox 140.5.0esr on desktop (not Android).",
    ):
        assert llm.has_platform_component_conflation(clean_tb, tb_pkt) is False, clean_tb

    desktop_only_pkt = _story_item(
        title="Tor Browser desktop hotfix",
        content="Updates Firefox to 140.5.0esr on Windows, macOS, and Linux.",
    )
    assert llm.has_platform_component_conflation(
        "Tor Browser updates Firefox 140.5.0esr on Windows, macOS, Linux, and Android.",
        desktop_only_pkt,
    ) is False
