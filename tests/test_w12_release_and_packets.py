"""W12 Track 1 regression tests: release tag-upgrade clustering and GitLab metadata passages."""

from __future__ import annotations

import json

import pytest

from helpers import (
    DATE, LATER, Reviewer, Writer, analysis, editorial_act, insert_approval, item, make_note,
    pending, run_gate, seed_source_story, story_payload, verdict,
)
from onionflash import candidate, editorial, review, review_gate, source_packet
from onionflash.deterministic.labels import label_limits
from onionflash.util import source_full_text


def test_release_tag_upgrade_and_skip_mirror_citation(context):
    """Upgrade a `tagged` stub on the first official release feed and cite skipped mirrors onto it."""
    cfg, store = context
    tag = item(
        kind="tag",
        authority="official",
        product="arti",
        title="arti-v2.9.0",
        content="",
        url="https://gitlab.torproject.org/tpo/core/arti/-/tags/arti-v2.9.0",
    )
    tagged = seed_source_story(store, tag)
    assert tagged["state"] == "tagged"

    forum = item(
        kind="feed",
        authority="official",
        product="arti",
        title="Arti 2.9.0 released",
        url="https://forum.torproject.org/t/arti-2-9-0-released/23456",
        content="Arti 2.9.0 is released with onion service improvements.",
    )
    forum_row = pending(store, forum)
    matched, how = candidate.associate(store.db, forum_row)
    assert matched is not None and matched["id"] == tagged["id"] and how == "release_tag"

    forum_draft = analysis(
        title="Arti 2.9.0 released",
        summary=forum["content"],
        why_it_matters="",
        category="release",
        tags=["release"],
        state="released",
        confidence="confirmed",
        products=["arti"],
        evidence=[forum["content"]],
    )
    assert run_gate(cfg, store, forum_row, Writer(forum_draft), Reviewer(verdict()))["status"] == "published"
    assert len(store.stories()) == 1
    released = store.stories()[0]
    assert released["id"] == tagged["id"] and released["state"] == "released"

    # Once released, a later official post never auto-associates.
    blog = item(
        kind="feed",
        authority="official",
        product="arti",
        title="Arti 2.9.0 released",
        url="https://blog.torproject.org/arti-2-9-0-released/",
        content="Arti 2.9.0 is released with onion service improvements.",
    )
    blog_row = pending(store, blog)
    assert candidate.associate(store.db, blog_row) == (None, None)

    # When skipped solely on new_information naming the released story ID, cite the mirror cleanly.
    skip_reply = verdict(
        "skip",
        criterion="new_information",
        same_story=None,
        reason=f"The release is already covered by {released['id']}.",
    )
    outcome = run_gate(cfg, store, blog_row, Writer(forum_draft), Reviewer(skip_reply))
    assert outcome["status"] == "ignored"
    assert len(store.stories()) == 1
    assert {s["url"] for s in store.stories()[0]["sources"]} == {tag["url"], forum["url"], blog["url"]}
    stored_row = store.db.execute("SELECT status, story_id FROM items WHERE id=?", (blog["id"],)).fetchone()
    assert tuple(stored_row) == ("ignored", released["id"])

    # Even if reviewer sets same_story=released["id"] on an unroutable official release mirror (e.g. bound to a stale stub),
    # next_step skips cleanly instead of holding as model_hold.
    announce = item(
        kind="feed",
        authority="official",
        product="arti",
        title="Arti 2.9.0 released",
        url="https://lists.torproject.org/mailman3/hyperkitty/list/tor-announce@lists.torproject.org/message/ARTI290/",
        content="Arti 2.9.0 is released with onion service improvements.",
    )
    announce_row = pending(store, announce)
    prep_ann = store.prepare_candidate(announce_row, forum_draft, LATER)
    prep_ann["coverage"]["recent"] = [{
        "id": released["id"],
        "title": released["title"],
        "summary": released["summary"],
        "products": released["products"],
        "state": "released",
        "category": "release",
        "updated_at": LATER,
    }]
    prep_ann["row"] = {**prep_ann["row"], "story_id": "stale_stub_id"}
    skip_with_same_story = review.validate_review(
        verdict(
            "skip",
            criterion="new_information",
            same_story=released["id"],
            reason=f"Duplicate of released story {released['id']}.",
        ),
        prep_ann["packet"],
        coverage=prep_ann["coverage"],
    )
    step_action, _ = review_gate.next_step(
        [{"stage": "review", "result": skip_with_same_story, "candidate_hash": prep_ann["candidate_hash"]}],
        prep_ann["candidate"],
        prep_ann,
    )
    assert step_action == "skip"


def test_release_tag_fallback_via_mapped_stories_and_non_upgrade_guards(store):
    """Match a unique mapped `tagged` story when `legacy` is absent, while guarding ambiguity and non-official feeds."""
    tag = item(
        kind="tag",
        authority="official",
        product="arti",
        title="arti-v2.9.0",
        content="",
        url="https://gitlab.torproject.org/tpo/core/arti/-/tags/arti-v2.9.0",
    )
    tagged = seed_source_story(store, tag)
    # Move stories.cluster_key off release:arti:2.9.0 while keeping items.cluster_key="release:arti:2.9.0".
    with store.db:
        store.db.execute("UPDATE stories SET cluster_key=? WHERE id=?", ("url:moved-tag-key", tagged["id"]))

    forum = item(
        kind="feed",
        authority="official",
        product="arti",
        title="Arti 2.9.0 released",
        url="https://forum.torproject.org/t/arti-2-9-0-released/23456",
        content="Arti 2.9.0 is released.",
    )
    forum_row = pending(store, forum)
    matched, how = candidate.associate(store.db, forum_row)
    assert matched is not None and matched["id"] == tagged["id"] and how == "release_tag"

    # Non-official feed must NOT auto-associate.
    comm_row = pending(store, {**forum, "url": "https://example.org/community-arti", "authority": "community"})
    assert candidate.associate(store.db, comm_row) == (None, None)

    # Non-release-announcement reply must NOT auto-associate even when authority is official.
    reply_row = pending(
        store,
        {
            **forum,
            "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-announce@lists.torproject.org/message/R1/",
            "title": "Re: Arti 2.9.0 released",
        },
    )
    assert candidate.associate(store.db, reply_row) == (None, None)

    # Ambiguous multiple mapped tagged stories must NOT auto-associate.
    second_tag = item(
        kind="tag",
        authority="official",
        product="arti",
        title="arti-v2.9.0",
        content="",
        url="https://gitlab.torproject.org/tpo/core/arti-mirror/-/tags/arti-v2.9.0",
    )
    second_row = pending(store, second_tag)
    draft2 = analysis(
        title="Arti tag observed: arti-v2.9.0",
        summary="The upstream Arti feed lists the tag arti-v2.9.0.",
        why_it_matters="",
        category="release",
        tags=["release"],
        state="tagged",
        confidence="reported",
        products=["arti"],
        evidence=["arti-v2.9.0"],
    )
    with store.db:
        store.db.execute("INSERT INTO stories VALUES(?,?,?,?,?)", (
            "b" * 24, "url:second-tagged", json.dumps({**draft2, "id": "b" * 24, "sources": [{"url": second_tag["url"], "title": second_tag["title"]}], "published_at": DATE, "updated_at": DATE}), DATE, DATE
        ))
        store.db.execute("UPDATE items SET status='published', story_id=? WHERE id=?", ("b" * 24, second_row["id"]))
    assert candidate.associate(store.db, forum_row) == (None, None)


def test_store_skip_citation_edge_cases(context):
    """Cite feed-first release mirrors via `release_story_key`, and refuse locked, mismatched, or ambiguous targets."""
    cfg, store = context
    first = item(
        kind="feed",
        authority="official",
        product="arti",
        title="Arti 2.9.0 released",
        url="https://forum.torproject.org/t/arti-2-9-0/1",
        content="Arti 2.9.0 is available.",
    )
    first_draft = analysis(
        title="Arti 2.9.0 released",
        summary=first["content"],
        why_it_matters="",
        category="release",
        tags=["release"],
        state="released",
        confidence="confirmed",
        products=["arti"],
        evidence=[first["content"]],
    )
    released = seed_source_story(store, first, first_draft)
    # Feed-first stories have stories.cluster_key="url:...", resolved via release_story_key.
    assert store.db.execute("SELECT cluster_key FROM stories WHERE id=?", (released["id"],)).fetchone()[0].startswith("url:")

    older = seed_source_story(
        store,
        item(
            kind="feed",
            authority="official",
            product="arti",
            title="Arti 2.8.0 released",
            url="https://forum.torproject.org/t/arti-2-8-0/1",
            content="Arti 2.8.0 is available.",
        ),
        analysis(
            title="Arti 2.8.0 released",
            summary="Arti 2.8.0 is available.",
            why_it_matters="",
            category="release",
            tags=["release"],
            state="released",
            confidence="confirmed",
            products=["arti"],
            evidence=["Arti 2.8.0 is available."],
        ),
    )

    # Reason mentions both 2.9.0 and older 2.8.0: only 2.9.0 matches row_cluster, so 2.9.0 is uniquely cited.
    mirror = item(
        kind="feed",
        authority="official",
        product="arti",
        title="Arti 2.9.0 released",
        url="https://blog.torproject.org/arti-2-9-0/",
        content="Arti 2.9.0 is available.",
    )
    mirror_row = pending(store, mirror)
    prepared = store.prepare_candidate(mirror_row, first_draft, LATER)
    v_skip = verdict(
        "skip",
        criterion="new_information",
        same_story=None,
        reason=f"Already covered by {released['id']} (supersedes {older['id']}).",
    )
    validated = review.validate_review(v_skip, prepared["packet"], coverage=prepared["coverage"])
    res = store.commit_candidate(
        prepared,
        prepared["candidate"],
        "skip-key-1",
        LATER,
        **insert_approval(store, prepared, result=validated),
        decision="skip",
    )
    assert res["status"] == "ignored" and res["story_id"] == released["id"]
    assert {s["url"] for s in story_payload(store, released["id"])["sources"]} == {first["url"], mirror["url"]}

    # Locked released story is NOT cited on skip.
    editorial_act(editorial.correct, store, released["id"], {"title": "Arti 2.9.0 released (verified)"}, reason="Pin")
    mirror2 = {**mirror, "url": "https://lists.torproject.org/tor-announce/arti-2-9-0/"}
    mirror2_row = pending(store, mirror2)
    prep2 = store.prepare_candidate(mirror2_row, first_draft, LATER)
    res2 = store.commit_candidate(
        prep2,
        prep2["candidate"],
        "skip-key-2",
        LATER,
        **insert_approval(store, prep2, result=review.validate_review(v_skip, prep2["packet"], coverage=prep2["coverage"])),
        decision="skip",
    )
    assert res2["status"] == "ignored" and res2["story_id"] is None
    assert mirror2["url"] not in {s["url"] for s in story_payload(store, released["id"])["sources"]}

    # Unlock released story and verify update-mode new_information skip without story_id in reason still attaches citation.
    unlocked_res = editorial_act(editorial.unlock, store, released["id"], reason="Unlock for update skip test")
    assert unlocked_res["locked"] is False
    blog_update_item = {
        **mirror,
        "id": "u" * 24,
        "url": "https://blog.torproject.org/arti_2_9_0_released/",
    }
    blog_update_row = pending(store, blog_update_item)
    with store.db:
        store.db.execute("UPDATE items SET story_id=? WHERE id=?", (released["id"], blog_update_row["id"]))
    blog_update_row = dict(store.db.execute("SELECT * FROM items WHERE id=?", (blog_update_row["id"],)).fetchone())
    update_draft = analysis(
        update="Arti 2.9.0 is released on the Tor Blog.",
        state="released",
        confidence="confirmed",
        products=["arti"],
        evidence=["Arti 2.9.0 is available."],
    )
    prep_upd = store.prepare_candidate(blog_update_row, update_draft, LATER)
    assert prep_upd["mode"] == "update"
    v_skip_no_id = review.validate_review(
        verdict(
            "skip",
            criterion="new_information",
            same_story=None,
            reason="The update merely restates that the release is ready for download.",
        ),
        prep_upd["packet"],
        update=True,
        coverage=prep_upd["coverage"],
    )
    res_upd = store.commit_candidate(
        prep_upd,
        prep_upd["candidate"],
        "skip-key-upd",
        LATER,
        **insert_approval(store, prep_upd, result=v_skip_no_id),
        decision="skip",
    )
    assert res_upd["status"] == "ignored" and res_upd["story_id"] == released["id"]
    assert blog_update_item["url"] in {s["url"] for s in story_payload(store, released["id"])["sources"]}

    # Story-mode new_information skip without story_id in reason falls back to unique released match in coverage.recent.
    cov_mirror = {**mirror, "id": "m" * 24, "url": "https://blog.torproject.org/arti-2-9-0-announce/"}
    cov_row = pending(store, cov_mirror)
    prep_cov = store.prepare_candidate(cov_row, first_draft, LATER)
    assert prep_cov["mode"] == "story"
    prep_cov["coverage"]["recent"] = [{
        "id": released["id"],
        "title": "Arti 2.9.0 released",
        "summary": "Arti 2.9.0 is available.",
        "products": ["arti"],
        "state": "released",
        "category": "release",
        "updated_at": LATER,
    }]
    v_skip_cov = review.validate_review(
        verdict(
            "skip",
            criterion="new_information",
            same_story=None,
            reason="This release announcement is already covered.",
        ),
        prep_cov["packet"],
        coverage=prep_cov["coverage"],
    )
    res_cov = store.commit_candidate(
        prep_cov,
        prep_cov["candidate"],
        "skip-key-cov",
        LATER,
        **insert_approval(store, prep_cov, result=v_skip_cov),
        decision="skip",
    )
    assert res_cov["status"] == "ignored" and res_cov["story_id"] == released["id"]
    assert cov_mirror["url"] in {s["url"] for s in story_payload(store, released["id"])["sources"]}

    # Ambiguous (two matching released stories in coverage.recent) must NOT attach citation.
    dup_released = seed_source_story(
        store,
        {**first, "id": "d" * 24, "url": "https://forum.torproject.org/t/arti-2-9-0-dup/2"},
        first_draft,
    )
    ambig_mirror = {**mirror, "id": "n" * 24, "url": "https://blog.torproject.org/arti-2-9-0-ambig/"}
    ambig_row = pending(store, ambig_mirror)
    prep_ambig = store.prepare_candidate(ambig_row, first_draft, LATER)
    prep_ambig["coverage"]["recent"] = [
        {"id": released["id"], "title": "Arti 2.9.0 released", "summary": "S", "products": ["arti"], "state": "released", "category": "release", "updated_at": LATER},
        {"id": dup_released["id"], "title": "Arti 2.9.0 released", "summary": "S", "products": ["arti"], "state": "released", "category": "release", "updated_at": LATER},
    ]
    res_ambig = store.commit_candidate(
        prep_ambig,
        prep_ambig["candidate"],
        "skip-key-ambig",
        LATER,
        **insert_approval(store, prep_ambig, result=review.validate_review(v_skip_cov, prep_ambig["packet"], coverage=prep_ambig["coverage"])),
        decision="skip",
    )
    assert res_ambig["status"] == "ignored" and res_ambig["story_id"] is None
    assert ambig_mirror["url"] not in {s["url"] for s in story_payload(store, released["id"])["sources"]}


def test_gitlab_metadata_passages_format_numbering_and_packet_refs(store):
    """Emit compact GitLab metadata passages after title/notes/description without shifting `S1:P1` IDs."""
    mr_url = "https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/4697"
    note = make_note(10, "Reviewed and approved.", author="nickm", created_at=LATER, url=mr_url)
    mr = item(
        kind="gitlab_mr",
        url=mr_url,
        title="Fix circuit padding timer",
        content="Adjusts circuit padding timer defaults.",
        upstream_state="merged",
        labels=["Blocker"],
        public_comments=[note],
    )
    prepared = store.prepare_candidate(
        pending(store, mr),
        analysis(
            title="Arti merges circuit padding timer fix",
            summary="A merged Arti merge request labeled Blocker adjusts circuit padding timer defaults.",
            why_it_matters="",
            state="merged",
            confidence="confirmed",
            products=["arti"],
            evidence=["Adjusts circuit padding timer defaults."],
        ),
        DATE,
    )
    [unit] = prepared["packet"]["sources"]
    assert [(p["id"], p["text"], p.get("metadata")) for p in unit["passages"]] == [
        ("S1:P1", "Fix circuit padding timer", None),
        ("S1:P2", "Reviewed and approved.", None),
        ("S1:P3", "Adjusts circuit padding timer defaults.", None),
        ("S1:P4", "GitLab metadata: state=merged; labels=Blocker.", True),
    ]
    assert "S1:P4" in review._packet_refs(prepared["packet"])
    assert any("state=merged" in p["text"] for p in unit["passages"])
    assert "state=merged" not in source_full_text(prepared["packet"])
    assert label_limits(prepared["packet"]["sources"])["state"] == ["merged"]

    # Closed issue includes closed_at when present.
    closed_issue = item(
        kind="gitlab_issue",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/41493",
        title="Relay connection stall",
        content="Details of relay connection stall.",
        upstream_state="closed",
        closed_at="2026-10-07T17:16:54Z",
        labels=["Security", "Severity::medium"],
    )
    pkt_closed, _ = source_packet.build_packet(
        None,
        closed_issue,
        {"sources": [{"id": closed_issue["id"], "url": closed_issue["url"]}]},
        {"sources": []},
        closed_issue["id"],
    )
    assert pkt_closed["sources"][0]["passages"][-1] == {
        "id": "S1:P3",
        "text": "GitLab metadata: state=closed; closed_at=2026-10-07T17:16:54Z; labels=Security, Severity::medium.",
        "metadata": True,
    }

    # Labels-only, empty-metadata, and non-GitLab cases.
    assert source_packet._metadata_passages({"kind": "gitlab_issue", "upstream_state": "", "labels": ["Blocker"]}) == [
        {"text": "GitLab metadata: labels=Blocker.", "metadata": True}
    ]
    assert source_packet._metadata_passages({"kind": "gitlab_issue", "upstream_state": "", "labels": []}) == []
    assert source_packet._metadata_passages({"kind": "feed", "upstream_state": "closed", "labels": ["Blocker"]}) == []


def test_gitlab_metadata_passage_reserved_against_long_description_and_multi_source_floor(monkeypatch):
    """Reserve metadata passage budget against long descriptions and tight multi-source limits."""
    long_desc = "Detailed diagnostic trace line. " * 200
    mr = item(
        kind="gitlab_mr",
        url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/4697",
        title="Fix circuit padding timer",
        content=long_desc,
        upstream_state="merged",
        labels=["Blocker"],
    )
    monkeypatch.setattr(
        source_packet,
        "LIMITS",
        {"max_sources": 4, "max_passages": 4, "passage_chars": 500, "max_source_chars": 900},
    )
    pkt, _ = source_packet.build_packet(
        None,
        mr,
        {"sources": [{"id": mr["id"], "url": mr["url"]}]},
        {"sources": []},
        mr["id"],
    )
    assert pkt["truncated"] is True
    passages = pkt["sources"][0]["passages"]
    assert len(passages) <= 4
    assert sum(len(p["text"]) for p in passages) <= 900
    assert passages[-1]["text"] == "GitLab metadata: state=merged; labels=Blocker."
    assert passages[-1]["metadata"] is True

    # Non-writer GitLab source in multi-source packet also retains metadata passage via floor + reservation.
    other = item(
        id="other-feed",
        kind="feed",
        url="https://example.org/other",
        title="Summary feed",
        content="A feed paragraph. " * 40,
    )
    from onionflash.store import Store

    with Store(":memory:") as mem:
        mem.ingest(other, DATE)
        mem.ingest(mr, DATE)
        other_row = mem.db.execute("SELECT id FROM items WHERE url=?", (other["url"],)).fetchone()
        mr_row = mem.db.execute("SELECT id FROM items WHERE url=?", (mr["url"],)).fetchone()
        pkt_m, _ = source_packet.build_packet(
            mem.db,
            {**other, "id": other_row["id"]},
            {
                "sources": [
                    {"id": other_row["id"], "url": other["url"]},
                    {"id": mr_row["id"], "url": mr["url"]},
                ]
            },
            {"sources": [{"url": mr["url"]}]},
            other_row["id"],
        )
        mr_src = next(s for s in pkt_m["sources"] if s["url"] == mr["url"])
        assert mr_src["passages"][-1]["text"] == "GitLab metadata: state=merged; labels=Blocker."
        assert mr_src["passages"][-1]["metadata"] is True

    # Also verify metadata passage survives when body exceeds analysis_context description window.
    monkeypatch.setattr(
        source_packet,
        "LIMITS",
        {"max_sources": 4, "max_passages": 10, "passage_chars": 500, "max_source_chars": 1500},
    )
    huge_issue = item(
        kind="gitlab_issue",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/41493",
        title="Relay connection stall",
        content="Segment A. " * 2000,
        upstream_state="closed",
        labels=["Blocker"],
    )
    pkt_huge, _ = source_packet.build_packet(
        None,
        huge_issue,
        {"sources": [{"id": huge_issue["id"], "url": huge_issue["url"]}]},
        {"sources": []},
        huge_issue["id"],
    )
    assert pkt_huge["truncated"] is True
    assert pkt_huge["sources"][0]["passages"][-1]["text"] == "GitLab metadata: state=closed; labels=Blocker."
    assert pkt_huge["sources"][0]["passages"][-1]["metadata"] is True

    # Many long labels stay bounded to passage_chars at label boundaries.
    monkeypatch.setattr(
        source_packet,
        "LIMITS",
        {"max_sources": 4, "max_passages": 16, "passage_chars": 220, "max_source_chars": 2000},
    )
    many_labels = [f"Label-{n:02d}-" + ("x" * 40) for n in range(25)]
    bounded_meta = source_packet._metadata_passages(
        {"kind": "gitlab_mr", "upstream_state": "merged", "labels": many_labels}
    )
    assert len(bounded_meta) == 1 and len(bounded_meta[0]["text"]) <= 220
    assert bounded_meta[0]["text"].endswith(".") and "Label-00-" in bounded_meta[0]["text"]

    # When description tail fits alongside metadata, all retained prose passages precede the metadata passage.
    monkeypatch.setattr(
        source_packet,
        "LIMITS",
        {"max_sources": 4, "max_passages": 64, "passage_chars": 1800, "max_source_chars": 24000},
    )
    tail_issue = item(
        kind="gitlab_issue",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/41494",
        title="Tail ordering issue",
        content=("A" * 14500) + "\n\nTAIL_MARKER_END",
        upstream_state="opened",
        labels=["Security"],
    )
    pkt_tail, _ = source_packet.build_packet(
        None,
        tail_issue,
        {"sources": [{"id": tail_issue["id"], "url": tail_issue["url"]}]},
        {"sources": []},
        tail_issue["id"],
    )
    tail_passages = pkt_tail["sources"][0]["passages"]
    assert "TAIL_MARKER_END" in tail_passages[-2]["text"] and not tail_passages[-2].get("metadata")
    assert tail_passages[-1] == {
        "id": f"S1:P{len(tail_passages)}",
        "text": "GitLab metadata: state=opened; labels=Security.",
        "metadata": True,
    }


def test_store_skip_cites_existing_release_when_same_story_omits_id_in_reason(context):
    """Cite an existing release story on skip when `same_story` matches even if reason text omits the ID."""
    cfg, store = context
    first = item(
        kind="feed",
        authority="official",
        product="arti",
        title="Arti 2.9.0 released",
        url="https://forum.torproject.org/t/arti-2-9-0/1",
        content="Arti 2.9.0 is released.",
    )
    first_draft = analysis(
        title="Arti 2.9.0 released",
        summary="Arti 2.9.0 is released.",
        why_it_matters="",
        category="release",
        tags=["release"],
        state="released",
        confidence="confirmed",
        products=["arti"],
        evidence=["Arti 2.9.0 is released."],
    )
    released = seed_source_story(store, first, first_draft)
    with store.db:
        store.db.execute("UPDATE stories SET cluster_key=? WHERE id=?", ("release:arti:2.9.0", released["id"]))

    mirror = item(
        kind="feed",
        authority="official",
        product="arti",
        title="Arti 2.9.0 released",
        url="https://blog.torproject.org/arti-2-9-0-released/",
        content="Arti 2.9.0 is released.",
    )
    mirror_row = pending(store, mirror)
    prep = store.prepare_candidate(mirror_row, first_draft, LATER)
    prep["coverage"]["recent"] = [{
        "id": released["id"],
        "title": released["title"],
        "summary": released["summary"],
        "products": released["products"],
        "state": "released",
        "category": "release",
        "updated_at": LATER,
    }]
    validated = review.validate_review(
        verdict(
            "skip",
            criterion="new_information",
            same_story=released["id"],
            reason="Duplicate release notice already covered.",
        ),
        prep["packet"],
        coverage=prep["coverage"],
    )
    res = store.commit_candidate(
        {**prep, "story_id": released["id"]},
        prep["candidate"],
        "skip-same-story-no-id",
        LATER,
        **insert_approval(store, prep, result=validated),
        decision="skip",
    )
    assert res["status"] == "ignored" and res["story_id"] == released["id"]
    assert mirror["url"] in {s["url"] for s in story_payload(store, released["id"])["sources"]}


def test_multi_source_metadata_character_share_preserves_descriptions():
    """Preserve prose and metadata across 8 sources under both 10-note and 5-note passage splits."""
    from onionflash.store import Store

    def _run_eight_source_case(note_count: int):
        with Store(":memory:") as mem:
            notes = [
                make_note(n, f"Note {n:02d}.", author="dev", created_at=DATE, url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42000")
                for n in range(note_count)
            ]
            sources_list = []
            story_refs = []
            for idx in range(8):
                u = f"https://gitlab.torproject.org/tpo/core/tor/-/work_items/{42000 + idx}"
                it = item(
                    kind="gitlab_issue",
                    url=u,
                    title=f"Issue title {idx:02d} text!",
                    content=f"Distinctive description text for issue {idx:02d}. " * 2,
                    upstream_state="opened",
                    labels=["Security", "Severity::medium", "Component::Core"],
                    public_comments=[{**n, "url": f"{u}#note_{i+1}"} for i, n in enumerate(notes)],
                )
                mem.ingest(it, DATE)
                row = mem.db.execute("SELECT id FROM items WHERE url=?", (u,)).fetchone()
                sources_list.append({**it, "id": row["id"]})
                story_refs.append({"id": row["id"], "url": u})
            pkt, _ = source_packet.build_packet(
                mem.db,
                sources_list[0],
                {"sources": story_refs},
                {"sources": [{"url": r["url"]} for r in story_refs]},
                sources_list[0]["id"],
            )
            assert not pkt["missing_sources"]
            assert len(pkt["sources"]) == 8
            return pkt["sources"]

    # Case A: 10 short notes across 8 sources — exact char-budget starvation scenario where ev[:count] excludes meta.
    case_a = _run_eight_source_case(10)
    for idx, src in enumerate(case_a):
        assert any(f"Issue title {idx:02d}" in p["text"] for p in src["passages"])
        for n in range(5):
            assert any(f"Note {n:02d}." in p["text"] for p in src["passages"])
        if idx == 0:
            assert any("Distinctive description" in p["text"] for p in src["passages"])
        assert src["passages"][-1].get("metadata") is True

    # Case B: 5 short notes across 8 sources (1 title + 5 notes + 1 description + 1 meta = 8 <= 64/8).
    case_b = _run_eight_source_case(5)
    for idx, src in enumerate(case_b):
        assert any(f"Issue title {idx:02d}" in p["text"] for p in src["passages"])
        assert any("Distinctive description" in p["text"] for p in src["passages"])
        assert src["passages"][-1].get("metadata") is True
