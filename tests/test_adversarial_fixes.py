"""Targeted regression tests for edge cases, security boundaries, and concurrency hardening."""

import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import time

from helpers import DATE, LATER, ROOT, STORY, make_config, item as make_item
import pytest

from onionflash import (
    analyze, cli, collect, comments, decisions, doctor, editorial, llm,
    publication, refresh, render, review, review_gate, source_packet, util,
)
from onionflash.deterministic import guards, labels, prose, triage
from onionflash.store import Store, reconcile_story_states, story_refresh_hash
from onionflash.transport import FetchError, Response


def _load_tool(name: str, rel_path: str):
    """Load a standalone CLI helper module from `tools/` for regression testing."""
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _crit(verdict: str, *, news_value: str = "pass", new_info: str = "pass", **extra) -> dict:
    """Build a minimal valid review result payload."""
    criteria = {
        k: {"outcome": "pass", "reason": "ok", "source_refs": ["S1:P1"]}
        for k in review.CRITERIA
    }
    criteria["news_value"]["outcome"] = news_value
    criteria["new_information"]["outcome"] = new_info
    return {
        "verdict": verdict,
        "summary": "Review summary.",
        "criteria": criteria,
        "repair": None,
        "same_story": None,
        **extra,
    }


def test_review_gate_fail_closed_and_redos_bounds():
    """Enforce fail-closed mandatory/model holds and linear-time ack matching."""
    mand_item = make_item(authority="official", kind="feed", title="Tor Browser release", url="https://blog.torproject.org/t/")
    prepared = {"row": {"payload": json.dumps(mand_item)}}
    skip_res = _crit("skip", news_value="fail", new_info="insufficient")
    action, value = review_gate.next_step(
        [{"stage": "review", "result": skip_res}],
        STORY,
        prepared,
    )
    assert (action, value) == ("hold", ("review", "model_hold"))

    overridden = _crit("approve", model_verdict="skip")
    act2, val2 = review_gate.next_step(
        [{"stage": "review", "result": overridden}],
        STORY,
        {"row": {"payload": json.dumps(make_item())}},
    )
    assert (act2, val2) == ("hold", ("review", "model_hold"))

    ack_item = make_item(title="Status update", content="ok, " * 2 + "ok", labels=[])
    non_ack_item = make_item(title="Tor status update", content="ok, " * 27 + "details", labels=[])
    with Store(":memory:") as mem_store:
        assert triage.evaluate_pre_draft_skip(mem_store.db, ack_item, None) == (
            "skipped.gate.housekeeping",
            "Routine acknowledgment or no-content reply",
        )
        t0 = time.monotonic()
        assert triage.evaluate_pre_draft_skip(mem_store.db, non_ack_item, None) is None
        assert time.monotonic() - t0 < 0.2


def test_repeats_covered_update_upgrade_and_completion():
    """Allow official-release upgrades and developing completion transitions past skip check."""
    prior = {
        **STORY,
        "state": "developing",
        "confidence": "reported",
        "title": "Tor releases update",
        "summary": "A draft fix is being prepared.",
    }
    official_item = make_item(
        url="https://blog.torproject.org/new-release/",
        title="Tor Browser 14.0 released",
        content="Tor Browser 14.0 is now released with fixes.",
        kind="feed",
        authority="official",
    )
    assert review_gate.repeats_covered_update(official_item, prior) is None

    completed = make_item(
        kind="gitlab_issue",
        upstream_state="closed",
        title="Tor fixes stream bug",
        content="The stream scheduling issue was fixed and merged.",
    )
    assert review_gate.repeats_covered_update(completed, {**prior, "state": "developing"}) is None


def test_review_url_host_handle_links_and_delivery_negation():
    """Validate exact archive host matching, handle links, and negated delivery claims."""
    assert review._url_host("https://evil.example/lists.torproject.org/pipermail/") == "evil.example"
    assert review._url_host("https://lists.torproject.org/pipermail/tor-dev/") == "lists.torproject.org"

    linked_pkt = {
        "sources": [{
            "url": "https://example.org/post",
            "title": "Report",
            "kind": "feed",
            "authority": "project-sender",
            "passages": [{
                "text": "Sam posts under account @river-sam. The C Tor repository commit record identifies @river-sam as the author of committed stream code merged into C Tor.",
            }],
        }]
    }
    cand_ok = {
        "title": "C Tor developer Sam reports overload",
        "summary": "C Tor developer Sam measured relay bursts.",
        "why_it_matters": "",
    }
    assert review.has_unsubstantiated_developer_role(cand_ok, linked_pkt) is None

    unlinked_pkt = {
        "sources": [{
            "url": "https://example.org/post2",
            "title": "Report",
            "kind": "feed",
            "passages": [{"text": "Jordan wrote an issue suggesting a workaround."}],
        }]
    }
    cand_bad = {
        "title": "Tor developer Jordan reports issue",
        "summary": "Jordan described the bug.",
        "why_it_matters": "",
    }
    assert review.has_unsubstantiated_developer_role(cand_bad, unlinked_pkt) is not None

    assert guards._has_ungrounded_browser_delivery(
        (
            "Tor updates build tooling",
            "Upstream merged a build tweak without changing Tor Browser releases.",
            "Operators are not shipping a new Tor Browser binary yet.",
        ),
        [{"url": "https://gitlab.torproject.org/tpo/core/tor/-/issues/1", "title": "Build", "passages": [{"text": "Internal build tweak"}]}],
        "Internal build tweak",
    ) is False


def test_decisions_catalog_and_source_packet_shares():
    """Confirm new decision codes are documented and source packet distributes leftover share budget."""
    doc_text = (ROOT / "docs/DECISIONS.md").read_text(encoding="utf-8")
    for code in (
        "reconciled.state",
        "held.verification.specialist_budget",
        "held.final_check.release_state",
        "held.final_check.unsubstantiated_developer_role",
        "held.final_check.invented_count",
        "held.final_check.ungrounded_delivery",
    ):
        assert code in decisions.CODES
        assert f"`{code}`" in doc_text

    shares = source_packet._shares([1000, 1000, 200], [300, 300, 100], 1500)
    assert sum(shares) == 1500
    assert shares[2] == 200
    assert all(s >= f for s, f in zip(shares, [300, 300, 100]))


def test_llm_analyze_refresh_and_render_guards(tmp_path):
    """Verify multi-backtick preservation, clause guards, policy hashing, and render filtering."""
    assert prose._TRAILING_VERSION_FRAGMENT_RE.search("Updated package to 14.0.1.") is None
    assert llm.has_handle_led_title("f-droid: Build release for Orbot") is False
    assert llm.has_handle_led_title("torproject.org: Advisory index") is False

    cleaned = render._strip_at_handles("Ping ```code @keep``` and @drop_user outside.")
    assert "@keep" in cleaned
    assert "@drop_user" not in cleaned

    assert labels.has_closed_as_fixed("Issue wasn't closed as fixed yet.") is False
    cfg_a = make_config(tmp_path / "a", llm={"model": "a"}, refresh={"enabled": True})
    cfg_b = make_config(tmp_path / "b", llm={"model": "b"}, refresh={"enabled": True})
    assert refresh.policy_hash(cfg_a) != refresh.policy_hash(cfg_b)


def test_collect_util_comments_and_transport_hardening():
    """Verify tag version ReDoS guard, advisory URL filtering, NaN rejection, and cooldown baseline."""
    assert collect._parse_tag_version("tor-0.4.9.17") == ("tor-", (0, 4, 9, 17), "")
    assert collect._parse_tag_version("17.9.9-RC-2") == ("", (17, 9, 9), "-rc-2")
    t0 = time.monotonic()
    assert collect._parse_tag_version("1." * 2000 + "!") is None
    assert time.monotonic() - t0 < 0.2

    assert collect._allowlisted_advisory_url("https://tails.net/security/../secret/index.en.html") is None
    assert collect._allowlisted_advisory_url("https://tails.net:8443/security/advisory/index.en.html") is None

    resp = Response(status=200, url="https://example.org/data.json", body=b'{"x": NaN}', headers={})
    with pytest.raises(FetchError):
        resp.json()

    assert util.PROPOSAL_RE.search("See Prop #324 for details") is not None
    assert util.tails_advisory_target_version({"source_id": "tails-security", "title": "Security advisory", "content": "Tails 6.8~rc1 is affected. Upgrade to Tails 6.8."}) == "6.8"
    assert util.tails_advisory_target_version({"source_id": "tails-security", "title": "Security advisory", "content": "Upgrade to Tails 6.8~rc1."}) is None

    old_item = make_item(
        url="https://gitlab.torproject.org/tpo/core/tor/-/issues/500",
        upstream_state="opened",
        content="Investigating issue.",
    )
    baseline = util.cooldown_baseline(old_item)
    suppressed = {**old_item, "upstream_state": "closed", "_cooldown_baseline": baseline}
    escalated = {**old_item, "upstream_state": "closed", "content": "Fixed in !42."}
    assert util.has_material_requeue_escalation(suppressed, escalated) is True


def test_store_reconcile_readonly_ingest_and_publication_guards(tmp_path):
    """Verify state-aware refresh hash, read-only Store mode, cooldown baseline persistence, and corrupt JSON rejection."""
    cfg = make_config(tmp_path)
    db_path = Path(cfg["storage"]["database"])
    h1 = story_refresh_hash({"state": "developing", "updates": [{"at": DATE, "text": "x"}], "sources": []})
    h2 = story_refresh_hash({"state": "fixed", "updates": [{"at": DATE, "text": "x"}], "sources": []})
    assert h1 != h2

    with Store(db_path) as store:
        adv_item = make_item(
            id="adv1",
            source_id="src1",
            url="https://tails.net/security/adv1/",
            title="Tails advisory",
            content="Detailed advisory notes.",
            advisory_enriched=True,
            updated_at=DATE,
        )
        assert store.ingest(dict(adv_item), DATE) is True
        failed = {**adv_item, "content": "Brief", "_advisory_enrichment_failed": True}
        assert store.ingest(failed, LATER) is False

        skipped_item = make_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/issues/777",
            upstream_state="opened",
            title="Some minor issue",
            content="Discussion continues.",
            updated_at="2026-11-08T10:00:00Z",
        )
        assert store.ingest(dict(skipped_item), "2026-11-08T10:00:00Z") is True
        row = store.db.execute("SELECT id FROM items WHERE url=?", (skipped_item["url"],)).fetchone()
        with store.db:
            store.db.execute("UPDATE items SET status='skipped' WHERE id=?", (row["id"],))
            decisions.record(store.db, row["id"], "skipped.review.news_value", "2026-11-08T10:00:00Z")
        follow = {**skipped_item, "upstream_state": "closed", "content": "Closed silently.", "updated_at": "2026-11-08T11:00:00Z"}
        assert store.ingest(follow, "2026-11-08T11:00:00Z") is False
        stored_payload = json.loads(store.db.execute("SELECT payload FROM items WHERE id=?", (row["id"],)).fetchone()[0])
        assert stored_payload["_cooldown_baseline"]["upstream_state"] == "opened"

        mr_follow = {**skipped_item, "upstream_state": "closed", "content": "Fixed in !99.", "updated_at": "2026-11-08T12:00:00Z"}
        assert store.ingest(mr_follow, "2026-11-08T12:00:00Z") is True

    with Store(db_path, read_only=True) as ro:
        assert ro.db.execute("PRAGMA query_only").fetchone()[0] == 1
        assert ro.pending_count() >= 1

    bad_json = "{corrupt"
    bad_row = {
        "story_id": STORY["id"],
        "public_json": bad_json,
        "json_sha256": hashlib.sha256(bad_json.encode("utf-8")).hexdigest(),
        "template_hash": "x",
    }
    with pytest.raises(ValueError, match="Accepted public story"):
        publication._public_story(bad_row)


def test_doctor_editorial_cli_and_tools_safety_guards(tmp_path):
    """Verify doctor lock enforcement, editorial damaged blob safety, offline CLI drain, and tools table guards."""
    cfg = make_config(tmp_path)
    db_path = Path(cfg["storage"]["database"])
    with Store(db_path) as store:
        editorial.initialize(store.db)
        doctor.initialize(store.db)
        with store.db:
            store.db.execute(
                "INSERT INTO stories(id,cluster_key,payload,published_at,updated_at) VALUES(?,?,?,?,?)",
                (STORY["id"], "c1", json.dumps(STORY), DATE, DATE),
            )
            store.db.execute(
                "INSERT INTO editorial_controls(story_id,revision,locked,retracted,notice_action,notice_reason,notice_at)"
                " VALUES(?,1,1,0,'corrected','Hold',?)",
                (STORY["id"], DATE),
            )
            store.db.execute("DELETE FROM stories WHERE id=?", (STORY["id"],))
        inc = {
            "key": "k1",
            "rule": "A",
            "subject": "bastet",
            "first": {"stamp": DATE, "url": "https://example.org/1"},
            "opened": {"stamp": DATE, "url": "https://example.org/1"},
            "last": {"stamp": DATE, "url": "https://example.org/1"},
            "open_vars": {"authority": "bastet"},
            "closed": None,
            "events": [],
        }
        assert doctor._apply_incident(
            store.db, inc, [inc], source_id="consensus", observed=DATE,
            publish_enabled=True, story_id=STORY["id"], cluster_key="c1", raw_story=None,
        ) == (False, 0, 0, 0)

        pub_story = {**STORY, "id": "deadbeef0123456789abcdef"}
        pub_json = json.dumps(pub_story)
        pub_sha = hashlib.sha256(pub_json.encode("utf-8")).hexdigest()
        with store.db:
            store.db.execute(
                "INSERT INTO public_catalog(story_id,published_at,updated_at,added_at,source_hash,template_hash,json_sha256,public_json)"
                " VALUES(?,?,?,?,?,?,?,?)",
                ("deadbeef0123456789abcdef", DATE, DATE, DATE, "s", "t", pub_sha, pub_json),
            )
            store.db.execute(
                "INSERT INTO stories(id,cluster_key,payload,published_at,updated_at) VALUES(?,?,?,?,?)",
                ("deadbeef0123456789abcdef", "c2", b"\xff\xfe", DATE, DATE),
            )
        snap = editorial._snapshot(store.db, "deadbeef0123456789abcdef")
        assert "damaged_payload_hex" in snap["record"]["payload"]

        for idx in range(3):
            it = make_item(
                url=f"https://example.org/offline-{idx}",
                title=f"Offline retired follow-up #{idx}",
                content="Should be drained offline despite circuit breaker.",
            )
            store.ingest(it, DATE)
        with store.db:
            store.db.execute(
                "INSERT INTO story_aliases(story_id,cluster_key,survivor_id,reason,created_at) VALUES(?,?,?,?,?)",
                ("ret0123456789abcdef01234", "retired-offline", None, "retired", DATE),
            )
            store.db.execute(
                "UPDATE items SET cluster_key='retired-offline' WHERE url LIKE 'https://example.org/offline-%'"
            )
        report = {
            "analyzed": 0, "analysis_failed": 0, "budget_reached": False,
            "review_cache_hits": 0, "review_stale": 0, "review_routed": 0,
        }
        pending = [r for r in store.pending(10, LATER) if r["url"].startswith("https://example.org/offline-")]
        cli._run_sliding_window(
            cfg, store, pending, None, None, report,
            run_deadline=time.monotonic() + 30.0,
            endpoint_failures=2,
            process_kwargs={},
        )
        assert report["analyzed"] == len(pending) == 3

    harvester = _load_tool("harvest_eval", "tools/harvest_eval.py")
    min_db = tmp_path / "minimal.db"
    with sqlite3.connect(min_db) as conn:
        conn.executescript(
            "CREATE TABLE stories(id TEXT PRIMARY KEY, cluster_key TEXT, payload TEXT, published_at TEXT, updated_at TEXT);"
            "INSERT INTO stories VALUES('0123456789abcdef01234567', 'k', '{}', '2026-11-08T12:00:00Z', '2026-11-08T12:00:00Z');"
        )
    out = harvester.harvest_database(min_db, limit=10, max_per_bucket=5)
    assert out["schema_version"] == 1
    assert len(out["background_stories"]) == 1

    harvest_db = tmp_path / "harvest_advisory.db"
    with Store(harvest_db) as store:
        adv_item = make_item(
            id="adv_it1",
            title="Tails 6.8 security advisory",
            content="Fixes multiple browser vulnerabilities in Tails 6.8.",
            advisory_enriched=True,
        )
        with store.db:
            store.db.execute(
                "INSERT INTO items(id,url,source_id,payload,content_hash,cluster_key,first_seen,last_seen,status,story_id)"
                " VALUES(?,?,?,?,?,?,?,?,?,NULL)",
                ("adv_it1", adv_item["url"], "tails-security", json.dumps(adv_item), "h_adv", "ck_adv", DATE, DATE, "rejected"),
            )
            store.db.execute(
                "INSERT INTO rejection_actions(item_id,content_hash,action,reason,created_at,before_status,before_attempts,before_rejections)"
                " VALUES(?,?,?,?,?,?,?,?)",
                ("adv_it1", "h_adv", "retry", "recheck", DATE, "rejected", 1, 1),
            )
    harvested = harvester.harvest_database(harvest_db, limit=10, max_per_bucket=5)
    assert len(harvested["items"]) == 1
    assert json.loads(harvested["items"][0]["item_row"]["payload"])["advisory_enriched"] is True


def test_reconcile_skips_pending_cluster_and_clears_refresh(tmp_path):
    """Do not reconcile while a cluster item is pending; clear stale refresh state on settlement."""
    cfg = make_config(tmp_path)
    with Store(cfg["storage"]["database"]) as store:
        sid = STORY["id"]
        dev_story = {
            **STORY,
            "state": "developing",
            "title": "Fix stream stall in relay",
            "updates": [{"at": DATE, "text": "Work started.", "sources": STORY["sources"]}],
        }
        with store.db:
            store.db.execute(
                "INSERT INTO stories(id,cluster_key,payload,published_at,updated_at) VALUES(?,?,?,?,?)",
                (sid, "ck1", json.dumps(dev_story), DATE, DATE),
            )
            store.db.execute(
                "INSERT INTO story_refreshes(story_id,last_refreshed_at,update_count,refreshed_hash,status,policy_hash) VALUES(?,?,?,?,?,?)",
                (sid, DATE, 1, "abc", "refreshed", ""),
            )
            item_p = make_item(kind="gitlab_issue", upstream_state="closed", content="Fixed in commit 1234567.")
            store.db.execute(
                "INSERT INTO items(id,url,source_id,payload,content_hash,cluster_key,first_seen,last_seen,status,story_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("it1", item_p["url"], "s1", json.dumps(item_p), "h1", "ck1", DATE, DATE, "pending", None),
            )
        res_pending = reconcile_story_states(store.db, LATER)
        assert res_pending["updated"] == 0

        with store.db:
            store.db.execute("UPDATE items SET status='published', story_id=? WHERE id='it1'", (sid,))
        res_done = reconcile_story_states(store.db, LATER)
        assert res_done["updated"] == 1
        assert store.db.execute("SELECT 1 FROM story_refreshes WHERE story_id=?", (sid,)).fetchone() is None


@pytest.mark.skipif(sqlite3.sqlite_version_info < (3, 35, 0), reason="ALTER TABLE DROP COLUMN requires SQLite 3.35")
def test_read_only_store_opens_legacy_refresh_schema(tmp_path):
    """Legacy DB without story_refreshes.policy_hash still works under read_only=True."""
    legacy_db = tmp_path / "legacy.sqlite3"
    with Store(legacy_db) as s:
        with s.db:
            s.db.execute(
                "INSERT INTO story_refreshes(story_id,last_refreshed_at,update_count,refreshed_hash,status)"
                " VALUES(?,?,?,?,?)",
                (STORY["id"], DATE, 1, "abc", "refreshed"),
            )
            s.db.execute("ALTER TABLE story_refreshes DROP COLUMN policy_hash")
    with Store(legacy_db, read_only=True) as ro:
        assert ro.list_refreshes()[0]["policy_hash"] == ""
        assert ro.refresh_candidates(limit=1) == []


def test_pr90_review_followups_and_edge_cases(tmp_path):
    """Cover review follow-ups across store, comments, collect, llm, review, publication, util, and harvest_eval."""
    missing_db = tmp_path / "does_not_exist.sqlite3"
    with pytest.raises(FileNotFoundError):
        Store(missing_db, read_only=True)
    assert not missing_db.exists()

    # ingest preserves caller's _cooldown_baseline dict; merged -> fixed invalidates story_refreshes.
    with Store(tmp_path / "reconcile_merged.sqlite3") as store:
        caller_item = make_item(
            url="https://gitlab.torproject.org/tpo/core/tor/-/issues/888",
            content="Test item",
            _cooldown_baseline={"upstream_state": "opened", "mrs": [], "shas": [], "releases": []},
        )
        assert store.ingest(caller_item, DATE) is True
        assert "_cooldown_baseline" in caller_item

        sid = STORY["id"]
        merged_story = {
            **STORY,
            "state": "merged",
            "title": "Fix relay memory growth",
            "summary": "Fix was merged and is tracked for release.",
            "sources": [{"url": "https://gitlab.torproject.org/tpo/core/tor/-/issues/889", "title": "Issue 889"}],
            "updates": [{"at": DATE, "text": "Fixed in Tor 0.4.9.10.", "sources": [{"url": "https://gitlab.torproject.org/tpo/core/tor/-/issues/889", "title": "Issue 889"}]}],
        }
        with store.db:
            store.db.execute(
                "INSERT INTO stories(id,cluster_key,payload,published_at,updated_at) VALUES(?,?,?,?,?)",
                (sid, "ckm", json.dumps(merged_story), DATE, DATE),
            )
            store.db.execute(
                "INSERT INTO story_refreshes(story_id,last_refreshed_at,update_count,refreshed_hash,status,policy_hash) VALUES(?,?,?,?,?,?)",
                (sid, DATE, 1, "abc", "refreshed", ""),
            )
            it = make_item(kind="gitlab_issue", upstream_state="closed", url="https://gitlab.torproject.org/tpo/core/tor/-/issues/889", content="Fixed in commit 1234567.")
            store.db.execute(
                "INSERT INTO items(id,url,source_id,payload,content_hash,cluster_key,first_seen,last_seen,status,story_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("itm1", it["url"], "s1", json.dumps(it), "hm1", "ckm", DATE, DATE, "published", sid),
            )
        assert reconcile_story_states(store.db, LATER)["updated"] == 1
        assert store.db.execute("SELECT 1 FROM story_refreshes WHERE story_id=?", (sid,)).fetchone() is None

    # collect HTML quoted-mail stripping drops &gt; paragraphs while keeping unquoted ones.
    html_mail = (
        '<p>&gt; Earlier: <a href="https://tails.net/security/old/">old</a></p>'
        '<p>Current: <a href="https://tails.net/security/new/">new</a></p>'
    )
    stripped_html = collect._strip_quoted_mail_urls(html_mail, html=True)
    assert "tails.net/security/old/" not in stripped_html
    assert "tails.net/security/new/" in stripped_html

    # comments._request preserves due failures>0 row and keeps deferred request marker intact.
    with Store(tmp_path / "comments.sqlite3") as store:
        with store.db:
            store.db.execute(
                "INSERT INTO comment_cache VALUES('i1','k','2026-11-08T10:00:00Z','2026-11-08T11:00:00Z',2,'err')"
            )
            comments._request(store.db, "i1", "k", LATER)
        row = store.db.execute("SELECT failures, checked_at FROM comment_cache WHERE item_id='i1'").fetchone()
        assert row["failures"] == 2 and row["checked_at"] == "2026-11-08T10:00:00Z"

    # External dependency subject matching stays linear on repeated '+a'.
    sample = "openssl 1." + "a+" * 25 + "@ disables tls"
    idx = sample.index("disables")
    t0 = time.monotonic()
    assert guards.is_excused_done_verb(sample, idx, idx + len("disables"), "disables") is False
    assert time.monotonic() - t0 < 0.1

    # Browser delivery clause check splits conjunctions and handles affirmative certainty idioms.
    src_daemon = [{"url": "https://gitlab.torproject.org/tpo/core/tor/-/issues/2", "title": "Daemon", "passages": [{"text": "Daemon fix"}]}]
    assert guards._has_ungrounded_browser_delivery(("the issue is not a bug and tor browser users will receive the fix.",), src_daemon, "Daemon fix") is True
    assert guards._has_ungrounded_browser_delivery(("There is no doubt that Tor Browser users will receive the fix.",), src_daemon, "Daemon fix") is True
    assert guards._has_ungrounded_browser_delivery(("Without a doubt Tor Browser users will receive the fix.",), src_daemon, "Daemon fix") is True
    assert guards._has_ungrounded_browser_delivery(("it is not clear that tor browser users will receive the fix.",), src_daemon, "Daemon fix") is False
    assert guards._has_ungrounded_browser_delivery(("There is no evidence that Tor Browser users will receive the fix.",), src_daemon, "Daemon fix") is False

    # publication._public_story omits valid checksum list shapes on stale templates and fails on invalid UTF-8 bytes.
    list_json = "[]"
    assert publication._public_story({
        "story_id": STORY["id"],
        "public_json": list_json.encode("utf-8"),
        "json_sha256": hashlib.sha256(list_json.encode("utf-8")).hexdigest(),
        "template_hash": "old",
    }, current="new", warn=False) is None
    bad_utf8 = b"\xff\xfe"
    with pytest.raises(ValueError, match="Accepted public story"):
        publication._public_story({
            "story_id": STORY["id"],
            "public_json": bad_utf8,
            "json_sha256": hashlib.sha256(bad_utf8).hexdigest(),
            "template_hash": "old",
        }, current="new", warn=False)

    # util.tails_advisory_target_version handles "Versions before Tails X".
    assert util.tails_advisory_target_version({
        "source_id": "tails-security",
        "title": "Security advisory",
        "content": "Versions before Tails 6.8 are affected. Upgrade to Tails 6.8.",
    }) == "6.8"

    # harvest_eval._story_eval_packet returns None before delegated calls when items table is absent.
    harvester = _load_tool("harvest_eval", "tools/harvest_eval.py")
    min_db2 = tmp_path / "stories_only.db"
    with sqlite3.connect(min_db2) as conn:
        conn.execute("CREATE TABLE stories(id TEXT)")
        assert harvester._story_eval_packet(conn, {"sources": [{"url": "https://example.org/1"}], "updates": [{"at": DATE, "text": "x"}]}) is None


def test_reconcile_fixed_to_resolved_readonly_legacy_and_comment_deferral_expiry(tmp_path):
    """Cover fixed->resolved invalidation, pre-story_refreshes read-only DB, stale ID mismatch, and comment deferral expiry."""
    # 1. Eligible fixed -> resolved transition invalidates story_refreshes so refresh_candidates re-selects without new updates.
    rec_db = tmp_path / "reconcile_fixed.sqlite3"
    with Store(rec_db) as store:
        sid = STORY["id"]
        fixed_story = {
            **STORY,
            "state": "fixed",
            "title": "Relay bug report closed as invalid",
            "summary": "Maintainers closed the issue as invalid without shipping a code change.",
            "sources": [{"url": "https://gitlab.torproject.org/tpo/core/tor/-/issues/901", "title": "Issue 901"}],
            "updates": [
                {"at": DATE, "text": "Investigation ongoing.", "sources": [{"url": "https://gitlab.torproject.org/tpo/core/tor/-/issues/901", "title": "Issue 901"}]},
                {"at": LATER, "text": "Maintainers closed issue.", "sources": [{"url": "https://gitlab.torproject.org/tpo/core/tor/-/issues/901", "title": "Issue 901"}]},
            ],
        }
        with store.db:
            store.db.execute(
                "INSERT INTO stories(id,cluster_key,payload,published_at,updated_at) VALUES(?,?,?,?,?)",
                (sid, "ck_fixed", json.dumps(fixed_story), DATE, DATE),
            )
            store.db.execute(
                "INSERT INTO story_refreshes(story_id,last_refreshed_at,update_count,refreshed_hash,status,policy_hash) VALUES(?,?,?,?,?,?)",
                (sid, DATE, 2, "stalehash", "refreshed", ""),
            )
            it = make_item(
                kind="gitlab_issue",
                upstream_state="closed",
                labels=["wontfix"],
                url="https://gitlab.torproject.org/tpo/core/tor/-/issues/901",
                content="Closed as wontfix.",
            )
            store.db.execute(
                "INSERT INTO items(id,url,source_id,payload,content_hash,cluster_key,first_seen,last_seen,status,story_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("it_fixed", it["url"], "s1", json.dumps(it), "hf1", "ck_fixed", DATE, DATE, "published", sid),
            )
        res = reconcile_story_states(store.db, LATER)
        assert res["updated"] == 1
        assert res["transitions"] == [{"story_id": sid, "from_state": "fixed", "to_state": "resolved"}]
        assert store.db.execute("SELECT 1 FROM story_refreshes WHERE story_id=?", (sid,)).fetchone() is None
        cands = store.refresh_candidates(limit=2)
        assert len(cands) == 1 and cands[0]["story_id"] == sid

    # 2. Pre-story_refreshes read-only DB returns [] from list_refreshes and handles refresh_candidates cleanly.
    old_db = tmp_path / "pre_refresh_table.sqlite3"
    with Store(old_db) as s:
        with s.db:
            s.db.execute("DROP TABLE story_refreshes")
    with Store(old_db, read_only=True) as ro:
        assert ro.list_refreshes() == []
        assert ro.refresh_candidates(limit=1) == []

    # 3. Stale snapshot with mismatched string ID and missing title fails loudly before omission.
    bad_id_payload = json.dumps({"id": "0" * 24, "summary": "Missing title"})
    with pytest.raises(ValueError, match="identity differs"):
        publication._public_story({
            "story_id": STORY["id"],
            "public_json": bad_id_payload,
            "json_sha256": hashlib.sha256(bad_id_payload.encode("utf-8")).hexdigest(),
            "template_hash": "old",
        }, current="new", warn=False)

    # 4. Comment deferral keeps next_fetch_at/checked_at intact across cooldown and expires after 30 days.
    cfg = make_config(tmp_path / "cmt", comments={"enabled": True}, sources=[{
        "id": "src_gl",
        "kind": "gitlab_issue",
        "enabled": True,
        "url": "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Ftor/issues",
        "gitlab_project": "tpo/core/tor",
        "product": "tor",
        "authority": "development",
        "interval_seconds": 1800,
    }])
    src_cfg = cfg["sources"][0]
    key = comments._source_key(src_cfg)
    t0 = "2026-10-01T00:00:00Z"
    with Store(cfg["storage"]["database"]) as store:
        skipped_it = make_item(
            id="cd_item_1",
            source_id="src_gl",
            url="https://gitlab.torproject.org/tpo/core/tor/-/issues/3001",
            title="Minor non-security question",
            content="Asking a quick question.",
            labels=[],
            upstream_state="opened",
        )
        hk_it = make_item(
            id="hk_item_1",
            source_id="src_gl",
            url="https://gitlab.torproject.org/tpo/core/tor/-/issues/3002",
            title="chore: clean up CI cache",
            content="Routine CI script cleanup.",
            labels=[],
            upstream_state="opened",
        )
        with store.db:
            for iid, it, st in (("cd_item_1", skipped_it, "skipped"), ("hk_item_1", hk_it, "skipped")):
                store.db.execute(
                    "INSERT INTO items(id,url,source_id,payload,content_hash,cluster_key,first_seen,last_seen,status,story_id) "
                    "VALUES(?,?,?,?,?,?,?,?,?,NULL)",
                    (iid, it["url"], "src_gl", json.dumps(it), "h_" + iid, "ck_" + iid, t0, t0, st),
                )
                store.db.execute("INSERT INTO comment_cache VALUES(?,?,?,?,0,NULL)", (iid, key, t0, t0))
            decisions.record(store.db, "cd_item_1", "skipped.review.news_value", t0)

        assert comments._candidates(store, src_cfg, util.after(60, t0), key) == []
        for iid in ("cd_item_1", "hk_item_1"):
            cc_row = store.db.execute("SELECT checked_at, next_fetch_at FROM comment_cache WHERE item_id=?", (iid,)).fetchone()
            assert cc_row["checked_at"] == t0 and cc_row["next_fetch_at"] == t0
            def_row = store.db.execute("SELECT deferred_until FROM comment_request_deferrals WHERE item_id=?", (iid,)).fetchone()
            assert def_row is not None and def_row["deferred_until"] == util.after(1860, t0)

        # Within INTERVAL_SECONDS, suppressed items stay deferred.
        assert comments._candidates(store, src_cfg, util.after(600, t0), key) == []

        # After 8 days: skipped cooldown expired so cd_item_1 surfaces without REST change; hk_item_1 defers again without advancing checked_at.
        day8 = util.after(8 * 86400, t0)
        cand_ids = {r["id"] for r in comments._candidates(store, src_cfg, day8, key)}
        assert "cd_item_1" in cand_ids
        assert "hk_item_1" not in cand_ids
        assert store.db.execute("SELECT checked_at FROM comment_cache WHERE item_id='hk_item_1'").fetchone()[0] == t0

        # Repeated deferrals at days 15 & 29 still preserve checked_at=t0; cleanup at day 31 prunes hk_item_1 from cache & deferrals.
        for days in (15, 29):
            assert all(r["id"] != "hk_item_1" for r in comments._candidates(store, src_cfg, util.after(days * 86400, t0), key))
            assert store.db.execute("SELECT checked_at FROM comment_cache WHERE item_id='hk_item_1'").fetchone()[0] == t0

        store.db.execute("DELETE FROM comment_cache WHERE item_id='cd_item_1'")
        store.db.commit()
        day31 = util.after(31 * 86400, t0)
        cfg["sources"] = [{**src_cfg, "url": src_cfg["url"]}]
        rep = comments.enrich_comments(cfg, store, day31)
        assert rep["checked"] == 0
        assert store.db.execute("SELECT 1 FROM comment_cache WHERE item_id='hk_item_1'").fetchone() is None
        assert store.db.execute("SELECT 1 FROM comment_request_deferrals WHERE item_id='hk_item_1'").fetchone() is None


def test_doctor_readonly_missing_table_and_platform_clauses(tmp_path):
    """Read-only status tolerates missing network_reports; reverse-order platform split requires a predicate."""
    pre_doc_db = tmp_path / "pre_doctor.sqlite3"
    with Store(pre_doc_db) as s:
        with s.db:
            s.db.execute("DROP TABLE network_reports")
    with Store(pre_doc_db, read_only=True) as ro:
        assert doctor.load_reports(ro.db) == []
        assert doctor.status(ro.db, [])["reports"] == 0
        assert doctor.status(ro.db, [{"id": "d", "kind": "doctor", "enabled": True, "publish": False}])["incidents"] == []

    src_platform = make_item(content="Android uses GeckoView. Desktop uses Firefox ESR.")
    assert prose.has_platform_component_conflation("Android uses GeckoView and desktop Firefox ESR.", src_platform) is True
    assert prose.has_platform_component_conflation("Android uses GeckoView and desktop uses Firefox ESR.", src_platform) is False
