"""Tests for GitHub releases.atom enrichment, pre-release clustering/gating, stored tag upgrades, and taxonomy."""

from __future__ import annotations

import copy
import json

from helpers import (
    DATE, FakeClient, Reviewer, Writer, analysis, make_config, pending, response, run_gate, seed_story, tag, verdict,
)
from onionflash import analyze, candidate as candidate_mod, cli, collect, config, llm, render, review, review_gate, store as store_mod, util


class _FakeHttpResponse:
    def __init__(self, url: str, body: bytes, *, status: int = 200, headers: dict | None = None):
        self.url = url
        self.body = body
        self.status = status
        self.headers = headers or {}

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class _FakeRouteClient:
    def __init__(self, routes: dict[str, object]):
        self.routes = routes
        self.calls: list[str] = []
        self.deadline = None
        self.deadline_reached = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def request(self, method: str, url: str, headers: dict | None = None):
        assert method == "GET"
        self.calls.append(url)
        handler = self.routes.get(url)
        if isinstance(handler, Exception):
            raise handler
        if callable(handler):
            return handler(url)
        if handler is None:
            raise collect.FetchError(f"Unexpected URL: {url}")
        return handler


def _gh_releases_atom(*entries: tuple[str, str, str, str]) -> bytes:
    items = "\n".join(
        f"""  <entry>
    <id>tag:github.com,2008:Repository/1/{tag_name}</id>
    <link rel="alternate" type="text/html" href="{url}"/>
    <title>{title}</title>
    <updated>{updated}</updated>
    <content type="html">{content}</content>
  </entry>"""
        for tag_name, url, title, updated, content in (
            (u.rsplit("/releases/tag/", 1)[-1], u, t, d, c) for u, t, d, c in entries
        )
    )
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Releases</title>
{items}
</feed>
""".encode("utf-8")


def _orbot_source() -> dict:
    return {
        "id": "orbot-android-releases",
        "kind": "feed",
        "product": "orbot",
        "authority": "official",
        "url": "https://github.com/guardianproject/orbot-android/releases.atom",
        "max_items": 10,
    }


def _feed_settings() -> dict:
    return {
        "lookback_days": 30,
        "content_chars": 4000,
        "trusted_operator_domains": (),
    }


def test_github_release_url_and_prerelease_helpers():
    """Parse GitHub release tag URLs and detect pre-release qualifiers without false positives."""
    assert util.github_release_repo_and_tag(
        "https://github.com/guardianproject/orbot-android/releases/tag/17.9.9-RC-3-tor-0.4.9.17"
    ) == ("guardianproject/orbot-android", "17.9.9-RC-3-tor-0.4.9.17")
    assert util.github_release_repo_and_tag(
        "https://www.github.com/guardianproject/orbot-apple/releases/tag/v1.8.0/"
    ) == ("guardianproject/orbot-apple", "v1.8.0")
    for bad in (
        None,
        "",
        "http://github.com/guardianproject/orbot-android/releases/tag/17.9.9",
        "https://github.com:8443/guardianproject/orbot-android/releases/tag/17.9.9",
        "https://github.com/guardianproject/orbot-android/releases",
        "https://github.com/guardianproject/orbot-android/../other/releases/tag/1.0",
        "https://gitlab.torproject.org/tpo/core/tor/-/tags/tor-0.4.9.17",
    ):
        assert util.github_release_repo_and_tag(bad) is None

    for pre in (
        "17.9.9-RC-3-tor-0.4.9.17",
        "17.9.9-BETA-2",
        "v1.2.0-rc.1",
        "v1.2.0-pre.1",
        "v1.2.0-dev",
        "Tor Browser 16.0a14",
        "Orbot 17.9.9 Beta 2",
    ):
        assert util.is_prerelease_version(pre) is True, pre

    for stable in (
        "",
        None,
        "17.9.9",
        "17.9.9-tor-0.4.9.17",
        "Orbot 17.9.9: fix pre-existing crash in VPN service",
        "Orbot 17.9.9: update developer documentation",
    ):
        assert util.is_prerelease_version(stable) is False, stable


def test_collect_github_releases_enrichment_bare_tags_and_compare_cap():
    """Enrich GitHub releases.atom entries via /releases and /compare (capped at 3) and mark bare tags."""
    feed_url = "https://github.com/guardianproject/orbot-android/releases.atom"
    rel_api = "https://api.github.com/repos/guardianproject/orbot-android/releases?per_page=15"
    tag_base = "https://github.com/guardianproject/orbot-android/releases/tag"

    xml_body = _gh_releases_atom(
        (f"{tag_base}/17.9.9-RC-3-tor-0.4.9.17", "17.9.9-RC-3-tor-0.4.9.17", "2026-11-10T12:00:00Z", "No content."),
        (f"{tag_base}/17.9.9-RC-2-tor-0.4.9.17", "17.9.9-RC-2-tor-0.4.9.17", "2026-11-09T12:00:00Z", "No content."),
        (f"{tag_base}/17.9.9-RC-1-tor-0.4.9.17", "17.9.9-RC-1-tor-0.4.9.17", "2026-11-08T12:00:00Z", "No content."),
        (f"{tag_base}/17.9.9-BETA-2", "17.9.9-BETA-2", "2026-11-07T12:00:00Z", "No content."),
        (f"{tag_base}/17.9.9-BETA-1", "17.9.9-BETA-1", "2026-11-06T12:00:00Z", "No content."),
        (
            f"{tag_base}/17.9.8-tor-0.4.9.17",
            "Orbot 17.9.8",
            "2026-11-05T12:00:00Z",
            "Orbot 17.9.8 updates embedded Tor to 0.4.9.17 and resolves foreground crash.",
        ),
        (f"{tag_base}/bare-tag-only", "bare-tag-only", "2026-11-04T12:00:00Z", "No content."),
    )
    releases_json = json.dumps([
        {"tag_name": "17.9.9-RC-3-tor-0.4.9.17", "prerelease": True, "body": "Fixes circuit build timeout on Android 15."},
        {"tag_name": "17.9.9-RC-2-tor-0.4.9.17", "prerelease": True, "body": ""},
        {"tag_name": "17.9.9-RC-1-tor-0.4.9.17", "prerelease": True, "body": ""},
        {"tag_name": "17.9.9-BETA-2", "prerelease": True, "body": ""},
        {"tag_name": "17.9.9-BETA-1", "prerelease": True, "body": ""},
        {"tag_name": "17.9.8-tor-0.4.9.17", "prerelease": False, "body": "Ignored because Atom content is already rich."},
    ]).encode("utf-8")

    routes: dict[str, object] = {
        feed_url: _FakeHttpResponse(feed_url, xml_body),
        rel_api: _FakeHttpResponse(rel_api, releases_json),
        "https://api.github.com/repos/guardianproject/orbot-android/compare/17.9.9-RC-1-tor-0.4.9.17...17.9.9-RC-2-tor-0.4.9.17": _FakeHttpResponse(
            "cmp1",
            json.dumps({"commits": [{"commit": {"message": "Fix VPN DNS leak\n\nDetails"}}]}).encode("utf-8"),
        ),
        "https://api.github.com/repos/guardianproject/orbot-android/compare/17.9.9-BETA-2...17.9.9-RC-1-tor-0.4.9.17": _FakeHttpResponse(
            "cmp2",
            json.dumps({"commits": [{"commit": {"message": "Update tor to 0.4.9.17"}}]}).encode("utf-8"),
        ),
        "https://api.github.com/repos/guardianproject/orbot-android/compare/17.9.9-BETA-1...17.9.9-BETA-2": _FakeHttpResponse(
            "cmp3",
            json.dumps({"commits": [{"commit": {"message": "Stabilize Snowflake proxy"}}]}).encode("utf-8"),
        ),
        "https://api.github.com/repos/guardianproject/orbot-android/compare/17.9.8-tor-0.4.9.17...17.9.9-BETA-1": _FakeHttpResponse(
            "cmp4",
            json.dumps({"commits": [{"commit": {"message": "Should not be called due to cap=3"}}]}).encode("utf-8"),
        ),
    }
    client = _FakeRouteClient(routes)
    out = collect._feed(client, _orbot_source(), feed_url, {}, _feed_settings(), DATE)
    by_title = {it["title"]: it for it in out["items"]}

    rc3 = by_title["17.9.9-RC-3-tor-0.4.9.17"]
    assert rc3["prerelease"] is True
    assert rc3["tag_enriched"] is True and rc3["tag_enrichment_kind"] == "release_notes"
    assert rc3["content"] == "Release notes for 17.9.9-RC-3-tor-0.4.9.17:\nFixes circuit build timeout on Android 15."

    rc2 = by_title["17.9.9-RC-2-tor-0.4.9.17"]
    assert rc2["prerelease"] is True
    assert rc2["tag_enriched"] is True and rc2["tag_enrichment_kind"] == "compare"
    assert "Release commits (17.9.9-RC-1-tor-0.4.9.17..17.9.9-RC-2-tor-0.4.9.17):" in rc2["content"]
    assert "- Fix VPN DNS leak" in rc2["content"]

    beta1 = by_title["17.9.9-BETA-1"]
    assert beta1["prerelease"] is True
    assert beta1.get("tag_enriched") is not True
    assert sum(1 for c in client.calls if "/compare/" in c) == 3

    stable = by_title["Orbot 17.9.8"]
    assert stable["prerelease"] is False
    assert "tag_enriched" not in stable
    assert "updates embedded Tor to 0.4.9.17" in stable["content"]

    bare = by_title["bare-tag-only"]
    assert bare["github_bare_tag"] is True
    assert bare.get("tag_enriched") is not True
    assert util.should_confirm_official_feed(bare) is False
    assert util.should_confirm_official_feed(stable) is True
    assert util.should_confirm_official_feed(rc3) is False


def test_github_prerelease_clustering_and_state_guards(tmp_path):
    """Cluster GitHub pre-releases per repo+series, keep stable separate, and forbid `released` state."""
    base_url = "https://github.com/guardianproject/orbot-android/releases/tag"
    beta2 = {
        "source_id": "orbot-android-releases",
        "url": f"{base_url}/17.9.9-BETA-2",
        "title": "17.9.9-BETA-2",
        "content": "Release notes for 17.9.9-BETA-2:\nInitial beta build.",
        "published_at": "2026-11-08T10:00:00Z",
        "updated_at": "2026-11-08T10:00:00Z",
        "kind": "feed",
        "product": "orbot",
        "authority": "official",
        "labels": [],
        "upstream_state": "",
        "prerelease": True,
        "tag_enriched": True,
        "tag_enrichment_kind": "release_notes",
    }
    rc3 = {
        **beta2,
        "url": f"{base_url}/17.9.9-RC-3-tor-0.4.9.17",
        "title": "17.9.9-RC-3-tor-0.4.9.17",
        "content": "Release notes for 17.9.9-RC-3-tor-0.4.9.17:\nThird release candidate.",
        "published_at": "2026-11-09T10:00:00Z",
        "updated_at": "2026-11-09T10:00:00Z",
    }
    stable = {
        **beta2,
        "url": f"{base_url}/17.9.9",
        "title": "Orbot 17.9.9",
        "content": "Orbot 17.9.9 stable release is now available with Tor 0.4.9.17.",
        "published_at": "2026-11-10T10:00:00Z",
        "updated_at": "2026-11-10T10:00:00Z",
        "prerelease": False,
    }
    bare = {
        "source_id": "orbot-android-releases",
        "url": f"{base_url}/17.9.9-unreleased-tag",
        "title": "17.9.9-unreleased-tag",
        "content": "No content.",
        "published_at": "2026-11-08T09:00:00Z",
        "updated_at": "2026-11-08T09:00:00Z",
        "kind": "feed",
        "product": "orbot",
        "authority": "official",
        "labels": [],
        "upstream_state": "",
        "github_bare_tag": True,
    }

    assert util.story_cluster(beta2) == "prerelease:github:guardianproject/orbot-android:17.9.9"
    assert util.story_cluster(rc3) == "prerelease:github:guardianproject/orbot-android:17.9.9"
    assert util.story_cluster(stable).startswith("url:")

    # Label limits and final_holds forbid `released` and allow `tagged` for prereleases & unenriched bare tags.
    for non_rel_item in (beta2, bare):
        limits = llm.label_limits([non_rel_item])
        assert "released" not in limits["state"]
        assert "tagged" in limits["state"]
        w_schema = analyze._writer_schema(non_rel_item, source=non_rel_item)
        assert "released" not in w_schema["properties"]["state"]["enum"]
        assert "tagged" in w_schema["properties"]["state"]["enum"]

    assert "confirmed" not in llm.label_limits([bare])["confidence"]
    assert "confirmed" not in llm.label_limits([beta2])["confidence"]
    assert "confirmed" not in analyze._writer_schema(beta2, source=beta2)["properties"]["confidence"]["enum"]

    # Official Tor Browser alpha blog posts retain released + confirmed.
    tb_alpha_blog = {
        "kind": "feed",
        "authority": "official",
        "product": "tor-browser",
        "url": "https://blog.torproject.org/new-alpha-release-tor-browser-16-0a14/",
        "title": "New Alpha Release: Tor Browser 16.0a14",
        "content": "Tor Browser 16.0a14 is now available from the Tor Browser download page.",
    }
    assert "released" in llm.label_limits([tb_alpha_blog])["state"]
    assert "confirmed" in llm.label_limits([tb_alpha_blog])["confidence"]

    # Verify final_holds blocks state="released" on a GitHub pre-release while allowing state="tagged".
    pre_pkt = {
        "sources": [{
            "id": "S1",
            "url": beta2["url"],
            "title": beta2["title"],
            "kind": "feed",
            "authority": "official",
            "product": "orbot",
            "prerelease": True,
            "tag_enriched": True,
            "published_at": beta2["published_at"],
            "updated_at": beta2["updated_at"],
            "labels": [],
            "passages": [{"id": "S1:P1", "text": beta2["content"]}],
        }],
        "missing_sources": [],
        "truncated": False,
    }
    pre_cand = {
        "title": "Orbot 17.9.9-BETA-2 pre-release posted",
        "summary": "Orbot 17.9.9-BETA-2 pre-release includes an initial beta build.",
        "why_it_matters": "",
        "category": "release",
        "tags": ["release"],
        "confidence": "confirmed",
        "state": "released",
        "products": ["orbot"],
    }
    assert "release_state" in review.final_holds(
        pre_cand,
        {"packet": pre_pkt, "payload": {"editorial_kind": "feed"}, "row": {"payload": json.dumps(beta2)}},
    )
    assert "confirmed_source" in review.final_holds(
        {**pre_cand, "state": "tagged"},
        {"packet": pre_pkt, "payload": {"editorial_kind": "feed"}, "row": {"payload": json.dumps(beta2)}},
    )
    assert review.final_holds(
        {**pre_cand, "confidence": "reported", "state": "tagged"},
        {"packet": pre_pkt, "payload": {"editorial_kind": "feed"}, "row": {"payload": json.dumps(beta2)}},
    ) == []

    # Verify consecutive pre-releases consolidate into the same story while final stable stays separate.
    with store_mod.Store(tmp_path / "prerelease.sqlite3") as st:
        first_draft = analysis(
            title="Orbot 17.9.9 pre-release series begins with BETA-2",
            summary="Orbot 17.9.9-BETA-2 was posted for testing.",
            why_it_matters="",
            category="release",
            tags=["release"],
            confidence="reported",
            state="tagged",
            products=["orbot"],
            evidence=["Initial beta build."],
        )
        first_story = seed_story(st, beta2, first_draft, at=beta2["updated_at"])
        rc3_row = pending(st, rc3, at=rc3["updated_at"], ready=rc3["updated_at"])
        associated_story, how = candidate_mod.associate(st.db, rc3_row)
        assert associated_story is not None and associated_story["id"] == first_story["id"] and how == "cluster"

        stable_row = pending(st, stable, at=stable["updated_at"], ready=stable["updated_at"])
        stable_assoc, _ = candidate_mod.associate(st.db, stable_row)
        assert stable_assoc is None


def test_stored_literal_tag_auto_upgrade_and_stub_replacement(tmp_path, monkeypatch):
    """Auto-upgrade stored GitLab tags on 304, mark unenrichable ones checked, and replace stub stories in place."""
    cfg = make_config(tmp_path)
    project = "tpo/anti-censorship/pluggable-transports/snowflake"
    enc_project = "tpo%2Fanti-censorship%2Fpluggable-transports%2Fsnowflake"
    feed_url = f"https://gitlab.torproject.org/{project}/-/tags?format=atom"
    tags_api = f"https://gitlab.torproject.org/api/v4/projects/{enc_project}/repository/tags?per_page=15"
    cfg["sources"] = [{
        "id": "snowflake-tags",
        "name": "Snowflake Tags",
        "website_url": f"https://gitlab.torproject.org/{project}/-/tags",
        "kind": "tag",
        "url": feed_url,
        "fallback_urls": [],
        "product": "snowflake",
        "authority": "official",
        "enabled": True,
        "interval_seconds": 300,
        "max_pages": 2,
        "max_items": 10,
    }]

    tag1_url = f"https://gitlab.torproject.org/{project}/-/tags/v2.15.4"
    tag2_url = f"https://gitlab.torproject.org/{project}/-/tags/v2.15.0"
    tag1 = tag(
        source_id="snowflake-tags",
        product="snowflake",
        url=tag1_url,
        title="v2.15.4",
        content="v2.15.4",
        published_at="2026-11-08T10:00:00Z",
        updated_at="2026-11-08T10:00:00Z",
    )
    tag2 = tag(
        source_id="snowflake-tags",
        product="snowflake",
        url=tag2_url,
        title="v2.15.0",
        content="v2.15.0",
        published_at="2026-11-07T10:00:00Z",
        updated_at="2026-11-07T10:00:00Z",
    )

    with store_mod.Store(cfg["storage"]["database"]) as st:
        stub_story = seed_story(st, tag1, analyze.tag_notice(tag1), at=tag1["published_at"])
        assert util.is_literal_tag_stub_story(stub_story) is True
        assert util.is_literal_tag_stub_story({**stub_story, "state": "released"}) is False

        # Second tag published or ignored earlier with no upstream notes.
        assert st.ingest(dict(tag2), "2026-11-07T11:00:00Z") is True
        with st.db:
            st.db.execute("UPDATE items SET status='ignored' WHERE url=?", (tag2_url,))
        st.source_success(cfg["sources"][0], {"url": feed_url}, "2026-11-08T12:00:00Z", schedule_from="2026-11-08T12:00:00Z")

        # Verify unenriched_tag_items finds both within lookback.
        unenriched = st.unenriched_tag_items("snowflake-tags", "2026-11-01T00:00:00Z")
        assert {it["title"] for it in unenriched} == {"v2.15.4", "v2.15.0"}

        # Simulate 304 Not Modified on feed + 200 on tags API where v2.15.4 now has release notes and v2.15.0 has none.
        tags_json = json.dumps([
            {
                "name": "v2.15.4",
                "message": "Tag v2.15.4",
                "release": {"description": "Created using the release-cli\nFixes WebRTC broker queue stall under load."},
            },
            {"name": "v2.15.0", "message": "Bump version to v2.15.0", "release": None},
        ]).encode("utf-8")
        client = _FakeRouteClient({
            feed_url: _FakeHttpResponse(feed_url, b"", status=304),
            tags_api: _FakeHttpResponse(tags_api, tags_json, status=200),
        })
        monkeypatch.setattr(cli, "HttpClient", lambda _http: client)
        monkeypatch.setattr(cli, "now_iso", lambda: "2026-11-10T12:00:00Z")

        upgraded_draft = {
            "publish": True,
            "title": "Snowflake v2.15.4 fixes WebRTC broker queue stall",
            "summary": "The Snowflake v2.15.4 tag fixes a WebRTC broker queue stall under load.",
            "why_it_matters": "",
            "category": "release",
            "priority": "normal",
            "confidence": "confirmed",
            "state": "tagged",
            "products": ["snowflake"],
            "tags": ["release"],
            "evidence": ["Fixes WebRTC broker queue stall under load."],
        }
        monkeypatch.setattr(cli, "Analyzer", lambda *_a, **_kw: Writer(upgraded_draft))
        monkeypatch.setattr(cli, "Reviewer", lambda *_a, **_kw: Reviewer(verdict()))

        report = cli.run(cfg, st)
        assert report["sources_ok"] == 1
        assert report["items_changed"] == 1
        assert report["analyzed"] == 1

        # Stub story was replaced in place preserving id and published_at.
        stories = st.stories(5)
        assert len(stories) == 1
        replaced = stories[0]
        assert replaced["id"] == stub_story["id"]
        assert replaced["published_at"] == stub_story["published_at"]
        assert replaced["title"] == "Snowflake v2.15.4 fixes WebRTC broker queue stall"
        assert replaced["confidence"] == "confirmed"
        assert util.is_literal_tag_stub_story(replaced) is False

        # v2.15.0 had no notes/commits -> marked tag_enrich_checked without resetting status or triggering re-analysis.
        row2 = st.db.execute("SELECT status, payload FROM items WHERE url=?", (tag2_url,)).fetchone()
        assert row2["status"] == "ignored"
        assert json.loads(row2["payload"]).get("tag_enrich_checked") is True
        assert st.unenriched_tag_items("snowflake-tags", "2026-11-01T00:00:00Z") == []


def test_infer_story_products_and_normalize_editorial_labels():
    """Infer concrete software slugs and drop redundant `network` fallback while preserving explicit mixes."""
    ac_source = {
        "url": "https://gitlab.torproject.org/tpo/anti-censorship/team/-/issues/150",
        "product": "network",
        "title": "Snowflake proxy WebRTC handshake stall",
        "content": "Snowflake proxies stall on NAT traversal.",
    }
    assert util.infer_story_products(
        ["network"],
        sources=[ac_source],
        title="Snowflake proxy WebRTC handshake stall",
    ) == ["snowflake"]

    # Explicit title inference when source product is generic "network" and URL has no slug.
    assert util.infer_story_products(
        ["network"],
        sources=[{"url": "https://lists.torproject.org/m/1/", "product": "network"}],
        title="Tor Browser 16.0 addresses startup regression",
    ) == ["tor-browser"]
    assert util.infer_story_products(
        ["network"],
        sources=[{"url": "https://blog.torproject.org/survey/", "product": "network"}],
        title="Tor Project 2026 user survey opens",
    ) == ["network"]

    # Do not pollute stories that already identify their concrete product.
    assert util.infer_story_products(
        ["snowflake"],
        sources=[{"url": "https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/issues/999"}],
        title="Snowflake 1.4.2 fails when launched from Arti",
    ) == ["snowflake"]

    # _normalize_editorial_labels applies infer_story_products and cleans ["network"] -> ["snowflake"].
    draft = analysis(products=["network"], title="Snowflake proxy WebRTC handshake stall")
    schema = copy.deepcopy(analyze.SCHEMA)
    analyze._normalize_editorial_labels(draft, ac_source, schema)
    assert draft["products"] == ["snowflake"]

    # render.prepare_story infers software from title when products only had ["network"].
    prepared = render.prepare_story({
        "id": "story_infer_01",
        "title": "WebTunnel bridge setup guide updated",
        "summary": "Operators can review updated WebTunnel bridge instructions.",
        "why_it_matters": "",
        "category": "network",
        "priority": "normal",
        "confidence": "reported",
        "state": "developing",
        "products": ["network"],
        "tags": ["network"],
        "sources": [{"url": "https://lists.torproject.org/m/99/", "title": "Thread"}],
        "published_at": DATE,
        "updated_at": DATE,
    })
    assert prepared["products"] == ["network", "webtunnel"]


def test_dirauth_category_story_on_tpo_core_with_community_authority():
    """Classify tpo/core auth_dirs.inc and authority OrPort/DirPort tickets even with community authority."""
    auth_dirs_issue = {
        "kind": "gitlab_issue",
        "authority": "community",
        "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/42999",
        "title": "Update directory configuration",
        "content": "Updates src/app/config/auth_dirs.inc for maatuska.",
        "labels": [],
    }
    port_issue = {
        "kind": "gitlab_mr",
        "authority": "community",
        "url": "https://gitlab.torproject.org/tpo/core/tor/-/merge_requests/2999",
        "title": "Update port configuration",
        "content": "Updates maatuska OrPort from 80 to 443.",
        "labels": [],
    }
    assert util.is_dirauth_category_story([auth_dirs_issue]) is True
    assert util.is_dirauth_category_story([port_issue]) is True

    # Community mailing-list posts mentioning fallback_dirs.inc or "My relay" OrPort stay False.
    list_fallback = {
        "kind": "feed",
        "authority": "community",
        "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/FB9/",
        "title": "[tor-relays] Question about fallback_dirs.inc updates",
        "content": "How often is fallback_dirs.inc updated?",
        "labels": [],
    }
    list_my_relay = {
        "kind": "feed",
        "authority": "community",
        "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/OR9/",
        "title": "[tor-relays] My relay OrPort unreachable",
        "content": "My relay OrPort cannot reach maatuska.",
        "labels": [],
    }
    assert util.is_dirauth_category_story([list_fallback]) is False
    assert util.is_dirauth_category_story([list_my_relay]) is False


def test_github_short_notes_unversioned_compare_and_4part_clustering():
    """Preserve short Atom notes, skip compare for unversioned bare tags, and keep 4-part prereleases distinct."""
    feed_url = "https://github.com/guardianproject/orbot-android/releases.atom"
    rel_api = "https://api.github.com/repos/guardianproject/orbot-android/releases?per_page=15"
    tag_base = "https://github.com/guardianproject/orbot-android/releases/tag"

    xml_body = _gh_releases_atom(
        (f"{tag_base}/17.9.9", "Orbot 17.9.9", "2026-11-11T12:00:00Z", "Fixes startup."),
        (f"{tag_base}/nightly-20261110", "nightly-20261110", "2026-11-10T12:00:00Z", "No content."),
    )
    releases_json = json.dumps([
        {"tag_name": "17.9.9", "prerelease": False, "body": "Longer API body that should not replace concise Atom note."},
    ]).encode("utf-8")
    client = _FakeRouteClient({
        feed_url: _FakeHttpResponse(feed_url, xml_body),
        rel_api: _FakeHttpResponse(rel_api, releases_json),
    })
    out = collect._feed(client, _orbot_source(), feed_url, {}, _feed_settings(), DATE)
    by_title = {it["title"]: it for it in out["items"]}
    assert by_title["Orbot 17.9.9"]["content"] == "Fixes startup."
    assert by_title["Orbot 17.9.9"].get("tag_enriched") is not True
    assert by_title["nightly-20261110"]["github_bare_tag"] is True
    assert not any("/compare/" in c for c in client.calls)

    # Four-part GitHub prerelease series remain distinct; stable promotion titles stay non-prerelease.
    rc16 = {
        "url": "https://github.com/torproject/tor/releases/tag/tor-0.4.9.16-rc1",
        "title": "tor-0.4.9.16-rc1",
        "kind": "feed",
        "authority": "official",
    }
    rc17 = {**rc16, "url": "https://github.com/torproject/tor/releases/tag/tor-0.4.9.17-rc1", "title": "tor-0.4.9.17-rc1"}
    assert util.story_cluster(rc16) == "prerelease:github:torproject/tor:0.4.9.16"
    assert util.story_cluster(rc17) == "prerelease:github:torproject/tor:0.4.9.17"

    promote = {
        "url": "https://github.com/guardianproject/orbot-android/releases/tag/17.9.9",
        "title": "Orbot 17.9.9: promote beta to stable",
        "kind": "feed",
        "authority": "official",
        "prerelease": False,
    }
    assert util.is_github_prerelease_item(promote) is False
    assert util.should_confirm_official_feed({**promote, "content": "Promotes 17.9.9 to stable."}) is True


def test_github_failed_lookup_preserves_existing_enrichment_on_unchanged_revision(tmp_path):
    """Preserve previously stored GitHub release notes/prerelease flag when /releases fails at same updated_at."""
    feed_url = "https://github.com/guardianproject/orbot-android/releases.atom"
    rel_api = "https://api.github.com/repos/guardianproject/orbot-android/releases?per_page=15"
    tag_url = "https://github.com/guardianproject/orbot-android/releases/tag/17.9.9-BETA-3"
    xml_body = _gh_releases_atom((tag_url, "17.9.9-BETA-3", "2026-11-12T10:00:00Z", "No content."))

    with store_mod.Store(tmp_path / "gh_preserve.sqlite3") as st:
        ok_client = _FakeRouteClient({
            feed_url: _FakeHttpResponse(feed_url, xml_body),
            rel_api: _FakeHttpResponse(rel_api, json.dumps([
                {"tag_name": "17.9.9-BETA-3", "prerelease": True, "body": "Fixes crash on Android 15."},
            ]).encode("utf-8")),
        })
        first = collect._feed(ok_client, _orbot_source(), feed_url, {}, _feed_settings(), DATE)
        assert st.ingest(first["items"][0], DATE) is True
        item_id = first["items"][0]["id"]

        fail_client = _FakeRouteClient({
            feed_url: _FakeHttpResponse(feed_url, xml_body),
            rel_api: collect.FetchError("temporary API outage"),
        })
        second = collect._feed(fail_client, _orbot_source(), feed_url, {}, _feed_settings(), DATE)
        assert second["items"][0].get("_tag_enrichment_failed") is True
        assert st.ingest(second["items"][0], DATE) is False

        row = st.db.execute("SELECT payload FROM items WHERE id=?", (item_id,)).fetchone()
        assert row is not None
        stored = json.loads(row["payload"])
        assert stored["prerelease"] is True
        assert stored["tag_enriched"] is True
        assert "Fixes crash on Android 15." in stored["content"]
        assert "_tag_enrichment_failed" not in stored

        # Also preserve github_bare_tag=True when a subsequent /releases lookup fails at the same updated_at.
        bare_atom = _gh_releases_atom((
            "https://github.com/guardianproject/orbot-android/releases/tag/bare-only-tag",
            "bare-only-tag",
            "2026-11-12T10:00:00Z",
            "No content.",
        ))
        bare_ok = collect._feed(
            _FakeRouteClient({
                feed_url: _FakeHttpResponse(feed_url, bare_atom),
                rel_api: _FakeHttpResponse(rel_api, json.dumps([]).encode("utf-8")),
            }),
            _orbot_source(),
            feed_url,
            {},
            _feed_settings(),
            DATE,
        )
        assert bare_ok["items"][0]["github_bare_tag"] is True
        assert st.ingest(bare_ok["items"][0], DATE) is True
        bare_id = bare_ok["items"][0]["id"]

        bare_fail = collect._feed(
            _FakeRouteClient({
                feed_url: _FakeHttpResponse(feed_url, bare_atom),
                rel_api: collect.FetchError("temporary API outage"),
            }),
            _orbot_source(),
            feed_url,
            {},
            _feed_settings(),
            DATE,
        )
        assert bare_fail["items"][0].get("_tag_enrichment_failed") is True
        assert st.ingest(bare_fail["items"][0], DATE) is False
        bare_stored = json.loads(st.db.execute("SELECT payload FROM items WHERE id=?", (bare_id,)).fetchone()["payload"])
        assert bare_stored["github_bare_tag"] is True
        assert "_tag_enrichment_failed" not in bare_stored


def test_mixed_packet_prerelease_and_issue_excludes_released_and_retired_key_precedence(tmp_path):
    """Exclude `released` on mixed prerelease+issue packets and keep retired cluster aliases ahead of prereleases."""
    gh_pre = {
        "source_id": "orbot-android-releases",
        "kind": "feed",
        "authority": "official",
        "product": "orbot",
        "url": "https://github.com/guardianproject/orbot-android/releases/tag/17.9.9-RC-3-tor-0.4.9.17",
        "title": "17.9.9-RC-3-tor-0.4.9.17",
        "content": "Release notes for 17.9.9-RC-3-tor-0.4.9.17:\nFixes timeout.",
        "published_at": DATE,
        "updated_at": DATE,
        "labels": [],
        "prerelease": True,
        "tag_enriched": True,
    }
    gl_issue = {
        "source_id": "tb-issues",
        "kind": "gitlab_issue",
        "authority": "community",
        "product": "tor-browser",
        "url": "https://gitlab.torproject.org/tpo/applications/tor-browser/-/issues/44001",
        "title": "Related connectivity issue",
        "content": "Tracking follow-up connectivity testing.",
        "published_at": DATE,
        "updated_at": DATE,
        "labels": [],
    }
    limits = llm.label_limits([gh_pre, gl_issue])
    assert "released" not in limits["state"]
    assert "tagged" in limits["state"]
    assert "confirmed" not in limits["confidence"]

    with store_mod.Store(tmp_path / "retired_pre.sqlite3") as st:
        base = seed_story(st, {**gl_issue, "id": "base001"}, analysis(title="Base story"))
        other_pre = seed_story(
            st,
            {
                **gh_pre,
                "id": "other001",
                "url": "https://github.com/guardianproject/orbot-android/releases/tag/17.9.9-RC-1",
                "title": "17.9.9-RC-1",
            },
            analysis(title="Active prerelease story"),
        )
        rc2_item = {
            **gh_pre,
            "url": "https://github.com/guardianproject/orbot-android/releases/tag/17.9.9-RC-2",
            "title": "17.9.9-RC-2",
        }
        rc2_cluster = util.item_cluster(rc2_item)
        st.db.execute(
            "INSERT INTO story_aliases(story_id, cluster_key, survivor_id, reason, created_at) VALUES(?,?,?,?,?)",
            ("ret_rc2_01", rc2_cluster, base["id"], "merged in test", DATE),
        )
        st.db.commit()
        row = {
            "id": "rc2_new",
            "cluster_key": rc2_cluster,
            "payload": json.dumps(rc2_item),
        }
        assoc_story, _how = candidate_mod.associate(st.db, row)
        assert assoc_story is not None and assoc_story["id"] == base["id"]
        assert assoc_story["id"] != other_pre["id"]


def test_gitlab_stored_tag_retry_direct_lookup_and_compare_cap(tmp_path):
    """Keep invalid compare results retryable, look up older tags directly, and mark only completed checks."""
    feed_url = "https://gitlab.torproject.org/tpo/core/arti/-/tags"
    tags_api = "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/tags?per_page=15"
    settings = {"content_chars": 4000}

    def _tag_item(iid: str, name: str) -> dict:
        return {
            "id": iid,
            "source_id": "arti-tags",
            "kind": "tag",
            "url": f"https://gitlab.torproject.org/tpo/core/arti/-/tags/{name}",
            "title": name,
            "content": name,
            "updated_at": DATE,
            "published_at": DATE,
        }

    # Invalid commits field stays retryable; empty commits: [] marks checked; absent tag uses direct lookup.
    tags_page = [{"name": f"arti-v2.0.{i}", "message": ""} for i in range(15, 0, -1)]
    items = [
        _tag_item("id_bad", "arti-v2.0.15"),
        _tag_item("id_empty", "arti-v2.0.14"),
        _tag_item("id_old", "arti-v1.9.0"),
        _tag_item("id_missing", "arti-v1.8.0"),
    ]
    routes = {
        tags_api: _FakeHttpResponse(tags_api, json.dumps(tags_page).encode("utf-8")),
        "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/compare?from=arti-v2.0.14&to=arti-v2.0.15": _FakeHttpResponse(
            "cmp_bad", json.dumps({"commits": "invalid"}).encode("utf-8")
        ),
        "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/compare?from=arti-v2.0.13&to=arti-v2.0.14": _FakeHttpResponse(
            "cmp_empty", json.dumps({"commits": []}).encode("utf-8")
        ),
        "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/tags/arti-v1.9.0": _FakeHttpResponse(
            "direct_old", json.dumps({"name": "arti-v1.9.0", "message": "Release arti 1.9.0", "release": {"description": "Backports security fix."}}).encode("utf-8")
        ),
        "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/tags/arti-v1.8.0": collect.FetchError("404"),
    }
    upgraded, checked_ids = collect.enrich_stored_gitlab_tags(_FakeRouteClient(routes), feed_url, items, settings)
    assert [u["id"] for u in upgraded] == ["id_old"]
    assert checked_ids == ["id_empty"]

    # Partial batch hitting compare cap marks completed empty items and leaves skipped tail items unchecked.
    cap_tags = [{"name": f"arti-v3.0.{i}", "message": ""} for i in range(7, -1, -1)]
    cap_items = [_tag_item(f"cap_{i}", f"arti-v3.0.{i}") for i in range(7, 0, -1)]
    cap_routes: dict[str, object] = {tags_api: _FakeHttpResponse(tags_api, json.dumps(cap_tags).encode("utf-8"))}
    for i in range(7, 1, -1):
        u = f"https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/compare?from=arti-v3.0.{i-1}&to=arti-v3.0.{i}"
        cap_routes[u] = _FakeHttpResponse(u, json.dumps({"commits": []}).encode("utf-8"))
    _, cap_checked = collect.enrich_stored_gitlab_tags(_FakeRouteClient(cap_routes), feed_url, cap_items, settings)
    assert cap_checked == ["cap_7", "cap_6", "cap_5", "cap_4", "cap_3"]

    # Store.unenriched_tag_items SQL predicate filters cleanly and skips damaged JSON rows.
    with store_mod.Store(tmp_path / "tag_sql.sqlite3") as st:
        good_tag = _tag_item("sql_tag_1", "arti-v3.0.7")
        st.ingest(good_tag, DATE)
        st.db.execute(
            "INSERT INTO items(id,url,source_id,payload,content_hash,cluster_key,first_seen,last_seen,status) VALUES(?,?,?,?,?,?,?,?,?)",
            ("damaged_row", "https://example.com/bad", "arti-tags", "{not-json", "h", "c", DATE, DATE, "pending"),
        )
        pending_items = st.unenriched_tag_items("arti-tags", "2026-01-01T00:00:00Z")
        assert [it["id"] for it in pending_items] == [good_tag["id"]]


def test_underscore_prerelease_tag_and_truncated_github_releases_lookup():
    """Extract underscore-delimited prerelease versions and verify /releases/tags/{tag} fallback on truncated pages."""
    underscore_item = {
        "url": "https://github.com/guardianproject/orbot-android/releases/tag/orbot_17.9.9-RC1-tor-0.4.9.17",
        "title": "orbot_17.9.9-RC1-tor-0.4.9.17",
        "kind": "feed",
        "authority": "official",
    }
    assert util.story_cluster(underscore_item) == "prerelease:github:guardianproject/orbot-android:17.9.9"

    feed_url = "https://github.com/guardianproject/orbot-android/releases.atom"
    rel_api = "https://api.github.com/repos/guardianproject/orbot-android/releases?per_page=15"
    tag_base = "https://github.com/guardianproject/orbot-android/releases/tag"
    rel_tag_api = "https://api.github.com/repos/guardianproject/orbot-android/releases/tags"

    # Full page of 15 newer releases excludes older tags; lookup within budget resolves them safely.
    releases_15 = [
        {"tag_name": f"18.0.{i}", "prerelease": False, "body": f"Release 18.0.{i}"}
        for i in range(15, 0, -1)
    ]
    xml_body = _gh_releases_atom(
        (f"{tag_base}/17.8.0", "Orbot 17.8.0", "2026-11-05T10:00:00Z", "No content."),
        (f"{tag_base}/old-bare-tag", "old-bare-tag", "2026-11-04T10:00:00Z", "No content."),
        (f"{tag_base}/17.7.0", "Orbot 17.7.0", "2026-11-03T10:00:00Z", "No content."),
        (f"{tag_base}/17.6.0", "Orbot 17.6.0", "2026-11-02T10:00:00Z", "No content."),
    )
    client = _FakeRouteClient({
        feed_url: _FakeHttpResponse(feed_url, xml_body),
        rel_api: _FakeHttpResponse(rel_api, json.dumps(releases_15).encode("utf-8")),
        f"{rel_tag_api}/17.8.0": _FakeHttpResponse(
            "rel_17_8_0",
            json.dumps({"tag_name": "17.8.0", "prerelease": False, "body": "Older stable release notes."}).encode("utf-8"),
        ),
        f"{rel_tag_api}/old-bare-tag": collect.FetchError("not found", status=404),
        f"{rel_tag_api}/17.7.0": collect.FetchError("server error", status=500, retryable=True),
        # 17.6.0 is beyond budget (api_calls == 3) so it must not be called or marked bare.
    })
    out = collect._feed(client, _orbot_source(), feed_url, {}, _feed_settings(), DATE)
    by_title = {it["title"]: it for it in out["items"]}

    old_stable = by_title["Orbot 17.8.0"]
    assert "github_bare_tag" not in old_stable
    assert old_stable["prerelease"] is False
    assert old_stable["tag_enriched"] is True
    assert "Older stable release notes." in old_stable["content"]

    assert by_title["old-bare-tag"]["github_bare_tag"] is True
    assert "github_bare_tag" not in by_title["Orbot 17.7.0"]
    assert "github_bare_tag" not in by_title["Orbot 17.6.0"]


def test_gitlab_stored_tag_failure_rotation_prevents_starvation(tmp_path):
    """Rotate failing stored GitLab tags behind unattempted tags so later entries enrich on the next poll."""
    feed_url = "https://gitlab.torproject.org/tpo/core/arti/-/tags"
    tags_api = "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/tags?per_page=15"
    settings = {"content_chars": 4000}

    with store_mod.Store(tmp_path / "rotate.sqlite3") as st:
        base_ts = "2026-11-1"
        tags_page = [{"name": f"arti-v4.0.{i}", "message": ""} for i in range(7, -1, -1)]
        created_ids: list[str] = []
        # Store 6 pending tags newest -> oldest: v4.0.7 .. v4.0.2
        for idx, ver in enumerate(range(7, 1, -1)):
            ts = f"{base_ts}{7 - idx}T12:00:00Z"
            item = tag(
                source_id="arti-tags",
                url=f"https://gitlab.torproject.org/tpo/core/arti/-/tags/arti-v4.0.{ver}",
                title=f"arti-v4.0.{ver}",
                content=f"arti-v4.0.{ver}",
                published_at=ts,
                updated_at=ts,
            )
            st.ingest(item, ts)
            created_ids.append(item["id"])

        pending_poll1 = st.unenriched_tag_items("arti-tags", "2026-01-01T00:00:00Z")
        assert [it["title"] for it in pending_poll1] == [f"arti-v4.0.{v}" for v in range(7, 1, -1)]

        # First 5 tags hit compare errors on poll 1; tag #6 (arti-v4.0.2) is skipped at budget cap.
        routes_poll1: dict[str, object] = {tags_api: _FakeHttpResponse(tags_api, json.dumps(tags_page).encode("utf-8"))}
        for ver in range(7, 2, -1):
            cmp_u = f"https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/compare?from=arti-v4.0.{ver-1}&to=arti-v4.0.{ver}"
            routes_poll1[cmp_u] = collect.FetchError("upstream error", status=502, retryable=True)

        upgraded1, checked1, failed1 = collect.enrich_stored_gitlab_tags_with_retries(
            _FakeRouteClient(routes_poll1), feed_url, pending_poll1, settings
        )
        assert upgraded1 == [] and checked1 == []
        assert failed1 == created_ids[:5]

        # Bump failed attempts without marking checked, so tag #6 rotates to the front on poll 2.
        st.mark_tag_enrich_failed(failed1, DATE)
        pending_poll2 = st.unenriched_tag_items("arti-tags", "2026-01-01T00:00:00Z")
        assert pending_poll2[0]["title"] == "arti-v4.0.2"
        assert {it["title"]: it.get("tag_enrich_attempts", 0) for it in pending_poll2} == {
            "arti-v4.0.2": 0,
            **{f"arti-v4.0.{v}": 1 for v in range(7, 2, -1)},
        }

        # On poll 2, tag #6 (arti-v4.0.2) runs first and upgrades cleanly.
        routes_poll2: dict[str, object] = {
            tags_api: _FakeHttpResponse(tags_api, json.dumps(tags_page).encode("utf-8")),
            "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/compare?from=arti-v4.0.1&to=arti-v4.0.2": _FakeHttpResponse(
                "cmp_2", json.dumps({"commits": [{"title": "Stabilize circuit pool"}]}).encode("utf-8")
            ),
        }
        upgraded2, _, _ = collect.enrich_stored_gitlab_tags_with_retries(
            _FakeRouteClient(routes_poll2), feed_url, pending_poll2, settings
        )
        assert [u["title"] for u in upgraded2] == ["arti-v4.0.2"]
        assert upgraded2[0]["tag_enriched"] is True


def test_uppercase_v_prerelease_cluster_and_gitlab_tags_api_failure_preservation(tmp_path):
    """Cluster uppercase V-prefixed prereleases identically and keep stored GitLab tag notes on tags API failures."""
    for ver in ("V1.2.3-RC1", "V1.2.3-RC2"):
        assert util.story_cluster({
            "url": f"https://github.com/guardianproject/orbot-android/releases/tag/{ver}",
            "title": ver,
            "kind": "feed",
            "authority": "official",
        }) == "prerelease:github:guardianproject/orbot-android:1.2.3"

    feed_url = "https://gitlab.torproject.org/tpo/core/arti/-/tags"
    tags_api = "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/tags?per_page=15"
    tag_source = {
        "id": "arti-tags",
        "kind": "tag",
        "product": "arti",
        "authority": "official",
        "url": feed_url,
        "max_items": 10,
    }
    atom_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Tags</title>
  <entry>
    <id>tag:gitlab,2026:arti-v4.1.0</id>
    <link rel="alternate" type="text/html" href="https://gitlab.torproject.org/tpo/core/arti/-/tags/arti-v4.1.0"/>
    <title>arti-v4.1.0</title>
    <updated>2026-11-12T10:00:00Z</updated>
    <content type="text">arti-v4.1.0</content>
  </entry>
</feed>
""".encode("utf-8")

    with store_mod.Store(tmp_path / "gl_preserve.sqlite3") as st:
        ok_client = _FakeRouteClient({
            feed_url: _FakeHttpResponse(feed_url, atom_xml),
            tags_api: _FakeHttpResponse(tags_api, json.dumps([
                {"name": "arti-v4.1.0", "message": "Release arti 4.1.0", "release": {"description": "Fixes relay guard selection."}},
            ]).encode("utf-8")),
        })
        first = collect._feed(ok_client, tag_source, feed_url, {}, _feed_settings(), DATE)
        assert st.ingest(first["items"][0], DATE) is True
        item_id = first["items"][0]["id"]

        fail_client = _FakeRouteClient({
            feed_url: _FakeHttpResponse(feed_url, atom_xml),
            tags_api: collect.FetchError("temporary tags API outage", status=503, retryable=True),
        })
        second = collect._feed(fail_client, tag_source, feed_url, {}, _feed_settings(), DATE)
        assert second["items"][0].get("_tag_enrichment_failed") is True
        assert st.ingest(second["items"][0], DATE) is False

        row = st.db.execute("SELECT payload FROM items WHERE id=?", (item_id,)).fetchone()
        assert row is not None
        stored = json.loads(row["payload"])
        assert stored["tag_enriched"] is True
        assert "Fixes relay guard selection." in stored["content"]
        assert "_tag_enrichment_failed" not in stored
