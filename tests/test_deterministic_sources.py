"""Tests for deterministic source extraction, identifiers, prereleases, tag enrichment, and collector lookbacks."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from helpers import (
    DATE,
    LATER,
    ApprovingReviewer,
    FakeClient,
    Reviewer,
    Writer,
    analysis,
    item,
    make_config,
    make_doctor_config,
    pending,
    public_dns,
    queued_row,
    response,
    run_gate,
    seed_story,
    source,
    tag,
    verdict,
    write_toml,
)
from onionflash import analyze, candidate, candidate as candidate_mod, cli, collect, config, doctor, editorial, llm, render, review, review_gate, source_packet, store as store_mod, util
from onionflash.config import DEFAULTS, load_config, source_target_table
from onionflash.deterministic.sources import cve_ids, trove_ids
from onionflash.store import Store
from onionflash.transport import FetchError, HttpClient
from onionflash.util import after

EXAMPLE_TOML = (Path(__file__).resolve().parents[1] / "config.example.toml").read_text(encoding="utf-8")


def _h1_node(
    report_id: int,
    *,
    title: str = "Relay descriptor issue",
    disclosed_at: str | None = "2026-11-08T10:00:00Z",
    activity_at: str | None = "2026-11-09T12:00:00Z",
):
    return {
        "id": f"doc-{report_id}",
        "severity_rating": "high",
        "cve_ids": [],
        "latest_disclosable_activity_at": activity_at,
        "disclosed": True,
        "report": {
            "id": str(report_id),
            "title": title,
            "url": f"https://hackerone.com/reports/{report_id}",
            "disclosed_at": disclosed_at,
            "substate": "resolved",
            "report_generated_content": {"hacktivity_summary": "Bounded summary."},
        },
    }


def _h1_source(**overrides):
    defaults = {"max_pages": 4, "max_items": 50, **overrides}
    return source(
        id="h1-torproject",
        kind="hackerone",
        authority="hackerone",
        hackerone_team="torproject",
        url="https://hackerone.com/graphql",
        website_url="https://hackerone.com/torproject/hacktivity",
        **defaults,
    )


def test_hackerone_missing_activity_timestamp_does_not_stop_pagination():
    """Do not set `reached_cutoff` when `latest_disclosable_activity_at` is missing."""
    offsets_seen: list[int] = []

    def _handle(request: httpx.Request) -> httpx.Response:
        offset = json.loads(request.content)["variables"]["from"]
        offsets_seen.append(offset)
        if offset == 0:
            page1 = [
                _h1_node(100001 + i, activity_at="2026-11-09T12:00:00Z", disclosed_at="2026-11-08T10:00:00Z")
                for i in range(24)
            ]
            # Missing activity_at falls back to older disclosed_at for record filtering,
            # but must not abort pagination for subsequent pages sorted by activity_at DESC.
            page1.append(_h1_node(100099, activity_at=None, disclosed_at="2026-09-01T00:00:00Z"))
            return httpx.Response(200, json={"data": {"search": {"total_count": 26, "nodes": page1}}})
        page2 = [_h1_node(200001, activity_at="2026-11-07T12:00:00Z", disclosed_at="2026-11-07T10:00:00Z")]
        return httpx.Response(200, json={"data": {"search": {"total_count": 26, "nodes": page2}}})

    with HttpClient(DEFAULTS["http"], transport=httpx.MockTransport(_handle), resolver=public_dns) as client:
        res = collect.collect_source(client, _h1_source(), {}, DEFAULTS["collection"], "2026-11-10T12:00:00Z")

    assert offsets_seen == [0, 25]
    assert len(res["items"]) == 25
    assert res["upstream_entries"] == 26
    assert res["cutoff_filtered"] == 1
    assert res["items"][-1]["url"] == "https://hackerone.com/reports/200001"


def test_hackerone_old_activity_timestamp_stops_pagination_and_keeps_newer_disclosed():
    """Stop pagination when non-empty `activity_ts < cutoff`, keeping nodes with `disclosed_ts >= cutoff`."""
    offsets_seen: list[int] = []

    def _handle(request: httpx.Request) -> httpx.Response:
        offset = json.loads(request.content)["variables"]["from"]
        offsets_seen.append(offset)
        page1 = [
            _h1_node(300001 + i, activity_at="2026-11-09T12:00:00Z", disclosed_at="2026-11-08T10:00:00Z")
            for i in range(23)
        ]
        # Non-empty activity_at < cutoff sets reached_cutoff, while recent disclosed_at keeps this node.
        page1.append(_h1_node(300090, activity_at="2026-09-01T00:00:00Z", disclosed_at="2026-11-09T00:00:00Z"))
        # Both timestamps < cutoff: counted in cutoff_filtered and skipped.
        page1.append(_h1_node(300091, activity_at="2026-09-01T00:00:00Z", disclosed_at="2026-09-01T00:00:00Z"))
        return httpx.Response(200, json={"data": {"search": {"total_count": 50, "nodes": page1}}})

    with HttpClient(DEFAULTS["http"], transport=httpx.MockTransport(_handle), resolver=public_dns) as client:
        res = collect.collect_source(client, _h1_source(), {}, DEFAULTS["collection"], "2026-11-10T12:00:00Z")

    assert offsets_seen == [0]
    assert len(res["items"]) == 24
    assert res["upstream_entries"] == 25
    assert res["cutoff_filtered"] == 1
    assert any(it["url"] == "https://hackerone.com/reports/300090" for it in res["items"])


def test_hackerone_partial_page_max_items_does_not_finalize_on_reached_cutoff():
    """Resume via cursor when `max_items` stops mid-page even if `reached_cutoff` was set earlier on that page."""
    nodes = [
        _h1_node(310001, activity_at="2026-09-01T00:00:00Z", disclosed_at="2026-11-09T00:00:00Z"),
        _h1_node(310002, activity_at="2026-11-09T12:00:00Z", disclosed_at="2026-11-08T10:00:00Z"),
        _h1_node(310003, activity_at="2026-11-09T11:00:00Z", disclosed_at="2026-11-09T01:00:00Z"),
        _h1_node(310004, activity_at="2026-09-01T00:00:00Z", disclosed_at="2026-11-09T02:00:00Z"),
    ]
    offsets_seen: list[int] = []

    def _handle(request: httpx.Request) -> httpx.Response:
        offset = json.loads(request.content)["variables"]["from"]
        offsets_seen.append(offset)
        return httpx.Response(200, json={"data": {"search": {"total_count": 4, "nodes": nodes[offset:]}}})

    src = _h1_source(max_pages=2, max_items=2)
    with HttpClient(DEFAULTS["http"], transport=httpx.MockTransport(_handle), resolver=public_dns) as client:
        with pytest.raises(collect.CollectionError, match="catching up") as caught:
            collect.collect_source(client, src, {}, DEFAULTS["collection"], "2026-11-10T12:00:00Z")
        assert caught.value.catching_up is True
        assert [it["url"] for it in caught.value.items] == [
            "https://hackerone.com/reports/310001",
            "https://hackerone.com/reports/310002",
        ]
        assert json.loads(caught.value.watermark)["offset"] == 2

        res2 = collect.collect_source(
            client, src, {"watermark": caught.value.watermark}, DEFAULTS["collection"], "2026-11-10T12:05:00Z"
        )
    assert offsets_seen == [0, 2]
    assert [it["url"] for it in res2["items"]] == [
        "https://hackerone.com/reports/310003",
        "https://hackerone.com/reports/310004",
    ]


@pytest.mark.parametrize("valid_days", [1, 14, 90])
def test_source_lookback_days_config_accepts_valid_bounds(tmp_path, valid_days):
    """Accept integer `lookback_days` overrides between 1 and 90 inclusive."""
    cfg_path = write_toml(
        tmp_path,
        f'[[sources]]\nid = "s"\nurl = "https://example.org/feed.xml"\nlookback_days = {valid_days}\n',
        with_source=False,
    )
    loaded = load_config(cfg_path)
    assert loaded["sources"][0]["lookback_days"] == valid_days


def test_source_lookback_days_omitted_stays_unset(tmp_path):
    """Leave `lookback_days` unset on source dicts when omitted from TOML."""
    cfg_path = write_toml(
        tmp_path,
        '[[sources]]\nid = "s"\nurl = "https://example.org/feed.xml"\n',
        with_source=False,
    )
    assert "lookback_days" not in load_config(cfg_path)["sources"][0]


@pytest.mark.parametrize("raw_val", ["0", "-1", "91", "true", "false", "14.5", '"30"'])
def test_source_lookback_days_config_rejects_invalid_values(tmp_path, raw_val):
    """Reject out-of-range, boolean, float, and string `lookback_days` on `[[sources]]`."""
    cfg_path = write_toml(
        tmp_path,
        f'[[sources]]\nid = "s"\nurl = "https://example.org/feed.xml"\nlookback_days = {raw_val}\n',
        with_source=False,
    )
    with pytest.raises(ValueError, match="Invalid source lookback_days"):
        load_config(cfg_path)


def test_source_lookback_days_rejected_for_metrics_timeline(tmp_path):
    """Reject `lookback_days` on `metrics_timeline` sources since snapshots use collection default."""
    cfg_path = write_toml(
        tmp_path,
        '[[sources]]\n'
        'id = "timeline"\n'
        'kind = "metrics_timeline"\n'
        'authority = "telemetry"\n'
        'url = "https://gitlab.example.org/api/v4/projects/644/repository/files/README.md?ref=master"\n'
        'website_url = "https://gitlab.example.org/group/timeline"\n'
        'lookback_days = 30\n',
        with_source=False,
    )
    with pytest.raises(ValueError, match="metrics_timeline sources do not support lookback_days"):
        load_config(cfg_path)


def test_per_source_lookback_days_and_cutoff_counts_across_collectors():
    """Honor per-source `lookback_days` and emit deterministic `upstream_entries` / `cutoff_filtered` counts."""
    started = "2026-11-25T12:00:00Z"

    # 1) Feed collector: 20-day-old entry is filtered at default 14d, kept with lookback_days=30; 304 reports 0/0.
    old_feed_xml = (
        b'<?xml version="1.0"?><rss version="2.0"><channel><title>Status</title>'
        b"<item><title>Recent</title><link>https://example.org/recent</link>"
        b"<pubDate>Sun, 22 Nov 2026 12:00:00 GMT</pubDate></item>"
        b"<item><title>Twenty days old</title><link>https://example.org/old20</link>"
        b"<pubDate>Thu, 05 Nov 2026 12:00:00 GMT</pubDate></item>"
        b"</channel></rss>"
    )
    res_default = collect.collect_source(
        FakeClient([response(old_feed_xml)]), source(), {}, DEFAULTS["collection"], started
    )
    assert [it["title"] for it in res_default["items"]] == ["Recent"]
    assert res_default["upstream_entries"] == 2
    assert res_default["cutoff_filtered"] == 1

    res_override = collect.collect_source(
        FakeClient([response(old_feed_xml)]), source(lookback_days=30), {}, DEFAULTS["collection"], started
    )
    assert [it["title"] for it in res_override["items"]] == ["Recent", "Twenty days old"]
    assert res_override["upstream_entries"] == 2
    assert res_override["cutoff_filtered"] == 0

    res_304 = collect.collect_source(
        FakeClient([response(b"", status=304)]),
        source(lookback_days=30),
        {"active_url": "https://example.org/feed.xml", "etag": '"v1"'},
        DEFAULTS["collection"],
        started,
    )
    assert res_304["items"] == []
    assert res_304["upstream_entries"] == 0
    assert res_304["cutoff_filtered"] == 0

    # 2) GitLab issue/MR collectors: cold start uses per-source lookback_days; watermark still wins.
    for kind in ("gitlab_issue", "gitlab_mr"):
        gl_client = FakeClient([response(b"[]")])
        gl_res = collect.collect_source(
            gl_client, source(kind=kind, lookback_days=60), {}, DEFAULTS["collection"], started
        )
        qs = parse_qs(urlsplit(gl_client.calls[0][1]).query)
        assert qs["updated_after"] == [after(-60 * 86400, started)]
        assert gl_res["upstream_entries"] == 0
        assert gl_res["cutoff_filtered"] == 0

        wm_client = FakeClient([response(b"[]")])
        collect.collect_source(
            wm_client,
            source(kind=kind, lookback_days=60),
            {"watermark": "2026-11-20T00:00:00Z"},
            DEFAULTS["collection"],
            started,
        )
        assert parse_qs(urlsplit(wm_client.calls[0][1]).query)["updated_after"] == ["2026-11-20T00:00:00Z"]

    # 3) HackerOne collector: 30-day-old node filtered at default 14d, collected with lookback_days=45.
    h1_payload = {
        "data": {
            "search": {
                "total_count": 1,
                "nodes": [
                    _h1_node(700001, activity_at="2026-10-26T12:00:00Z", disclosed_at="2026-10-26T12:00:00Z")
                ],
            }
        }
    }
    with HttpClient(
        DEFAULTS["http"],
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=h1_payload)),
        resolver=public_dns,
    ) as client:
        h1_default = collect.collect_source(client, _h1_source(), {}, DEFAULTS["collection"], started)
        h1_override = collect.collect_source(
            client, _h1_source(lookback_days=45), {}, DEFAULTS["collection"], started
        )
    assert h1_default["items"] == [] and h1_default["upstream_entries"] == 1 and h1_default["cutoff_filtered"] == 1
    assert len(h1_override["items"]) == 1 and h1_override["upstream_entries"] == 1 and h1_override["cutoff_filtered"] == 0

    # 4) Metrics timeline uncached snapshot counts all rows and cutoff-excluded rows; 304 reports 0/0.
    tl_url = "https://gitlab.example.org/api/v4/projects/644/repository/files/README.md?ref=master"
    tl_repo = "https://gitlab.example.org/group/timeline"
    tl_rev = "a" * 40
    tl_text = (
        "## Timeline\n\n"
        "|start date|end date|places|protocols|description|links|?  |\n"
        "|---|---|---|---|---|---|---|\n"
        "|2020-01-01|ongoing|cn||Historical network event|||\n"
        "|2026-11-24||ir||Recent network event|||\n"
    ).encode("utf-8")
    tl_record = {
        "encoding": "base64",
        "size": len(tl_text),
        "file_path": "README.md",
        "content_sha256": hashlib.sha256(tl_text).hexdigest(),
        "last_commit_id": tl_rev,
        "content": base64.b64encode(tl_text).decode("ascii"),
    }
    tl_commit = {"id": tl_rev, "committed_date": started}
    tl_src = source(kind="metrics_timeline", authority="telemetry", url=tl_url, website_url=tl_repo)

    tl_uncached = collect.collect_source(
        FakeClient([response(json.dumps(tl_record).encode(), {"etag": '"tl-v1"'}), response(json.dumps(tl_commit).encode())]),
        tl_src,
        {},
        DEFAULTS["collection"],
        started,
    )
    assert len(tl_uncached["items"]) == 1
    assert tl_uncached["items"][0]["title"] == "Recent network event"
    assert tl_uncached["upstream_entries"] == 2
    assert tl_uncached["cutoff_filtered"] == 1

    tl_304 = collect.collect_source(
        FakeClient([response(b"", status=304)]),
        tl_src,
        {"active_url": tl_url},
        DEFAULTS["collection"],
        DATE,
    )
    assert tl_304["items"] == []
    assert tl_304["upstream_entries"] == 0 and tl_304["cutoff_filtered"] == 0


def test_source_target_table_and_doctor_status_diagnostics(tmp_path):
    """Route consensus alert sources to `network_reports` in diagnostics and normal sources to `items`."""
    assert source_target_table({"id": "c", "alert_format": "consensus"}) == "network_reports"
    assert source_target_table({"id": "f", "kind": "feed"}) == "items"
    assert source_target_table({"id": "h", "kind": "hackerone"}) == "items"
    assert source_target_table({}) == "items"

    _, cfg = make_doctor_config(tmp_path, publish=False)
    with Store(cfg["storage"]["database"]) as store:
        st = doctor.status(store.db, cfg["sources"])
        assert st["target_table"] == "network_reports"
        assert st["reports"] == 0

        disabled_cfg = [{**cfg["sources"][0], "enabled": False}]
        st_disabled = doctor.status(store.db, disabled_cfg)
        assert st_disabled["target_table"] == "network_reports"
        assert st_disabled["mode"] == "disabled"


def test_example_config_repository_feed_symmetry_and_cli_check(tmp_path, monkeypatch, capsys):
    """Verify `config.example.toml` passes CLI validation and maintains symmetric project feeds."""
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(EXAMPLE_TOML, encoding="utf-8")
    monkeypatch.setenv("ONIONFLASH_LLM_BASE_URL", "https://model.example/v1")

    assert cli.main(["check", "--config", str(cfg_path)]) == 0
    checked = json.loads(capsys.readouterr().out)
    assert checked["configuration"] == "valid"

    cfg = load_config(cfg_path)
    by_id = {s["id"]: s for s in cfg["sources"]}
    for prefix in ("tor", "arti", "snowflake", "webtunnel", "lyrebird", "oniux"):
        for suffix, expected_kind in (("tags", "tag"), ("issues", "gitlab_issue"), ("merges", "gitlab_mr")):
            sid = f"{prefix}-{suffix}"
            assert sid in by_id and by_id[sid]["kind"] == expected_kind
            assert urlsplit(by_id[sid]["url"]).hostname == "gitlab.torproject.org"

    assert source_target_table(by_id["tor-consensus-health"]) == "network_reports"
    assert source_target_table(by_id["oniux-merges"]) == "items"


class _PrereleaseFakeHttpResponse:
    def __init__(self, url: str, body: bytes, *, status: int = 200, headers: dict | None = None):
        self.url = url
        self.body = body
        self.status = status
        self.headers = headers or {}

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class _PrereleaseRouteClient:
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


def _prerelease_feed_settings() -> dict:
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
        feed_url: _PrereleaseFakeHttpResponse(feed_url, xml_body),
        rel_api: _PrereleaseFakeHttpResponse(rel_api, releases_json),
        "https://api.github.com/repos/guardianproject/orbot-android/compare/17.9.9-RC-1-tor-0.4.9.17...17.9.9-RC-2-tor-0.4.9.17": _PrereleaseFakeHttpResponse(
            "cmp1",
            json.dumps({"commits": [{"commit": {"message": "Fix VPN DNS leak\n\nDetails"}}]}).encode("utf-8"),
        ),
        "https://api.github.com/repos/guardianproject/orbot-android/compare/17.9.9-BETA-2...17.9.9-RC-1-tor-0.4.9.17": _PrereleaseFakeHttpResponse(
            "cmp2",
            json.dumps({"commits": [{"commit": {"message": "Update tor to 0.4.9.17"}}]}).encode("utf-8"),
        ),
        "https://api.github.com/repos/guardianproject/orbot-android/compare/17.9.9-BETA-1...17.9.9-BETA-2": _PrereleaseFakeHttpResponse(
            "cmp3",
            json.dumps({"commits": [{"commit": {"message": "Stabilize Snowflake proxy"}}]}).encode("utf-8"),
        ),
        "https://api.github.com/repos/guardianproject/orbot-android/compare/17.9.8-tor-0.4.9.17...17.9.9-BETA-1": _PrereleaseFakeHttpResponse(
            "cmp4",
            json.dumps({"commits": [{"commit": {"message": "Should not be called due to cap=3"}}]}).encode("utf-8"),
        ),
    }
    client = _PrereleaseRouteClient(routes)
    out = collect._feed(client, _orbot_source(), feed_url, {}, _prerelease_feed_settings(), DATE)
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
        client = _PrereleaseRouteClient({
            feed_url: _PrereleaseFakeHttpResponse(feed_url, b"", status=304),
            tags_api: _PrereleaseFakeHttpResponse(tags_api, tags_json, status=200),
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
    client = _PrereleaseRouteClient({
        feed_url: _PrereleaseFakeHttpResponse(feed_url, xml_body),
        rel_api: _PrereleaseFakeHttpResponse(rel_api, releases_json),
    })
    out = collect._feed(client, _orbot_source(), feed_url, {}, _prerelease_feed_settings(), DATE)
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
        ok_client = _PrereleaseRouteClient({
            feed_url: _PrereleaseFakeHttpResponse(feed_url, xml_body),
            rel_api: _PrereleaseFakeHttpResponse(rel_api, json.dumps([
                {"tag_name": "17.9.9-BETA-3", "prerelease": True, "body": "Fixes crash on Android 15."},
            ]).encode("utf-8")),
        })
        first = collect._feed(ok_client, _orbot_source(), feed_url, {}, _prerelease_feed_settings(), DATE)
        assert st.ingest(first["items"][0], DATE) is True
        item_id = first["items"][0]["id"]

        fail_client = _PrereleaseRouteClient({
            feed_url: _PrereleaseFakeHttpResponse(feed_url, xml_body),
            rel_api: collect.FetchError("temporary API outage"),
        })
        second = collect._feed(fail_client, _orbot_source(), feed_url, {}, _prerelease_feed_settings(), DATE)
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
            _PrereleaseRouteClient({
                feed_url: _PrereleaseFakeHttpResponse(feed_url, bare_atom),
                rel_api: _PrereleaseFakeHttpResponse(rel_api, json.dumps([]).encode("utf-8")),
            }),
            _orbot_source(),
            feed_url,
            {},
            _prerelease_feed_settings(),
            DATE,
        )
        assert bare_ok["items"][0]["github_bare_tag"] is True
        assert st.ingest(bare_ok["items"][0], DATE) is True
        bare_id = bare_ok["items"][0]["id"]

        bare_fail = collect._feed(
            _PrereleaseRouteClient({
                feed_url: _PrereleaseFakeHttpResponse(feed_url, bare_atom),
                rel_api: collect.FetchError("temporary API outage"),
            }),
            _orbot_source(),
            feed_url,
            {},
            _prerelease_feed_settings(),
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
        tags_api: _PrereleaseFakeHttpResponse(tags_api, json.dumps(tags_page).encode("utf-8")),
        "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/compare?from=arti-v2.0.14&to=arti-v2.0.15": _PrereleaseFakeHttpResponse(
            "cmp_bad", json.dumps({"commits": "invalid"}).encode("utf-8")
        ),
        "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/compare?from=arti-v2.0.13&to=arti-v2.0.14": _PrereleaseFakeHttpResponse(
            "cmp_empty", json.dumps({"commits": []}).encode("utf-8")
        ),
        "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/tags/arti-v1.9.0": _PrereleaseFakeHttpResponse(
            "direct_old", json.dumps({"name": "arti-v1.9.0", "message": "Release arti 1.9.0", "release": {"description": "Backports security fix."}}).encode("utf-8")
        ),
        "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/tags/arti-v1.8.0": collect.FetchError("404"),
    }
    upgraded, checked_ids, _ = collect.enrich_stored_gitlab_tags_with_retries(
        _PrereleaseRouteClient(routes), feed_url, items, settings
    )
    assert [u["id"] for u in upgraded] == ["id_old"]
    assert checked_ids == ["id_empty"]

    # Partial batch hitting compare cap marks completed empty items and leaves skipped tail items unchecked.
    cap_tags = [{"name": f"arti-v3.0.{i}", "message": ""} for i in range(7, -1, -1)]
    cap_items = [_tag_item(f"cap_{i}", f"arti-v3.0.{i}") for i in range(7, 0, -1)]
    cap_routes: dict[str, object] = {tags_api: _PrereleaseFakeHttpResponse(tags_api, json.dumps(cap_tags).encode("utf-8"))}
    for i in range(7, 1, -1):
        u = f"https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/compare?from=arti-v3.0.{i-1}&to=arti-v3.0.{i}"
        cap_routes[u] = _PrereleaseFakeHttpResponse(u, json.dumps({"commits": []}).encode("utf-8"))
    _, cap_checked, _ = collect.enrich_stored_gitlab_tags_with_retries(
        _PrereleaseRouteClient(cap_routes), feed_url, cap_items, settings
    )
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
    client = _PrereleaseRouteClient({
        feed_url: _PrereleaseFakeHttpResponse(feed_url, xml_body),
        rel_api: _PrereleaseFakeHttpResponse(rel_api, json.dumps(releases_15).encode("utf-8")),
        f"{rel_tag_api}/17.8.0": _PrereleaseFakeHttpResponse(
            "rel_17_8_0",
            json.dumps({"tag_name": "17.8.0", "prerelease": False, "body": "Older stable release notes."}).encode("utf-8"),
        ),
        f"{rel_tag_api}/old-bare-tag": collect.FetchError("not found", status=404),
        f"{rel_tag_api}/17.7.0": collect.FetchError("server error", status=500, retryable=True),
        # 17.6.0 is beyond budget (api_calls == 3) so it must not be called or marked bare.
    })
    out = collect._feed(client, _orbot_source(), feed_url, {}, _prerelease_feed_settings(), DATE)
    by_title = {it["title"]: it for it in out["items"]}

    old_stable = by_title["Orbot 17.8.0"]
    assert "github_bare_tag" not in old_stable
    assert old_stable["prerelease"] is False
    assert old_stable["tag_enriched"] is True
    assert "Older stable release notes." in old_stable["content"]

    assert by_title["old-bare-tag"]["github_bare_tag"] is True
    assert "github_bare_tag" not in by_title["Orbot 17.7.0"]
    assert "github_bare_tag" not in by_title["Orbot 17.6.0"]
    assert f"{rel_tag_api}/17.6.0" not in client.calls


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
        routes_poll1: dict[str, object] = {tags_api: _PrereleaseFakeHttpResponse(tags_api, json.dumps(tags_page).encode("utf-8"))}
        for ver in range(7, 2, -1):
            cmp_u = f"https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/compare?from=arti-v4.0.{ver-1}&to=arti-v4.0.{ver}"
            routes_poll1[cmp_u] = collect.FetchError("upstream error", status=502, retryable=True)

        upgraded1, checked1, failed1 = collect.enrich_stored_gitlab_tags_with_retries(
            _PrereleaseRouteClient(routes_poll1), feed_url, pending_poll1, settings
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
            tags_api: _PrereleaseFakeHttpResponse(tags_api, json.dumps(tags_page).encode("utf-8")),
            "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/compare?from=arti-v4.0.1&to=arti-v4.0.2": _PrereleaseFakeHttpResponse(
                "cmp_2", json.dumps({"commits": [{"title": "Stabilize circuit pool"}]}).encode("utf-8")
            ),
        }
        upgraded2, _, _ = collect.enrich_stored_gitlab_tags_with_retries(
            _PrereleaseRouteClient(routes_poll2), feed_url, pending_poll2, settings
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
        ok_client = _PrereleaseRouteClient({
            feed_url: _PrereleaseFakeHttpResponse(feed_url, atom_xml),
            tags_api: _PrereleaseFakeHttpResponse(tags_api, json.dumps([
                {"name": "arti-v4.1.0", "message": "Release arti 4.1.0", "release": {"description": "Fixes relay guard selection."}},
            ]).encode("utf-8")),
        })
        first = collect._feed(ok_client, tag_source, feed_url, {}, _prerelease_feed_settings(), DATE)
        assert st.ingest(first["items"][0], DATE) is True
        item_id = first["items"][0]["id"]

        fail_client = _PrereleaseRouteClient({
            feed_url: _PrereleaseFakeHttpResponse(feed_url, atom_xml),
            tags_api: collect.FetchError("temporary tags API outage", status=503, retryable=True),
        })
        second = collect._feed(fail_client, tag_source, feed_url, {}, _prerelease_feed_settings(), DATE)
        assert second["items"][0].get("_tag_enrichment_failed") is True
        assert st.ingest(second["items"][0], DATE) is False

        row = st.db.execute("SELECT payload FROM items WHERE id=?", (item_id,)).fetchone()
        assert row is not None
        stored = json.loads(row["payload"])
        assert stored["tag_enriched"] is True
        assert "Fixes relay guard selection." in stored["content"]
        assert "_tag_enrichment_failed" not in stored


class _TagFakeHttpResponse:
    def __init__(self, url: str, body: bytes, *, status: int = 200, headers: dict | None = None):
        self.url = url
        self.body = body
        self.status = status
        self.headers = headers or {}

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class _TagFakeHttpClient:
    def __init__(self, routes: dict[str, object]):
        self.routes = routes
        self.calls: list[str] = []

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


def _tag_atom_xml(*tag_entries: tuple[str, str, str]) -> bytes:
    entries = "\n".join(
        f"""  <entry>
    <id>{url}</id>
    <link rel="alternate" type="text/html" href="{url}"/>
    <title>{tag}</title>
    <updated>{updated}</updated>
    <summary type="html">{tag}</summary>
  </entry>"""
        for tag, url, updated in tag_entries
    )
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Tags</title>
{entries}
</feed>
""".encode("utf-8")


def _tag_source(project: str = "tpo/anti-censorship/pluggable-transports/snowflake", *, product: str = "snowflake") -> dict:
    return {
        "id": f"{product}-tags",
        "kind": "tag",
        "product": product,
        "authority": "official",
        "url": f"https://gitlab.torproject.org/{project}/-/tags",
        "max_items": 10,
    }


def _feed_settings() -> dict:
    return {
        "lookback_days": 30,
        "content_chars": 4000,
        "trusted_operator_domains": (),
    }


def test_collect_gitlab_tag_enrichment_strips_pgp_and_release_cli_and_compares():
    """Enrich GitLab tags with substantive notes or compare commits, capping commits/calls and failing soft."""
    project = "tpo/anti-censorship/pluggable-transports/snowflake"
    enc_project = "tpo%2Fanti-censorship%2Fpluggable-transports%2Fsnowflake"
    feed_url = f"https://gitlab.torproject.org/{project}/-/tags"
    tags_api = f"https://gitlab.torproject.org/api/v4/projects/{enc_project}/repository/tags?per_page=15"
    cmp_2154 = f"https://gitlab.torproject.org/api/v4/projects/{enc_project}/repository/compare?from=v2.15.3&to=v2.15.4"

    xml_body = _tag_atom_xml(
        ("v2.15.4", f"{feed_url}/v2.15.4", "2026-11-09T12:00:00Z"),
        ("v2.15.2", f"{feed_url}/v2.15.2", "2026-11-08T12:00:00Z"),
    )
    tags_json = json.dumps([
        {
            "name": "v2.15.4",
            "message": "Bump version to v2.15.4\n-----BEGIN PGP SIGNATURE-----\niQIzBAABCAAd\n-----END PGP SIGNATURE-----",
            "release": {"tag_name": "v2.15.4", "description": "Created using the release-cli"},
        },
        {
            "name": "v2.15.3",
            "message": "Bump version to v2.15.3",
            "release": {"tag_name": "v2.15.3", "description": "Created using the release-cli"},
        },
        {
            "name": "v2.15.2",
            "message": "Tag v2.15.2\n-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----",
            "release": {
                "tag_name": "v2.15.2",
                "description": "Created using the release-cli\nFixes broker queue timeout and improves proxy logging.",
            },
        },
    ]).encode("utf-8")
    many_commits = [{"title": f"Commit fix #{i}"} for i in range(1, 26)]
    many_commits[0]["title"] = "Server: Fix remote bridge crash due to ClientID map eviction"
    many_commits[1]["title"] = "Server: Bound creation of smux streams"
    cmp_json = json.dumps({"commits": many_commits}).encode("utf-8")

    client = _TagFakeHttpClient({
        feed_url: _TagFakeHttpResponse(feed_url, xml_body),
        tags_api: _TagFakeHttpResponse(tags_api, tags_json),
        cmp_2154: _TagFakeHttpResponse(cmp_2154, cmp_json),
    })
    out = collect._feed(client, _tag_source(), feed_url, {}, _feed_settings(), DATE)
    by_title = {it["title"]: it for it in out["items"]}

    v2154 = by_title["v2.15.4"]
    assert v2154.get("tag_enriched") is True
    assert "BEGIN PGP SIGNATURE" not in v2154["content"]
    assert "release-cli" not in v2154["content"]
    assert "Release commits (v2.15.3..v2.15.4):" in v2154["content"]
    assert "Server: Fix remote bridge crash due to ClientID map eviction" in v2154["content"]
    assert "Server: Bound creation of smux streams" in v2154["content"]
    assert "Commit fix #20" in v2154["content"]
    assert "Commit fix #21" not in v2154["content"]  # capped at <= 20 commit titles

    v2152 = by_title["v2.15.2"]
    assert v2152.get("tag_enriched") is True
    assert "Created using the release-cli" not in v2152["content"]
    assert "BEGIN PGP SIGNATURE" not in v2152["content"]
    assert "Fixes broker queue timeout and improves proxy logging." in v2152["content"]

    # Tags API called at most once per _feed run; compare only for v2.15.4 (not v2.15.2 which had release notes).
    assert client.calls == [feed_url, tags_api, cmp_2154]
    assert v2154["tag_enrichment_kind"] == "compare"
    assert v2152["tag_enrichment_kind"] == "release_notes"


def test_collect_gitlab_tag_enrichment_compare_cap_and_fail_soft():
    """Cap compare requests at 5 per feed run and fail soft on API errors leaving unenriched tags untouched."""
    project = "tpo/core/tor"
    enc_project = "tpo%2Fcore%2Ftor"
    feed_url = f"https://gitlab.torproject.org/{project}/-/tags"
    tags_api = f"https://gitlab.torproject.org/api/v4/projects/{enc_project}/repository/tags?per_page=15"

    # 7 trivial tags in feed + 1 preceding tag -> at most 5 compare calls executed.
    tag_names = [f"tor-0.4.9.{i}" for i in range(17, 9, -1)]
    xml_body = _tag_atom_xml(*(
        (name, f"{feed_url}/{name}", f"2026-11-0{max(1, i)}T12:00:00Z")
        for i, name in enumerate(tag_names[:7], 1)
    ))
    tags_json = json.dumps([
        {"name": name, "message": f"Tor 0.4.9.{17 - idx}", "release": None}
        for idx, name in enumerate(tag_names)
    ]).encode("utf-8")

    routes: dict[str, object] = {
        feed_url: _TagFakeHttpResponse(feed_url, xml_body),
        tags_api: _TagFakeHttpResponse(tags_api, tags_json),
    }
    for cur, prev in zip(tag_names, tag_names[1:]):
        cmp_url = f"https://gitlab.torproject.org/api/v4/projects/{enc_project}/repository/compare?from={prev}&to={cur}"
        routes[cmp_url] = _TagFakeHttpResponse(cmp_url, json.dumps({"commits": [{"title": f"Fix {cur}"}]}).encode("utf-8"))

    client = _TagFakeHttpClient(routes)
    out = collect._feed(client, _tag_source(project, product="tor"), feed_url, {}, _feed_settings(), DATE)
    enriched = [it for it in out["items"] if it.get("tag_enriched")]
    unenriched = [it for it in out["items"] if not it.get("tag_enriched")]
    assert len(enriched) == 5 and len(unenriched) == 2
    assert sum(1 for c in client.calls if "/repository/compare?" in c) == 5

    # Fail-soft when API fails with FetchError.
    failing_client = _TagFakeHttpClient({
        feed_url: _TagFakeHttpResponse(feed_url, xml_body),
        tags_api: collect.FetchError("upstream 503", status=503),
    })
    soft_out = collect._feed(failing_client, _tag_source(project, product="tor"), feed_url, {}, _feed_settings(), DATE)
    assert len(soft_out["items"]) == 7
    assert all(not it.get("tag_enriched") for it in soft_out["items"])


def test_enriched_tag_routes_to_llm_and_allows_confirmed_while_unenriched_stays_literal(monkeypatch):
    """Enriched official tags skip tag_notice/_literal_tag and allow confirmed+tagged+release; unenriched tags do not."""
    cfg = copy.deepcopy(config.DEFAULTS)
    unenriched_item = {
        "source_id": "snowflake-tags",
        "url": "https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/tags/v2.15.4",
        "title": "v2.15.4",
        "content": "",
        "published_at": DATE,
        "updated_at": DATE,
        "kind": "tag",
        "product": "snowflake",
        "authority": "official",
        "labels": [],
        "upstream_state": "",
    }
    enriched_item = {
        **unenriched_item,
        "tag_enriched": True,
        "content": (
            "Release commits (v2.15.3..v2.15.4):\n"
            "- Server: Fix remote bridge crash due to ClientID map eviction\n"
            "- Server: Bound creation of smux streams"
        ),
    }

    # Unenriched tag stays deterministic via tag_notice (0 LLM calls).
    monkeypatch.setattr(analyze.CompletionClient, "complete", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("LLM called")))
    writer = analyze.Analyzer(cfg)
    assert writer.analyze(unenriched_item)["title"] == "Snowflake tag observed: v2.15.4"
    assert review_gate._literal_tag({
        "mode": "story",
        "payload": {"editorial_kind": "tag"},
        "row": {"payload": json.dumps(unenriched_item)},
    }) is True

    # Enriched tag routes through LLM drafting and allows confirmed/tagged/release.
    captured_schemas: list[dict] = []

    def _fake_complete(self, system_prompt, payload, schema, schema_name, **_kw):
        captured_schemas.append(copy.deepcopy(schema))
        return {
            "publish": True,
            "title": "Snowflake v2.15.4 tag fixes bridge crash and bounds smux streams",
            "summary": "The Snowflake v2.15.4 upstream tag includes fixes for a remote bridge ClientID map eviction crash and bounds smux stream creation.",
            "why_it_matters": "",
            "category": "release",
            "priority": "normal",
            "confidence": "confirmed",
            "state": "tagged",
            "products": ["snowflake"],
            "tags": ["release", "security", "dos"],
            "evidence": ["Server: Fix remote bridge crash due to ClientID map eviction"],
        }

    monkeypatch.setattr(analyze.CompletionClient, "complete", _fake_complete)
    draft = writer.analyze(enriched_item)
    assert len(captured_schemas) == 1
    assert "confirmed" in captured_schemas[0]["properties"]["confidence"]["enum"]
    assert "tagged" in captured_schemas[0]["properties"]["state"]["enum"]
    assert "release" in captured_schemas[0]["properties"]["category"]["enum"]
    assert draft["confidence"] == "confirmed" and draft["state"] == "tagged" and draft["category"] == "release"
    assert review_gate._literal_tag({
        "mode": "story",
        "payload": {"editorial_kind": "tag"},
        "row": {"payload": json.dumps(enriched_item)},
    }) is False

    # final_holds and repair_limits allow confirmed for enriched official tags, while still blocking unenriched official tags.
    enriched_pkt = {"sources": [{
        "id": "S1",
        "url": enriched_item["url"],
        "title": "v2.15.4",
        "kind": "tag",
        "authority": "official",
        "tag_enriched": True,
        "product": "snowflake",
        "published_at": DATE,
        "updated_at": DATE,
        "labels": [],
        "passages": [{"id": "S1:P1", "text": enriched_item["content"]}],
    }], "missing_sources": [], "truncated": False}
    assert "confirmed" in review.repair_limits(enriched_pkt)["confidence"]
    assert review.final_holds(
        {
            "title": draft["title"],
            "summary": draft["summary"],
            "why_it_matters": "",
            "category": "release",
            "tags": ["release"],
            "confidence": "confirmed",
            "state": "tagged",
            "products": ["snowflake"],
        },
        {"packet": enriched_pkt, "payload": {"editorial_kind": "tag"}, "row": {"payload": json.dumps(enriched_item)}},
    ) == []


def test_tag_preceding_prerelease_version_sort_no_list_fallback_and_trivial_release_description():
    """Cover prerelease version comparison, no update-order fallback on parsed tags, and trivial release descriptions."""
    # Prerelease ordering: v2.0.0-rc1 precedes v2.0.0-rc2 ahead of v1.9.0, while stable skips prereleases.
    tags = [
        {"name": "v2.0.0-rc2", "message": "", "release": None},
        {"name": "v1.9.0", "message": "", "release": None},
        {"name": "v2.0.0-rc1", "message": "", "release": None},
        {"name": "v2.0.0", "message": "", "release": None},
    ]
    assert collect._preceding_tag_name(tags, 0, "v2.0.0-rc2") == "v2.0.0-rc1"
    assert collect._preceding_tag_name(tags, 3, "v2.0.0") == "v1.9.0"

    # Parsed version with only newer prerelease after it in update order must NOT fall back to update order.
    newer_pre_after = [
        {"name": "v2.0.0", "message": "", "release": None},
        {"name": "v2.1.0-rc1", "message": "", "release": None},
    ]
    assert collect._preceding_tag_name(newer_pre_after, 0, "v2.0.0") is None

    # Unparsed tag names still keep list-order fallback.
    unparsed = [{"name": "release-custom-2"}, {"name": "release-custom-1"}]
    assert collect._preceding_tag_name(unparsed, 0, "release-custom-2") == "release-custom-1"

    # Trivial release.description ("v2.15.4") + trivial annotation must still fall back to compare shortlog.
    project = "tpo/anti-censorship/pluggable-transports/snowflake"
    enc_project = "tpo%2Fanti-censorship%2Fpluggable-transports%2Fsnowflake"
    feed_url = f"https://gitlab.torproject.org/{project}/-/tags"
    tags_api = f"https://gitlab.torproject.org/api/v4/projects/{enc_project}/repository/tags?per_page=15"
    cmp_url = f"https://gitlab.torproject.org/api/v4/projects/{enc_project}/repository/compare?from=v2.15.3&to=v2.15.4"
    xml_body = _tag_atom_xml(("v2.15.4", f"{feed_url}/v2.15.4", "2026-11-20T12:00:00Z"))
    tags_json = json.dumps([
        {"name": "v2.15.4", "message": "Bump version to v2.15.4", "release": {"description": "Created using the release-cli\nv2.15.4"}},
        {"name": "v2.15.3", "message": "", "release": None},
    ]).encode("utf-8")
    cmp_json = json.dumps({"commits": [{"title": "Server: Fix remote crash"}]}).encode("utf-8")
    client = _TagFakeHttpClient({
        feed_url: _TagFakeHttpResponse(feed_url, xml_body),
        tags_api: _TagFakeHttpResponse(tags_api, tags_json),
        cmp_url: _TagFakeHttpResponse(cmp_url, cmp_json),
    })
    out = collect._feed(client, _tag_source(project), feed_url, {}, _feed_settings(), DATE)
    it = out["items"][0]
    assert client.calls == [feed_url, tags_api, cmp_url]
    assert it["tag_enriched"] is True and it["tag_enrichment_kind"] == "compare"
    assert "Server: Fix remote crash" in it["content"]


def test_tag_state_released_exclusion_heading_spoof_guard_relation_and_prefix_protection():
    """Enforce tag-only released gating, heading-only non-confirmation, enriched tag relation, and protected MR prefixes."""
    from onionflash import candidate as candidate_mod, source_packet

    # 1. Protected term in MR prefix is NOT treated as housekeeping, while `util: Extract helpers` IS.
    assert util.is_housekeeping_item({
        "kind": "gitlab_mr",
        "title": "protocol: Extract helpers",
        "content": "Clients now accept a new handshake message.",
        "labels": [],
        "author": "alice",
    }) is None
    assert util.is_housekeeping_item({
        "kind": "gitlab_mr",
        "title": "util: Extract helpers",
        "content": "Move string formatting helpers internally.",
        "labels": [],
        "author": "alice",
    }) is not None

    # 2. Enriched tag routes to "update" (not "citation") on tagged/released stories, while unenriched stays "citation".
    tagged_story = {"id": "s" * 24, "state": "tagged", "sources": [{"url": "https://gitlab.torproject.org/tpo/core/tor/-/tags/tor-0.4.9.16", "id": "other"}]}
    released_story = {**tagged_story, "state": "released"}
    bare_tag = {"id": "t2", "kind": "tag", "url": "https://gitlab.torproject.org/tpo/core/tor/-/tags/tor-0.4.9.17"}
    rich_tag = {**bare_tag, "tag_enriched": True}
    assert candidate_mod.relation(tagged_story, bare_tag) == "citation"
    assert candidate_mod.relation(released_story, bare_tag) == "citation"
    assert candidate_mod.relation(tagged_story, rich_tag) == "update"
    assert candidate_mod.relation(released_story, rich_tag) == "update"

    # 3. Unenriched tag whose feed text starts with "Release notes for v2.15.4:" stays "reported" (not confirmed).
    spoof_src = {
        "id": "S1",
        "url": "https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/tags/v2.15.4",
        "title": "v2.15.4",
        "kind": "tag",
        "authority": "official",
        "product": "snowflake",
        "published_at": DATE,
        "updated_at": DATE,
        "labels": [],
        "passages": [{"id": "S1:P1", "text": "Release notes for v2.15.4:\nSome feed text."}],
    }
    pkt = {"sources": [spoof_src], "missing_sources": [], "truncated": False}
    assert "confirmed" not in review.repair_limits(pkt)["confidence"]
    assert "released" not in review.repair_limits(pkt)["state"]
    assert "confirmed_source" in review.final_holds(
        {"title": "Snowflake v2.15.4", "summary": "S.", "why_it_matters": "", "category": "release",
         "tags": ["release"], "confidence": "confirmed", "state": "tagged", "products": ["snowflake"]},
        {"packet": pkt, "payload": {"editorial_kind": "tag"}, "row": {"payload": json.dumps({"url": spoof_src["url"]})}},
    )

    # 4. Tag-only packets cannot introduce state="released" in writer schema or review final_holds/repair_limits,
    #    unless prior story already carries state="released".
    rich_pkt = {"sources": [{**spoof_src, "tag_enriched": True, "tag_enrichment_kind": "compare"}], "missing_sources": [], "truncated": False}
    assert "released" not in review.repair_limits(rich_pkt)["state"]
    assert "release_state" in review.final_holds(
        {"title": "Snowflake v2.15.4", "summary": "S.", "why_it_matters": "", "category": "release",
         "tags": ["release"], "confidence": "confirmed", "state": "released", "products": ["snowflake"]},
        {"packet": rich_pkt, "payload": {"editorial_kind": "tag"}, "row": {"payload": json.dumps({"url": spoof_src["url"], "tag_enriched": True})}},
    )
    upd_released = review.repair_limits(rich_pkt, {"prior_story": {"state": "released", "confidence": "confirmed"}}, update=True)
    assert "released" in upd_released["state"]
    upd_tagged = review.repair_limits(rich_pkt, {"prior_story": {"state": "tagged", "confidence": "confirmed"}}, update=True)
    assert "released" not in upd_tagged["state"]

    # source_fingerprint distinguishes tag_enriched / tag_enrichment_kind cleanly.
    base_item = {"id": "t1", "source_id": "s1", "url": spoof_src["url"], "title": "v2.15.4", "content": "x", "kind": "tag", "authority": "official", "product": "snowflake", "published_at": DATE, "updated_at": DATE, "labels": [], "upstream_state": "", "public_comments": []}
    assert source_packet.source_fingerprint(base_item) != source_packet.source_fingerprint({**base_item, "tag_enriched": True, "tag_enrichment_kind": "compare"})

    # Writer schema omits "released" for compare-only enriched tag standalone and prior=tagged, preserves on prior=released.
    w_schema_new = analyze._writer_schema({"title": "v2.15.4", "content": "Release commits:\n- Fix", "kind": "tag", "authority": "official", "tag_enriched": True, "tag_enrichment_kind": "compare"})
    assert "released" not in w_schema_new["properties"]["state"]["enum"]
    assert "confirmed" in w_schema_new["properties"]["confidence"]["enum"]
    w_schema_rel = analyze._writer_schema(
        {"title": "v2.15.4", "content": "Release commits:\n- Fix", "kind": "tag", "authority": "official", "tag_enriched": True, "tag_enrichment_kind": "compare"},
        analyze.UPDATE_SCHEMA,
        prior={"title": "P", "summary": "S", "why_it_matters": "", "confidence": "confirmed", "state": "released", "updated_at": DATE, "category": "release"},
    )
    assert "released" in w_schema_rel["properties"]["state"]["enum"]


def test_tag_enrichment_edge_cases_store_identity_and_mr_body_signal(tmp_path):
    """Cover -pre versions, multiline boilerplate, heading-only cap, cross-project isolation, non-str kind, and MR body protocol signals."""
    from onionflash import source_packet, store as store_mod

    # 1. `-pre` prerelease tags resolve predecessor on version line instead of falling back to update order.
    pre_tags = [
        {"name": "v2.0.0-pre2", "message": "", "release": None},
        {"name": "v2.1.0", "message": "", "release": None},
        {"name": "v2.0.0-pre1", "message": "", "release": None},
    ]
    assert collect._preceding_tag_name(pre_tags, 0, "v2.0.0-pre2") == "v2.0.0-pre1"

    # 2. Multiline boilerplate-only annotations are rejected; single-component tags (v1) strip boilerplate while dependency/other-version updates stay.
    assert not collect._is_substantive_tag_message("v2.15.4\nBump version to v2.15.4\nCreated using the release-cli.", "v2.15.4", "v2.15.4")
    assert not collect._is_substantive_tag_message("Bump version to v1", "v1", "v1")
    assert collect._is_substantive_tag_message("Created using the release-cli.\nFix directory authority quorum timeout.", "v2.15.4", "v2.15.4")
    assert collect._strip_trivial_tag_lines("Bump version to v2.15.4\nUpdate to v2.1.54\nUpdate to openssl-3.0.0\nUpdate to HTTP/2.\nFix relay startup crash.", "v2.15.4", "v2.15.4") == "Update to v2.1.54\nUpdate to openssl-3.0.0\nUpdate to HTTP/2.\nFix relay startup crash."

    # 3. Heading-only truncation returns empty string so item is not falsely marked enriched.
    long_tag = "v" + ("2." * 95) + "0"
    assert collect._bound_enriched_content(f"Release notes for {long_tag}:", "Important fix.", 100) == ""

    # 4. Cross-project tag link is NOT enriched with another project's notes, while slash refs match exact full ref.
    project = "tpo/anti-censorship/pluggable-transports/snowflake"
    enc_project = "tpo%2Fanti-censorship%2Fpluggable-transports%2Fsnowflake"
    feed_url = f"https://gitlab.torproject.org/{project}/-/tags"
    tags_api = f"https://gitlab.torproject.org/api/v4/projects/{enc_project}/repository/tags?per_page=15"
    xml_body = _tag_atom_xml(
        ("v2.0.0", "https://gitlab.torproject.org/tpo/core/tor/-/tags/v2.0.0", "2026-11-20T12:00:00Z"),
        ("v2.0.0", f"{feed_url}/release/v2.0.0", "2026-11-20T11:00:00Z"),
    )
    tags_json = json.dumps([
        {"name": "v2.0.0", "message": "Snowflake notes should stay in snowflake.", "release": None},
        {"name": "release/v2.0.0", "message": "Fixes WebRTC ICE stall on relay startup.", "release": None},
    ]).encode("utf-8")
    client = _TagFakeHttpClient({
        feed_url: _TagFakeHttpResponse(feed_url, xml_body),
        tags_api: _TagFakeHttpResponse(tags_api, tags_json),
    })
    out = collect._feed(client, _tag_source(project), feed_url, {}, _feed_settings(), DATE)
    by_url = {it["url"]: it for it in out["items"]}
    assert by_url["https://gitlab.torproject.org/tpo/core/tor/-/tags/v2.0.0"].get("tag_enriched") is not True
    assert by_url[f"{feed_url}/release/v2.0.0"].get("tag_enriched") is True
    assert "Fixes WebRTC ICE stall" in by_url[f"{feed_url}/release/v2.0.0"]["content"]

    # 4b. Cross-project root URL without /-/ cannot title-match; 500 trivial lines before a real note still keep the real note.
    cross_root_xml = _tag_atom_xml(
        ("v2.0.0", "https://gitlab.torproject.org/tpo/core/tor", "2026-11-20T12:00:00Z"),
        ("v2.0.1", f"{feed_url}/v2.0.1", "2026-11-20T10:00:00Z"),
    )
    noisy_notes = "\n".join(["v2.0.1"] * 500 + ["Fixes circuit padding cell leak under heavy load."])
    tags_noisy_json = json.dumps([
        {"name": "v2.0.0", "message": "Snowflake notes should stay in snowflake.", "release": None},
        {"name": "v2.0.1", "message": "", "release": {"description": noisy_notes}},
    ]).encode("utf-8")
    client2 = _TagFakeHttpClient({
        feed_url: _TagFakeHttpResponse(feed_url, cross_root_xml),
        tags_api: _TagFakeHttpResponse(tags_api, tags_noisy_json),
    })
    out2 = collect._feed(client2, _tag_source(project), feed_url, {}, _feed_settings(), DATE)
    by_url2 = {it["url"]: it for it in out2["items"]}
    assert by_url2["https://gitlab.torproject.org/tpo/core/tor"].get("tag_enriched") is not True
    assert by_url2[f"{feed_url}/v2.0.1"].get("tag_enriched") is True
    assert "Fixes circuit padding cell leak" in by_url2[f"{feed_url}/v2.0.1"]["content"]

    # 5. Non-string tag_enrichment_kind (e.g. []) never raises TypeError in source_fingerprint / build_packet.
    malformed_tag = {
        "id": "t-bad-kind", "source_id": "s1", "url": f"{feed_url}/v2.0.0",
        "title": "v2.0.0", "content": "Release notes for v2.0.0:\nFix", "kind": "tag",
        "authority": "official", "product": "snowflake", "published_at": DATE, "updated_at": DATE,
        "labels": [], "upstream_state": "", "public_comments": [],
        "tag_enriched": True, "tag_enrichment_kind": [],
    }
    assert source_packet.source_fingerprint(malformed_tag)

    # 6. Marker-only enrichment changes item_hash, updates stored payload, and changes writer cache_key.
    db = store_mod.Store(tmp_path / "tag.db")
    base_tag = {
        "source_id": "snowflake-tags", "url": f"{feed_url}/v2.15.4",
        "title": "v2.15.4", "content": "Upstream tag observed: v2.15.4", "kind": "tag",
        "authority": "official", "product": "snowflake", "published_at": DATE, "updated_at": DATE,
        "labels": [], "upstream_state": "",
    }
    assert db.ingest(dict(base_tag), DATE) is True
    row_lit = dict(db.db.execute("SELECT * FROM items WHERE url=?", (base_tag["url"],)).fetchone())
    enriched_same_body = {**base_tag, "tag_enriched": True, "tag_enrichment_kind": "release_notes"}
    assert db.ingest(enriched_same_body, DATE) is True
    row_rich = dict(db.db.execute("SELECT * FROM items WHERE url=?", (base_tag["url"],)).fetchone())
    assert row_rich["content_hash"] != row_lit["content_hash"]
    assert json.loads(row_rich["payload"])["tag_enrichment_kind"] == "release_notes"
    llm_cfg = config.DEFAULTS["llm"]
    assert analyze.cache_key(row_rich, llm_cfg) != analyze.cache_key(row_lit, llm_cfg)

    # 7. Material wire-protocol body prevents helper-extraction skip; pure extraction still skips.
    assert util.is_housekeeping_item({
        "kind": "gitlab_mr",
        "upstream_state": "merged",
        "title": "Extract helper functions",
        "content": "Clients now accept a new handshake message. This changes the wire protocol.",
        "labels": [],
        "url": "https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/4200",
    }) is None
    assert util.is_housekeeping_item({
        "kind": "gitlab_mr",
        "upstream_state": "merged",
        "title": "util: Extract helpers",
        "content": "Move string formatting helpers without changing behavior.",
        "labels": [],
        "url": "https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/4201",
    }) == ("skipped.gate.housekeeping", "Routine internal refactor or TODO cleanup item")


def test_cve_ids_passages_vs_trove_ids_comment_isolation():
    """Extract CVEs from packet `passages` while keeping `trove_ids` isolated from commenter passages."""
    pkt_cve = {
        "kind": "gitlab_issue",
        "title": "Security regression",
        "passages": [
            {"id": "S1:P1", "text": "Description text without CVE."},
            {"id": "S1:P2", "author": "nickm", "text": "Assigned CVE-2026-4242 upstream."},
        ],
    }
    assert cve_ids(pkt_cve) == ["CVE-2026-4242"]

    pkt_trove = {
        "kind": "gitlab_issue",
        "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/9001",
        "title": "Relay bug",
        "passages": [
            {"id": "S1:P1", "text": "Ordinary relay crash without advisory."},
            {"id": "S1:P2", "author": "commenter", "text": "Compare with TROVE-2026-001 from last month."},
        ],
        "public_comments": [{"author": "commenter", "body": "See TROVE-2026-001 for context."}],
    }
    assert trove_ids(pkt_trove) == []


def test_source_passage_dedup_proposals_refs_and_tails_speculative_guards():
    """Avoid passage double-emission on empty raw bodies, keep authored proposals out of closing refs, and reject Tails may-fix."""
    from onionflash.deterministic.sources import (
        gitlab_refs,
        proposal_ids,
        source_comment_texts,
        source_item_text,
        tails_advisory_target_version,
    )

    pkt_empty_raw = {
        "url": "https://gitlab.torproject.org/tpo/core/arti/-/work_items/700",
        "title": "Protocol negotiation update",
        "content": "",
        "passages": [
            {"id": "S1:P1", "author": "nickm", "text": "Closes #42 and references Proposal 372."},
        ],
    }
    assert source_comment_texts(pkt_empty_raw) == ["Closes #42 and references Proposal 372."]
    joined = source_item_text(pkt_empty_raw)
    assert joined.count("Closes #42 and references Proposal 372.") == 1
    assert proposal_ids(pkt_empty_raw) == ["372"]
    closing, mentioned = gitlab_refs(pkt_empty_raw)
    assert closing == []
    assert "https://gitlab.torproject.org/tpo/core/arti/-/work_items/42" in mentioned

    speculative_tails = {
        "kind": "feed",
        "source_id": "tails-security",
        "url": "https://tails.net/security/example/",
        "title": "Known security vulnerabilities in Tails 6.7",
        "content": "Tails 6.8 may fix the issue.",
    }
    assert tails_advisory_target_version(speculative_tails) is None
    speculative_explicit_tails = {**speculative_tails, "content": "This issue may be fixed in Tails 6.8."}
    assert tails_advisory_target_version(speculative_explicit_tails) is None
    mixed_shipped_tails = {**speculative_tails, "content": "This issue was fixed in Tails 6.8 and will be fixed in Tails 6.7.1."}
    assert tails_advisory_target_version(mixed_shipped_tails) == "6.8"
    affirmative_tails = {**speculative_tails, "content": "Fixed in Tails 6.8."}
    assert tails_advisory_target_version(affirmative_tails) == "6.8"


def test_tag_filter_config_validation_and_collector_skip_without_enrichment_calls(tmp_path):
    """Validate `tag_include`/`tag_exclude` at config load and drop excluded tags before enrichment."""
    valid_path = write_toml(
        tmp_path,
        '[[sources]]\n'
        'id = "tb-tags"\n'
        'kind = "tag"\n'
        'product = "tor-browser"\n'
        'authority = "official"\n'
        'url = "https://gitlab.torproject.org/tpo/applications/tor-browser/-/tags?format=atom"\n'
        'tag_include = ["^tor-browser-"]\n'
        'tag_exclude = ["-build\\\\d+$", "^base-browser-"]\n',
        name="valid_tags.toml",
        with_source=False,
    )
    loaded = load_config(valid_path)
    assert loaded["sources"][0]["tag_include"] == ["^tor-browser-"]
    assert loaded["sources"][0]["tag_exclude"] == [r"-build\d+$", "^base-browser-"]

    for key, val, match in (
        ("tag_include", "[]", "Invalid source tag_include"),
        ("tag_exclude", "[]", "Invalid source tag_exclude"),
        ("tag_include", '["[unclosed"]', "Invalid regex in source tag_include"),
        ("tag_exclude", '[""]', "Invalid source tag_exclude"),
        ("tag_include", "123", "Invalid source tag_include"),
    ):
        bad_path = write_toml(
            tmp_path,
            '[[sources]]\n'
            'id = "tb-tags"\n'
            'kind = "tag"\n'
            'url = "https://gitlab.torproject.org/tpo/applications/tor-browser/-/tags?format=atom"\n'
            f'{key} = {val}\n',
            name=f"bad_{key}.toml",
            with_source=False,
        )
        with pytest.raises(ValueError, match=match):
            load_config(bad_path)

    non_tag_path = write_toml(
        tmp_path,
        '[[sources]]\n'
        'id = "f"\n'
        'kind = "feed"\n'
        'url = "https://example.org/feed.xml"\n'
        'tag_include = ["^tor-"]\n',
        name="non_tag.toml",
        with_source=False,
    )
    with pytest.raises(ValueError, match="requires kind = 'tag'"):
        load_config(non_tag_path)

    feed_url = "https://gitlab.torproject.org/tpo/applications/tor-browser/-/tags?format=atom"
    atom_all_excluded = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<feed xmlns="http://www.w3.org/2005/Atom">'
        '<title>Tags</title><id>urn:tags</id><updated>2026-11-08T12:00:00Z</updated>'
        '<entry><title>base-browser-153.9.0esr-16.0-1-build1</title>'
        '<link rel="alternate" type="text/html" href="https://gitlab.torproject.org/tpo/applications/tor-browser/-/tags/base-browser-153.9.0esr-16.0-1-build1"/>'
        '<id>urn:t1</id><updated>2026-11-08T12:00:00Z</updated></entry>'
        '<entry><title>tor-browser-153.9.0esr-16.0-1-build1</title>'
        '<link rel="alternate" type="text/html" href="https://gitlab.torproject.org/tpo/applications/tor-browser/-/tags/tor-browser-153.9.0esr-16.0-1-build1"/>'
        '<id>urn:t2</id><updated>2026-11-08T11:00:00Z</updated></entry>'
        '<entry><title>FIREFOX_153_9_0esr_BUILD1</title>'
        '<link rel="alternate" type="text/html" href="https://gitlab.torproject.org/tpo/applications/tor-browser/-/tags/FIREFOX_153_9_0esr_BUILD1"/>'
        '<id>urn:t3</id><updated>2026-11-08T10:00:00Z</updated></entry>'
        '</feed>'
    ).encode("utf-8")

    tag_src = source(
        id="tb-tags",
        kind="tag",
        product="tor-browser",
        authority="official",
        url=feed_url,
        tag_include=["^tor-browser-"],
        tag_exclude=[r"-build\d+$"],
    )
    # Only the feed GET should happen; zero GitLab repository/tags or compare API calls.
    client_none = FakeClient([response(atom_all_excluded, url=feed_url)])
    res_none = collect.collect_source(client_none, tag_src, {}, DEFAULTS["collection"], "2026-11-08T12:05:00Z")
    assert res_none["items"] == []
    assert res_none["skipped"] == 3
    assert len(client_none.calls) == 1

    # When one promoted tag passes, only that tag proceeds and gets enriched; excluded tags increment skipped.
    atom_mixed = atom_all_excluded.replace(
        b"</feed>",
        b'<entry><title>tor-browser-153.9.0esr-16.0-1</title>'
        b'<link rel="alternate" type="text/html" href="https://gitlab.torproject.org/tpo/applications/tor-browser/-/tags/tor-browser-153.9.0esr-16.0-1"/>'
        b'<id>urn:t4</id><updated>2026-11-08T12:01:00Z</updated></entry></feed>',
    )
    tags_api_resp = json.dumps([
        {
            "name": "tor-browser-153.9.0esr-16.0-1",
            "message": "Promoted Tor Browser 16.0 release\n- Security fix for desktop.",
            "release": None,
        }
    ]).encode("utf-8")
    client_mixed = FakeClient([
        response(atom_mixed, url=feed_url),
        response(tags_api_resp, url="https://gitlab.torproject.org/api/v4/projects/tpo%2Fapplications%2Ftor-browser/repository/tags?per_page=15"),
    ])
    res_mixed = collect.collect_source(client_mixed, tag_src, {}, DEFAULTS["collection"], "2026-11-08T12:05:00Z")
    assert [it["title"] for it in res_mixed["items"]] == ["tor-browser-153.9.0esr-16.0-1"]
    assert res_mixed["skipped"] == 3
    assert res_mixed["items"][0]["tag_enriched"] is True
    assert len(client_mixed.calls) == 2


def test_metrics_alerts_and_tpa_team_item_classifiers():
    """Identify `metrics-alerts` list items and `tpo/tpa/team` GitLab items without URL-spoofing false positives."""
    from onionflash.deterministic.sources import is_metrics_alerts_item, is_tpa_team_item

    ma_base = "https://lists.torproject.org/mailman3/hyperkitty/list/metrics-alerts@lists.torproject.org"
    assert is_metrics_alerts_item({"url": f"{ma_base}/thread/ABC123/", "title": "Relays per Flag MEDIUM"}) is True
    assert is_metrics_alerts_item({"url": f"{ma_base}/message/DEF456/", "title": "Something"}) is True
    assert is_metrics_alerts_item({"url": ma_base.replace("@", "%40") + "/thread/XYZ/", "title": "Subject"}) is True
    assert is_metrics_alerts_item({"url": "lists.torproject.org/mailman3/hyperkitty/list/metrics-alerts@lists.torproject.org/thread/1", "title": "Alert"}) is True
    assert is_metrics_alerts_item({"url": "https://example.org/post", "title": "[metrics-alerts] Relays per country HIGH"}) is True
    assert is_metrics_alerts_item({"url": "https://example.org/post", "title": "Re: [Metrics-Alerts] Sudden relay drop"}) is True
    assert is_metrics_alerts_item({"url": "https://example.org/post", "title": "Fwd: [metrics-alerts] Collector Index Stale"}) is True

    assert is_metrics_alerts_item({"url": "https://example.org/post", "title": "Note mentioning [metrics-alerts] inline"}) is False
    assert is_metrics_alerts_item({"url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/thread/1", "title": "Proposal 372"}) is False
    assert is_metrics_alerts_item({"url": f"https://evil.example/?next={ma_base}/thread/1", "title": "Spoofed"}) is False
    assert is_metrics_alerts_item({}) is False
    assert is_metrics_alerts_item(None) is False  # type: ignore[arg-type]

    assert is_tpa_team_item({"url": "https://gitlab.torproject.org/tpo/tpa/team/-/issues/42824"}) is True
    assert is_tpa_team_item({"url": "https://gitlab.torproject.org/tpo/tpa/team/-/work_items/42922"}) is True
    assert is_tpa_team_item({"url": "https://gitlab.torproject.org/tpo/tpa/team/-/merge_requests/12"}) is True
    assert is_tpa_team_item({"url": "gitlab.torproject.org/tpo/tpa/team/-/issues/42915"}) is True

    assert is_tpa_team_item({"url": "https://gitlab.torproject.org/tpo/core/tor/-/issues/42824"}) is False
    assert is_tpa_team_item({"url": "https://gitlab.torproject.org/tpo/tpa/other/-/issues/1"}) is False
    assert is_tpa_team_item({"url": "https://evil.example/?u=https://gitlab.torproject.org/tpo/tpa/team/-/issues/1"}) is False
    assert is_tpa_team_item({}) is False
    assert is_tpa_team_item(None) is False  # type: ignore[arg-type]
