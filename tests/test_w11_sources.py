"""Tests for per-source lookback overrides, collector cutoff diagnostics, and HackerOne pagination."""

import base64
import hashlib
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from helpers import DATE, FakeClient, make_doctor_config, public_dns, response, source, write_toml
from onionflash import cli, collect, doctor
from onionflash.config import DEFAULTS, load_config, source_target_table
from onionflash.store import Store
from onionflash.transport import HttpClient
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
