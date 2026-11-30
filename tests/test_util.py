"""Tests for deterministic housekeeping filtering in `onionflash.util`."""

from onionflash.util import is_housekeeping_item


def _item(**overrides):
    base = {
        "source_id": "gitlab-tor",
        "kind": "gitlab_mr",
        "upstream_state": "merged",
        "url": "https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/9001",
        "title": "Routine update",
        "content": "Routine internal maintenance.",
        "author": "contributor",
        "labels": [],
        "published_at": "2026-11-10T12:00:00Z",
        "updated_at": "2026-11-10T12:00:00Z",
        "public_comments": [],
    }
    base.update(overrides)
    return base


def test_housekeeping_filters_renovate_language_prefixed_dep_bumps_preserving_safety():
    """Skip Renovate-style language-prefixed dep bumps unless security, runtime-fix, or behavior signals exist."""
    for title in (
        "Update Rust crate clap to v4.6.8",
        "Update Rust crate nix to 0.32.0",
        "Update Rust crate anyhow to v1.0.105",
        "deps: update go module golang.org/x/net from v0.30.0 to v0.34.0",
    ):
        assert is_housekeeping_item(_item(title=title)) == (
            "skipped.gate.housekeeping",
            "Routine non-security dependency update",
        ), title

    protected = [
        _item(title="Update Rust crate clap to v4.6.8", labels=["Security"]),
        _item(title="Update Rust crate clap to v4.6.8", content="Mitigates CVE-2026-12345."),
        _item(title="Update Rust crate clap to v4.6.8", content="Fixes memory leak and runtime crash."),
        _item(title="Update Rust crate clap to v4.6.8", content="Enables strict parser mode by default."),
        _item(title="Update Rust crate clap to v4.6.8", content="Updates wire format parsing."),
    ]
    for safe_item in protected:
        assert is_housekeeping_item(safe_item) is None, safe_item


def test_housekeeping_filters_metrics_guard_variants_and_basic_metrics_helpers():
    """Skip backticked/inflected metrics-guard MRs and basic telemetry helpers while guarding real features."""
    for title in (
        "Add `CircuitCloseGuard` for metrics",
        "adds CircuitCloseGuard for circuit-close metrics",
        "Add basic circuit metrics",
    ):
        assert is_housekeeping_item(_item(title=title)) == (
            "skipped.gate.housekeeping",
            "Routine internal metrics instrumentation item",
        ), title

    protected = [
        _item(title="Add basic circuit metrics", content="Exposes a new Prometheus MetricsPort gauge."),
        _item(title="Add basic circuit metrics", content="Adds a new torrc configuration option."),
        _item(title="Add basic circuit metrics", content="Instruments EntryGuard selection rotation."),
        _item(title="Add basic circuit metrics", content="Adjusts CBT circuit build timeout tracking."),
        _item(title="Add basic circuit metrics", content="Adds user-visible operator metric output."),
        _item(title="Add basic circuit metrics", content="Fixes wire protocol stall."),
        _item(title="Add basic circuit metrics", kind="gitlab_issue", upstream_state="opened"),
    ]
    for safe_item in protected:
        assert is_housekeeping_item(safe_item) is None, safe_item


def test_housekeeping_filters_showcase_comment_cleanup_changelogs_and_narrow_todos():
    """Skip doc showcases, comment cleanups, changelog forward-ports, and narrow TODO cleanups safely."""
    assert is_housekeeping_item(
        _item(title="Add Arti showcase", content="Adds an example showcase document.")
    ) == ("skipped.gate.housekeeping", "Routine documentation showcase item")

    assert is_housekeeping_item(
        _item(title="forward-port 0.4.9.12 through 0.4.9.17 changelogs")
    ) == ("skipped.gate.housekeeping", "Routine checklist or housekeeping item")

    for title in (
        "clean up comments from recent commits",
        "tor-circmgr: clean up comments from recent commits",
    ):
        assert is_housekeeping_item(_item(title=title)) == (
            "skipped.gate.housekeeping",
            "Routine checklist or housekeeping item",
        ), title

    assert is_housekeeping_item(
        _item(
            title="chanmgr: Fix the channel selection TODOs",
            content="Resolves remaining comment TODOs left during trait cleanup.",
        )
    ) == ("skipped.gate.housekeeping", "Routine internal refactor or TODO cleanup item")

    protected = [
        _item(title="Add Arti showcase", content="Demonstrates Tor 1.2.3 release."),
        _item(title="Add Arti showcase", content="Releasing Arti 2.0 this week."),
        _item(title="Add Arti release showcase", content="Documents upcoming changes."),
        _item(title="Add Arti showcase", content="Demonstrates wire protocol handshake."),
        _item(title="Add Arti showcase", content="Covers security advisory mitigations."),
        _item(title="Update Rust crate clap to v4.6.8", content="Includes important bugfixes for CLI parsing."),
        _item(title="chanmgr: Fix the channel selection TODOs (bugfix)"),
        _item(title="chanmgr: Fix the channel selection TODOs", content="Fixes crash in channel selection."),
        _item(title="chanmgr: Fix the channel selection TODOs", content="Changes wire protocol behavior."),
        _item(title="chanmgr: Fix the channel selection TODOs", content="Fixes consensus dirauth selection."),
        _item(title="chanmgr: Fix the channel selection TODOs", labels=["Security"]),
        _item(title="tor-circmgr: clean up comments", content="Changes the default circuit timeout."),
        _item(title="tor-circmgr: clean up comments", content="Updates wire protocol negotiation."),
        _item(title="tor-circmgr: clean up comments", content="Bug fixes for circuit stall."),
        _item(title="forward-port 0.4.9.12 through 0.4.9.17 changelogs", content="Changes the default relay timeout."),
    ]
    for safe_item in protected:
        assert is_housekeeping_item(safe_item) is None, safe_item


def test_is_housekeeping_item_filters_traits_fuzz_ci_metrics_and_panic_meta_with_guards():
    """Filter internal trait/fuzzing/CI/metrics/panic-audit plumbing while protecting vulnerabilities and guard logic."""
    filtered_cases = [
        (
            _item(
                title="Arti tor-dirauth reworks threshold handling with a ThresholdRule trait",
                content="Extracts threshold calculation into an internal ThresholdRule trait without behavior changes.",
                kind="gitlab_mr",
                upstream_state="merged",
            ),
            "Routine internal refactor or TODO cleanup item",
        ),
        (
            _item(
                title="tor-proto: extract ChannelHelper trait",
                content="Refactor connection state helpers into a trait and helper struct.",
                kind="gitlab_mr",
                upstream_state="merged",
            ),
            "Routine internal refactor or TODO cleanup item",
        ),
        (
            _item(
                title="Arti merge request for parse2 fuzzing merged",
                content="Adds fuzz target and corpus seed wiring for parse2 in CI.",
                kind="gitlab_mr",
                upstream_state="merged",
            ),
            "Routine CI or build pipeline housekeeping item",
        ),
        (
            _item(
                title="Add descriptor fuzzer target for nightly CI",
                content="Adds a libFuzzer harness target.",
                kind="gitlab_mr",
                upstream_state="merged",
            ),
            "Routine CI or build pipeline housekeeping item",
        ),
        (
            _item(
                title="Merged Tor CI change adds LLM security-scan jobs and opt-in deep scan",
                content="Updates .gitlab-ci.yml workflow rules for automated CI security-scan jobs.",
                kind="gitlab_mr",
                upstream_state="merged",
            ),
            "Routine CI or build pipeline housekeeping item",
        ),
        (
            _item(
                title="Merged Arti change adds basic circuit metrics",
                content="Exports basic internal circuit counters for developer diagnostics.",
                kind="gitlab_mr",
                upstream_state="merged",
            ),
            "Routine internal metrics instrumentation item",
        ),
        (
            _item(
                title="Arti defense-in-depth issue asks to identify places to turn panics into internal errors",
                content="Audit unwrap sites across internal crates as a code-hygiene improvement.",
                kind="gitlab_issue",
                upstream_state="opened",
            ),
            "Routine internal code-hygiene or audit meta-issue",
        ),
    ]
    for case_item, reason in filtered_cases:
        assert is_housekeeping_item(case_item) == ("skipped.gate.housekeeping", reason), case_item

    must_keep = [
        _item(
            title="Arti parse2 fuzzing found panic on malformed cell",
            content="Fuzzing uncovered a DoS panic reachable by remote peers.",
            kind="gitlab_issue",
        ),
        _item(
            title="Heap overflow found via oss-fuzz in descriptor parser",
            content="Tracked as a security bug with crash reproducer.",
            kind="gitlab_issue",
        ),
        _item(
            title="Arti tor-dirauth reworks ThresholdRule trait and changes consensus vote timing",
            content="Changes consensus voting schedule behavior for directory authorities.",
            kind="gitlab_mr",
            upstream_state="merged",
        ),
        _item(
            title="Merged Arti change adds circuit-close metrics to track guard DoS defense",
            content="Adds guard metrics to detect sustained circuit-close DoS defense triggers.",
            kind="gitlab_mr",
            upstream_state="merged",
        ),
        _item(
            title="Arti issue reports panic crash on malformed onion service descriptor",
            content="Client panics and aborts when parsing crafted descriptor input.",
            kind="gitlab_issue",
        ),
        _item(
            title="Merged Arti change adds guard-defense activation metrics",
            content="Tracks guard-defense activation counters on relay circuits.",
            kind="gitlab_mr",
            upstream_state="merged",
        ),
        _item(
            title="Arti parser panicked while parsing malformed descriptor input",
            content="Parser panicked while parsing malformed input from remote relays.",
            kind="gitlab_issue",
        ),
        _item(
            title="tor-proto: refactor ChannelHelper trait to fix connection stall",
            content="Extracts trait while fixing connection stall under load.",
            kind="gitlab_mr",
            upstream_state="merged",
        ),
        _item(
            title="ci: run descriptor fuzzing job",
            content="Fuzzing found heap overflow in descriptor parser.",
            kind="gitlab_issue",
        ),
        _item(
            title="Add opt-in deep scan CI check",
            content="Configures CI check. Also ships a new operator CLI command for inspecting circuit queues.",
            kind="gitlab_mr",
            upstream_state="merged",
        ),
    ]
    for safe_item in must_keep:
        assert is_housekeeping_item(safe_item) is None, safe_item
