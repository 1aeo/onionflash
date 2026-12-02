"""Deterministic label bounds, priority calibration, closed-fix detection & state reconciliation."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable

from .sources import (
    _url_host,
    is_official_psa_announcement,
    is_official_release_announcement,
    is_trove_item,
    should_confirm_official_feed,
    source_full_text,
    source_item_text,
)
from ..schema import CATEGORIES, CONFIDENCES, PRIORITIES, STATES
from ..util import (
    LIST_ARCHIVE_HOST,
    canonical_url,
    folded_labels,
    has_unnegated_match,
    is_github_prerelease_item,
    is_unenriched_github_bare_tag,
    saved_object,
)

# ---------------------------------------------------------------------------
# Closed-issue explicit release completion detection (fixes live-circuit-marking-corrected)
# ---------------------------------------------------------------------------

_CLOSED_ISSUE_RELEASE_FIX_RE = re.compile(
    r"\b(?:"
    r"(?:fixed|resolved|shipped|included)\s+in\s+(?:today['’]?s\s+|yesterday['’]?s\s+|the\s+|this\s+)?"
    r"(?:(?:tor(?:\s+browser)?|arti|tails|orbot|snowflake|webtunnel|lyrebird|oniux)\s+)?v?\d+\.\d+(?:\.\d+)+"
    r"(?:[-.]?(?:alpha|beta|rc|a)\d*)?\s+release"
    r"|(?:(?:tor(?:\s+browser)?|arti|tails|orbot|snowflake|webtunnel|lyrebird|oniux)\s+)?v?\d+\.\d+(?:\.\d+)+"
    r"(?:[-.]?(?:alpha|beta|rc|a)\d*)?\s+release\s+(?:fixes|fixed|resolves|resolved|includes|included|ships|shipped)"
    r")\b",
    re.IGNORECASE,
)
_CLOSED_ISSUE_RELEASE_NEG_RE = re.compile(
    r"(?:"
    r"\b(?:not|never|no|neither|nor|without|unless|if|whether|pending|unmerged|"
    r"will|would|could|might|may|should|scheduled|planned|expected|target(?:ed|ing)?|upcoming|next)\b"
    r"|n['’]t"
    r")\s*(?:[a-z]+\s+){0,4}$",
    re.IGNORECASE,
)
_CLOSED_ISSUE_RELEASE_RIGHT_BLOCK_RE = re.compile(
    r"^\s*(?:is|are)\s+(?:still\s+)?(?:pending|planned|scheduled|upcoming|not\s+yet)\b",
    re.IGNORECASE,
)


def has_closed_issue_release_fix(source: dict) -> bool:
    """Return True only when a closed GitLab issue explicitly confirms a fix shipped in a named versioned release."""
    if not isinstance(source, dict) or source.get("kind") != "gitlab_issue" or source.get("upstream_state") != "closed":
        return False
    text = source_item_text(source, unquoted=True, include_comments=True)
    return has_unnegated_match(
        text,
        _CLOSED_ISSUE_RELEASE_FIX_RE,
        neg_prefix_re=_CLOSED_ISSUE_RELEASE_NEG_RE,
        window_chars=60,
        right_disqualifier_re=_CLOSED_ISSUE_RELEASE_RIGHT_BLOCK_RE,
        right_chars=48,
        reject_question=True,
    )


# ---------------------------------------------------------------------------
# Unified source label & repair bounds
# ---------------------------------------------------------------------------

def label_limits(sources: list[dict]) -> dict:
    """Compute allowed confidence, state, category, and tag values permitted by `sources`."""
    confirmable = any(
        (
            source.get("authority") == "official"
            and source.get("kind") != "tag"
            and not is_github_prerelease_item(source)
            and not is_unenriched_github_bare_tag(source)
        )
        or (is_official_psa_announcement(source) and should_confirm_official_feed(source))
        or (source.get("kind") == "gitlab_mr" and source.get("upstream_state") == "merged")
        for source in sources
    )
    has_gh_prerelease_or_bare = any(
        is_github_prerelease_item(source) or is_unenriched_github_bare_tag(source)
        for source in sources
    )
    has_release_capable = any(
        (
            source.get("kind") not in {"gitlab_issue", "gitlab_mr", "hackerone"}
            and not is_github_prerelease_item(source)
            and not is_unenriched_github_bare_tag(source)
        )
        or has_closed_issue_release_fix(source)
        for source in sources
    )
    tagged = any(source.get("kind") == "tag" for source in sources) or has_gh_prerelease_or_bare
    merges = bool(sources) and all(source.get("kind") == "gitlab_mr" for source in sources)
    non_release_only = bool(sources) and not has_release_capable
    trove = any(is_trove_item(source) or source.get("mandatory_news_rule") == "trove" for source in sources)
    official_release = any(
        is_official_release_announcement(source)
        or (source.get("authority") == "official" and source.get("kind") == "tag")
        for source in sources
    )
    allowed_tags = [value for value in CATEGORIES if not merges or value != "release"]
    if merges:
        allowed_states = ["merged"]
    else:
        allowed_states = [
            value for value in STATES
            if (tagged or value != "tagged") and (not non_release_only or value != "released")
        ]
    if trove:
        allowed_categories = ["security", "release"] if (official_release and not merges) else ["security"]
    else:
        allowed_categories = allowed_tags
    return {
        "confidence": [value for value in CONFIDENCES if confirmable or value != "confirmed"],
        "state": allowed_states,
        "category": allowed_categories,
        "tags": allowed_tags,
    }


def widen_release_state_for_update(limits: dict, prior: dict | None) -> dict:
    """Preserve `'released'` in update state `limits` only when `prior` already has `state == 'released'`."""
    if not isinstance(limits, dict) or not isinstance(prior, dict):
        return limits
    if prior.get("state") == "released":
        allowed = set(limits.get("state") or ())
        allowed.add("released")
        limits["state"] = [value for value in STATES if value in allowed]
    return limits


def is_enriched_official_tag(source: dict) -> bool:
    """Return whether a packet tag source carries explicit collector enrichment metadata."""
    return (
        isinstance(source, dict)
        and source.get("kind") == "tag"
        and source.get("authority") == "official"
        and source.get("tag_enriched") is True
    )


def allow_enriched_tag_confirmed(limits: dict, sources: list[dict], prepared: dict | None = None) -> dict:
    """Permit `confirmed` confidence only when an official tag source carries enrichment metadata."""
    if "confirmed" in limits.get("confidence", ()):
        return limits
    has_enriched = any(is_enriched_official_tag(source) for source in sources)
    if not has_enriched and isinstance(prepared, dict) and isinstance(prepared.get("row"), dict):
        try:
            raw_payload = json.loads(prepared["row"].get("payload") or "{}")
        except (ValueError, TypeError):
            raw_payload = {}
        row_url = canonical_url(raw_payload.get("url")) if isinstance(raw_payload, dict) else ""
        has_enriched = (
            isinstance(raw_payload, dict)
            and raw_payload.get("tag_enriched") is True
            and bool(row_url)
            and any(
                source.get("kind") == "tag"
                and source.get("authority") == "official"
                and canonical_url(source.get("url")) == row_url
                for source in sources
            )
        )
    if has_enriched:
        return {**limits, "confidence": [*limits["confidence"], "confirmed"]}
    return limits


def restrict_tag_only_release_state(limits: dict, sources: list[dict], *, prior: dict | None = None) -> dict:
    """Exclude `released` on tag-only packets unless `prior` already carries `released`."""
    if not sources or not all(source.get("kind") == "tag" for source in sources):
        return limits
    if isinstance(prior, dict) and prior.get("state") == "released":
        return limits
    return {**limits, "state": [state for state in limits.get("state", ()) if state != "released"]}


def cited_packet_sources(packet_sources: list[dict], update_sources: list[dict] | tuple[dict, ...] | None) -> list[dict]:
    """Return packet sources referenced by an update's citation URLs."""
    if not update_sources:
        return []
    exact_urls = {canonical_url(s["url"]) for s in update_sources if isinstance(s, dict) and isinstance(s.get("url"), str)}
    base_urls = {url.split("#", 1)[0] for url in exact_urls}
    return [
        source
        for source in packet_sources
        if isinstance(source, dict) and isinstance(source.get("url"), str) and canonical_url(source["url"]).split("#", 1)[0] in base_urls
    ]


def widen_update_state(limits: dict, sources: list[dict], prior: dict, candidate_sources=()) -> None:
    """Adapt state bounds when an update cites heterogeneous sources against a `prior` story."""
    has_tag = any(s.get("kind") == "tag" for s in sources) or prior.get("state") == "tagged"
    if limits["state"] == ["merged"] and (
        (isinstance(prior.get("state"), str) and prior["state"] in STATES and prior["state"] != "merged")
        or any(isinstance(s, dict) and "/-/merge_requests/" not in str(s.get("url") or "") for s in (candidate_sources or ()))
    ):
        limits["state"] = [s for s in STATES if (has_tag or s != "tagged") and s != "released"]
    elif has_tag and limits["state"] != ["merged"] and "tagged" not in limits["state"]:
        allowed = set(limits["state"])
        allowed.add("tagged")
        limits["state"] = [s for s in STATES if s in allowed]
    widen_release_state_for_update(limits, prior)


def repair_limits(
    packet: dict,
    coverage: dict | None = None,
    *,
    update: bool = False,
    candidate_sources: list[dict] | tuple[dict, ...] | None = None,
    update_sources: list[dict] | tuple[dict, ...] | None = None,
) -> dict:
    """Compute exact label bounds shared by repair validation and reviewer schemas."""
    prior = (coverage or {}).get("prior_story") or {} if update else None
    limits = allow_enriched_tag_confirmed(label_limits(packet["sources"]), packet["sources"])
    limits = restrict_tag_only_release_state(limits, packet["sources"], prior=prior)
    if update:
        if prior.get("confidence") == "confirmed":
            limits["confidence"] = ["confirmed"]
        cited = cited_packet_sources(packet["sources"], update_sources)
        if cited:
            limits["state"] = label_limits(cited)["state"]
            limits = restrict_tag_only_release_state(limits, cited, prior=prior)
        widen_update_state(limits, cited or packet["sources"], prior, candidate_sources)
    return limits


def within_label_limits(mapping: dict, limits: dict) -> bool:
    """Return whether every present classification field and tag in `mapping` obeys `limits`."""
    tags = mapping.get("tags")
    tags_allowed = limits.get("tags", limits["category"])
    return (
        all(isinstance(mapping[key], str) and mapping[key] in allowed for key, allowed in limits.items() if key != "tags" and key in mapping)
        and (tags is None or (isinstance(tags, list) and all(isinstance(tag, str) and tag in tags_allowed for tag in tags)))
    )


def apply_label_limits(properties: dict, limits: dict, *, nullable: bool = False) -> None:
    """Restrict schema enum choices in place to the labels allowed by source limits."""
    def rule(field: str) -> dict:
        return properties[field]["anyOf"][0] if nullable else properties[field]

    for key, allowed in limits.items():
        if key != "tags" and key in properties:
            rule(key)["enum"] = list(allowed)
    if "tags" in properties and ("tags" in limits or "category" in limits):
        tags_allowed = limits.get("tags") or limits["category"]
        rule("tags")["items"]["enum"] = list(tags_allowed)


def strip_unreleased_tag(story: dict) -> None:
    """Remove a redundant release tag when a draft is neither a release nor tagged/released."""
    if story.get("category") != "release" and story.get("state") not in {"released", "tagged"} and "release" in (story.get("tags") or ()):
        story["tags"] = [tag for tag in story["tags"] if tag != "release"]


# ---------------------------------------------------------------------------
# Priority calibration (test-only/experimental caps vs high-impact floors)
# ---------------------------------------------------------------------------

_TEST_ONLY_FAILURE_RE = re.compile(
    r"(?:\btest[- ]only\b|(?:^|[\s(/`])(?:\.text|unit|tls|chutney|ci|integration|build|self)[- ]tests?\s+"
    r"(?:crash\w*|fail\w*|sigsegv|segfault\w*|panic\w*|assert\w*|abort\w*|hang\w*|timeout\w*|error\w*|bug\w*|issue\w*)"
    r"|\btest\s+suites?\s+(?:crash\w*|fail\w*|sigsegv|segfault\w*|panic\w*|assert\w*|abort\w*|hang\w*|timeout\w*|error\w*|bug\w*|issue\w*)"
    r"|(?:crash\w*|fail\w*|sigsegv|segfault\w*|panic\w*|assert\w*|abort\w*|hang\w*|timeout\w*|reproduc\w*)\s+"
    r"(?:only\s+)?(?:in|during|on|under|with|when\s+running)\s+(?:an?\s+)?(?:[a-z0-9_.-]+\s+){0,3}"
    r"(?:unit\s+tests?|tls\s+tests?|chutney\s+tests?|test\s+suites?|ci\s+tests?|build\s+tests?)"
    r"|\b(?:openbsd|linux|macos|windows|freebsd)\s+(?:build|unit|tls|chutney|ci)\s+test\s+(?:crash\w*|fail\w*|sigsegv|segfault\w*|panic\w*|error\w*))",
    re.IGNORECASE,
)
_NON_DEFAULT_EXPERIMENTAL_RE = re.compile(
    r"\b(?:non[- ]default|not\s+(?:the\s+)?default|disabled\s+by\s+default|off\s+by\s+default|"
    r"opt[- ]in|__is_experimental|experimental\s+(?:feature|flag|option|setting|component|mode|support)|"
    r"only\s+(?:when|if)\s+(?:explicitly\s+)?enabled)\b",
    re.IGNORECASE,
)
_EXPERIMENTAL_RESTRICTION_RE = re.compile(
    r"\b(?:only\s+(?:when|if|with|under|in)\b[^.!?\n]{0,40}\b(?:non[- ]default|not\s+(?:the\s+)?default|opt[- ]in|__is_experimental|experimental)"
    r"|(?:only\s+non[- ]default|non[- ]default\s+only)"
    r"|(?:requires?|needs?|depends\s+on)\s+(?:the\s+|an?\s+)?(?:non[- ]default|opt[- ]in|__is_experimental|experimental\s+(?:feature|flag|option|setting|component|mode|support))"
    r"|when\s+(?:the\s+)?(?:non[- ]default|opt[- ]in|__is_experimental|experimental\s+(?:feature|flag|option|setting|component|mode|support))\s+(?:is\s+)?enabled"
    r"|(?:disabled|off)\s+by\s+default)\b",
    re.IGNORECASE,
)
_SEVERE_GLOBAL_IMPACT_RE = re.compile(
    r"\b(?:actively\s+exploited|active\s+attacks?|in\s+the\s+wild|network[- ]wide\s+outage|directory[- ]authority\s+key\s+compromise)\b",
    re.IGNORECASE,
)
_DEFAULT_BUILDS_AFFECTED_RE = re.compile(
    r"(?<!non-)(?<!non )\bdefault\s+(?:builds?|configs?|configurations?|settings?)\s+(?:are\s+|remain\s+)?affected\b"
    r"|\baffect(?:s|ed|ing)?\s+default\s+(?:builds?|configs?|configurations?|settings?)\b",
    re.IGNORECASE,
)
_NEGATED_DEFAULT_IMPACT_PREFIX_RE = re.compile(r"(?:(?:\b(?:no|not|without|never|neither|nor|none|zero|non)\b|\b\w+n't)\s*|non-\s*)$", re.IGNORECASE)
_REPRODUCED_PROD_CRASH_RE = re.compile(r"\breproduc(?:e|es|ed|ing)\s+(?:the\s+)?(?:production|live)\s+(?:crash|bug|failure|dos|issue)\b", re.IGNORECASE)
_PRODUCTION_DEPLOYMENT_IMPACT_RE = re.compile(
    r"\b(?:production\s+(?:deployments?|relays?|bridges?|authorities?|servers?|clients?|traffic|network)|"
    r"deployed\s+(?:relays?|bridges?|infrastructure|authorities?|tor\b)|"
    r"(?:all\s+)?released\s+(?:tor(?:\s+browser)?|arti|snowflake|webtunnel|lyrebird|orbot|tails)\b"
    r"[^.!?\n]{0,60}\b(?:crash\w*|panic\w*|dos|ddos|outage\w*|rce|vulnerabilit\w*|exploit\w*|unreachab\w*)|"
    r"reproduc(?:e|es|ed|ing)\s+(?:the\s+)?(?:production|live|relay|client|startup|reported)\s+(?:crash|bug|failure|dos|issue))\b",
    re.IGNORECASE,
)
_RUNTIME_RELAYS_OR_CLIENTS_CRASH_RE = re.compile(
    r"\b(?:relays?|bridges?|authorities|dirauths?|clients?|servers?|browsers?)\s+"
    r"(?:crash\w*|panic\w*|hang\w*|stall\w*|oom|fail\w*\s+(?:on|at)\s+startup)\b"
    r"|(?<!not\s)(?<!non-)\bwith\s+default\s+(?:settings?|configs?|configurations?)\b",
    re.IGNORECASE,
)
_TEST_MENTION_RE = re.compile(
    r"(?:^|[\s(/`])(?:\.text|unit|tls|chutney|ci|integration|build|self)[- ]tests?\b|\btest\s+suites?\b|\btest[- ]only\b",
    re.IGNORECASE,
)
_SECURITY_RELEASE_SIGNAL_RE = re.compile(
    r"\b(?:security\s+(?:release|update|fix(?:es)?|advisor(?:y|ies)|patch(?:es)?|issues?|vulnerabilit\w*)|(?:TROVE|CVE)-\d{4}-\d+|vulnerabilit\w*)\b",
    re.IGNORECASE,
)
_NEGATED_SECURITY_PREFIX_RE = re.compile(
    r"(?:non-\s*$|(?:\b(?:no|not(?:\s+an?)?|without|zero|none|lacks?|neither|nor|never)|(?:\b\w+n't))"
    r"(?:\s+(?:includ(?:e|es|ing)|contain(?:s|ing)?|address(?:es|ing)?|fix(?:es|ing)?|hav(?:e|ing)|has|ship(?:s|ping)?|bring(?:s|ing)?|introduc(?:e|es|ing)|resolv(?:e|es|ing)|patch(?:es|ing)?))?"
    r"(?:\s+(?:any|known|new|reported|outstanding|other|additional)){0,3}\s*$"
    r"|\b(?:no|not|without|neither|never)\b[^.!?\n;,]{0,40}\b(?:or|nor)\s+$)",
    re.IGNORECASE,
)
_TROVE_HIGH_OR_UNAUTH_RE = re.compile(
    r"(?:\b(?:severity|rated|impact|risk)\s*(?::|is|of|=)?\s*(?:high|critical)\b|\b(?:high|critical)[- ]severity\b"
    r"|\bunauthenticated\b[^.!?\n]{0,80}?\b(?:crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code|exploit\w*)\b"
    r"|\b(?:crash\w*|dos|denial[- ]of[- ]service|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code)\b[^.!?\n]{0,80}?\bunauthenticated\b"
    r"|\b(?:rce|remote\s+code\s+execution|arbitrary\s+code\s+execution)\b)",
    re.IGNORECASE,
)
_DENIAL_MODIFIERS_RE = r"(?:(?:(?!only\b|just\b|merely\b|simply\b|solely\b|exclusively\b|purely\b)(?:\w+ly|yet|even|still|quite|considered)\s+){0,3})"
_NEGATED_TROVE_PREFIX_RE = re.compile(
    r"(?:non-\s*$|(?:\b(?:no|not(?:\s+an?)?|without|zero|none|lacks?|neither|nor|never|cannot|can't)\b|\b\w+n't)"
    r"(?:\s+(?:allow(?:s|ed|ing)?|enabl(?:e|es|ed|ing)|caus(?:e|es|ed|ing)|induc(?:e|es|ed|ing)|trigger(?:s|ed|ing)?|lead\s+to|result\s+in|execut(?:e|es|ed|ing)|yield(?:s|ing)?|permit(?:s|ted|ting)?|possib\w+|known|confirmed|observed|vulnerable\s+to))?"
    r"(?:\s+(?:an?|the|any|known|practical|direct|remote|further|other|additional)){0,3}\s*$"
    r"|\b(?:no|not|without|neither|never|cannot|can't|\w+n't)\b[^.!?\n;,]{0,50}\b(?:or|nor)\s+"
    r"(?:allow(?:s|ing)?|enabl(?:e|es|ing)|caus(?:e|es|ing)|induc(?:e|es|ing)|trigger(?:s|ing)?|execut(?:e|es|ing)|(?:an?|the)\s+)?$)",
    re.IGNORECASE,
)
_NEGATED_TROVE_INNER_RE = re.compile(
    r"(?:\bwithout\s+(?:allowing|enabling|causing|inducing|triggering|leading\s+to|resulting\s+in|executing|"
    r"(?:any\s+)?(?:crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code|exploit\w*))"
    r"|\b(?:cannot|can't|unable\s+to|never|impossible)\b[^.!?\n;,]{0,30}"
    r"\b(?:allow(?:s|ed|ing)?|enabl(?:e|es|ed|ing)|caus(?:e|es|ed|ing)|induc(?:e|es|ed|ing)|trigger(?:s|ed|ing)?|execut(?:e|es|ed|ing)|crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|exploit\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code)"
    r"|\b(?:not|no|\w+n't)\b\s+(?:allow(?:s|ed|ing)?|enabl(?:e|es|ed|ing)|caus(?:e|es|ed|ing)|induc(?:e|es|ed|ing)|trigger(?:s|ed|ing)?|execut(?:e|es|ed|ing)|"
    + _DENIAL_MODIFIERS_RE
    + r"possible|(?:an?\s+)?(?:crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code|exploit\w*))"
    r"|\b(?:neither|nor)\b[^.!?\n;,]{0,30}\b(?:crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code|exploit\w*))",
    re.IGNORECASE,
)
_NEGATED_TROVE_CLAUSE_RE = re.compile(
    r"(?:\b(?:cannot|can't|unable\s+to|never|do(?:es)?\s+not|did\s+not|will\s+not|won't|would\s+not|wouldn't|could\s+not|couldn't|may\s+not|might\s+not|(?:is|are|was|were)\s+not|\w+n't)\s+"
    r"(?!only\b|just\b|merely\b|simply\b|solely\b|exclusively\b|purely\b)"
    + _DENIAL_MODIFIERS_RE
    + r"(?:be\s+)?(?:used\s+to\s+|exploited\s+to\s+)?(?:allow(?:s|ed|ing)?|enabl(?:e|es|ed|ing)|caus(?:e|es|ed|ing)|induc(?:e|es|ed|ing)|trigger(?:s|ed|ing)?|execut(?:e|es|ed|ing)|lead(?:\s+to)?|result(?:\s+in)?|"
    r"(?:an?\s+|the\s+|any\s+)?(?:crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|exploit\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code)))"
    r"(?:(?![.!?\n;]|,\s*(?:but|yet|however|though|instead|while)\b|\b(?:but|yet|however|though|instead|while)\b).)*",
    re.IGNORECASE,
)
_IMPACT_CUE_RE = re.compile(r"\b(?:high|critical|crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code|exploit\w*)\b", re.IGNORECASE)
_RIGHT_NEGATION_RE = re.compile(
    r"^\s*(?:(?:is|are|was|were)\s+(?:(?:still|currently|presently)\s+)?(?:(?:not|never|no\s+longer)\s+"
    + _DENIAL_MODIFIERS_RE
    + r"(?:possible|feasible|reachable|exploitable|triggered|caused|induced|reproducible)\b|impossible\b)|(?:cannot|can't)\s+"
    + _DENIAL_MODIFIERS_RE
    + r"be\s+(?:triggered|exploited|caused|induced|reproduced|executed)\b)",
    re.IGNORECASE,
)
_CONTRAST_AUTH_ACTOR_RE = re.compile(
    r"(?:[,;]|\b(?:but|yet|however|though|whereas|while|instead)\b)\s*(?:only\s+|an?\s+|the\s+|other\s+)?\b(?:authenticated|privileged|authorized|logged[- ]in|registered|admin(?:istrator)?)\s+"
    r"(?:users?|attackers?|clients?|peers?|accounts?|admins?|administrators?|operators?|senders?|callers?|members?|parties|actors?)\s+"
    r"(?:can|could|may|might|must|are\s+able\s+to|crash\w*|trigger\w*|caus\w*|execut\w*|exploit\w*)\b",
    re.IGNORECASE,
)
_OFFICIAL_PSA_CUE_RE = re.compile(r"\[psa\]|\bpsa\b|\bemergency\b|\bsecurity\s+(?:psa|notice|advisory|alert|bulletin|warning)\b", re.IGNORECASE)
_PSA_SEVERE_CITE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b|\b(?:rce|remote\s+code\s+execution|arbitrary\s+code\s+execution)\b|\bcritical\s+(?:xss|cross[- ]site\s+scripting)\b", re.IGNORECASE)


def _has_positive_default_builds_affected(sentence: str) -> bool:
    return has_unnegated_match(
        sentence,
        _DEFAULT_BUILDS_AFFECTED_RE,
        neg_prefix_re=_NEGATED_DEFAULT_IMPACT_PREFIX_RE,
        clause_seps=(";", ","),
    )


def _has_default_production_impact(text: str) -> bool:
    if _SEVERE_GLOBAL_IMPACT_RE.search(text):
        return True
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", text):
        sent = sentence.strip()
        if not sent:
            continue
        if _has_positive_default_builds_affected(sent) and not _TEST_MENTION_RE.search(sent) and not _EXPERIMENTAL_RESTRICTION_RE.search(sent):
            return True
        if _NON_DEFAULT_EXPERIMENTAL_RE.search(sent):
            continue
        if _REPRODUCED_PROD_CRASH_RE.search(sent):
            return True
        if _TEST_MENTION_RE.search(sent):
            continue
        if _PRODUCTION_DEPLOYMENT_IMPACT_RE.search(sent) or _RUNTIME_RELAYS_OR_CLIENTS_CRASH_RE.search(sent):
            return True
    return False


def _has_positive_trove_high_signal(text: str) -> bool:
    scoped_text = _NEGATED_TROVE_CLAUSE_RE.sub(" ", text)
    for match in _TROVE_HIGH_OR_UNAUTH_RE.finditer(scoped_text):
        clauses = re.split(
            r"[.!?\n;]|\b(?:but|however|though|whereas|while|even\s+for)\b|,(?!\s*(?:like|and|or)\b)",
            match.group(0),
            flags=re.IGNORECASE,
        )
        impact_clauses = [c for c in clauses if _IMPACT_CUE_RE.search(c)]
        if any(_NEGATED_TROVE_INNER_RE.search(c) for c in impact_clauses):
            continue
        trailing = re.split(r"[.!?\n;,]|\b(?:but|however|though|whereas|while)\b", scoped_text[match.end() : match.end() + 64], flags=re.IGNORECASE)[0]
        if _RIGHT_NEGATION_RE.match(trailing) or _CONTRAST_AUTH_ACTOR_RE.search(match.group(0)):
            continue
        window = scoped_text[max(0, match.start() - 60) : match.start()]
        clause_prefix = re.split(r"[.!?\n;,]|\bbut\b", window, flags=re.IGNORECASE)[-1]
        if not _NEGATED_TROVE_PREFIX_RE.search(clause_prefix):
            return True
    return False


def normalize_priority(draft: dict, source: dict) -> str:
    """Calibrate `draft['priority']` against test-only/experimental caps and security/advisory floors."""
    raw = draft.get("priority") if isinstance(draft, dict) else None
    priority = raw if raw in PRIORITIES else "normal"
    sources = (
        [s for s in source["sources"] if isinstance(s, dict)]
        if isinstance(source, dict) and isinstance(source.get("sources"), list)
        else ([source] if isinstance(source, dict) else [])
    )
    draft_text = "\n".join(str(draft.get(k) or "") for k in ("title", "summary", "why_it_matters") if isinstance(draft, dict) and draft.get(k))
    draft_body_text = "\n".join(str(draft.get(k) or "") for k in ("summary", "why_it_matters") if isinstance(draft, dict) and draft.get(k))
    source_text = source_full_text(source, unquoted=True) if isinstance(source, dict) else ""
    combined = f"{draft_text}\n{source_text}".strip()

    has_default_prod_impact = _has_default_production_impact(source_text or draft_body_text)
    is_official_sec_release = any(
        (is_official_release_announcement(src) or src.get("mandatory_news_rule") == "release_announcement")
        and src.get("authority") == "official"
        and has_unnegated_match(f"{source_item_text(src, unquoted=True)}\n{draft_text}", _SECURITY_RELEASE_SIGNAL_RE, neg_prefix_re=_NEGATED_SECURITY_PREFIX_RE, window_chars=60)
        for src in sources
    )
    is_qualifying_trove = any(
        (is_trove_item(src) or (src.get("mandatory_news_rule") == "trove" and src.get("authority") != "community"))
        and (
            bool(folded_labels(src) & {"severity::high", "severity::critical", "high", "critical"})
            or _has_positive_trove_high_signal(f"{source_item_text(src, unquoted=True)}\n{draft_text}")
        )
        for src in sources
    )
    is_official_sec_psa = any(
        src.get("kind") != "tag"
        and (src.get("authority") == "official" or (src.get("authority") == "project-sender" and _url_host(src.get("url")) == LIST_ARCHIVE_HOST))
        and _OFFICIAL_PSA_CUE_RE.search(source_item_text(src, unquoted=True))
        and _PSA_SEVERE_CITE_RE.search(f"{source_item_text(src, unquoted=True)}\n{draft_text}")
        for src in sources
    )

    is_test_only = bool(_TEST_ONLY_FAILURE_RE.search(combined)) and not has_default_prod_impact and not (
        is_official_sec_release or is_qualifying_trove or is_official_sec_psa
    )
    is_non_default_exp = bool(_NON_DEFAULT_EXPERIMENTAL_RE.search(combined)) and not has_default_prod_impact and not (
        is_official_sec_release or is_qualifying_trove or is_official_sec_psa
    )
    if is_test_only or is_non_default_exp:
        if priority in {"critical", "high"}:
            priority = "normal"
    elif is_official_sec_release or is_qualifying_trove or is_official_sec_psa:
        if priority in {"normal", "low"}:
            priority = "high"

    if isinstance(draft, dict) and "priority" in draft:
        draft["priority"] = priority
    return priority


# ---------------------------------------------------------------------------
# Unified closed-as-fixed & lifecycle state reconciliation (shared by analyze & store)
# ---------------------------------------------------------------------------

_MR_REF_RE = re.compile(r"(?<!\w)!\d+\b|/merge_requests/", re.IGNORECASE)
_FIXED_VERSION_CITE_RE = re.compile(r"\b(?:fixed\s+in|fix(?:es)?\s+reported\s+in)\b", re.IGNORECASE)
_NEGATED_FIXED_VERSION_PREFIX_RE = re.compile(
    r"(?:\b(?:not(?:\s+yet)?|never|no|pending)\s+(?:(?:be|been)\s+)?|\b(?:yet|expected|scheduled)\s+to\s+be\s+"
    r"|\b(?:will|to|would|may|might|could|should|cannot)\s+(?:(?:not|never)\s+)?(?:yet\s+)?(?:be|been)\s+"
    r"|\b(?:is|are|was|were|has|have|had|did|does)\s+(?:not|never)(?:\s+yet)?(?:\s+been)?\s+|\b\w+n['’]t\s+(?:(?:yet|be|been)\s+)*)$",
    re.IGNORECASE,
)
_CLOSED_AS_FIXED_RE = re.compile(
    r"\bclosed\b[^.!?\n;]{0,60}?\bas\s+fixed\b"
    r"|\b(?:closed|fixed|resolved|merged|landed|patched|addressed)\b[^.!?\n;]{0,60}?\bprivate\s+fix\s+mr\b"
    r"|\bprivate\s+fix\s+mr\b[^.!?\n;]{0,40}?\b(?:merged|landed|shipped|applied)\b",
    re.IGNORECASE,
)
_NEGATED_CLOSED_PREFIX_RE = re.compile(
    r"(?:\b(?:is|are|was|were|has|have|had|did|does|will|would|could|should|to)?\s*\b(?:not(?:\s+yet)?|never|no|without)\s+"
    r"|\b\w+n['’]t\s+(?:(?:yet|be|been)\s+)*)$",
    re.IGNORECASE,
)
_INCOMPLETE_PRIVATE_MR_RE = re.compile(
    r"\b(?:(?:under|in)\s+review|(?:still|remains?|currently)\s+open(?:ed)?|is\s+open|"
    r"(?:is|are|was|were|remains?)\s+(?:still\s+|currently\s+)?(?:pending(?:\s+(?:review|merge|approval|landing|fix))?|(?:a\s+)?(?:draft|wip)|awaiting|planned|proposed)|"
    r"(?:private\s+)?(?:fix\s+)?(?:mr|merge\s+request|fix|patch|change)\s+"
    r"(?:is\s+|was\s+|remains\s+)?(?:pending(?:\s+(?:review|merge|approval|landing|fix))?|(?:a\s+)?(?:draft|wip)|awaiting|planned|proposed)|"
    r"(?:not|never|\w+n['’]t(?:\s+been)?|without\s+being)\s+(?:yet\s+)?(?:merged|landed|fixed|closed)|"
    r"without\s+(?:merging|landing|fixing|closing)|"
    r"(?:will|would|may|might|could|should|yet\s+to|to|(?:expected|scheduled|planned|needs?|must)\s+to)\s+"
    r"(?:(?:be|get)\s+)?(?:merged|landed|shipped|applied|closed|fixed|resolved))\b",
    re.IGNORECASE,
)
_CLAUSE_BOUNDARY_RE = re.compile(r"\.(?=\s|$)|[!?;\n]")
_NEXT_CLAUSE_SAME_MR_RE = re.compile(
    r"^\s*(?:(?:it|which)\b|(?:this|that)(?:\s+(?:still|currently))?\s+(?:is|are|was|were|remains?|has|have|had|will|would|may|might|could|should|needs?|seems?|appears?)\b|"
    r"(?:this|that|the)\s+(?:private\s+)?(?:fix\s+)?(?:mr|merge\s+request)\b)|\bprivate\s+(?:fix\s+)?mr\b",
    re.IGNORECASE,
)
_SEPARATE_FOLLOWUP_RE = re.compile(
    r"\b(?:follow[- ]?up|separate(?:ly)?|(?:other|second|next|another|subsequent)\s+(?:mr|merge\s+request|pr|pull\s+request|fix|patch|change|commit|follow[- ]?up))\b",
    re.IGNORECASE,
)
_PAST_INCOMPLETE_PREFIX_RE = re.compile(r"\b(?:was|were)\s+(?:still\s+|initially\s+|originally\s+)?$", re.IGNORECASE)
_LATER_COMPLETED_RE = re.compile(
    r"\s*(?:,\s*)?(?:and(?:\s+(?:then|later|subsequently|eventually|finally|now))?|then|but(?:\s+(?:now|later|subsequently|since))?)\s+"
    r"(?:(?:was|is)\s+(?:then\s+|later\s+|subsequently\s+|now\s+)?|has\s+(?:(?:now|since)\s+)?been\s+)?"
    r"(?:merged|landed|shipped|applied|fixed|resolved)\b",
    re.IGNORECASE,
)
_REVERTED_OR_UNFIXED_RE = re.compile(
    r"\b(?:reverted|rolled\s+back|backed\s+out|unfixed|unresolved|(?:still|remains?)\s+(?:broken|open|unfixed|unresolved)|"
    r"not\s+(?:actually\s+|truly\s+)?(?:fixed|resolved|merged|landed))\b",
    re.IGNORECASE,
)
_PRIOR_REVERT_PREFIX_RE = re.compile(r"\b(?:previously|formerly|earlier|initially|originally|once)\s+$", re.IGNORECASE)
_NEGATED_REVERT_PREFIX_RE = re.compile(
    r"(?:\b(?:not(?:\s+yet)?|never|no)\s+(?:(?:be|been|got|gotten|is|was|were)\s+)?|"
    r"\b(?:is|are|was|were|has|have|had|did|does|will|would|could|should)\s+(?:not|never)(?:\s+yet)?(?:\s+(?:be|been|got|gotten))?\s+|"
    r"\bcannot\s+(?:(?:yet|be|been|got|gotten)\s+)*|"
    r"\b(?:isn|aren|wasn|weren|hasn|haven|hadn|didn|doesn|won|wouldn|couldn|shouldn|can)['’]t\s+(?:(?:yet|be|been|got|gotten)\s+)*)$",
    re.IGNORECASE,
)
_SEPARATE_SUBJECT_PREFIX_RE = re.compile(
    r"^\s*(?:(?:however|though|meanwhile|separately|otherwise|additionally|later|subsequently|afterwards?|eventually|then|next|soon),?\s+)?(?:(?:the|a|an)\s+)?$",
    re.IGNORECASE,
)

_NON_FIX_CLOSURE_LABELS = frozenset({"wontfix", "won't fix", "not a bug", "invalid", "duplicate", "not affected", "unlikely exposure"})
_STRONG_NON_FIX_CLOSURE_RE = re.compile(
    r"(?:\bunlikely\s+exposure\b|\bwon['’]?t\s+fix\b|\bwontfix\b|\bnot\s+a\s+bug\b|"
    r"\b(?:closed|marked|resolved|rejected)\s+as\s+invalid\b|\binvalid\s+(?:report|issue|ticket|bug)\b|"
    r"\b(?:report|issue|ticket)\s+is\s+invalid\b|\bduplicate\s+of\b|\bno\s+evidence\b[^.!?\n]{0,120}\bexploitable\b|"
    r"\bno\s+fix\s+(?:is\s+)?(?:needed|required)\b|\bnothing\s+to\s+fix\b)",
    re.IGNORECASE,
)
_FALSE_POSITIVE_RE = re.compile(r"\bfalse\s+positive\b", re.IGNORECASE)
_FALSE_POSITIVE_NEG_RE = re.compile(r"(?:\b(?:not|no|never|neither|nor|without)\b|n['’]t)\s*(?:[a-z]+\s+){0,3}$", re.IGNORECASE)
_NON_FIX_CLOSURE_RE = re.compile(r"(?:\b(?:not\s+affected|unaffected|not\s+vulnerable)\b|" + _STRONG_NON_FIX_CLOSURE_RE.pattern + r")", re.IGNORECASE)
_CONFIRMED_FIX_RE = re.compile(
    r"(?:\bfixed\s+(?:in|upstream|by\s+(?:commit|mr|merge\s+request|patch|pr|!)|with\s+(?:commit|mr|merge\s+request|patch))\b"
    r"|\b(?:fixed|resolved|closed)\s+(?:by|in|via)\s+(?:https://\S+/-/merge_requests/\d+|!\d+|[0-9a-f]{7,40}\b)"
    r"|\b(?:https://\S+/-/merge_requests/\d+|fix\s+(?:mr|merge\s+request|patch))\s+(?:was|has\s+been)?\s*merged\b"
    r"|\bmerged\s+(?:the\s+)?fix\b|\bclos(?:ed|ing)\b[^.!?\n]{0,60}\bas\s+fixed\b"
    r"|\b(?:addressed|fixed|resolved|closed|merged|landed|applied)\s+(?:via|in|with|through|by)\s+(?:a\s+|the\s+)?private\s+fix\s+(?:mr|merge\s+request|patch)\b"
    r"|\bprivate\s+fix\s+(?:mr|merge\s+request|patch)\s+(?:was|has\s+been|is\s+now)?\s*(?:merged|landed|applied)\b"
    r"|\b(?:fixed|merged)\s+in\s+(?:a\s+)?private\b)",
    re.IGNORECASE,
)
_MERGED_TO_FIXED_CUE_RE = re.compile(r"\b(?:fixed\s+in|fix\s+reported\s+in|patched\s+in|resolved\s+in)\b", re.IGNORECASE)
_NEGATED_OR_PROSPECTIVE_FIX_RE = re.compile(
    r"(?:\b(?:not|no|never|neither|nor|without|unless|if|whether|pending|unmerged|"
    r"will|would|should|could|may|might|expected|planned|scheduled|proposed)\b|\bneeds?\s+to\b|\bto\s+(?:[a-z]+\s+){0,2}be\b|n['’]t)\s*(?:[a-z]+\s+){0,4}$",
    re.IGNORECASE,
)
_MATCH_NEGATION_RE = re.compile(r"\b(?:not|no|never|unmerged)\b|n['’]t\b", re.IGNORECASE)
_RELEASE_PROSE_RE = re.compile(r"\b(?:released|shipped)\b", re.IGNORECASE)
_FIX_EXCLUDED_RELEASE_RE = re.compile(
    r"(?:\bwithout\s+(?:a\s+|any\s+|this\s+|the\s+)?fix(?:ing|es)?\b|\bno\s+fix\b|\bnot\s+(?:a\s+)?fix(?:ed|ing)?\b|"
    r"\b(?:does\s+not|did\s+not|doesn['’]t|didn['’]t)\s+(?:include|contain|ship|have)\s+(?:a\s+|the\s+)?fix\b|"
    r"\b(?:excludes?|excluded|omits?|omitted|lacks?)\s+(?:a\s+|the\s+)?fix\b|\bnot\s+a\s+bug\b)",
    re.IGNORECASE,
)


def _has_separate_followup_subject(clause: str, event_start: int) -> bool:
    m_sep = _SEPARATE_FOLLOWUP_RE.search(clause)
    return bool(m_sep and m_sep.start() < event_start and _SEPARATE_SUBJECT_PREFIX_RE.match(clause[: m_sep.start()]))


def _find_reverted_or_unfixed(clause: str) -> re.Match[str] | None:
    for m_rev in _REVERTED_OR_UNFIXED_RE.finditer(clause):
        prefix = clause[max(0, m_rev.start() - 32) : m_rev.start()]
        if _PRIOR_REVERT_PREFIX_RE.search(prefix):
            continue
        if re.match(r"^(?:reverted|rolled\s+back|backed\s+out)\b", m_rev.group(0), re.IGNORECASE) and _NEGATED_REVERT_PREFIX_RE.search(prefix):
            continue
        return m_rev
    return None


def _find_incomplete_private_mr(clause: str) -> re.Match[str] | None:
    for m_inc in _INCOMPLETE_PRIVATE_MR_RE.finditer(clause):
        is_past = bool(re.search(r"\b(?:was|were)\b", m_inc.group(0), re.IGNORECASE) or _PAST_INCOMPLETE_PREFIX_RE.search(clause[: m_inc.start()]))
        if is_past:
            m_comp = _LATER_COMPLETED_RE.match(clause, m_inc.end())
            if m_comp and not _find_reverted_or_unfixed(clause[m_comp.end() :]):
                continue
        return m_inc
    return None


def has_closed_as_fixed(text: str) -> bool:
    """Return whether prose records a closed-as-fixed / completed private-fix-MR outcome without revert/WIP negation."""
    for match in _CLOSED_AS_FIXED_RE.finditer(text):
        if _NEGATED_CLOSED_PREFIX_RE.search(text[max(0, match.start() - 24) : match.start()]):
            continue
        if re.search(r"\bas\s+not\s+fixed\b", match.group(0), re.IGNORECASE):
            continue
        prev_bounds = list(_CLAUSE_BOUNDARY_RE.finditer(text, 0, match.start()))
        sent_start = prev_bounds[-1].end() if prev_bounds else 0
        next_bound = _CLAUSE_BOUNDARY_RE.search(text, match.end())
        sent_end = next_bound.start() if next_bound else len(text)
        if _find_reverted_or_unfixed(text[match.end() : sent_end]):
            continue
        next_clause = ""
        if sent_end < len(text) and text[sent_end] == ";":
            after_bound = _CLAUSE_BOUNDARY_RE.search(text, sent_end + 1)
            next_end = after_bound.start() if after_bound else len(text)
            next_clause = text[sent_end + 1 : next_end]
            m_rev = _find_reverted_or_unfixed(next_clause)
            if m_rev and not _has_separate_followup_subject(next_clause, m_rev.start()):
                continue
        if "private" in match.group(0).lower():
            if _find_incomplete_private_mr(text[sent_start:sent_end]):
                continue
            if next_clause:
                m_inc = _find_incomplete_private_mr(next_clause)
                if m_inc and _NEXT_CLAUSE_SAME_MR_RE.search(next_clause) and not _has_separate_followup_subject(next_clause, m_inc.start()):
                    continue
        return True
    return False


def has_affirmative_fixed_version_cite(text: str) -> bool:
    """Return whether `text` asserts an un-negated `fixed in` / `fix reported in` cue."""
    return has_unnegated_match(text, _FIXED_VERSION_CITE_RE, neg_prefix_re=_NEGATED_FIXED_VERSION_PREFIX_RE, window_chars=40)


def normalize_draft_state(result: dict, source: dict, allowed_states: Iterable[str] = ()) -> None:
    """Enforce state precision on non-MR version-fix items and closed-as-fixed GitLab issues."""
    if "state" not in result or not isinstance(source, dict):
        return
    allowed = tuple(allowed_states)
    src_text = source_full_text(source, unquoted=True)
    state = result.get("state")
    if state == "merged" and source.get("kind") != "gitlab_mr":
        ref_text = f"{source.get('url') or ''}\n{src_text}"
        if not _MR_REF_RE.search(ref_text) and has_affirmative_fixed_version_cite(src_text):
            for candidate_state in ("fixed", "developing", "resolved"):
                if not allowed or candidate_state in allowed:
                    result["state"] = candidate_state
                    break
    elif (
        state == "resolved"
        and source.get("kind") == "gitlab_issue"
        and source.get("upstream_state") == "closed"
        and (not allowed or "fixed" in allowed)
        and has_closed_as_fixed(src_text)
    ):
        result["state"] = "fixed"


def has_non_fix_closure_label(labels: object) -> bool:
    """Return whether `labels` contains a wontfix/invalid/duplicate/not-affected closure tag."""
    if not isinstance(labels, list):
        return False
    for raw in labels:
        if not isinstance(raw, str):
            continue
        folded = raw.strip().lower()
        if folded in _NON_FIX_CLOSURE_LABELS or folded.split("::")[-1].strip() in _NON_FIX_CLOSURE_LABELS:
            return True
    return False


def _has_affirmative_false_positive(text: str) -> bool:
    return has_unnegated_match(text, _FALSE_POSITIVE_RE, neg_prefix_re=_FALSE_POSITIVE_NEG_RE, window_chars=40)


def has_strong_non_fix_closure(text: str) -> bool:
    """Return whether `text` states an explicit non-fix closure (wontfix, invalid, duplicate, false positive)."""
    return bool(_STRONG_NON_FIX_CLOSURE_RE.search(text)) or _has_affirmative_false_positive(text)


def has_non_fix_closure(text: str) -> bool:
    """Return whether `text` states any non-fix or unaffected closure."""
    return bool(_NON_FIX_CLOSURE_RE.search(text)) or _has_affirmative_false_positive(text)


def has_confirmed_issue_fix(text: str) -> bool:
    """Return whether combined story/issue prose states a confirmed fix (commit/MR/release/closed-as-fixed)."""
    return has_unnegated_match(
        text,
        _CONFIRMED_FIX_RE,
        neg_prefix_re=_NEGATED_OR_PROSPECTIVE_FIX_RE,
        window_chars=60,
        clause_seps=(".", "!", "?", ";", "\n"),
        match_disqualifier_re=_MATCH_NEGATION_RE,
    )


def has_release_evidence(text: str) -> bool:
    """Return whether combined story/issue prose states a release/shipped outcome with a fix."""
    return has_unnegated_match(
        text,
        _RELEASE_PROSE_RE,
        neg_prefix_re=_NEGATED_OR_PROSPECTIVE_FIX_RE,
        window_chars=60,
        clause_seps=(".", "!", "?", ";", "\n"),
        match_disqualifier_re=_MATCH_NEGATION_RE,
        sentence_reject_re=_FIX_EXCLUDED_RELEASE_RE,
    )


def _unquoted_closure_text(text: object) -> str:
    if not isinstance(text, str) or not text:
        return ""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(">"))


def _collect_reconcile_texts(payload: dict, gitlab_items: list[dict]) -> tuple[str, bool]:
    raw_updates = payload.get("updates")
    updates_list = raw_updates if isinstance(raw_updates, list) else ()
    texts = [
        payload.get("title"),
        payload.get("summary"),
        payload.get("why_it_matters"),
        *(upd.get("text") for upd in updates_list if isinstance(upd, dict)),
    ]
    has_non_fix_label = False
    for p in gitlab_items:
        has_non_fix_label = has_non_fix_label or has_non_fix_closure_label(p.get("labels"))
        texts.append(p.get("title"))
        texts.append(_unquoted_closure_text(p.get("source_content", p.get("content"))))
        raw_comments = p.get("public_comments")
        for note in (raw_comments if isinstance(raw_comments, list) else ()):
            if isinstance(note, dict):
                texts.append(_unquoted_closure_text(note.get("body")))
    return "\n".join(t for t in texts if isinstance(t, str) and t), has_non_fix_label


def reconcile_story_target_state(payload: dict, linked_rows: list) -> str | None:
    """Return the deterministic reconciled state for `payload`, or None when unchanged."""
    old_state = payload.get("state")
    if not isinstance(old_state, str) or old_state not in {"developing", "fixed", "merged"}:
        return None
    linked_payloads: list[tuple[str, dict]] = []
    for item_row in linked_rows:
        item_payload = saved_object(item_row["payload_blob"])
        if item_payload is None:
            return None
        linked_payloads.append((item_row["status"], item_payload))
    if any(not isinstance(st, str) or st == "pending" for st, _ in linked_payloads):
        return None

    if old_state == "merged":
        if any(p.get("kind") == "gitlab_mr" for _, p in linked_payloads):
            return None
        source_texts: list[str] = []
        for src in (payload.get("sources") if isinstance(payload.get("sources"), list) else ()):
            if not isinstance(src, dict):
                continue
            if src.get("kind") == "gitlab_mr":
                return None
            for key in ("url", "title"):
                if isinstance(val := src.get(key), str) and val:
                    source_texts.append(val)
        for _, p in linked_payloads:
            if isinstance(url := p.get("url"), str) and url:
                source_texts.append(url)
        combined, _ = _collect_reconcile_texts(payload, [p for _, p in linked_payloads])
        if _MR_REF_RE.search("\n".join((*source_texts, combined))):
            return None
        prose = "\n".join(part for part in (payload.get("title"), payload.get("summary")) if isinstance(part, str) and part)
        if not has_non_fix_closure(prose) and has_unnegated_match(
            combined,
            _MERGED_TO_FIXED_CUE_RE,
            neg_prefix_re=_NEGATED_OR_PROSPECTIVE_FIX_RE,
            window_chars=60,
            match_disqualifier_re=_MATCH_NEGATION_RE,
        ):
            return "fixed"
        return None

    if old_state == "fixed":
        prose = "\n".join(part for part in (payload.get("title"), payload.get("summary")) if isinstance(part, str) and part)
        if not has_non_fix_closure(prose):
            return None
        gitlab_items = [p for _, p in linked_payloads if isinstance(p.get("kind"), str) and p.get("kind") in {"gitlab_issue", "gitlab_mr"}]
        fix_evidence, _ = _collect_reconcile_texts(payload, gitlab_items)
        has_merged_or_release_item = any(
            (p.get("kind") == "gitlab_mr" and p.get("upstream_state") == "merged") or p.get("kind") == "tag"
            for _, p in linked_payloads
        )
        if has_merged_or_release_item or has_confirmed_issue_fix(fix_evidence) or has_release_evidence(fix_evidence):
            return None
        return "resolved"

    # old_state == "developing"
    if not linked_payloads or any(not isinstance(st, str) or st not in {"published", "ignored"} for st, _ in linked_payloads):
        return None
    if any(not isinstance(p.get("kind"), str) for _, p in linked_payloads):
        return None
    gitlab_items = [p for _, p in linked_payloads if p.get("kind") in {"gitlab_issue", "gitlab_mr"}]
    if not gitlab_items or any(
        not isinstance(p.get("upstream_state"), str) or p.get("upstream_state") not in {"closed", "merged"}
        for p in gitlab_items
    ):
        return None
    if any(p.get("kind") == "gitlab_mr" and p.get("upstream_state") == "merged" for p in gitlab_items):
        return "merged"
    combined, has_non_fix_label = _collect_reconcile_texts(payload, gitlab_items)
    if has_non_fix_label or has_strong_non_fix_closure(combined):
        return "resolved"
    if has_confirmed_issue_fix(combined):
        return "fixed"
    return "resolved"
