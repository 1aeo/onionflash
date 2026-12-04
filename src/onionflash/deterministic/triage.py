"""Deterministic pre-draft and pre-update triage gates."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
import re

from .sources import (
    DIRAUTH_NICKNAME_RE,
    _DIRAUTH_LABELS,
    _DIRAUTH_OPERATIONAL_TOPIC_RE,
    _DIRAUTH_CHORE_RE,
    _strip_subject_prefixes,
    cve_ids,
    effective_authority,
    gitlab_refs,
    is_dirauth_item,
    is_dirauth_operational_relevant,
    is_hackerone_item,
    is_metrics_alerts_item,
    is_official_release_announcement,
    is_quoted_list_post,
    is_tpa_team_item,
    is_trove_item,
    mandatory_news_rule,
    proposal_ids,
    release_mentions,
    source_body_text,
    source_comment_texts,
    source_item_text,
    trove_ids,
    unquoted_mail_text,
)
from ..util import (
    _url_host,
    after,
    folded_labels,
    item_pt_family,
    normalize_evidence,
    parse_point_version,
    parse_utc,
    safe_canonical_url,
    saved_object,
)

# ---------------------------------------------------------------------------
# Constants shared with store / review_gate / comments
# ---------------------------------------------------------------------------

NEW_STORY_DAYS = 14
OLD_ISSUE_DAYS = 90
MIN_EVIDENCE_CHARS = 8
TAG_ENRICHMENT_KINDS = frozenset({"release_notes", "compare"})
REQUEUE_SKIPPED_COOLDOWN_SECONDS = 7 * 86400
SKIPPED_COOLDOWN_CODES = frozenset({
    "skipped.review.news_value",
    "skipped.verification.news_value",
    "skipped.gate.housekeeping",
})
OFFICIAL_AUTHORITIES = frozenset({"official", "hackerone", "dirauth-operator"})
HIGH_SECURITY_SEVERITIES = frozenset({"severity::high", "severity::critical"})
_PROTECTED_LABELS = frozenset({"security", "regression", "critical", "severity::high", "severity::critical"})
_ESCALATION_LABELS = frozenset({"severity::high", "severity::critical", "security"})
_ESCALATED_AUTHORITIES = frozenset({"official", "hackerone", "dirauth-operator", "tor-core"})
_AUTHORITY_RANK = {
    "community": 0,
    "development": 1,
    "telemetry": 1,
    "trusted-operator": 2,
    "tor-core": 3,
    "project-sender": 3,
    "dirauth-operator": 4,
    "hackerone": 5,
    "official": 6,
}

# ---------------------------------------------------------------------------
# Guard patterns and declarative housekeeping rule table
# ---------------------------------------------------------------------------

_HOUSEKEEPING_SECURITY_SIGNAL_RE = re.compile(
    r"(?:"
    r"\[security\]"
    r"|\b(?:RUSTSEC-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|CVE-\d{4}-\d{4,7}|TROVE-\d{4}-\d{3,5})\b"
    r"|\bsecurity\s+(?:fix(?:es)?|patch(?:es)?|updat(?:e|es|ing)|bump|releas(?:e|es)|advisor(?:y|ies)|issue|vulnerabilit\w*)\b"
    r"|\b(?:vulnerabilit\w*|exploit\w*|deanonymiz\w*|uaf|out[- ]of[- ]bounds|use[- ]after[- ]free|double[- ]free|"
    r"null[- ]?(?:pointer[- ]|ptr[- ])?deref\w*|segfault\w*|sigsegv|memory\s+leak\w*|race\s+condition\w*|sandbox\s+escape\w*|"
    r"(?:(?:heap|stack|integer)[- ]+)?buffer[- ]+overflow\w*|(?:heap|stack|integer)[- ]+overflow\w*|remote\s+code(?:\s+execution)?)\b"
    r"|\bbypass(?:es|ed|ing)?\b"
    r"|\bprivilege\s+escalation\b"
    r"|\bunauthenticated\s+(?:clients?|users?|requests?)?(?:\s*access|\s+(?:can\s+)?read)\b"
    r"|\b(?:exposes?\s+private|private\s+(?:source\s+code|repositor(?:y|ies))\s+(?:exposure|leaks?))\b"
    r")",
    re.I,
)
_HOUSEKEEPING_RUNTIME_GUARD_RE = re.compile(
    r"\b(?:"
    r"panic\w*|crash(?:es|ed|ing)?|deadlock\w*|oom|out[- ]of[- ]memory|exhaust\w*|ddos|dos|"
    r"denial[- ]of[- ]service|data\s+loss|corrupt(?:ion|ed)?|compromis\w*|regress(?:ion|es)|"
    r"broken\s+(?:for\s+users?|downloads?|signatures?|verification)"
    r")\b",
    re.I,
)
_HOUSEKEEPING_NON_PANIC_RUNTIME_GUARD_RE = re.compile(
    r"\b(?:"
    r"crash(?:es|ed|ing)?|deadlock\w*|oom|out[- ]of[- ]memory|exhaust\w*|ddos|dos|"
    r"denial[- ]of[- ]service|data\s+loss|corrupt(?:ion|ed)?|compromis\w*|regress(?:ion|es)|"
    r"broken\s+(?:for\s+users?|downloads?|signatures?|verification)"
    r")\b",
    re.I,
)
_CONCRETE_PANIC_FAILURE_RE = re.compile(
    r"\b(?:"
    r"reproduc\w*|stack\s+trace|backtrace|"
    r"(?:panics?|panicked|panicking)\s+(?:at\b|when|while|on|during|if|under|in\s+production|for\s+users?|with\s+malformed|at\s+startup)|"
    r"triggers?\s+(?:a\s+)?panic|causes?\s+(?:a\s+)?panic|"
    r"(?:remote|client|relay|bridge|server|broker|daemon|startup|runtime|production|release)\s+panic\w*"
    r")\b",
    re.I,
)
_PANIC_AUDIT_META_RE = re.compile(
    r"(?:"
    r"\bdefense[- ]in[- ]depth\b[^.!?\n]{0,80}\b(?:identify|audit|find|review|reduce|eliminate|avoid|replace|turn|convert|check)\b"
    r"[^.!?\n]{0,60}\b(?:panics?|unwraps?|expects?|assertions?)\b"
    r"|\b(?:identify|audit|find|list|scan|check|review)\s+(?:places|code|crates?|modules?|functions?|spots?|uses?)\s+"
    r"(?:to\s+)?(?:turn|convert|replace|remove|avoid|eliminate)\s+(?:panics?|unwraps?|expects?|assertions?)\b"
    r"|\b(?:turn|convert|replace)\s+(?:panics?|unwraps?|expects?)\s+into\s+(?:internal\s+)?errors?\b"
    r")",
    re.I,
)
_HOUSEKEEPING_TITLE_PAT_RE = re.compile(
    r"(?:"
    r"\brelease[- ]checklist\b|\bversion\s+bumps?\b|\bbump(?:s|ed|ing)?\s+(?:(?:[a-z0-9_.-]+\s+){0,2}versions?|deps|dependencies)\b"
    r"|^fix\s+(?:whitespace|formatting|lint(?:ing)?|clippy)\b|^bump\s+(?:cargo\.lock|lockfile)\b"
    r"|\b(?:cargo|package|yarn|poetry|uv)\.lock\b|\blockfile\b"
    r"|\b(?:dependabot|renovate)\b|^(?:chore|ci|typo|housekeeping|l10n|i18n|translations?)\s*:"
    r")|\bminor\s+typo\b|\bfix(?:es|ing)?\s+(?:a\s+)?typo\b",
    re.I,
)
_PRIVATE_SECURITY_TRACKING_TITLE_RE = re.compile(r"\bprivate\s+security\s+patch[- ]tracking\s+for\b.*\brelease\b", re.I)
_PRIVATE_TRACKING_META_SENTENCE_RE = re.compile(
    r"^(?:"
    r"(?:empty|meta|placeholder)?\s*(?:tracking\s+)?(?:issue\s+)?(?:for\s+)?private\s+security\s+patch(?:es|[- ]tracking)?(?:\s+for\b.*)?|"
    r"(?:no|none)\s+(?:private\s+)?security\s+patches?(?:\s+(?:yet|needed|scheduled|currently|so\s+far))?|"
    r"placeholder(?:\s+issue)?|"
    r"none(?:\s+yet)?|n/?a|tbd|nothing\s+to\s+track|"
    r"see\s+(?:the\s+)?release\s+checklist"
    r")[.!\s]*$",
    re.I,
)
_PRIVATE_TRACKING_DISALLOWED_RE = re.compile(
    r"(?:"
    r"\b(?:TROVE-\d{4}-\d{3,5}|CVE-\d{4}-\d{4,7}|RUSTSEC-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b"
    r"|\b(?:vulnerabilit\w*|exploit\w*|deanonymiz\w*|uaf|use[- ]after[- ]free|"
    r"(?:(?:heap|stack|integer)[- ]+)?buffer[- ]+overflow\w*|(?:heap|stack|integer)[- ]+overflow\w*|out[- ]of[- ]bounds|null[- ]?(?:pointer|ptr)[- ]?deref\w*|"
    r"remote\s+code|rce|bypass(?:es|ed|ing)?|privilege\s+escalation|race\s+condition|"
    r"memory\s+(?:corruption|leak)|uninitialized|type\s+confusion|injection|traversal|"
    r"arbitrary\s+(?:read|write|code)|advisory|embargo\w*|cvss|severity|"
    r"security\s+(?:fix\w*|issue|bug|flaw|report|hole|advisor\w*)|"
    r"affected\s+versions?|fixed\s+in|backport\w*|hotfix)\b"
    r"|(?<!\w)!\d+\b|https?://|\bcommit\s+[0-9a-f]{7,}\b"
    r")",
    re.I,
)
_COMMENT_OR_CHANGELOG_CHORE_RE = re.compile(
    r"(?:\bforward[- ]port(?:ing)?\b.*\bchangelogs?\b|^update\s+changelogs?\b|^(?:[a-z0-9_./-]+:\s+)?clean\s*up\s+comments?\b)",
    re.I,
)
_DOC_SHOWCASE_RE = re.compile(r"^(?:[a-z0-9_./-]+:\s+)?(?:add|create|update)\s+(?:\w+\s+)?showcase\b", re.I)
_DEPENDENCY_CHORE_RE = re.compile(
    r"(?:^(?:chore|build|fix|ci|deps)\(deps(?:-dev)?\)\s*:|\b(?:dependabot|renovate)(?:\[bot\])?\b|"
    r"^(?:bump|update|upgrade)\s+dependencies\b|\bautomated\s+dependency\s+(?:update|bump)\b)",
    re.I,
)
_INDIRECT_DEP_BUMP_RE = re.compile(
    r"(?:"
    r"\bbumps?\s+indirect\b"
    r"|\bbump(?:s|ing)?\s+(?:[a-z0-9_./@-]+\s+){1,4}\(indirect\)"
    r"|^(?:[a-z0-9_./-]+:\s+)?(?:bump|update|upgrade)\s+indirect\s+(?:go\s+modules?|dependencies|deps|crates?|packages?)\b"
    r"|^(?:[a-z0-9_./-]+:\s+)?(?:bump|update|upgrade)\s+[a-z0-9_./@-]+(?:\s+(?:crate|module|package|dep(?:endency)?))?\s+"
    r"from\s+v?\d+\.\d+[^\s]*\s+to\s+v?\d+\.\d+[^\s]*\b"
    r"|^(?:[a-z0-9_./-]+:\s+)?(?:bump|update|upgrade)\s+"
    r"(?:rust|go|python|node(?:\.js)?|npm|ruby|debian|alpine)\s+"
    r"(?:crate|module|package|dep(?:endency)?|library)\s+[a-z0-9_./@-]+"
    r"(?:\s+from\s+v?\d+\.\d+[^\s]*)?\s+to\s+v?\d+\.\d+[^\s]*\b"
    r")",
    re.I,
)
_DEP_BUMP_RUNTIME_FIX_RE = re.compile(
    r"\b(?:bug\s*fix(?:es)?|runtime\s+fix|memory\s+leak|leak(?:s|ing)?|race\s+condition|"
    r"timeout|hang(?:s|ing)?|stall(?:s|ing)?|fail(?:s|ed|ing|ure)?|broken|"
    r"fix(?:es|ed|ing)?\s+(?:a\s+)?(?:bug|crash|issue|handshake|tls|connection))\b",
    re.I,
)
_METRICS_GUARD_CHORE_RE = re.compile(
    r"^(?:(?:(?:merged\s+)?(?:arti|tor|torspec|snowflake|webtunnel|lyrebird|obfs4)(?:\s+(?:change|merge\s+request|mr|pr))?\s+)|[a-z0-9_./-]+:\s+)?"
    r"(?:adds?|introduces?|uses?|refactors?|clean(?:s|ing)?\s*up|implements?|updates?|removes?)\s+"
    r"(?:an?\s+)?(?:internal\s+)?"
    r"(?:`?(?-i:[A-Z][A-Za-z0-9]*Guard)\b`?.*\bmetrics?\b|(?:metrics?[- ]guard|drop[- ]guard)\b.*\bmetrics?\b|"
    r"\bmetrics?\b.*\b(?:drop[- ]guard|metrics?[- ]guard)\b|metrics?\s+(?:counter|gauge|histogram|guard|plumbing|instrumentation)\b|"
    r"(?:basic|internal)\s+(?:[a-z0-9_-]+\s+){0,3}(?:metrics?|counters?|telemetry)\b)",
    re.I,
)
_METRICS_GUARD_PROTECTED_RE = re.compile(
    r"\b(?:entry[- ]?guard\w*|guard[- ]?(?:node|relay|selection|set|flag|rotation|fraction|defen[cs]\w*)|vanguards?|"
    r"guard\s+dos|dos\s+defen[cs]\w*|"
    r"circuit[- ]?clos(?:e(?!\s+(?:metrics?|counters?|gauges?|histograms?|telemetry)\b)|ing\s+(?:activation|trigger|defen[cs]\w*|threshold|limit|behavior|handling|reason))|"
    r"metrics[- ]?port|prometheus|exporter|cli\b|config(?:uration)?\b|torrc|circuit\s+build\s+timeout|cbt\b)\b",
    re.I,
)
_CI_PIPELINE_CHORE_RE = re.compile(
    r"(?:\bgoreleaser\s+job\b|\b(?:broken|fix(?:es|ing)?|update|skip|disable|repair|run)\s+(?:the\s+)?(?:ci(?:/cd)?|gitlab[- ]ci|github\s+actions?|pipeline)\s+"
    r"(?:job|jobs|runner|stage|step|script|config|action)\b|\b(?:ci(?:/cd)?|gitlab[- ]ci|pipeline)\s+jobs?\s+(?:fails?|failing|broken|run\s+only\s+on\s+nightly|only\s+on\s+nightly|on\s+nightly)\b|"
    r"\b(?:nightly|scheduled)\s+ci(?:/cd)?\b|\bcargo-semver-checks\b|^ci(?:\([^)]+\))?\s*:)",
    re.I,
)
_BUILD_FIXUP_CHORE_RE = re.compile(
    r"(?:\bfix\s*up\s+(?:[a-z0-9_./-]+\s+){0,2}cargo\s+features?\b|\bcargo\s+features?\s+(?:fix\s*up|cleanup)\b|"
    r"\binvalid\s+submodule\b|\bsubmodule\b[^.!?\n]{0,60}\bref\b)",
    re.I,
)
_SEMVER_POLICY_CHORE_RE = re.compile(r"\bsemver\s+policy\b", re.I)
_SEMVER_SUBSTANTIVE_GUARD_RE = re.compile(
    r"\b(?:breaking\s+(?:release|change|api|bump)|api\s+break(?:age|ing)?|spec(?:ification)?\s+change|torspec|tor[- ]spec|"
    r"new\s+release|security\s+release|released\s+v?\d+\.\d+)\b",
    re.I,
)
_NETDOC_CLEANUP_CHORE_RE = re.compile(
    r"(?:\bparse2\b[^.!?\n]{0,40}\bnetdoc\s+elements?\b|\bnetdoc\s+elements?\b[^.!?\n]{0,40}\bparse2\b)",
    re.I,
)
_NETDOC_CLEANUP_INTENT_RE = re.compile(
    r"\b(?:clean\s*up|cleanup|refactor\w*|reorganiz\w*|convert\w*|migrat\w*|track(?:ing)?|meta[- ]?issue|umbrella|todos?|remaining)\b",
    re.I,
)
_FUZZ_OR_CI_SCAN_CHORE_RE = re.compile(
    r"^(?:(?:(?:merged\s+)?(?:arti|tor|torspec|snowflake|webtunnel|lyrebird|obfs4)\s+"
    r"(?:(?:merge\s+request|mr|pr|change)\s+)?(?:for\s+)?)|[a-z0-9_./-]+:\s+)?"
    r"(?:(?:add|create|introduce|update|enable|configure|set\s*up|setup|refactor|clean\s*up|improve|fix)s?\s+"
    r"(?:an?\s+)?(?:[a-z0-9_.:/-]+\s+){0,5}?(?:fuzzer|fuzz\s+target|fuzz\s+harness|fuzzing\s+(?:harness|target|support|ci|job|setup|integration))"
    r"|(?:[a-z0-9_.:/-]+\s+){0,3}?fuzz(?:ing|er)\s+(?:merged|harness|target|setup|job)\b"
    r"|(?:add|create|introduce|update|enable|configure|set\s*up|setup|remove|disable)s?\s+"
    r"(?:an?\s+)?(?:[a-z0-9_./-]+\s+){0,4}?(?:ci\s+(?:workflow|job|jobs|scan\s+job|check|checks|pipeline|stage)|"
    r"(?:security[- ]scan|llm\s+(?:security[- ]?)?scan|deep\s+scan|scan)\s+(?:job|jobs|workflow|workflows|ci))\b"
    r"|(?:ci\s+(?:change|workflow|pipeline)\s+)?(?:adds?|introduces?|enables?|configures?|updates?)\s+"
    r"(?:[a-z0-9_./-]+\s+){0,4}?(?:llm\s+(?:security[- ]?)?scan|security[- ]scan|deep\s+scan|ci\s+workflow|scan\s+job)s?\b)",
    re.I,
)
_SUBSTANTIVE_CAPABILITY_RE = re.compile(
    r"\b(?:ships?\s+(?:a\s+|an\s+|the\s+)?new|adds?\s+(?:a\s+|an\s+)?new\s+(?:client|relay|bridge|user|operator|protocol|rpc|cli|torrc|config\w*|command|option|flag|mitigation|endpoint)|"
    r"(?:allows?|enables?)\s+(?:users?|operators?|relays?|clients?)\s+to|(?:user|operator)[- ]facing\s+(?:feature|capability|option|command|flag))\b",
    re.I,
)
_CI_FUZZ_BODY_PLUMBING_RE = re.compile(
    r"\b(?:fuzz\w*|libfuzzer|oss[- ]?fuzz|corpus|seed\w*|harness\w*|ci(?:/cd)?|gitlab[- ]?ci|\.gitlab-ci\.yml|"
    r"github\s+actions?|workflow\w*|pipeline\w*|runner\w*|scan(?:ner|ning)?|llm\s+(?:security[- ]?)?scan|"
    r"deep\s+scan|ci\s+job\w*|scan\s+job\w*|nightly|no\s+(?:user|operator|functional|behavior|runtime)\s+changes?|"
    r"without\s+(?:functional|behavior(?:al)?)\s+changes?|closes?\s+#\d+)\b",
    re.I,
)
_FUZZ_VULN_GUARD_RE = re.compile(
    r"\b(?:overflow\w*|underflow\w*|out[- ]of[- ]bounds|use[- ]after[- ]free|double[- ]free|"
    r"null[- ]?(?:pointer|ptr)[- ]?deref\w*|segfault\w*|sigsegv|assertion\s+fail\w*|ubsan|asan|msan|"
    r"found\s+(?:via|by|with|in|during)\s+(?:oss[- ]?)?fuzz\w*|fuzz(?:ing|er)?\s+(?:found|discover\w*|uncover\w*|trigger\w*|caught|catch(?:es)?|hit|reproduc\w*))\b",
    re.I,
)
_BOT_DEP_AUTHORS = frozenset({"dependabot", "dependabot[bot]", "renovate", "renovate[bot]"})
_TEST_CHORE_RE = re.compile(
    r"^(?:(?!(?:security|advisory)\s*:)(?:[a-z0-9_./-]+:\s+)?)?"
    r"(?:tests?(?:\([^)]+\))?\s*:|(?:improve|add|fix|update|refactor|clean\s*up)\s+(?:default\s+)?(?:unit\s+|integration\s+|dirauth\s+)?tests?\b)"
    r"(?!.*\b(?:and\s+fix(?:es|ed)?|bugfix|cve|trove|regression|vulnerabilit\w*|leak)\b)",
    re.I,
)
_INTERNAL_CLEANUP_RE = re.compile(
    r"^(?!.*\b(?:security|advisory|vulnerabilit\w*|regression|api\s+break|breaking|bug|bugfix(?:es)?|crash(?:es|ed|ing)?|"
    r"dos|ddos|panic\w*|leak\w*|overflow\w*|protocol|consensus|(?<!tor-)dirauth)\b)"
    r"(?:(?:(?:merged\s+)?(?:arti|tor|torspec|snowflake|webtunnel|lyrebird|obfs4)(?:\s+(?:change|merge\s+request|mr|pr))?\s+"
    r"(?:(?:tor|arti)-[a-z0-9_-]+\s+)?)|(?:[a-z0-9_./-]+:\s+))?"
    r"(?:"
    r"(?:fix(?:ing)?|clean\s*up|resolve|remove)s?\s+(?:the\s+)?(?:\w+\s+){0,3}todos?\b"
    r"|(?:refactor|clean\s*up)s?\s+internal\b"
    r"|(?:extract|move|split|reorganize)s?\s+(?:internal\s+)?(?:helpers?|helper\s+functions?|utility\s+functions?)\b"
    r"|(?:extract|split|move|factor|pull\s+out|rework|refactor|convert|replace|consolidate|simplify|introduce|add|define|use)s?\s+"
    r"(?:[a-z0-9_.:<>-]+\s+){0,8}?(?:into|with|to|as|for)\s+(?:an?\s+|new\s+)?(?:[a-z0-9_.:<>-]+\s+){0,4}?traits?\b"
    r"|(?:extract|split|move|reorganize|refactor|rework|consolidate|simplify|clean\s*up)s?\s+"
    r"(?:an?\s+|the\s+|internal\s+|common\s+|shared\s+)?(?:[a-z0-9_.:<>-]+\s+){0,4}?traits?\b"
    r"|(?:refactor|rework|extract|split|move|consolidate|reorganize|simplify)s?\s+"
    r"(?:[a-z0-9_.:<>-]+\s+){0,8}?(?:into|to|with|as)\s+(?:an?\s+)?(?:[a-z0-9_.:<>-]+\s+){0,4}?"
    r"(?:structs?|enums?|helpers?|helper\s+functions?|utility\s+functions?|types?)\b"
    r"|(?:add|create|introduce|update)s?\s+(?:a\s+)?(?:mock|dummy)\s+(?:\w+\s+){0,3}(?:stubs?|helpers?|clients?|servers?|impl(?:ementation)?)\b"
    r"|(?:initial\s+|prep(?:aration)?\s+)?(?:internal\s+)?scaffold(?:ing)?\s+(?:for|prep)\b"
    r"|(?:prep(?:are)?\s+)?scaffold(?:ing)?\s+pr\b"
    r")",
    re.I,
)
_INTERNAL_CLEANUP_MATERIAL_SIGNAL_RE = re.compile(
    r"\b(?:protocol|consensus|(?<!tor-)dirauth|directory\s+authorit\w*|bridge\s+authorit\w*|"
    r"wire\s+format|handshake|cell\s+format|descriptor\s+format|public\s+api|"
    r"cli\s+flag|command[- ]line|config(?:uration)?\s+option|new\s+feature)\b",
    re.I,
)
_HOUSEKEEPING_BEHAVIOR_CHANGE_RE = re.compile(
    r"\b(?:by\s+default|new\s+default|default\s+(?:behaviou?r|setting|config(?:uration)?|mode|value|enabled|disabled)|"
    r"(?:chang|switch|alter)\w*\s+(?:the\s+)?default|behaviou?r\s+change|breaking\s+change|api\s+break|"
    r"(?:user|operator)[- ]visible|add\s+support\s+for|ship(?:s|ped|ping)?\s+(?:\w+\s+){0,3}(?:feature|capability|option|command|flag|transport))\b",
    re.I,
)
_TITLE_COMPOUND_CHANGE_RE = re.compile(
    r"(?:\band\b|[,;+])\s*"
    r"(?:enabl|disabl|support|implement|add|introduc|ship|chang|switch|dropp?|deprecat|migrat|fix|patch|resolv|expos|allow|block|limit|enforc)\w*\b",
    re.I,
)
_PT_HIGH_IMPACT_RE = re.compile(
    r"\b(?:security|vulnerabilit\w*|exploit\w*|panic\w*|crash(?:es|ed|ing)?|exhaust\w*|ddos|dos|"
    r"denial[- ]of[- ]service|oom|out[- ]of[- ]memory|deadlock\w*|outage\w*|unreachable|nginx|"
    r"handshake\s+(?:fail\w*|stall\w*|broken|timeout\w*)|websocket\s+(?:fail\w*|stall\w*|broken|timeout\w*)|"
    r"censorship|block(?:ed|ing)\b|regression\b|leak\w*|ttp)\b",
    re.I,
)
_PROTECTED_HOUSEKEEPING_LABELS = frozenset({"security", "regression", "critical", "severity::high", "severity::critical"})
_SUBJECT_STRIP_CASE_RE = re.compile(r"^(?:\s*(?:re|fwd?)\s*:\s*|\s*\[[^\]]+\]\s*)+", re.I)


def _fuzz_or_ci_scan_body_plumbing_only(item: dict, cleaned_title: str) -> bool:
    body = source_body_text(item, unquoted=True)
    if not body.strip():
        return True
    if _SUBSTANTIVE_CAPABILITY_RE.search(body):
        return False
    norm_title = cleaned_title.strip().casefold()
    for sent in re.split(r"(?<=[.!?])\s+|\n+", body):
        s = sent.strip()
        if not s or s.casefold() == norm_title:
            continue
        if not _CI_FUZZ_BODY_PLUMBING_RE.search(s):
            return False
    return True


def _is_empty_private_security_tracking(item: dict, cleaned_title: str, full_text: str) -> bool:
    if not _PRIVATE_SECURITY_TRACKING_TITLE_RE.search(cleaned_title):
        return False
    if _HOUSEKEEPING_RUNTIME_GUARD_RE.search(full_text) or _PRIVATE_TRACKING_DISALLOWED_RE.search(full_text):
        return False
    body = source_body_text(item).strip()
    if not body:
        return True
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", body) if s.strip()]
    return bool(sentences) and all(_PRIVATE_TRACKING_META_SENTENCE_RE.match(s) for s in sentences)


@dataclass(frozen=True)
class _HousekeepingRule:
    pattern: re.Pattern[str]
    reason: str
    use_case_title: bool = False
    gitlab_mr_only: bool = False
    check_behavior: bool = True
    check_material: bool = True
    check_runtime_fix: bool = True
    check_fuzz_vuln: bool = True
    extra_guard: Callable[[dict, str, str], bool] | None = None


_HOUSEKEEPING_RULES: tuple[_HousekeepingRule, ...] = (
    _HousekeepingRule(_CI_PIPELINE_CHORE_RE, "Routine CI or build pipeline housekeeping item", check_runtime_fix=False),
    _HousekeepingRule(_BUILD_FIXUP_CHORE_RE, "Routine CI or build pipeline housekeeping item"),
    _HousekeepingRule(
        _FUZZ_OR_CI_SCAN_CHORE_RE,
        "Routine CI or build pipeline housekeeping item",
        extra_guard=lambda item, cleaned_title, _full: _fuzz_or_ci_scan_body_plumbing_only(item, cleaned_title),
    ),
    _HousekeepingRule(_HOUSEKEEPING_TITLE_PAT_RE, "Routine checklist or housekeeping item"),
    _HousekeepingRule(
        _SEMVER_POLICY_CHORE_RE,
        "Routine documentation or policy housekeeping item",
        extra_guard=lambda _item, _ct, full: not _SEMVER_SUBSTANTIVE_GUARD_RE.search(full),
    ),
    _HousekeepingRule(
        _NETDOC_CLEANUP_CHORE_RE,
        "Routine internal refactor or TODO cleanup item",
        extra_guard=lambda _item, _ct, full: bool(_NETDOC_CLEANUP_INTENT_RE.search(full)),
    ),
    _HousekeepingRule(_PANIC_AUDIT_META_RE, "Routine internal code-hygiene or audit meta-issue"),
    _HousekeepingRule(_COMMENT_OR_CHANGELOG_CHORE_RE, "Routine checklist or housekeeping item", check_fuzz_vuln=False),
    _HousekeepingRule(_INDIRECT_DEP_BUMP_RE, "Routine non-security dependency update", check_fuzz_vuln=False),
    _HousekeepingRule(
        _METRICS_GUARD_CHORE_RE,
        "Routine internal metrics instrumentation item",
        use_case_title=True,
        gitlab_mr_only=True,
        extra_guard=lambda _item, _ct, full: not _METRICS_GUARD_PROTECTED_RE.search(full),
    ),
    _HousekeepingRule(
        _TEST_CHORE_RE,
        "Routine test suite housekeeping item",
        check_material=False,
    ),
    _HousekeepingRule(
        _DOC_SHOWCASE_RE,
        "Routine documentation showcase item",
        check_fuzz_vuln=False,
        extra_guard=lambda _item, _ct, full: not re.search(r"\breleas(?:e[ds]?|ing)\b", full, re.I),
    ),
    _HousekeepingRule(_INTERNAL_CLEANUP_RE, "Routine internal refactor or TODO cleanup item"),
)


def is_housekeeping_item(
    item: dict,
    *,
    dirauth_users: Iterable[str] | None = None,
    tor_core_users: Iterable[str] | None = None,
) -> tuple[str, str] | None:
    """Return a deterministic housekeeping skip `(code, reason)` when safe, else None."""
    if not isinstance(item, dict) or item.get("kind") == "tag" or item.get("origin") == "network-health":
        return None
    if item.get("public_comments"):
        return None
    labels = folded_labels(item)
    auth = effective_authority(item, dirauth_users, tor_core_users)
    if (
        labels & _PROTECTED_HOUSEKEEPING_LABELS
        or any(lbl.startswith("severity::") for lbl in labels)
        or mandatory_news_rule({**item, "authority": auth}) is not None
        or is_hackerone_item(item)
        or is_trove_item(item)
        or bool(cve_ids(item))
        or bool(trove_ids(item))
    ):
        return None
    full_text = source_item_text(item)
    if is_dirauth_item(item, dirauth_users) and is_dirauth_operational_relevant(item):
        return None
    if item.get("authority") == "official" and item.get("kind") == "feed" and re.search(r"\brelease\s+notes\b", full_text, re.I):
        return None
    from .sources import _strip_subject_prefixes

    cleaned_title, _ = _strip_subject_prefixes(item.get("title"))
    if _is_empty_private_security_tracking(item, cleaned_title, full_text):
        return "skipped.gate.housekeeping", "Routine checklist or housekeeping item"
    if _HOUSEKEEPING_SECURITY_SIGNAL_RE.search(full_text) or (
        item_pt_family(item) is not None and _PT_HIGH_IMPACT_RE.search(full_text)
    ):
        return None
    has_behavior_change = bool(_HOUSEKEEPING_BEHAVIOR_CHANGE_RE.search(full_text) or _TITLE_COMPOUND_CHANGE_RE.search(cleaned_title))
    has_material_signal = bool(_INTERNAL_CLEANUP_MATERIAL_SIGNAL_RE.search(full_text))
    has_runtime_fix = bool(_DEP_BUMP_RUNTIME_FIX_RE.search(full_text))
    has_fuzz_vuln = bool(_FUZZ_VULN_GUARD_RE.search(full_text))
    if _HOUSEKEEPING_RUNTIME_GUARD_RE.search(full_text):
        if (
            not _HOUSEKEEPING_NON_PANIC_RUNTIME_GUARD_RE.search(full_text)
            and not _CONCRETE_PANIC_FAILURE_RE.search(full_text)
            and not has_behavior_change
            and not has_material_signal
            and not has_runtime_fix
            and not has_fuzz_vuln
            and _PANIC_AUDIT_META_RE.search(cleaned_title)
        ):
            return "skipped.gate.housekeeping", "Routine internal code-hygiene or audit meta-issue"
        return None
    author = str(item.get("author") or "").strip().lower()
    if (
        not has_behavior_change
        and not has_material_signal
        and not has_runtime_fix
        and not has_fuzz_vuln
        and (_DEPENDENCY_CHORE_RE.search(cleaned_title) or author in _BOT_DEP_AUTHORS)
    ):
        return "skipped.gate.housekeeping", "Routine non-security dependency update"
    case_title = _SUBJECT_STRIP_CASE_RE.sub("", str(item.get("title") or "")).strip()
    for rule in _HOUSEKEEPING_RULES:
        if rule.gitlab_mr_only and item.get("kind") != "gitlab_mr":
            continue
        if rule.check_behavior and has_behavior_change:
            continue
        if rule.check_material and has_material_signal:
            continue
        if rule.check_runtime_fix and has_runtime_fix:
            continue
        if rule.check_fuzz_vuln and has_fuzz_vuln:
            continue
        target_text = case_title if rule.use_case_title else cleaned_title
        if not rule.pattern.search(target_text):
            continue
        if rule.extra_guard is not None and not rule.extra_guard(item, cleaned_title, full_text):
            continue
        return "skipped.gate.housekeeping", rule.reason
    return None


# ---------------------------------------------------------------------------
# Narrowed MR/spec low-signal filter (preserving real bugfixes & proposal specs)
# ---------------------------------------------------------------------------

_LOW_SIGNAL_SECURITY_GUARD_RE = re.compile(
    r"\b(?:security|vulnerabilit\w*|exploit\w*|deanonymiz\w*|out[- ]of[- ]bounds|use[- ]after[- ]free|"
    r"buffer\s+overflow|remote\s+code|auth(?:entication|orization)[- ]bypass\w*|dos|ddos|"
    r"denial[- ]of[- ]service|breaking\s+change|api\s+break|by\s+default|new\s+default|"
    r"(?:chang|switch|alter)\w*\s+(?:the\s+)?default|(?:user|operator)[- ]visible|"
    r"cli\s+flag|command[- ]line|torrc|config(?:uration)?\s+option)\b",
    re.I,
)
_LOW_SIGNAL_ARTI_RELAY_TITLE_RE = re.compile(r"^(?:arti[- ]?relay|relay)\s*:", re.I)
_LOW_SIGNAL_ARTI_WIP_RE = re.compile(r"\b(?:part\s+of\s+arti#\d+|todos?\b|todo!\(\)|for\s+now\s+this\s+just|placeholder|stub|unimplemented)\b", re.I)
_LOW_SIGNAL_TORSPEC_NORM_RE = re.compile(
    r"\b(?:merg(?:e|es|ed|ing)\s+prop(?:osal)?\s*#?\d+|add(?:s|ed|ing)?\s+proposal\s*#?\d+|"
    r"new\s+proposal|wire\s+format|cell\s+format|remove(?:s|d)?\s+[a-z0-9_-]+\s+(?:field|descriptor|cell|message)|deprecat\w+)\b",
    re.I,
)
_LOW_SIGNAL_TORSPEC_EDITORIAL_TITLE_RE = re.compile(
    r"^(?:reorganiz\w*|clarif\w*|editorial\s*:|docs?\s*:|typos?\s*:|fix\s+typos?\b|formatting\b)",
    re.I,
)
_LOW_SIGNAL_TORSPEC_BODY_RE = re.compile(
    r"\b(?:clarification\w*|clarity\s+issues?|reorganiz\w*|editorial|non[- ]normative|typo\w*|formatting)\b",
    re.I,
)
_LOW_SIGNAL_TORSPEC_RFC2119_RE = re.compile(
    r"\b(?:MUST(?:\s+NOT)?|SHALL(?:\s+NOT)?|REQUIRED|SHOULD(?:\s+NOT)?|(?:NOT\s+)?RECOMMENDED)\b"
)


def low_signal_mr_or_spec_skip(item: dict) -> tuple[str, str] | None:
    """Skip unfinished arti-relay WIP scaffolding and pure non-normative torspec editorial MRs."""
    if not isinstance(item, dict) or item.get("kind") != "gitlab_mr" or item.get("public_comments"):
        return None
    labels = folded_labels(item)
    if (
        (labels & _PROTECTED_LABELS)
        or any(lbl.startswith("severity::") for lbl in labels)
        or is_hackerone_item(item)
        or is_trove_item(item)
        or cve_ids(item)
        or trove_ids(item)
        or mandatory_news_rule(item) is not None
    ):
        return None
    title = str(item.get("title") or "")
    body = source_body_text(item)
    full_text = f"{title}\n{body}"
    if _LOW_SIGNAL_SECURITY_GUARD_RE.search(full_text):
        return None
    url_low = str(item.get("url") or "").lower()
    is_arti = item.get("product") == "arti" or "/tpo/core/arti/" in url_low
    if is_arti and not re.search(r"\b(?:production|released)\b", full_text, re.I):
        if _LOW_SIGNAL_ARTI_RELAY_TITLE_RE.match(title.strip()) and _LOW_SIGNAL_ARTI_WIP_RE.search(full_text):
            return "skipped.gate.housekeeping", "Routine incremental internal arti-relay or test-only plumbing MR"
    is_torspec = item.get("product") == "torspec" or "/tpo/core/torspec/" in url_low
    if (
        is_torspec
        and not proposal_ids(item)
        and not _LOW_SIGNAL_TORSPEC_NORM_RE.search(full_text)
        and not _LOW_SIGNAL_TORSPEC_RFC2119_RE.search(full_text)
        and _LOW_SIGNAL_TORSPEC_EDITORIAL_TITLE_RE.match(title.strip())
        and _LOW_SIGNAL_TORSPEC_BODY_RE.search(body)
    ):
        return "skipped.gate.housekeeping", "Non-normative torspec editorial or specification clarification MR"
    return None


# ---------------------------------------------------------------------------
# Unified duplicate-issue parser & cooldown helpers
# ---------------------------------------------------------------------------

DUP_SECURITY_GUARD_RE = re.compile(
    r"\b(?:vulnerabilit\w*|exploit\w*|null[- ]?(?:pointer[- ]|ptr[- ])?deref\w*|use[- ]after[- ]free|buffer\s+overflow|"
    r"out[- ]of[- ]bounds|remote\s+code(?:\s+execution)?)\b",
    re.I,
)
_DUP_LABELS = frozenset({"duplicate", "status::duplicate"})
_NOT_DUP_RE = re.compile(
    r"\b(?:(?:is|was|are|were)n['’]?t\s+(?:a\s+)?|not\s+(?:a\s+)?|no\s+|non[- ]?)(?:duplicates?\b|dup\b)",
    re.I,
)
_DUP_PHRASES = (
    r"closed\s+as\s+(?:a\s+)?duplicate(?:\s+of)?|"
    r"marked\s+(?:this\s+issue\s+)?as\s+(?:a\s+)?duplicate(?:\s+of)?|"
    r"(?:this\s+)?(?:issue|ticket|bug|report)\s+(?:(?:was|has\s+been|is)\s+)?moved\s+to|"
    r"dup(?:licate)?\s+of|dup\s*:|duplicates?"
)
_SHORT_GITLAB_PROJECTS = {
    "tor": "tpo/core/tor",
    "arti": "tpo/core/arti",
    "tor-browser": "tpo/applications/tor-browser",
    "snowflake": "tpo/anti-censorship/pluggable-transports/snowflake",
    "webtunnel": "tpo/anti-censorship/pluggable-transports/webtunnel",
    "lyrebird": "tpo/anti-censorship/pluggable-transports/lyrebird",
    "torspec": "tpo/core/torspec",
    "tails": "tpo/tails/tails",
    "oniux": "tpo/core/oniux",
}
_GITLAB_OWN_RE = re.compile(r"^(https://[^/?#]+)/([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+)/-/(?:issues|work_items|merge_requests|tags|blob)/\S+", re.I)
_GITLAB_URL_ISSUE_RE = re.compile(r"^(https://[^/?#]+)/([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+)/-/(issues|work_items)/(\d+)(?:/|$)", re.I)
_REF_TOKEN = r"(?:https://[^\s<>()\[\]\"']+|(?<![\w/#!.-])[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+[#!]\d+\b|(?<![\w/#!])[#!]\d+\b)"
_DUPLICATE_ISSUE_SPAN_RE = re.compile(
    rf"\b(?:{_DUP_PHRASES})\s*:?\s*({_REF_TOKEN}(?:\s*(?:,|and)\s*{_REF_TOKEN})*)",
    re.I,
)
_DUP_TARGET_TOKEN = (
    r"(?:https://[^\s<>()\[\]\"',;]+"
    r"|(?<![\w/#!.-])[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+#\d+\b"
    r"|(?<![\w/#!.-])[A-Za-z0-9_.-]+#\d+\b"
    r"|(?<![\w/#!])#\d+\b)"
)
_DUP_TARGET_REF_RE = re.compile(_DUP_TARGET_TOKEN, re.I)
_DUP_SHORT_PARSE_RE = re.compile(r"^(?:([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+|[A-Za-z0-9_.-]+))?#(\d+)$")
_DUPLICATE_TARGET_SPAN_RE = re.compile(
    rf"\b(?:{_DUP_PHRASES})\s*:?\s*({_DUP_TARGET_TOKEN}(?:\s*(?:,|and)\s*{_DUP_TARGET_TOKEN})*)",
    re.I,
)


def is_protected_duplicate_issue(item: dict) -> bool:
    """Return whether a duplicate GitLab issue carries security cues that bar fast-skipping."""
    if not isinstance(item, dict):
        return False
    if (
        "security" in folded_labels(item)
        or is_hackerone_item(item)
        or is_trove_item(item)
        or bool(cve_ids(item))
        or bool(trove_ids(item))
    ):
        return True
    return bool(DUP_SECURITY_GUARD_RE.search(source_item_text(item)))


def duplicate_target_refs(item: dict) -> list[tuple[str, str, str]]:
    """Extract canonical `(origin, project, iid)` targets from GitLab duplicate or moved-issue notices."""
    if not isinstance(item, dict) or item.get("kind") not in {"gitlab_issue", None}:
        return []
    if item.get("upstream_state") == "opened":
        return []
    segments = [
        seg
        for seg in (
            item.get("title") if isinstance(item.get("title"), str) else "",
            source_body_text(item),
            *source_comment_texts(item),
        )
        if seg
    ]
    if any(_NOT_DUP_RE.search(seg) for seg in segments):
        return []
    own_url = str(item.get("url") or "")
    own_match = _GITLAB_OWN_RE.match(own_url)
    origin = own_match.group(1).lower() if own_match else "https://gitlab.torproject.org"
    own_project = (
        own_match.group(2).lower()
        if own_match and not any(p in {".", ".."} for p in own_match.group(2).split("/"))
        else None
    )

    def _canon_target(raw_url: str) -> tuple[str, str, str] | None:
        canon = safe_canonical_url(raw_url)
        if not canon:
            return None
        parsed = urlsplit_url(canon)
        if parsed is None:
            return None
        cmatch = _GITLAB_URL_ISSUE_RE.match(canon.split("#", 1)[0].split("?", 1)[0])
        if not cmatch:
            return None
        proj = cmatch.group(2).lower()
        if any(p in {".", ".."} for p in proj.split("/")):
            return None
        return parsed, proj, cmatch.group(4)

    own_target = _canon_target(own_url) if own_url.lower().startswith("https://") else None
    if own_target is not None:
        origin = own_target[0]

    def _resolve(token: str) -> tuple[str, str, str] | None:
        if token.lower().startswith("https://"):
            resolved = _canon_target(token.rstrip(".,;:!?)>]"))
            if resolved is None or resolved[0] not in {"https://gitlab.torproject.org", origin}:
                return None
            return resolved
        short_match = _DUP_SHORT_PARSE_RE.match(token)
        if not short_match:
            return None
        raw_proj, number = short_match.groups()
        target_origin = origin
        if raw_proj is None:
            project = own_project or ""
        elif "/" in raw_proj:
            project = raw_proj.lower()
        else:
            alias = raw_proj.lower()
            if own_project and own_project.rsplit("/", 1)[-1] == alias:
                project = own_project
            elif alias in _SHORT_GITLAB_PROJECTS:
                target_origin = "https://gitlab.torproject.org"
                project = _SHORT_GITLAB_PROJECTS[alias]
            else:
                project = ""
        if not project or any(p in {".", ".."} for p in project.split("/")):
            return None
        return _canon_target(f"{target_origin}/{project}/-/work_items/{number}")

    matches = [m for seg in segments for m in _DUPLICATE_TARGET_SPAN_RE.finditer(seg)]
    if matches:
        tokens = [tok.group(0) for m in matches for tok in _DUP_TARGET_REF_RE.finditer(m.group(1))]
        return list(dict.fromkeys(ref for tok in tokens if (ref := _resolve(tok)) and ref != own_target))
    if item.get("upstream_state") == "closed" and (folded_labels(item) & _DUP_LABELS):
        tokens = [tok.group(0) for seg in segments for tok in _DUP_TARGET_REF_RE.finditer(seg)]
        resolved = list(dict.fromkeys(ref for tok in tokens if (ref := _resolve(tok)) and ref != own_target))
        return resolved if len(resolved) == 1 else []
    return []


def urlsplit_url(canon: str) -> str | None:
    from urllib.parse import urlsplit

    try:
        parsed = urlsplit(canon)
        return f"{parsed.scheme}://{parsed.netloc}".lower()
    except ValueError:
        return None


def duplicate_issue_refs(item: dict) -> list[str]:
    """Extract canonical GitLab URLs targeted by a closed duplicate issue, or `[]` when negated or ambiguous."""
    if not isinstance(item, dict) or item.get("kind") != "gitlab_issue" or item.get("upstream_state") != "closed":
        return []
    full_text = f"{item.get('title') or ''}\n{source_item_text(item)}"
    if _NOT_DUP_RE.search(full_text):
        return []
    matches = list(_DUPLICATE_ISSUE_SPAN_RE.finditer(full_text))
    if matches:
        dup_snippet = "\n".join(m.group(1) for m in matches)
        closing, mentioned = gitlab_refs(
            {**item, "title": "", "content": dup_snippet, "source_content": dup_snippet, "public_comments": []}
        )
        return list(dict.fromkeys([*closing, *mentioned]))
    if folded_labels(item) & _DUP_LABELS:
        closing, mentioned = gitlab_refs(item)
        all_refs = list(dict.fromkeys([*closing, *mentioned]))
        return all_refs if len(all_refs) == 1 else []
    return []


_REQUEUE_MR_REF_RE = re.compile(r"(?<!\w)!(\d+)\b|/merge_requests/(\d+)\b", re.I)
_REQUEUE_COMMIT_SHA_RE = re.compile(
    r"(?:/-/commit/|\bcommit\s+)([0-9a-f]{7,40})\b"
    r"|(?<![0-9a-f-])(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)([0-9a-f]{7,40})\b(?![0-9a-f-])",
    re.I,
)
_REQUEUE_RELEASE_VER_RE = re.compile(
    r"\b(?:release|released|version|fixed\s+in|shipped\s+in)\s+v?(\d+\.\d+(?:\.\d+){0,2}(?:[-.]?(?:alpha|beta|rc|a)\.?\d*)?)\b",
    re.I,
)


def _requeue_transition_evidence(item: dict) -> tuple[set[str], set[str], set[str]]:
    full_text = source_item_text(item)
    mrs = {m.group(1) or m.group(2) for m in _REQUEUE_MR_REF_RE.finditer(full_text)}
    shas = {(m.group(1) or m.group(2)).lower() for m in _REQUEUE_COMMIT_SHA_RE.finditer(full_text)}
    releases = set(release_mentions(item)) | {m.group(1).lower() for m in _REQUEUE_RELEASE_VER_RE.finditer(full_text)}
    return mrs, shas, releases


def cooldown_baseline(item: dict) -> dict:
    """Snapshot baseline transition state and evidence before a cooldown-suppressed overwrite."""
    mrs, shas, releases = _requeue_transition_evidence(item)
    return {
        "upstream_state": item.get("upstream_state") if isinstance(item.get("upstream_state"), str) else "",
        "mrs": sorted(mrs),
        "shas": sorted(shas),
        "releases": sorted(releases),
    }


def is_within_skipped_cooldown(decided_at: str | None, last_seen: str | None, observed: str) -> bool:
    """Return whether `observed` falls within the 7-day cooldown window anchored by `decided_at` (or `last_seen`)."""
    try:
        observed_dt = parse_utc(observed)
    except ValueError:
        return False
    for raw_anchor in (decided_at, last_seen):
        if not isinstance(raw_anchor, str) or not raw_anchor:
            continue
        try:
            cutoff_dt = parse_utc(after(REQUEUE_SKIPPED_COOLDOWN_SECONDS, raw_anchor))
            return observed_dt < cutoff_dt
        except ValueError:
            continue
    return False


def has_material_requeue_escalation(
    old: dict,
    item: dict,
    *,
    check_requested: bool = False,
    dirauth_users: Iterable[str] | None = None,
    tor_core_users: Iterable[str] | None = None,
) -> bool:
    """Return whether `item` carries a material escalation over `old` justifying skipped-item re-queue."""
    if check_requested:
        return True
    if not isinstance(old, dict) or not isinstance(item, dict):
        return False
    if set(trove_ids(item)) - set(trove_ids(old)):
        return True
    if set(cve_ids(item)) - set(cve_ids(old)):
        return True
    if (folded_labels(item) - folded_labels(old)) & _ESCALATION_LABELS:
        return True
    old_dirauth = {n.get("id") for n in (old.get("dirauth_notes") or ()) if isinstance(n, dict) and isinstance(n.get("id"), str)}
    new_dirauth = {n.get("id") for n in (item.get("dirauth_notes") or ()) if isinstance(n, dict) and isinstance(n.get("id"), str)}
    if new_dirauth - old_dirauth:
        return True
    old_auth = effective_authority(old, dirauth_users, tor_core_users)
    new_auth = effective_authority(item, dirauth_users, tor_core_users)
    if new_auth in _ESCALATED_AUTHORITIES and _AUTHORITY_RANK.get(new_auth or "", 0) > _AUTHORITY_RANK.get(old_auth or "", 0):
        return True
    new_state = item.get("upstream_state") if isinstance(item.get("upstream_state"), str) else ""
    if new_state:
        new_mrs, new_shas, new_releases = _requeue_transition_evidence(item)
        old_state = old.get("upstream_state") if isinstance(old.get("upstream_state"), str) else ""
        if old_state != new_state:
            old_mrs, old_shas, old_releases = _requeue_transition_evidence(old)
            if (new_mrs - old_mrs) or (new_shas - old_shas) or (new_releases - old_releases):
                return True
        baseline = old.get("_cooldown_baseline")
        if isinstance(baseline, dict):
            base_state = baseline.get("upstream_state") if isinstance(baseline.get("upstream_state"), str) else ""
            if base_state != new_state:
                base_mrs = set(baseline.get("mrs") or ())
                base_shas = set(baseline.get("shas") or ())
                base_releases = set(baseline.get("releases") or ())
                if (new_mrs - base_mrs) or (new_shas - base_shas) or (new_releases - base_releases):
                    return True
    return False


def tag_enrichment_kind(item: dict) -> str | None:
    """Return the validated enrichment kind for an enriched tag, ignoring invalid types."""
    if not isinstance(item, dict) or item.get("tag_enriched") is not True:
        return None
    kind = item.get("tag_enrichment_kind")
    return kind if isinstance(kind, str) and kind in TAG_ENRICHMENT_KINDS else None


def is_pt_high_impact(item: dict) -> bool:
    """Return whether `item` involves a pluggable transport with a security, crash, or availability signal."""
    if not isinstance(item, dict) or item_pt_family(item) is None:
        return False
    if is_housekeeping_item(item) is not None:
        return False
    labels = folded_labels(item)
    if (
        labels & _PROTECTED_HOUSEKEEPING_LABELS
        or any(lbl.startswith("severity::") for lbl in labels)
        or is_hackerone_item(item)
        or is_trove_item(item)
        or bool(cve_ids(item))
        or bool(trove_ids(item))
    ):
        return True
    return bool(_PT_HIGH_IMPACT_RE.search(source_item_text(item)))


# ---------------------------------------------------------------------------
# Stale release, repeat-update, recency, and pre-draft triage evaluators
# ---------------------------------------------------------------------------

_STALE_RELEASE_FIXED_RE = re.compile(
    r"(?:"
    r"\b(?:fixed|listed\s+as\s+(?:being\s+)?fixed|resolved|addressed|closed)\b[^.!?\n]{0,60}?\b(v?(?:0\.[34]\.\d+\.\d+|[34]\.\d+\.\d+|\d+\.\d+\.\d+))\b"
    r"|\b(v?(?:0\.[34]\.\d+\.\d+|[34]\.\d+\.\d+|\d+\.\d+\.\d+))\s+release\b"
    r")",
    re.I,
)
_STALE_RELEASE_FIXED_NEG_RE = re.compile(
    r"\b(?:not|never|no|without|aren['’]?t|isn['’]?t|wasn['’]?t|weren['’]?t|didn['’]?t|doesn['’]?t|haven['’]?t|hasn['’]?t)\b",
    re.I,
)
_STALE_RELEASE_INTRO_RE = re.compile(
    r"\b(?:introduc\w*|affect(?:s|ed|ing)?|broken|regress\w*|present|found|seen|exist(?:s|ed)?|"
    r"since|from|prior\s+to|before|reproduc\w*|occur(?:s|red|ring)?|report(?:s|ed)?|observ\w*|happen(?:s|ed|ing)?)\b",
    re.I,
)
_STALE_RELEASE_REOPEN_RE = re.compile(
    r"\b(?:reopened|re-opened|regression\s+in|still\s+(?:affected|broken)\s+in|not\s+fixed\s+in\s+v?\d+\.\d+)\b",
    re.I,
)
_ALL_POINT_VERSION_RE = re.compile(
    r"(?<!\d\.)\bv?(0\.[34]\.\d+\.\d+|[34]\.\d+\.\d+|\d+\.\d+\.\d+)\b"
    r"(?!\.\d|-(?:alpha|beta|rc|pre|dev|nightly)\d*\b)",
    re.I,
)
_ISSUE_POINT_VERSION_RE = re.compile(r"(?<!\d\.)\bv?(0\.[34]\.\d+\.\d+|[34]\.\d+\.\d+|\d+\.\d+\.\d+)\b(?!\.\d)", re.I)

_VERSION_TOKEN = re.compile(r"\b\d+\.\d+(?:\.\d+)*(?:-[a-z0-9.]+)?\b", re.I)
_PROPOSAL_TOKEN = re.compile(r"\bproposal\s+\d{3,4}\b|\b(?:cve-\d{4}-\d+|trove-\d{4}-\d{3,5})\b", re.I)
_SPECIFIC_WORD = re.compile(r"[a-z0-9]{4,}")
_UPDATE_STOPWORDS = frozenset({
    "tor", "arti", "tails", "browser", "onion", "flash", "project", "release", "released",
    "update", "updated", "issue", "merge", "request", "report", "reported", "network",
    "relay", "relays", "service", "services", "version", "versions", "security",
    "fix", "fixes", "fixed", "change", "changes", "support", "default", "with", "from",
    "that", "this", "after", "when", "into", "over", "under", "their", "have", "were",
    "says", "said", "states", "stated", "notes", "noted", "reports", "also", "been",
    "will", "being", "about", "there", "which", "would", "could", "should", "they",
    "only", "still", "already", "promptly", "needed", "main", "story", "latest",
})
_UPDATE_NEG_MARKERS = frozenset({
    "not", "no", "never", "neither", "nor", "cannot", "can't", "can’t",
    "isn't", "isn’t", "aren't", "aren’t", "wasn't", "wasn’t", "weren't", "weren’t",
    "doesn't", "doesn’t", "don't", "don’t", "didn't", "didn’t", "won't", "won’t",
    "unaffected", "dispute", "disputed", "disputes", "incorrect", "false",
    "revert", "reverted", "reverts", "reopen", "reopened", "reopens",
})
_UPDATE_POLARITY_RE = re.compile(
    r"\b(?:not|no|never|neither|nor|cannot|can['’]?t|isn['’]?t|aren['’]?t|wasn['’]?t|weren['’]?t|"
    r"doesn['’]?t|don['’]?t|didn['’]?t|won['’]?t|unaffected|dispute[ds]?|incorrect|false|"
    r"revert(?:ed|s|ing)?|reopen(?:ed|s|ing)?|broken|regression|vulnerable)\b",
    re.I,
)
_UPDATE_NEGATED_PRED_RE = re.compile(
    r"\b(?:not|never|cannot|can['’]?t|isn['’]?t|aren['’]?t|wasn['’]?t|weren['’]?t|doesn['’]?t|don['’]?t|didn['’]?t)\b"
    r"(?:\s+\w+){0,2}\s+(?P<pred>vulnerable|affected|exploitable|compromised|patched|fixed|resolved|merged|released|supported|abusable)\b",
    re.I,
)
_UPDATE_PRED_RE = re.compile(
    r"\b(?P<pred>vulnerable|affected|exploitable|compromised|patched|fixed|resolved|merged|released|supported|abusable)\b",
    re.I,
)
_UPDATE_COMPLETION_RE = re.compile(
    r"\b(?P<pred>fixed|resolved|merged|released|patched|shipped|closed)\b",
    re.I,
)
_UPDATE_NEGATED_COMPLETION_RE = re.compile(
    r"\b(?:not|never|neither|nor|no|without|cannot|can['’]?t|isn['’]?t|aren['’]?t|wasn['’]?t|weren['’]?t|"
    r"doesn['’]?t|don['’]?t|didn['’]?t|won['’]?t|wouldn['’]?t|shouldn['’]?t|hasn['’]?t|haven['’]?t|"
    r"will|would|could|should|to\s+be|yet\s+to|pending|before|until)\b"
    r"(?:\s+\w+){0,3}\s+(?P<pred>fixed|resolved|merged|released|patched|shipped|closed)\b",
    re.I,
)
_LATEST_COMMENT_PREFIX_RE = re.compile(r"^the\s+latest\s+comment\s+says\s*:\s*", re.I)
_UPDATE_SYNONYMS = {
    "assessing": "evaluating",
    "anticipates": "expects",
    "shortly": "soon",
    "continuing": "ongoing",
    "more": "additional",
    "further": "additional",
    "swamped": "overwhelming",
    "released": "release",
    "fixed": "fix",
    "fixes": "fix",
    "merged": "merge",
    "relays": "relay",
    "services": "service",
}
_ACK_ITEM = (
    r"(?:many\s+|hi[,.]?\s*)?(?:thanks?(?:\s+(?:a\s+lot|very\s+much|everyone|all))?|"
    r"thank\s+you(?:\s+(?:very\s+much|all))?|\+1|lgtm|ack|bumped?|ping|me\s+too|"
    r"same\s+here|agreed|works\s+for\s+me|verified|done|ok(?:ay)?|looks\s+good(?:\s+to\s+me)?|"
    r"no\s+(?:news|changes?|updates?|issues?)(?:\s+here)?|"
    r"(?:following|watching)(?:\s+(?:this|along|the)(?:\s+(?:issue|thread|ticket|bug|progress))?)?|"
    r"subscrib(?:ed|ing(?:\s+(?:here\s+)?to\s+follow(?:\s+progress)?)?)|"
    r"test(?:ing)?(?:\s+post)?(?:\s*,?\s*please\s+ignore)?)"
)
_PURE_ACK_RE = re.compile(
    rf"^{_ACK_ITEM}(?:[\s,!.:;)]+{_ACK_ITEM})*"
    r"(?:[\s,!.:;)]+for\s+(?:the\s+)?(?:update|report|info|feedback|reply|filing(?:\s+this\s+report)?|testing))?"
    r"[\s,!.:;)]*$",
    re.I,
)
_OLD_ISSUE_MATERIAL_RE = re.compile(
    r"(?:"
    r"(?<!\w)![0-9]+\b"
    r"|/-/commit/[0-9a-f]{7,}\b"
    r"|\b(?:"
    r"fix(?:ed|es|ing)?|patch(?:ed|es|ing)?|merge(?:d|s|ing)?|"
    r"commit\s+[0-9a-f]{7,}|mr\s*!?\d+|"
    r"releas(?:e|ed|es|ing)|reopen(?:ed|ing|s)?|revert(?:ed|ing|s)?|regress(?:ion|es|ed|ing)?|"
    r"cve-\d{4}-\d+|trove-\d{4}-\d+|rustsec-\d{4}-\d+|ghsa-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|"
    r"vulnerabilit\w*|exploit\w*|crash(?:es|ed|ing)?|panic\w*|"
    r"oom|memory\s+(?:limit|usage|pressure|leak)|50\s*mb|"
    r"dos|ddos|attack(?:s|ed|ing)?|compromis\w*|incident\w*|outage\w*|down|unreachable|offline|"
    r"disable[ds]?|revoke[ds]?|rotat(?:e|ed|es|ing|ion)|remov(?:e|ed|es|ing)|"
    r"security|advisory|deadlock\w*|"
    r"0\.[34]\.\d+\.\d+|\d+\.\d+\.\d+"
    r")\b"
    r")",
    re.I,
)
_OLD_ISSUE_DIRAUTH_OUTAGE_RE = re.compile(
    r"\b(?:consensus|dirauth|quorum|bwauth|dirvote|voting|emergency|degrad\w*|disrupt\w*)\b",
    re.I,
)


def developed_at(item: dict) -> str:
    """Newest dated public development the pipeline can cite; upstream updated_at never counts."""
    dates = [item["published_at"]]
    if item.get("kind") == "gitlab_issue":
        dates += [note["created_at"] for note in item.get("public_comments") or []]
        dates += [note["created_at"] for note in item.get("dirauth_notes") or []]
        if item.get("upstream_state") == "closed" and item.get("closed_at"):
            dates.append(item["closed_at"])
    return max(dates)


def is_security_disclosure(item: dict) -> bool:
    """A HackerOne disclosure, verified TROVE advisory, or high/critical security issue may become public long after filing."""
    if is_hackerone_item(item) or is_trove_item(item):
        return True
    if item.get("kind") != "gitlab_issue":
        return False
    labels = folded_labels(item)
    return "security" in labels and bool(labels & HIGH_SECURITY_SEVERITIES)


def _covered_release_versions(db, coverage: dict | None, product: str) -> set[tuple[int, ...]]:
    versions: set[tuple[int, ...]] = set()
    entries: list[tuple[str, dict]] = []
    if isinstance(coverage, dict):
        if isinstance(prior := coverage.get("prior_story"), dict) and not prior.get("retracted"):
            entries.append((str(prior.get("cluster_key") or ""), prior))
        for entry in coverage.get("recent") or ():
            if isinstance(entry, dict) and not entry.get("retracted"):
                entries.append((str(entry.get("cluster_key") or ""), entry))
    if db is not None:
        rows = db.execute(
            "SELECT s.cluster_key, CASE WHEN typeof(s.payload)='text' THEN CAST(s.payload AS BLOB) END AS payload "
            "FROM stories s LEFT JOIN editorial_controls e ON e.story_id=s.id WHERE COALESCE(e.retracted,0)=0"
        ).fetchall()
        for r in rows:
            if (obj := saved_object(r["payload"])) is not None:
                entries.append((str(r["cluster_key"] or ""), obj))
    prefix = f"release:{product}:"
    for ckey, story in entries:
        prods = set(story.get("products") or ())
        is_release = (
            ckey.startswith(prefix)
            or (
                (not prods or product in prods)
                and (story.get("state") in {"released", "tagged"} or story.get("category") == "release")
            )
        )
        if not is_release:
            continue
        cluster_ver = None
        if ckey.startswith(prefix) and (parsed := parse_point_version(ckey[len(prefix) :], product)) is not None:
            versions.add(parsed)
            cluster_ver = parsed
        blob = f"{story.get('title') or ''} {story.get('summary') or ''}"
        product_versions = {
            parsed
            for mention in release_mentions({"title": blob, "content": ""})
            if mention.startswith(prefix)
            and (parsed := parse_point_version(mention[len(prefix) :], product)) is not None
        }
        versions.update(product_versions)
        if cluster_ver is None and not product_versions and prods == {product}:
            for m in _ALL_POINT_VERSION_RE.finditer(blob):
                if parsed := parse_point_version(m.group(1), product):
                    versions.add(parsed)
    return versions


def stale_release_issue_skip(db, item: dict, *, coverage: dict | None = None) -> tuple[str, str] | None:
    """Skip closed GitLab issues fixed in an older point release already superseded in coverage."""
    if not isinstance(item, dict) or item.get("kind") != "gitlab_issue" or item.get("upstream_state") != "closed":
        return None
    labels = folded_labels(item)
    if (
        is_hackerone_item(item)
        or is_trove_item(item)
        or cve_ids(item)
        or trove_ids(item)
        or mandatory_news_rule(item) is not None
        or bool(labels & HIGH_SECURITY_SEVERITIES)
        or "critical" in labels
    ):
        return None
    full_text = source_item_text(item)
    if _STALE_RELEASE_REOPEN_RE.search(full_text):
        return None
    product = str(item.get("product") or "tor")
    fixed_vers: set[tuple[int, ...]] = set()
    for m in _STALE_RELEASE_FIXED_RE.finditer(full_text):
        clause_before = re.split(r"[.!?;:\n,]", full_text[max(0, m.start() - 24) : m.start()])[-1]
        if _STALE_RELEASE_FIXED_NEG_RE.search(clause_before):
            continue
        if m.group(2):
            intro_before = re.split(r"[.!?;:\n,]", full_text[max(0, m.start() - 48) : m.start()])[-1]
            if _STALE_RELEASE_INTRO_RE.search(intro_before):
                continue
        if (raw := m.group(1) or m.group(2)) and (parsed := parse_point_version(raw, product)) is not None:
            fixed_vers.add(parsed)
    if not fixed_vers:
        return None
    all_vers = {
        parsed
        for m in _ISSUE_POINT_VERSION_RE.finditer(full_text)
        if (parsed := parse_point_version(m.group(1), product)) is not None
    }
    max_fixed = max(fixed_vers)
    if any(v > max_fixed for v in all_vers):
        return None
    covered = _covered_release_versions(db, coverage, product)
    if any(len(cov) == len(max_fixed) and cov[:-1] == max_fixed[:-1] and cov[-1] > max_fixed[-1] for cov in covered):
        ver_str = ".".join(str(p) for p in max_fixed)
        return "skipped.gate.not_recent", f"Stale issue fixed in superseded {product} release {ver_str}"
    return None


def _norm_update_tokens(text: str) -> list[str]:
    tokens: list[str] = []
    for raw in _SPECIFIC_WORD.findall(text.casefold()):
        tok = _UPDATE_SYNONYMS.get(raw, raw)
        if tok not in _UPDATE_STOPWORDS:
            tokens.append(tok)
    return tokens


def _story_text(story: dict) -> str:
    parts = [story.get("title") or "", story.get("summary") or "", story.get("why_it_matters") or ""]
    parts.extend(entry.get("text") or "" for entry in (story.get("updates") or ()) if isinstance(entry, dict))
    return "\n".join(p for p in parts if isinstance(p, str) and p)


def _story_gitlab_refs(story: dict) -> set[str]:
    text = _story_text(story)
    src_urls = [
        src["url"]
        for src in (
            *(story.get("sources") or ()),
            *(cs for u in (story.get("updates") or ()) if isinstance(u, dict) for cs in (u.get("sources") or ())),
        )
        if isinstance(src, dict) and isinstance(src.get("url"), str)
    ]
    refs = set().union(*gitlab_refs({"url": "", "title": "", "content": "\n".join([*src_urls, text])}))
    projects = {
        (match.group(1), match.group(2).lower()): clean
        for raw_url in src_urls
        if (match := _GITLAB_OWN_RE.match(clean := safe_canonical_url(raw_url)))
    }
    if len(projects) == 1:
        [context_url] = projects.values()
        refs.update(*gitlab_refs({"url": context_url, "title": "", "content": text}))
    return refs


def repeats_covered_update(
    item: dict,
    prior_story: dict | None,
    *,
    candidate: dict | None = None,
) -> tuple[str, str] | None:
    """Skip updates that repeat covered facts or pure acknowledgments without new status, version, or measurement."""
    if not isinstance(item, dict) or not isinstance(prior_story, dict) or prior_story.get("retracted"):
        return None
    prior_state = str(prior_story.get("state") or "")
    if is_official_release_announcement(item) and (
        prior_state != "released" or prior_story.get("confidence") != "confirmed"
    ):
        return None
    kind = item.get("kind") or ""
    if kind == "tag":
        if prior_state not in {"tagged", "released"} or item.get("tag_enriched") is True:
            return None
    elif kind == "gitlab_mr" and item.get("upstream_state") == "merged":
        if prior_state not in {"merged", "fixed", "resolved", "released"}:
            return None
    elif kind == "gitlab_issue" and item.get("upstream_state") == "closed":
        if prior_state not in {"fixed", "resolved", "merged", "released"}:
            return None
    elif kind == "gitlab_issue" and item.get("upstream_state") == "opened":
        if prior_state in {"fixed", "resolved", "merged", "released"}:
            return None

    prior_text = _story_text(prior_story)
    prior_low = prior_text.casefold()
    prior_toks = set(_norm_update_tokens(prior_text))
    prior_vers = {m.casefold() for m in _VERSION_TOKEN.findall(prior_text)}
    prior_props = {m.casefold() for m in _PROPOSAL_TOKEN.findall(prior_text)}
    prior_nums = set(re.findall(r"\b\d+(?:\.\d+)?%?\b", prior_low))
    prior_polarity = {m.group(0).casefold() for m in _UPDATE_POLARITY_RE.finditer(prior_text)}
    prior_refs = _story_gitlab_refs(prior_story)

    prior_updates = [e for e in (prior_story.get("updates") or ()) if isinstance(e, dict) and isinstance(e.get("text"), str)]
    prior_latest_text = prior_updates[-1]["text"] if prior_updates else str(prior_story.get("summary") or "")
    prior_all_neg = Counter(tok for m in _UPDATE_POLARITY_RE.finditer(prior_text) if (tok := m.group(0).casefold()) in _UPDATE_NEG_MARKERS)
    prior_latest_neg = Counter(tok for m in _UPDATE_POLARITY_RE.finditer(prior_latest_text) if (tok := m.group(0).casefold()) in _UPDATE_NEG_MARKERS)
    prior_neg_sent_toks = [
        set(_norm_update_tokens(s))
        for s in re.split(r"(?<=[.!?])\s+|\n+", prior_latest_text)
        if s.strip() and any(m.group(0).casefold() in _UPDATE_NEG_MARKERS for m in _UPDATE_POLARITY_RE.finditer(s))
    ]
    prior_pos_sent_toks = [
        set(_norm_update_tokens(s))
        for s in re.split(r"(?<=[.!?])\s+|\n+", prior_latest_text)
        if s.strip() and not any(m.group(0).casefold() in _UPDATE_NEG_MARKERS for m in _UPDATE_POLARITY_RE.finditer(s))
    ]
    prior_neg_preds = {m.group("pred").casefold() for m in _UPDATE_NEGATED_PRED_RE.finditer(prior_latest_text)}

    raw_title = str(item.get("title") or "").strip()
    unquoted = source_body_text(item, unquoted=True)
    comments = source_comment_texts(item)
    all_parts = [unquoted, *comments]
    cand_upd = ""
    if isinstance(candidate, dict) and isinstance(candidate.get("updates"), list) and candidate["updates"]:
        last_upd = candidate["updates"][-1]
        if isinstance(last_upd, dict) and isinstance(last_upd.get("text"), str):
            cand_upd = last_upd["text"].strip()

    all_parts_text = "\n".join([raw_title, *all_parts])
    all_parts_neg = Counter(tok for m in _UPDATE_POLARITY_RE.finditer(all_parts_text) if (tok := m.group(0).casefold()) in _UPDATE_NEG_MARKERS)
    if (prior_latest_neg - all_parts_neg) or (all_parts_neg - prior_all_neg):
        return None
    probe_text = "\n".join([raw_title, *all_parts, cand_upd])
    if {m.group(0).casefold() for m in _UPDATE_POLARITY_RE.finditer(probe_text)} - prior_polarity:
        return None
    if prior_neg_sent_toks or prior_pos_sent_toks:
        norm_title = " ".join(raw_title.lower().split())
        norm_prior_title = " ".join(str(prior_story.get("title") or "").lower().split())
        prior_norm_sents = {" ".join(s.lower().split()) for s in re.split(r"(?<=[.!?])\s+|\n+", prior_latest_text) if s.strip()}
        scan_parts = [*all_parts, cand_upd]
        if raw_title and norm_title != norm_prior_title:
            scan_parts = [raw_title, *scan_parts]
        for sent in re.split(r"(?<=[.!?])\s+|\n+", "\n".join(scan_parts)):
            if not sent.strip() or " ".join(sent.lower().split()) in prior_norm_sents:
                continue
            has_neg = any(m.group(0).casefold() in _UPDATE_NEG_MARKERS for m in _UPDATE_POLARITY_RE.finditer(sent))
            stoks = set(_norm_update_tokens(sent))
            if not stoks:
                continue
            opposite_sents = prior_pos_sent_toks if has_neg else prior_neg_sent_toks
            if any(len(stoks & otoks) >= 2 and len(stoks & otoks) / len(stoks) >= 0.5 for otoks in opposite_sents if otoks):
                return None
    if prior_neg_preds:
        neg_spans = {(nm.start("pred"), nm.end("pred")) for nm in _UPDATE_NEGATED_PRED_RE.finditer(probe_text)}
        probe_pos_preds = {
            m.group("pred").casefold()
            for m in _UPDATE_PRED_RE.finditer(probe_text)
            if (m.start("pred"), m.end("pred")) not in neg_spans
        }
        if prior_neg_preds & probe_pos_preds:
            return None
    if sum(t not in prior_toks for t in _norm_update_tokens(raw_title)) >= 2:
        return None
    if {m.casefold() for m in _VERSION_TOKEN.findall(probe_text)} - prior_vers:
        return None
    if {m.casefold() for m in _PROPOSAL_TOKEN.findall(probe_text)} - prior_props:
        return None
    if set(re.findall(r"\b\d+(?:\.\d+)?%?\b", probe_text.casefold())) - prior_nums:
        return None
    if prior_state == "developing":
        prior_neg_comp = {
            (m.start("pred"), m.end("pred")) for m in _UPDATE_NEGATED_COMPLETION_RE.finditer(prior_text)
        }
        prior_pos_comp = {
            m.group("pred").casefold()
            for m in _UPDATE_COMPLETION_RE.finditer(prior_text)
            if (m.start("pred"), m.end("pred")) not in prior_neg_comp
        }
        probe_neg_comp = {
            (m.start("pred"), m.end("pred")) for m in _UPDATE_NEGATED_COMPLETION_RE.finditer(probe_text)
        }
        probe_pos_comp = {
            m.group("pred").casefold()
            for m in _UPDATE_COMPLETION_RE.finditer(probe_text)
            if (m.start("pred"), m.end("pred")) not in probe_neg_comp
        }
        if probe_pos_comp - prior_pos_comp:
            return None
    if any(ref not in prior_refs for ref in set().union(*gitlab_refs(item))):
        return None

    non_ack_sents: list[str] = []
    saw_ack = False
    for part in all_parts:
        for raw_sent in re.split(r"(?<=[.!?])\s+|\n+", part):
            sent = raw_sent.strip()
            if not sent:
                continue
            stripped = _LATEST_COMMENT_PREFIX_RE.sub("", sent).strip()
            norm_s = re.sub(r"\s+", " ", stripped).strip()
            if norm_s and len(norm_s) <= 120 and _PURE_ACK_RE.fullmatch(norm_s):
                saw_ack = True
                continue
            non_ack_sents.append(sent)

    if kind == "gitlab_issue" and item.get("upstream_state") != "closed" and prior_state == "developing" and saw_ack:
        rem_toks = _norm_update_tokens(" ".join(non_ack_sents))
        if not rem_toks or sum(t in prior_toks for t in rem_toks) / len(rem_toks) >= 0.80:
            return "skipped.gate.no_new_content", "Existing story update adds only routine acknowledgment or unchanged facts"

    if cand_upd:
        upd_sents = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", cand_upd) if s.strip()]
        upd_toks = _norm_update_tokens(cand_upd)
        if len(upd_toks) >= 4 and upd_sents:
            if all((stoks := _norm_update_tokens(s)) and sum(t in prior_toks for t in stoks) / len(stoks) >= 0.80 for s in upd_sents):
                return "skipped.gate.no_new_content", "Candidate update repeats facts already covered by prior story"

    item_toks = _norm_update_tokens(" ".join(non_ack_sents))
    if len(item_toks) >= 6 and non_ack_sents:
        overall = sum(t in prior_toks for t in item_toks) / len(item_toks)
        if overall >= 0.85 and all(
            not (stoks := _norm_update_tokens(s)) or sum(t in prior_toks for t in stoks) / len(stoks) >= 0.70
            for s in non_ack_sents
        ):
            return "skipped.gate.no_new_content", "Existing story update repeats already-covered facts"
    return None


def _retry_consumed_by_terminal(db, item_id: str, retry_at: str) -> bool:
    retry_dl = db.execute(
        """SELECT COALESCE(MAX(id),0) FROM decision_log
           WHERE item_id=? AND code IN ('operator.retried','operator.reconsidered') AND decided_at=?""",
        (item_id, retry_at),
    ).fetchone()[0]
    if retry_dl:
        terminal = db.execute(
            """SELECT 1 FROM decision_log
               WHERE item_id=?
                 AND (code GLOB 'published.*' OR code GLOB 'skipped.*' OR code GLOB 'held.*'
                      OR code GLOB 'failed.*' OR code='operator.dismissed')
                 AND (decided_at>? OR (decided_at=? AND id>?))
               LIMIT 1""",
            (item_id, retry_at, retry_at, retry_dl),
        ).fetchone()
    else:
        terminal = db.execute(
            """SELECT 1 FROM decision_log
               WHERE item_id=?
                 AND (code GLOB 'published.*' OR code GLOB 'skipped.*' OR code GLOB 'held.*'
                      OR code GLOB 'failed.*' OR code='operator.dismissed')
                 AND decided_at>?
               LIMIT 1""",
            (item_id, retry_at),
        ).fetchone()
    return terminal is not None


def has_operator_retry(db, row: dict | None) -> bool:
    """Return whether `row` carries an active unconsumed operator retry override."""
    if not (
        isinstance(row, dict)
        and isinstance(item_id := row.get("id"), str)
        and item_id
        and isinstance(content_hash := row.get("content_hash"), str)
        and content_hash
    ):
        return False
    exact = db.execute(
        "SELECT created_at FROM rejection_actions WHERE item_id=? AND content_hash=? AND action='retry' ORDER BY action_id DESC LIMIT 1",
        (item_id, content_hash),
    ).fetchone()
    if exact is not None:
        exact_at = exact["created_at"]
        if not isinstance(exact_at, str) or not exact_at:
            return True
        return not _retry_consumed_by_terminal(db, item_id, exact_at)
    latest = db.execute(
        "SELECT action,created_at FROM rejection_actions WHERE item_id=? ORDER BY action_id DESC LIMIT 1",
        (item_id,),
    ).fetchone()
    if latest is None or latest["action"] != "retry" or not isinstance(latest["created_at"], str):
        return False
    retry_at = latest["created_at"]
    raw_payload = row.get("payload")
    payload = (
        saved_object(raw_payload.encode("utf-8") if isinstance(raw_payload, str) else raw_payload)
        if isinstance(raw_payload, (str, bytes))
        else None
    )
    checked_at = payload.get("comments_checked_at") if isinstance(payload, dict) and payload.get("kind") == "gitlab_issue" else None
    if not isinstance(checked_at, str) or not checked_at:
        return False
    try:
        if parse_utc(checked_at) < parse_utc(retry_at):
            return False
    except ValueError:
        return False
    return not _retry_consumed_by_terminal(db, item_id, retry_at)


def evaluate_recency_skip(
    db,
    row: dict,
    item: dict,
    *,
    existing: dict | None = None,
    dirauth_users: Iterable[str] | None = None,
    tor_core_users: Iterable[str] | None = None,
) -> tuple[str, str] | None:
    """Evaluate recency/non-material-old-issue gating cleanly without mutating DB state."""
    from ..comments import note_key
    from .sources import dirauth_user_set, tor_core_user_set

    developed = developed_at(item)
    if is_security_disclosure(item) or existing is not None or has_operator_retry(db, row):
        return None
    recent_cutoff = after(-NEW_STORY_DAYS * 86400, row["last_seen"])
    if developed < recent_cutoff:
        return developed, "over_recency_window"
    if (
        item.get("kind") == "gitlab_issue"
        and item["published_at"] < after(-OLD_ISSUE_DAYS * 86400, row["last_seen"])
        and not (item.get("upstream_state") == "closed" and (item.get("closed_at") or "") >= recent_cutoff)
    ):
        public_comments = [c for c in (item.get("public_comments") or ()) if isinstance(c, dict)]
        public_recent = [c for c in public_comments if (c.get("created_at") or "") >= recent_cutoff]
        dirauth_recent = [c for c in (item.get("dirauth_notes") or ()) if isinstance(c, dict) and (c.get("created_at") or "") >= recent_cutoff]
        public_by_key = {
            nkey: str(c.get("body") or c.get("text") or "").strip()
            for c in public_comments
            if (nkey := note_key(c.get("id")))
        }
        dirauth_resolved: list[tuple[dict, str]] = []
        for marker in dirauth_recent:
            inline = str(marker.get("body") or marker.get("text") or "").strip()
            resolved = inline or public_by_key.get(note_key(marker.get("id")), "")
            if not resolved:
                return None
            dirauth_resolved.append((marker, resolved))
        dirauth_keys = {nkey for marker in dirauth_recent if (nkey := note_key(marker.get("id")))}
        recent_with_text: list[tuple[dict, str, bool]] = [
            (c, text, bool((nkey := note_key(c.get("id"))) and nkey in dirauth_keys))
            for c in public_recent
            if (text := str(c.get("body") or c.get("text") or "").strip())
        ]
        seen_keys = {nkey for c, _, _ in recent_with_text if (nkey := note_key(c.get("id")))}
        for marker, resolved in dirauth_resolved:
            mkey = note_key(marker.get("id"))
            if not mkey or mkey not in seen_keys:
                recent_with_text.append((marker, resolved, True))
        if recent_with_text:
            da_set = dirauth_user_set(dirauth_users)
            tc_set = tor_core_user_set(tor_core_users)
            item_official = item.get("authority") in OFFICIAL_AUTHORITIES
            issue_url = item.get("url")

            def _has_mr_url(note_text: str) -> bool:
                closing, mentioned = gitlab_refs({
                    "url": issue_url, "title": "", "content": note_text, "source_content": note_text, "public_comments": [],
                })
                return any("/-/merge_requests/" in ref for ref in (*closing, *mentioned))

            has_material = any(
                _OLD_ISSUE_MATERIAL_RE.search(text)
                or _has_mr_url(text)
                or (
                    (is_da or item_official or str(c.get("author") or "").strip().casefold() in (da_set | tc_set))
                    and _OLD_ISSUE_DIRAUTH_OUTAGE_RE.search(text)
                )
                for c, text, is_da in recent_with_text
            )
            if not has_material:
                return developed, "non_material_old_issue"
    return None


# ---------------------------------------------------------------------------
# Stream-specific filters: metrics-alerts & tpo/tpa/team
# ---------------------------------------------------------------------------

_METRICS_ALERTS_STRIP_RE = re.compile(
    r"^(?:\s*(?:(?:re|aw|sv|fwd?)(?:\[\d+\])?\s*[:.]\s*|\(fwd\)\s*|\[metrics-alerts\]\s*))+",
    re.I,
)
_METRICS_ALERTS_CRON_RE = re.compile(r"(?:^|\s)cron\s*<[^>\n]+>", re.I)
_METRICS_ALERTS_INFRA_EXACT_RE = re.compile(
    r"\b(?:"
    r"collector\s+index\s+stale|"
    r"consensus-(?:ns|microdesc(?:riptor)?)\s+missing|"
    r"jobdown|hostdown|instancedown|targetdown|exporterdown|"
    r"nodeexporter\w*|blackboxprobe\w*|prometheus\w*down|alertmanager\w*|"
    r"systemdunit\w*|diskspace\w*|filesystem\w*|certexpir\w*|certificateexpir\w*|"
    r"exporter\s+job|"
    r"host\s+\S+\s+is\s+(?:not\s+responding|down|unreachable|offline)"
    r")\b",
    re.I,
)
_METRICS_ALERTS_INFRA_ENTITY_RE = re.compile(
    r"\b(?:collector\d*|onionoo(?:-[a-z0-9-]+)*|onionperf|exonerator|metrics[- ]?web|"
    r"prometheus|alertmanager|exporter|systemd|disk\s*space|disk\s*full|inodes?|"
    r"filesystem|cert(?:ificate)?\s+expir\w*)\b",
    re.I,
)
_METRICS_ALERTS_INFRA_FAILURE_RE = re.compile(
    r"\b(?:down|stale|missing|not\s+responding|unresponsive|unreachable|offline|"
    r"fail(?:ed|ing|s)?|error|timeout|timed\s+out|expir\w*|full|firing|alert\w*|restart\w*|cron|probe)\b",
    re.I,
)
_METRICS_ALERTS_INFRA_ALERT_LABELS_RE = re.compile(
    r"\b(?:alertname|job)\s*[:=]\s*[\"']?[^\n\"']*\b(?:"
    r"jobdown|hostdown|collector|onionoo|onionperf|exonerator|metrics[- ]?web|"
    r"exporter|node|blackbox|prometheus|alertmanager|diskspace|filesystem|certexpir|systemd"
    r")\b",
    re.I,
)
_METRICS_ALERTS_AUTO_SUBJECT_RE = re.compile(
    r"(?:"
    r"\b(?:relays|bridges|clients|bandwidth|guards?|exits?|hsdirs?|descriptors?|consensus|onion[- ]?services?)\s+"
    r"per\s+(?:flag|country|as|asn|nickname(?:\s+prefix)?|contact(?:\s+string)?|version|platform|os|transport|family|subnet)\b"
    r"|\[(?:firing|resolved)(?::\d+)?\]"
    r")",
    re.I,
)
_METRICS_ALERTS_AUTO_BODY_RE = re.compile(
    r"(?:\[(?:firing|resolved)(?::\d+)?\]|\balertname\s*[:=]|\bseverity\s*[:=]|"
    r"\bview\s+in\s+alertmanager\b|\bthis\s+is\s+an\s+automated\s+alert\b|"
    r"\btotal\s+firing\s+alerts\b|##\s*firing\s+alerts\b)",
    re.I,
)
_METRICS_ALERTS_LOW_SEV_CASE_RE = re.compile(r"\b(?:LOW|MEDIUM|INFO|INFORMATIONAL)\b")
_METRICS_ALERTS_LOW_SEV_FIELD_RE = re.compile(
    r"\bseverity\s*[:=]\s*(?:low|medium|info(?:rmational)?|minor|warning|warn)\b"
    r"|\[\s*(?:low|medium|info)\s*\]|\(\s*(?:low|medium|info)\s*\)",
    re.I,
)
_METRICS_ALERTS_HIGH_SEV_CASE_RE = re.compile(r"\b(?:HIGH|CRITICAL|EMERGENCY|MAJOR)\b")
_METRICS_ALERTS_HIGH_SEV_FIELD_RE = re.compile(
    r"\bseverity\s*[:=]\s*(?:high|critical|emergency|major)\b"
    r"|\[\s*(?:high|critical|emergency|major)\s*\]|\(\s*(?:high|critical|emergency|major)\s*\)",
    re.I,
)
_METRICS_ALERTS_NETWORK_ANOMALY_RE = re.compile(
    r"\b(?:relays?|bridges?|guards?|exits?|hsdirs?|bandwidth|clients?|countr(?:y|ies)|"
    r"as\d*\b|asn\b|censorship|onion[- ]?services?|hidden\s+services?|consensus|"
    r"dirauth|directory\s+authorit\w*|drops?|dropped|surges?|surged|spikes?|spiked|anomal\w*|outage)\b",
    re.I,
)


def _has_protected_security_signal(item: dict) -> bool:
    labels = folded_labels(item)
    return bool(
        is_hackerone_item(item)
        or is_trove_item(item)
        or is_security_disclosure(item)
        or cve_ids(item)
        or trove_ids(item)
        or (labels & _PROTECTED_LABELS)
        or any(lbl.startswith("severity::") and lbl in HIGH_SECURITY_SEVERITIES for lbl in labels)
    )


def evaluate_metrics_alerts_skip(item: dict) -> tuple[str, str] | None:
    """Skip `metrics-alerts` cron/collector/infra/routine alertmail noise while preserving high-severity anomalies and human threads."""
    if not isinstance(item, dict) or not is_metrics_alerts_item(item) or _has_protected_security_signal(item):
        return None
    raw_title = str(item.get("title") or "")
    cleaned_title = _METRICS_ALERTS_STRIP_RE.sub("", raw_title).strip()
    _, is_reply = _strip_subject_prefixes(raw_title)
    unquoted_body = source_body_text(item, unquoted=True)
    body = unquoted_body if unquoted_body.strip() else source_body_text(item, unquoted=False)
    comments = "\n".join(source_comment_texts(item))
    body_and_comments = "\n".join(p for p in (body, comments) if p)
    full_text = "\n".join(p for p in (cleaned_title, body_and_comments) if p)

    if _METRICS_ALERTS_CRON_RE.search(raw_title) or _METRICS_ALERTS_CRON_RE.search(cleaned_title):
        return "skipped.gate.housekeeping", "Routine metrics-alerts cron notification"
    if (
        _METRICS_ALERTS_INFRA_EXACT_RE.search(cleaned_title)
        or _METRICS_ALERTS_INFRA_ALERT_LABELS_RE.search(cleaned_title)
        or (_METRICS_ALERTS_INFRA_ENTITY_RE.search(cleaned_title) and _METRICS_ALERTS_INFRA_FAILURE_RE.search(cleaned_title))
    ):
        return "skipped.gate.housekeeping", "Routine metrics-alerts collector or infrastructure alert"

    title_has_low = bool(
        _METRICS_ALERTS_LOW_SEV_CASE_RE.search(cleaned_title) or _METRICS_ALERTS_LOW_SEV_FIELD_RE.search(cleaned_title)
    )
    title_has_high = bool(
        _METRICS_ALERTS_HIGH_SEV_CASE_RE.search(cleaned_title) or _METRICS_ALERTS_HIGH_SEV_FIELD_RE.search(cleaned_title)
    )
    body_has_high_field = bool(_METRICS_ALERTS_HIGH_SEV_FIELD_RE.search(body_and_comments))
    body_has_low_field = bool(_METRICS_ALERTS_LOW_SEV_FIELD_RE.search(body_and_comments))
    body_has_high_token = bool(_METRICS_ALERTS_HIGH_SEV_CASE_RE.search(body_and_comments))
    has_high_severity = title_has_high or body_has_high_field or (body_has_high_token and not body_has_low_field)
    has_network_anomaly = bool(_METRICS_ALERTS_NETWORK_ANOMALY_RE.search(full_text))

    authored = "\n".join(
        ln for ln in unquoted_body.splitlines() if ln.strip() and not ln.lstrip().startswith(">")
    ).strip()
    if (
        is_reply
        and len(normalize_evidence(authored)) >= 24
        and not _METRICS_ALERTS_AUTO_BODY_RE.search(authored)
        and not _METRICS_ALERTS_INFRA_EXACT_RE.search(authored)
        and not _METRICS_ALERTS_LOW_SEV_FIELD_RE.search(authored)
        and bool(_METRICS_ALERTS_NETWORK_ANOMALY_RE.search(f"{cleaned_title}\n{authored}"))
    ):
        return None

    if title_has_low and not title_has_high:
        if not (is_reply and (body_has_high_field or (body_has_high_token and not body_has_low_field)) and has_network_anomaly):
            return "skipped.gate.housekeeping", "Routine low/medium/info metrics-alerts automated alertmail"

    if body_has_low_field and not (title_has_high or body_has_high_field):
        return "skipped.gate.housekeeping", "Routine low/medium/info metrics-alerts automated alertmail"

    is_auto = bool(
        _METRICS_ALERTS_AUTO_SUBJECT_RE.search(cleaned_title)
        or _METRICS_ALERTS_AUTO_BODY_RE.search(body_and_comments)
        or title_has_low
    )
    if has_high_severity and has_network_anomaly:
        return None
    if _METRICS_ALERTS_INFRA_EXACT_RE.search(body_and_comments) or _METRICS_ALERTS_INFRA_ALERT_LABELS_RE.search(body_and_comments):
        return "skipped.gate.housekeeping", "Routine metrics-alerts collector or infrastructure alert"
    if (
        is_auto
        and _METRICS_ALERTS_INFRA_ENTITY_RE.search(body_and_comments)
        and _METRICS_ALERTS_INFRA_FAILURE_RE.search(body_and_comments)
    ):
        return "skipped.gate.housekeeping", "Routine metrics-alerts collector or infrastructure alert"

    if is_auto:
        return "skipped.gate.housekeeping", "Routine metrics-alerts automated alertmail without high-severity network anomaly"

    return None


_TPA_SELF_URL_RE = re.compile(r"https?://gitlab\.torproject\.org/tpo/tpa/\S*", re.I)
_TPA_PACKAGE_REBUILD_RE = re.compile(r"^\s*package\s*:|\bpackage:\s*new\s+c-?tor\s+release\b", re.I)
_TPA_INTERNAL_ADMIN_SERVICE_RE = re.compile(
    r"(?i:\b(?:nextcloud|weblate|ganeti|prometheus|ldap|request\s+tracker)\b|\brt\.torproject\.org\b|(?:^|::)rt\b)"
    r"|(?-i:\bRT\b)"
)
_TPA_PROMETHEUS_METRICS_NOISE_RE = re.compile(
    r"\b(?:prometheus|grafana|alertmanager|node[_-]exporter|ganeti|nextcloud|weblate)\s+metrics\b",
    re.I,
)
_TPA_PUBLIC_SERVICE_RE = re.compile(
    r"\b(?:"
    r"gitlab|forum|onionoo|collector|metrics|bridges|snowflake|webtunnel|tb-manual|"
    r"(?:deb|dist|lists|support|community)\.torproject\.org|"
    r"torproject\.org|tails\.net"
    r")\b",
    re.I,
)
_TPA_PHRASAL_DOWN_RE = re.compile(
    r"\b(?:shut|take|took|power|wind|winding|turn|tear|write|track|narrow|step|sit|lock|break|slow|calm)\s+down\b",
    re.I,
)
_TPA_OUTAGE_INCIDENT_RE = re.compile(
    r"\b(?:"
    r"outages?|down|unreachable|unrespons\w*|unavailable|degrad\w*|offline|"
    r"incidents?|compromis\w*|breach\w*|ddos|attack\w*|hijack\w*|mitm|"
    r"expired\s+cert(?:ificate)?s?|cert(?:ificate)?s?\s+(?:has\s+|have\s+)?expired|"
    r"emergenc\w*"
    r")\b",
    re.I,
)
_TPA_ACTIVE_BREACH_RE = re.compile(r"\b(?:compromis\w*|breach\w*|ddos|attack\w*|hijack\w*|mitm)\b", re.I)
_TPA_CHORE_LABELS = frozenset({"kind::documentation", "kind::technical debt"})
_TPA_INTERNAL_CHORE_RE = re.compile(
    r"\b(?:"
    r"lifecycles?|billing|adr-\d*|clamav(?:-[a-z0-9_.-]+)?|kernel|reboot\w*|"
    r"upgrade\s+procedures?|account\s+retirements?|matrix\s+rooms?|ticket\s+shredding|"
    r"retir(?:e|ing|ed)\s+[a-z0-9_.-]+"
    r")\b",
    re.I,
)
_TPA_PLANNED_MAINT_RE = re.compile(
    r"\b(?:planned|scheduled|upcoming|routine)\s+(?:[a-z0-9_.-]+\s+){0,4}"
    r"(?:maintenance|reboots?|kernel|upgrades?|downtime|outages?|windows?)\b"
    r"|\bmaintenance\s+windows?\b",
    re.I,
)


def evaluate_tpa_team_skip(item: dict) -> tuple[str, str] | None:
    """Allow only concrete public-service outages, security issues, or valid emergency incidents from `tpo/tpa/team`."""
    if not isinstance(item, dict) or not is_tpa_team_item(item) or _has_protected_security_signal(item):
        return None
    labels = folded_labels(item)
    if any(
        lbl in {"security", "outage", "incident", "critical", "regression"}
        or lbl.endswith(("::security", "::outage", "::incident"))
        for lbl in labels
    ):
        return None

    title = str(item.get("title") or "")
    body = source_body_text(item)
    comments = "\n".join(source_comment_texts(item))
    raw_text = "\n".join(p for p in (title, body, comments) if p)
    service_scan_text = _TPA_SELF_URL_RE.sub(" ", raw_text)
    label_blob = "\n".join(labels)

    if any(lbl == "emergency" or lbl.endswith("::emergency") for lbl in labels):
        if not _TPA_PACKAGE_REBUILD_RE.search(title) and not _TPA_INTERNAL_ADMIN_SERVICE_RE.search(
            f"{service_scan_text}\n{label_blob}"
        ):
            return None

    if labels & _TPA_CHORE_LABELS:
        return "skipped.gate.housekeeping", "Routine TPA documentation or technical-debt issue"
    if _TPA_PACKAGE_REBUILD_RE.search(title) or _TPA_INTERNAL_CHORE_RE.search(title):
        return "skipped.gate.housekeeping", "Routine TPA infrastructure or administration issue"
    if _HOUSEKEEPING_SECURITY_SIGNAL_RE.search(raw_text):
        return None

    public_scan = _TPA_PROMETHEUS_METRICS_NOISE_RE.sub(" ", service_scan_text)
    outage_scan = _TPA_PHRASAL_DOWN_RE.sub(" ", service_scan_text)
    has_public_service = bool(_TPA_PUBLIC_SERVICE_RE.search(public_scan))
    has_outage_signal = bool(_TPA_OUTAGE_INCIDENT_RE.search(outage_scan))
    has_active_breach = bool(_TPA_ACTIVE_BREACH_RE.search(outage_scan))
    has_body_chore = bool(_TPA_INTERNAL_CHORE_RE.search(body))
    has_title_outage = bool(_TPA_OUTAGE_INCIDENT_RE.search(_TPA_PHRASAL_DOWN_RE.sub(" ", title)))
    if has_public_service and has_outage_signal and (
        has_active_breach
        or (not _TPA_PLANNED_MAINT_RE.search(raw_text) and (not has_body_chore or has_title_outage))
    ):
        return None
    return "skipped.gate.housekeeping", "Routine TPA infrastructure or administration issue"


def evaluate_pre_draft_skip(
    db,
    item: dict,
    existing: dict | None,
    *,
    row: dict | None = None,
    dirauth_users=None,
    tor_core_users=None,
) -> tuple[str, str] | None:
    """Single canonical evaluator for pre-draft deterministic skips across `cli` and `review_gate`."""
    from .. import candidate as candidate_mod, editorial

    if item.get("kind") == "tag" or item.get("origin") == "network-health" or has_operator_retry(db, row):
        return None
    if existing is None:
        if stale_hit := stale_release_issue_skip(db, item):
            return stale_hit
    elif not (existing.get("id") and editorial.is_locked(db, existing["id"])):
        prior_obj = saved_object(existing["payload"].encode("utf-8") if isinstance(existing["payload"], str) else existing["payload"])
        if (
            prior_obj is None
            or candidate_mod.relation(prior_obj, item, db) not in {"upgrade", "citation"}
        ) and (repeat_hit := repeats_covered_update(item, prior_obj)):
            return repeat_hit
    body = source_body_text(item)
    url = str(item.get("url") or "")
    quoted_list = is_quoted_list_post(url, body)
    unquoted = unquoted_mail_text(body) if quoted_list else body
    if quoted_list and len(normalize_evidence(unquoted)) < MIN_EVIDENCE_CHARS:
        return "skipped.gate.quoted_only", "Mailing-list reply contains no qualifying unquoted author text"
    labels = folded_labels(item)
    if (
        existing is None
        and item.get("kind") == "gitlab_issue"
        and not is_protected_duplicate_issue(item)
        and "security" not in labels
    ):
        target_refs = [
            f"{origin}/{project}/-/work_items/{iid}"
            for origin, project, iid in duplicate_target_refs(item)
        ]
        if target_refs and candidate_mod._stories_for_urls(db, target_refs):
            return "skipped.gate.duplicate_issue", "Duplicate GitLab issue referencing an already-covered story"
    if metrics_hit := evaluate_metrics_alerts_skip(item):
        return metrics_hit
    auth = effective_authority(item, dirauth_users, tor_core_users)
    if mandatory_news_rule({**item, "authority": auth}) is not None:
        return None
    if (
        is_hackerone_item(item)
        or is_trove_item(item)
        or (is_dirauth_item(item, dirauth_users) and is_dirauth_operational_relevant(item))
        or is_security_disclosure(item)
        or cve_ids(item)
        or trove_ids(item)
        or (labels & _PROTECTED_LABELS)
    ):
        return None
    norm_body = re.sub(r"\s+", " ", unquoted).strip()
    if (
        norm_body
        and len(norm_body) <= 120
        and _PURE_ACK_RE.fullmatch(norm_body)
        and not item.get("public_comments")
        and not (existing is not None and item.get("upstream_state") == "closed")
    ):
        return "skipped.gate.housekeeping", "Routine acknowledgment or no-content reply"
    if existing is None:
        if low_sig := low_signal_mr_or_spec_skip(item):
            return low_sig
        if tpa_hit := evaluate_tpa_team_skip(item):
            return tpa_hit
    if (
        existing is None
        and not item.get("public_comments")
        and (housekeeping := is_housekeeping_item(item, dirauth_users=dirauth_users, tor_core_users=tor_core_users)) is not None
    ):
        return housekeeping
    return None
