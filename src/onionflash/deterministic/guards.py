"""Deterministic post-review guards: DONE completed-action check, role checks & `final_holds`."""

from __future__ import annotations

import re

from .labels import (
    allow_enriched_tag_confirmed,
    label_limits,
    restrict_tag_only_release_state,
    widen_update_state,
)
from .prose import has_malformed_tor_version, has_shouting_caps
from .sources import (
    DIRAUTH_NICKNAMES,
    DIRAUTH_NICKNAME_RE,
    dirauth_user_set,
    is_official_release_announcement,
    is_trove_item,
    source_full_text,
    tor_core_user_set,
)
from ..util import LIST_ARCHIVE_HOST, _url_host, canonical_url, has_unnegated_match, normalize_evidence

# ---------------------------------------------------------------------------
# Completed-action (DONE) engine shared by analyze polish and final_holds
# ---------------------------------------------------------------------------

DONE = {
    "removed": "remove", "removes": "remove", "fixed": "fix", "patched": "patch", "resolved": "resolve",
    "deployed": "deploy", "deploys": "deploy", "disabled": "disable", "disables": "disable",
    "revoked": "revoke", "revokes": "revoke", "rotated": "rotate", "rotates": "rotate",
    "shipped": "ship", "ships": "ship",
}
POLISH_DONE_BASE = {**DONE, "merged": "merge"}
_DONE_WORD = re.compile(r"\b(" + "|".join(DONE) + r")\b(?!-)")
_POLISH_DONE_WORD = re.compile(r"\b(" + "|".join(POLISH_DONE_BASE) + r")\b(?!-)")
_DONE_EXCUSED_PREFIX_RE = re.compile(
    r"\b(?:should|must|will|would|could|may|might|to|be|not|never|yet|no|without|asks?|"
    r"requests?|proposes?|wants?|plans?|needs?)\s+(?:(?:yet|been|be|being|to|kept|left)\s+)*$"
)
_DONE_UNPROVEN_PREFIX_RE = re.compile(r"\b(?:not|never|cannot|should|must|will|would|could|may|might|to|no)\b(?:\s+\w+){0,3}\s*$")
_DONE_CLAUSE_BOUNDARY_RE = re.compile(
    r"(?:\.(?=\s|$)|[!?;\n]|\b(?:while|whereas|because|since|although|though|when|where|if|unless|that|and|but|or)\b)"
)
_EXT_DEP_CORE_NAMES = (
    r"openssl|libressl|boringssl|wolfssl|mbedtls|gnutls|nss|rustls|"
    r"zlib|zstd|brotli|sqlite|libevent|jemalloc|glibc|musl|"
    r"firefox|gecko|chromium|webkit|noscript|rustc|cargo|rust\s+v?\d+(?:\.\d+|\.x)*\+?|"
    r"golang|go\s+v?\d+(?:\.\d+|\.x)*\+?|"
    r"python|nodejs|node\.js|llvm|clang|gcc|systemd|"
    r"linux|debian|ubuntu|fedora|alpine|rhel|centos|freebsd|openbsd|netbsd|macos|os\s+x|darwin|windows|android|ios|"
    r"(?:(?:the|an?|this|upstream)\s+)?(?:(?:underlying|host|target|upstream)\s+)?"
    r"(?:library|libraries|dependency|dependencies|kernel|compiler|runtime|operating\s+system|libc)"
)
_EXT_DAEMON_NAMES = r"nginx|apache|haproxy|unbound|caddy|envoy"
_DEP_VERSION_TAIL = (
    r"(?:\s+v?\d+(?:[._+-][a-z0-9]+)*\+?)?(?:\s*\([^()\n]{1,40}\))?(?:,?\s+(?:which|that))?"
    r"(?:\s+(?:also|now|already|always|effectively|silently|typically|generally|by\s+default))*"
)
_EXT_DEP_CORE_SUBJECT_RE = re.compile(rf"\b(?:{_EXT_DEP_CORE_NAMES})\b{_DEP_VERSION_TAIL}\s+$")
_EXT_DAEMON_SUBJECT_RE = re.compile(rf"\b(?:{_EXT_DAEMON_NAMES})\b{_DEP_VERSION_TAIL}\s+$")
_DEFAULT_BEHAVIOR_CUE_RE = re.compile(
    r"\b(?:by\s+default|at\s+compile[- ]time|at\s+build[- ]time|in\s+default\s+(?:builds?|config(?:uration)?)|"
    r"in\s+its\s+default\s+(?:config(?:uration)?|build)|out\s+of\s+the\s+box|default\s+builds?)\b"
)
_EXT_ANY_DEP_IN_CLAUSE_RE = re.compile(rf"\b(?:{_EXT_DEP_CORE_NAMES}|{_EXT_DAEMON_NAMES})\b")
_TOR_ACTOR_SUBJECT_RE = re.compile(
    r"\b(?:tor(?:\s+browser)?|arti|snowflake|webtunnel|lyrebird|tails|orbot|oniux|"
    r"developers?|maintainers?|operators?)(?:\s+(?:has|have|had))?(?:\s+(?:already|now|also))?\s+$"
)
_DONE_SENTENCE_SPLIT_RE = re.compile(r"(?:\.(?=\s|$)|[!?]|;)")
_REQUEST_OR_NEG_PREFIX_RE = re.compile(
    r"\b(?:asks?|asked|requests?|requested|proposes?|proposed|suggests?|suggested|recommends?|recommended|"
    r"wants?|wanted|plans?|planned|needs?|needed|tries?|tried|attempts?|attempted|"
    r"instead\s+of|avoid(?:s|ed)?|prevent(?:s|ed)?|refus(?:e|es|ed)|fail(?:s|ed)?\s+to|without)\b(?:\s+\w+){0,3}\s*$"
)
_WHAT_DID_WAS_RE = re.compile(r"\bwhat\s+(?:i|we|they|he|she|@?[a-z0-9_-]+)\s+did\s+was\b")
_DID_COMPLETED_RE = re.compile(r"\b(?:i|we|they|he|she|@?[a-z0-9_-]+)\s+did\s+(?!not\b|never\b)(?:(?:in\s+fact|indeed|already|actually)\s+)?$")
_DID_COMPOUND_RE = re.compile(
    r"\b(?:i|we|they|he|she|@?[a-z0-9_-]+)\s+did\s+(?!not\b|never\b)(?:(?:in\s+fact|indeed|already|actually)\s+)?[a-z]+\b[^.!?;\n]{0,180}\band\s+$"
)
_AFTER_DID_BLOCKED_RE = re.compile(
    r"^\s*(?:not|never)\b|"
    r"\b(?:asks?|asked|requests?|requested|proposes?|proposed|suggests?|suggested|recommends?|recommended|"
    r"wants?|wanted|plans?|planned|needs?|needed|tries?|tried|attempts?|attempted|"
    r"whether|if|how|why|can|could|should|would|will|may|might|must)\b"
)
_APPLIED_GERUND_RE = re.compile(
    r"(?:\b(?P<verb>applied|implemented|mitigated|resolved|fixed|completed|finished|performed|executed)\b[^.!?;]{0,60}\b(?:of|by)\s+$|\b(?P<verb2>completed|finished)\s+$)"
)
_BASE_ING_FORMS = {
    "remove": "removing", "fix": "fixing", "patch": "patching", "resolve": "resolving",
    "deploy": "deploying", "disable": "disabling", "revoke": "revoking", "rotate": "rotating",
    "ship": "shipping", "merge": "merging",
}
STRICT_DONE_EQUIV_FORMS = {
    "removed": ("removed", "removes"), "removes": ("removes", "removed"),
    "resolved": ("resolved", "resolves"), "resolves": ("resolves", "resolved"),
    "deployed": ("deployed", "deploys"), "deploys": ("deploys", "deployed"),
    "disabled": ("disabled", "disables"), "disables": ("disables", "disabled"),
    "revoked": ("revoked", "revokes"), "revokes": ("revokes", "revoked"),
    "rotated": ("rotated", "rotates"), "rotates": ("rotates", "rotated"),
    "shipped": ("shipped",), "ships": ("ships", "shipped"),
    "merged": ("merged", "merges"), "merges": ("merges", "merged"),
}


def plain_for_guard(text: str) -> str:
    """Text as final deterministic checks match it: normalized evidence with `n't` expanded."""
    return normalize_evidence(text).replace("n't", " not")


_COND_CLAUSE_INTRO_RE = re.compile(r"\b(?:if|when|whenever|unless|whether)\b", re.IGNORECASE)
_COND_PASSIVE_ADVERBS = (
    r"automatically|subsequently|repeatedly|temporarily|silently|briefly|"
    r"periodically|frequently|incorrectly|wrongly|unintentionally|"
    r"accidentally|otherwise"
)
_COND_PASSIVE_AUX_RE = re.compile(
    rf"\b(?:is|are|gets?|becomes?)\s+(?:(?:being|{_COND_PASSIVE_ADVERBS})\s+)*$",
    re.IGNORECASE,
)
_COND_PAST_PASSIVE_AUX_RE = re.compile(
    rf"\bwere\s+(?:(?:being|{_COND_PASSIVE_ADVERBS})\s+)*$",
    re.IGNORECASE,
)
_COND_REDUCED_PASSIVE_RE = re.compile(
    rf"^\s*(?:(?:{_COND_PASSIVE_ADVERBS})\s+)*$",
    re.IGNORECASE,
)
_COND_PASSIVE_WORDS = frozenset({"removed", "disabled", "revoked", "rotated", "dropped"})
_COND_PRESENT_WORDS = frozenset({"removes", "disables", "revokes", "rotates", "deploys", "ships"})
_COND_ENGINEERING_ANCHOR_RE = re.compile(
    r"\b(?:tor|arti|0\.\d+|merg(?:e|ed|es|ing)|prs?|mrs?|commits?|committed|patch(?:es|ed|ing)?|"
    r"releas(?:e|ed|es|ing)|codebase|repo(?:sitory)?|source\s+(?:code|tree)|upstream|tickets?|"
    r"(?:git|code|release|main|master|stable)\s+branch(?:es)?)\b",
    re.IGNORECASE,
)
_COND_RUNTIME_COMPONENT_NOUNS = (
    r"relays?|dirauths?|authorit(?:y|ies)|clients?|bridges?|consensus(?:es)?|flags?|"
    r"guards?|hsdirs?|circuits?|nodes?|peers?|caches?|descriptors?|services?|streams?"
)
_COND_RUNTIME_COMPONENT_RE = re.compile(rf"\b(?:{_COND_RUNTIME_COMPONENT_NOUNS})\b", re.IGNORECASE)
_COND_RUNTIME_SUBJECT_RE = re.compile(
    rf"\b(?:{_COND_RUNTIME_COMPONENT_NOUNS})\b"
    r"(?:\s+(?:automatically|subsequently|also|now|always|silently|typically|generally|temporarily|immediately))*\s*$",
    re.IGNORECASE,
)
_COND_COMMA_CLAUSE_VERB_RE = re.compile(
    r"\b(?:is|are|was|were|has|have|had|can|could|will|would|may|might|should|must|"
    r"does|do|did|gets?|becomes?|fails?|stalls?|crashes?|happens?|occurs?|persists?|"
    r"expires?|restarts?|stops?|starts?|closes?|merges?|ships?|reported|closed|merged|shipped|failed|crashed|expired|occurred)\b",
    re.IGNORECASE,
)


_COND_PREPOSITION_INTRO_RE = re.compile(
    r"^\s*(?:in|on|at|for|from|by|with|without|under|over|during|after|before|among|between|via|per)\b",
    re.IGNORECASE,
)


def _is_conditional_runtime_done_verb(left_win: str, right_win: str, word: str) -> bool:
    sent_left = re.split(r"(?:\.(?=\s|$)|[!?;\n])", left_win)[-1]
    matches = list(_COND_CLAUSE_INTRO_RE.finditer(sent_left))
    if not matches:
        return False
    intro = matches[-1]
    after_conj = sent_left[intro.end() :]
    if "," in after_conj:
        if re.search(r",\s*(?:and|but|so|yet|while|whereas|however|then)\b", after_conj, re.IGNORECASE):
            return False
        before_comma, after_comma = after_conj.rsplit(",", 1)
        before_comma = before_comma.lstrip(" ,")
        if (
            before_comma.strip()
            and not re.match(r"^\s*(?:or|and)\b", after_comma, re.IGNORECASE)
            and not re.match(
                r"^\s*(?:is|are|gets?|becomes?|were|removes?|disables?|revokes?|rotates?|deploys?|ships?)\b",
                after_comma,
                re.IGNORECASE,
            )
            and (
                _COND_COMMA_CLAUSE_VERB_RE.search(before_comma)
                or (not _COND_PREPOSITION_INTRO_RE.match(before_comma) and len(before_comma.split()) >= 3)
            )
        ):
            return False
    cond_after = re.split(
        r"(?:\.(?=\s|$)|[!?;\n,]|\b(?:while|whereas|because|since|although|though|and|but|or)\b)",
        right_win,
        maxsplit=1,
        flags=re.IGNORECASE,
    )[0]
    cond_clause = sent_left[intro.start() :] + word + cond_after
    if _COND_ENGINEERING_ANCHOR_RE.search(cond_clause):
        return False
    low_word = word.casefold()
    has_runtime_component = bool(_COND_RUNTIME_COMPONENT_RE.search(cond_clause))
    reduced_main_runtime = (
        not has_runtime_component
        and right_win.lstrip().startswith(",")
        and bool(_COND_RUNTIME_COMPONENT_RE.search(re.split(r"[.!?\n]", right_win, maxsplit=1)[0]))
    )
    if low_word in _COND_PASSIVE_WORDS and (
        _COND_PASSIVE_AUX_RE.search(after_conj)
        or (
            _COND_PAST_PASSIVE_AUX_RE.search(after_conj)
            and (intro.group(0).casefold() in {"if", "unless", "whether"} or has_runtime_component)
        )
        or (_COND_REDUCED_PASSIVE_RE.match(after_conj) and (has_runtime_component or reduced_main_runtime))
    ):
        return True
    if low_word in _COND_PRESENT_WORDS and _COND_RUNTIME_SUBJECT_RE.search(after_conj):
        return True
    return False


def is_excused_done_verb(text: str, start: int, end: int, word: str) -> bool:
    """Return whether normalized `text[start:end]` (`word`) is modal/negated, conditional runtime, or descriptive dependency behavior."""
    if _DONE_EXCUSED_PREFIX_RE.search(text[max(0, start - 90) : start]):
        return True
    left_win = text[max(0, start - 120) : start]
    clause_before = _DONE_CLAUSE_BOUNDARY_RE.split(left_win)[-1]
    right_win = text[end : min(len(text), end + 120)]
    clause_after = _DONE_CLAUSE_BOUNDARY_RE.split(right_win, 1)[0]
    if _is_conditional_runtime_done_verb(left_win, right_win, word):
        return True
    if word in {"disables", "removes", "ships"}:
        if _EXT_DEP_CORE_SUBJECT_RE.search(clause_before):
            return True
        if _EXT_DAEMON_SUBJECT_RE.search(clause_before) and _DEFAULT_BEHAVIOR_CUE_RE.search(clause_before + word + clause_after):
            return True
    if word in {"disabled", "removed", "shipped"} and not _TOR_ACTOR_SUBJECT_RE.search(clause_before):
        clause_full = clause_before + word + clause_after
        if _DEFAULT_BEHAVIOR_CUE_RE.search(clause_full) and _EXT_ANY_DEP_IN_CLAUSE_RE.search(clause_full):
            return True
    return False


def _sentence_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    sent_start = 0
    for sep in _DONE_SENTENCE_SPLIT_RE.finditer(text, 0, start):
        sent_start = sep.end()
    next_sep = _DONE_SENTENCE_SPLIT_RE.search(text, end)
    sent_end = next_sep.start() if next_sep else len(text)
    return sent_start, sent_end


def _is_factual_sentence(text: str, sent_start: int, sent_end: int, start: int, end: int | None = None) -> bool:
    if sent_end < len(text) and text[sent_end : sent_end + 1] == "?":
        return False
    sent_before = text[sent_start:start].lstrip()
    if sent_before.startswith(("if ", "whether ", "unless ")):
        return False
    clause_before = sent_before.rsplit(",", 1)[-1].lstrip()
    if re.search(r"(?<!-)\b(?:if|whether|unless)\s+", clause_before) is not None:
        return False
    sent_after = text[start if end is None else end : sent_end]
    clause_after = re.split(r",\s*(?:and|but|so|yet|while|whereas)\b", sent_after, maxsplit=1)[0]
    return re.search(r"(?<!-)\b(?:if|whether|unless)(?!-)\b", clause_after) is None


_PRENOMINAL_ADJ_DET_RE = re.compile(
    r"\b(?:the|an?|each|every|any|some|no|such|its|their|our|my|your|per)\s+$",
    re.IGNORECASE,
)
_PASSIVE_OR_PERFECT_AUX_RE = re.compile(
    r"\b(?:is|are|was|were|be|been|being|get|gets|got|have|has|had|remain|remains|remained|stay|stays|stayed)\s+"
    r"(?:(?:already|now|also|newly|recently)\s+)?$",
    re.IGNORECASE,
)
_POST_ADJECTIVE_NON_NOUN_RE = re.compile(
    r"^(?:\s+(?:in|by|on|at|to|for|with|from|via|into|onto|upon|as|after|before|during|under|over|"
    r"through|across|since|until|without|and|or|but|that|which|when|while|where|because|so|"
    r"the|an?|this|that|upstream|privately|v?\d+(?:\.\d+)*\b|[#!]\d+\b)|[,.;:!?\n)\]]|\Z)",
    re.IGNORECASE,
)


def _is_prenominal_participle(text: str, start: int, end: int, form: str) -> bool:
    if not form.endswith("ed"):
        return False
    left = text[max(0, start - 40) : start]
    if _PASSIVE_OR_PERFECT_AUX_RE.search(left) or not _PRENOMINAL_ADJ_DET_RE.search(left):
        return False
    return _POST_ADJECTIVE_NON_NOUN_RE.match(text[end : min(len(text), end + 30)]) is None


def is_action_stated_in_source(source_plain: str, word: str, *, base_forms: dict[str, str] = DONE) -> bool:
    """Return whether `word` is stated in normalized `source_plain` without negation, modal, or request framing."""
    for form in STRICT_DONE_EQUIV_FORMS.get(word, (word,)):
        for match in re.finditer(rf"\b{form}\b(?!-)", source_plain):
            prev45 = source_plain[max(0, match.start() - 45) : match.start()]
            if _DONE_UNPROVEN_PREFIX_RE.search(prev45) or _REQUEST_OR_NEG_PREFIX_RE.search(prev45):
                continue
            if _is_prenominal_participle(source_plain, match.start(), match.end(), form):
                continue
            sent_start, sent_end = _sentence_bounds(source_plain, match.start(), match.end())
            if _is_factual_sentence(source_plain, sent_start, sent_end, match.start(), match.end()):
                return True
    base = base_forms.get(word)
    if base is None:
        return False
    for match in re.finditer(rf"\b{base}\b(?!-)", source_plain):
        prev45 = source_plain[max(0, match.start() - 45) : match.start()]
        if _DONE_UNPROVEN_PREFIX_RE.search(prev45) or _REQUEST_OR_NEG_PREFIX_RE.search(prev45):
            continue
        sent_start, sent_end = _sentence_bounds(source_plain, match.start(), match.end())
        if not _is_factual_sentence(source_plain, sent_start, sent_end, match.start(), match.end()):
            continue
        sent_before = source_plain[sent_start : match.start()]
        if (was_matches := list(_WHAT_DID_WAS_RE.finditer(sent_before))) and not _AFTER_DID_BLOCKED_RE.search(
            sent_before[was_matches[-1].end() :]
        ):
            return True
        if _DID_COMPLETED_RE.search(sent_before):
            return True
        if _DID_COMPOUND_RE.search(sent_before) and not _AFTER_DID_BLOCKED_RE.search(sent_before):
            return True
    if (ing := _BASE_ING_FORMS.get(base)) is not None:
        for match in re.finditer(rf"\b{ing}\b(?!-)", source_plain):
            sent_start, sent_end = _sentence_bounds(source_plain, match.start(), match.end())
            if not _is_factual_sentence(source_plain, sent_start, sent_end, match.start(), match.end()):
                continue
            sent_before = source_plain[sent_start : match.start()]
            clause = sent_before[-90:]
            if (ger_match := _APPLIED_GERUND_RE.search(clause)) is not None:
                v_offset = ger_match.start("verb") if ger_match.group("verb") is not None else ger_match.start("verb2")
                v_pos = max(0, len(sent_before) - len(clause)) + v_offset + sent_start
                v_prev = source_plain[max(0, v_pos - 45) : v_pos]
                if not _DONE_UNPROVEN_PREFIX_RE.search(v_prev) and not _REQUEST_OR_NEG_PREFIX_RE.search(v_prev):
                    return True
    return False


def claimed_done_verbs(*texts: str, include_merged: bool = False) -> list[str]:
    """Return unexcused completed-action verbs across draft or candidate prose fields."""
    pattern = _POLISH_DONE_WORD if include_merged else _DONE_WORD
    claimed: list[str] = []
    for raw in texts:
        text = plain_for_guard(raw)
        claimed.extend(
            match[1] for match in pattern.finditer(text) if not is_excused_done_verb(text, match.start(), match.end(), match[1])
        )
    return claimed


# ---------------------------------------------------------------------------
# Developer-role grounding check
# ---------------------------------------------------------------------------

_DEV_ORG_PREFIX = r"(?:Tor\s+Project|C[-\s]?Tor|Arti|Tor|Snowflake|WebTunnel|Lyrebird|Tails|Orbot|Oniux)"
_DEV_NAME_TOKEN = r"(?:@[A-Za-z0-9_.-]+|[A-Z][A-Za-z0-9_.-]*(?:\s+[A-Z][A-Za-z0-9_.-]*)?)"
_PERSONAL_DEV_PREFIX_RE = re.compile(rf"\b(?P<role>(?i:(?:{_DEV_ORG_PREFIX}\s+)?developer))(?!-)\s+(?P<name>{_DEV_NAME_TOKEN})")
_PERSONAL_DEV_APPOSITIVE_RE = re.compile(
    rf"(?<![A-Za-z0-9_@])(?P<name>{_DEV_NAME_TOKEN})\s*(?:,\s*(?:(?i:an?)\s+)?|\(\s*(?:(?i:an?)\s+)?|\s+(?i:(?:is|was)\s+(?:an?\s+)?))"
    rf"(?P<role>(?i:(?:{_DEV_ORG_PREFIX}\s+)?developer))(?!-)\b"
)
_PERSONAL_DEV_BARE_INST_APPOSITIVE_RE = re.compile(rf"(?<![A-Za-z0-9_@])(?P<name>{_DEV_NAME_TOKEN})\s*,\s*(?P<role>(?i:{_DEV_ORG_PREFIX}\s+developer))(?!-)\b")
_DEV_NON_PERSON_ORGS = frozenset({"tor project", "the tor project", "c-tor", "c tor", "tor team", "arti team"})
_DEV_NON_PERSON_WORDS = frozenset({
    "a", "an", "the", "this", "that", "these", "those", "who", "which", "whom", "whose",
    "tor", "arti", "torspec", "snowflake", "webtunnel", "lyrebird", "tails", "orbot", "oniux",
    "gitlab", "github", "hackerone", "trove", "cve", "rfc", "ietf", "preview", "mode", "project",
    "tools", "tool", "guide", "docs", "documentation", "conference", "summit", "meeting",
    "meetup", "team", "group", "community", "account", "accounts", "release", "releases",
    "notes", "note", "builds", "build", "branch", "version", "edition", "channel", "survey",
    "report", "reports", "reported", "issue", "issues", "patch", "list", "mailing", "feedback",
    "comment", "comments", "access", "api", "portal", "experience", "workflow", "testing",
    "test", "tests", "role", "roles", "title", "titles", "says", "said", "notes", "noted",
    "and", "or", "but", "for", "in", "on", "to", "with", "from", "by", "at", "of", "as",
    "is", "was", "are", "were", "has", "have", "had", "here", "there", "if", "when", "while",
})
_DEV_FOLLOW_VERBS = frozenset({
    "reports", "reported", "says", "said", "notes", "noted", "warns", "warned", "finds", "found",
    "fixes", "fixed", "proposes", "proposed", "requests", "requested", "asks", "asked",
    "files", "filed", "submits", "submitted", "merges", "merged", "opens", "opened",
    "closes", "closed", "describes", "described", "details", "detailed", "discusses",
    "discussed", "confirms", "confirmed", "disputes", "disputed", "writes", "wrote",
    "posts", "posted", "shares", "shared", "identifies", "identified", "highlights",
    "highlighted", "clarifies", "clarified", "flags", "flagged", "reverts", "reverted",
    "published", "authored", "attached", "compiled", "argues", "argued", "alleges",
    "alleged", "claims", "claimed", "suggests", "suggested", "is", "was", "has", "had",
    "and", "or", "for", "on", "in", "to", "from", "with", "by", "at", "of", "that", "who",
})
_QUOTED_SELF_CLAIM_RE = re.compile(r'"[^"\n]*"|“[^”\n]*”')
_COMMIT_PROOF_DISQUALIFIER_RE = re.compile(
    r"\b(?:unmerged|not\s+merged|not\s+committed|no\s+fix\s+has\s+been\s+merged|"
    r"future\s+merge\s+request|propos(?:ed|es|ing)\s+(?:a|an|to)|attach(?:ed|es|ing)?\s+(?:a\s+)?proposed|"
    r"unrelated|not\s+c[-\s]?tor|not\s+tor|self[- ]describ\w*)\b",
    re.IGNORECASE,
)
_COMMIT_PROOF_RE = re.compile(
    r"\b(?:commit\s+record|repository\s+commit|git\s+commit|author\s+of\s+committed|committed\s+(?:[a-z0-9_-]+\s+){0,5}code|"
    r"authored\s+(?:the\s+)?(?:committed\s+(?:[a-z0-9_-]+\s+){0,3}code|commit|merged\s+(?:mr|merge\s+request|patch|code|commit))|"
    r"merged\s+(?:into|to)\s+(?:c[-\s]?tor|tpo/core/tor|tor(?:'s)?\s+(?:codebase|repo\w*))\b)\b",
    re.IGNORECASE,
)
_TOR_REPO_CONTEXT_RE = re.compile(
    r"\b(?:c[-\s]?tor|tpo/core/tor|tor(?:'s)?\s+(?:codebase|repo\w*|source|branch|main)|merged\s+(?:into|to)\s+tor|committed\s+(?:in|into|to)\s+tor)\b",
    re.IGNORECASE,
)
_NON_CTOR_PROJECT_RE = re.compile(r"\b(?:arti|snowflake|webtunnel|lyrebird|tails|orbot|oniux|torspec|tor[- ]browser|onion[- ]?browser)\b", re.IGNORECASE)


def _is_c_tor_merged_mr(source: dict) -> bool:
    if not (
        isinstance(source, dict)
        and source.get("kind") == "gitlab_mr"
        and source.get("upstream_state") == "merged"
        and source.get("authority") != "community"
    ):
        return False
    url = str(source.get("url") or "").lower()
    if "/tpo/core/tor/" in url:
        return True
    if "gitlab.torproject.org/" in url:
        return False
    return source.get("product") == "tor" and _NON_CTOR_PROJECT_RE.search(f"{url} {source.get('title') or ''}") is None


def _is_non_person_name(name: str) -> bool:
    cleaned = " ".join(name.lstrip("@").split()).lower()
    return not cleaned or cleaned in _DEV_NON_PERSON_WORDS or cleaned in _DEV_NON_PERSON_ORGS or all(word in _DEV_NON_PERSON_WORDS for word in cleaned.split())


def _normalize_matched_dev_person(role: str, raw_name: str, *, allow_multiword: bool = True) -> tuple[str, str] | None:
    parts = raw_name.split()
    if not parts:
        return None
    name = parts[0] if (len(parts) == 2 and (not allow_multiword or parts[1].lower() in _DEV_FOLLOW_VERBS)) else " ".join(parts)
    return None if _is_non_person_name(name) else (name, f"{role} {name}")


def _person_substantiated_as_developer(name: str, packet: dict | None) -> bool:
    if not isinstance(packet, dict):
        return False
    clean_name = name.strip().lstrip("@").rstrip(".,;:")
    if not clean_name:
        return False
    identities: set[str] = {clean_name.casefold()}
    unquoted = source_full_text(packet, unquoted=True)
    handle_link_re = re.compile(
        rf"(?:\b{re.escape(clean_name)}\b\s*(?:\(\s*(?:(?:handle|gitlab|user|username)\s*:\s*)?|/\s*"
        rf"|(?:posts?|writes?|commits?)\s+(?:under|as|with)\s+(?:(?:the\s+)?(?:account|handle|username|alias)\s+)?)@(?P<h1>[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)"
        rf"|@(?P<h2>[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)\s*\([^()\n]{{0,40}}\b{re.escape(clean_name)}\b)",
        re.IGNORECASE,
    )
    for m in handle_link_re.finditer(unquoted):
        if h := (m.group("h1") or m.group("h2") or "").strip().lstrip("@").rstrip(".").casefold():
            identities.add(h)
    for source in packet.get("sources") or ():
        if _is_c_tor_merged_mr(source):
            if (author := str(source.get("author") or "").strip().lstrip("@").casefold()) and author in identities:
                return True
    stripped = _QUOTED_SELF_CLAIM_RE.sub(" ", unquoted)
    id_alts = "|".join(re.escape(ident) for ident in sorted(identities, key=len, reverse=True))
    id_pat = rf"(?:^|(?<=[^A-Za-z0-9_]))@?(?:{id_alts})(?![A-Za-z0-9_])"
    ctor_repo = r"(?:c[-\s]?tor|tpo/core/tor|tor(?:'s)?\s+(?:codebase|repo\w*))"
    authored_ctor_re = re.compile(
        rf"(?:\b{ctor_repo}\s+(?:repository\s+)?commit(?:\s+record)?\b[^.!?\n]{{0,70}}?(?:identif(?:y|ies|ied|ying)|credits?|credited|crediting|lists?|listed|listing|"
        rf"names?|named|naming|shows?|showed|shown|showing|reports?|reported|reporting)\s+{id_pat}\s+(?:as\s+(?:the\s+)?author|with\s+committed\s+(?:[a-z0-9_-]+\s+){{0,4}}code)"
        rf"|\b{ctor_repo}\s+(?:repository\s+)?commit(?:\s+record)?\b[^.!?\n]{{0,70}}?(?:lists?|listed|listing|shows?|shown|showing|names?|named|naming|has)\s+author\s+{id_pat}"
        rf"|(?:committed\s+(?:[a-z0-9_-]+\s+){{0,4}}code|repository\s+commit|git\s+commit|commit\s+record)\s+(?:merged\s+)?(?:in|into|to|of|from)\s+{ctor_repo}\b[^.!?\n]{{0,50}}?(?:authored\s+by|by)\s+{id_pat}"
        rf"|(?:merged\s+)?\b{ctor_repo}\s+(?:merge\s+request|mr|commit|patch)\b[^.!?\n]{{0,50}}?\bauthored\s+by\s+{id_pat}"
        rf"|{id_pat}\s+(?:has\s+|had\s+)?(?:committed\s+(?:[a-z0-9_-]+\s+){{0,4}}code|authored\s+(?:the\s+|a\s+)?(?:committed\s+(?:[a-z0-9_-]+\s+){{0,4}}code|commit|merged\s+(?:mr|merge\s+request|patch|code|commit)|"
        rf"(?:[a-z0-9_-]+\s+){{0,3}}(?:patch|fix|code|commit|mr|merge\s+request)\s+(?:that\s+was\s+|which\s+was\s+)?(?:committed|merged)))\s+(?:merged\s+)?(?:into|to|in)\s+{ctor_repo}\b"
        rf"|{id_pat}\s+(?:is|was)\s+(?:the\s+)?author\s+of\s+(?:the\s+)?committed\s+(?:[a-z0-9_-]+\s+){{0,4}}code\s+(?:merged\s+)?(?:into|to|in)\s+{ctor_repo}\b)",
        re.IGNORECASE,
    )
    return any(
        not _COMMIT_PROOF_DISQUALIFIER_RE.search(s) and _COMMIT_PROOF_RE.search(s) and _TOR_REPO_CONTEXT_RE.search(s) and authored_ctor_re.search(s)
        for sent in re.split(r"(?<=[.!?])\s+|\n+", stripped)
        if (s := sent.strip())
    )


def has_unsubstantiated_developer_role(candidate: dict, packet: dict | None, *, update: bool | None = None) -> str | None:
    """Return offending personal developer-role phrase if attached to a person without committed code evidence."""
    if not isinstance(candidate, dict):
        return None
    use_update = bool(candidate.get("updates")) if update is None else update
    if use_update:
        updates = candidate.get("updates") or ()
        if not isinstance(updates, list) or not updates or not isinstance(updates[-1], dict):
            return None
        fields = [str(updates[-1].get("text") or "")]
    else:
        fields = [str(candidate.get(k) or "") for k in ("title", "summary", "why_it_matters")]
    for text in fields:
        if not text:
            continue
        for match in _PERSONAL_DEV_PREFIX_RE.finditer(text):
            if (parsed := _normalize_matched_dev_person(match.group("role"), match.group("name"))) is not None:
                if not _person_substantiated_as_developer(parsed[0], packet):
                    return parsed[1]
        for pattern in (_PERSONAL_DEV_APPOSITIVE_RE, _PERSONAL_DEV_BARE_INST_APPOSITIVE_RE):
            for match in pattern.finditer(text):
                person_name = match.group("name").strip()
                if not _is_non_person_name(person_name) and not _person_substantiated_as_developer(person_name, packet):
                    return match.group(0).strip()
    return None


def developer_role_issue(phrase: str) -> str:
    """Return an `application_issue` prompt instructing targeted removal of an unsubstantiated developer title."""
    return (
        f"Unsubstantiated personal developer role ({phrase}): the packet has no committed Tor/Arti "
        "code authored by this person (sender authority, mailing-list posts, self-claims, and unmerged "
        "code do not establish a developer role). Return verdict 'revise' (failing actor_and_action) "
        "stripping the invented developer title while keeping the person's name and factual report."
    )


# ---------------------------------------------------------------------------
# Pre-publication final_holds (12 deterministic invariant checks)
# ---------------------------------------------------------------------------

_HEDGED = re.compile(r"(?:plausib|suspect|possib|potential|alleg|unconfirmed|likely|(?:may|might|could)\s+(?:have\s+)?be(?:en)?)\w*\s+(?:\w+\s+){0,2}(?:compromis|hack|breach)")
_NEG_CLAUSE_CHAR = r"(?:(?!\b(?:but|however|although|though|yet|while|whereas)\b)[^.!?\n,;:])"
_NEGATED_COMPROMISE_RE = re.compile(
    rf"(?:\b(?:does\s+not|do\s+not|did\s+not|cannot|can\s+not|not|no|never|neither|nor|without)\b"
    rf"{_NEG_CLAUSE_CHAR}{{0,55}}(?:\b(?:establish|prove|confirm|mean|indicate|show|suggest|evidence\s+of)\b{_NEG_CLAUSE_CHAR}{{0,40}})?"
    rf"\b(?:malicious\s+control|compromis\w*|hack\w*|breach\w*)"
    rf"|\b(?:rather\s+than|instead\s+of|not\s+evidence\s+of)\b{_NEG_CLAUSE_CHAR}{{0,30}}\b(?:malicious\s+control|compromis\w*|hack\w*|breach\w*))",
    re.IGNORECASE,
)
_COMPROMISE = re.compile(r"compromis|hack|breach")
_QUALIFIED = re.compile(r"suspect|report|plausib|possib|potential|alleg|concern|unconfirmed|likely|\b(?:may|might|could)\b")
_UNGROUNDED_RELEASED_RE = re.compile(r"\breleased\b(?!-)")
_UNGROUNDED_RELEASED_EXCUSE_RE = re.compile(
    r"\b(?:not|never|yet|unreleased|will\s+be|would\s+be|may\s+be|could\s+be|might\s+be|should\s+be|"
    r"to\s+be|until|before|once|when|if)\b(?:\s+(?:been|be|yet|officially|publicly|formally)){0,3}\s*$"
)
_SCALE_ENTITY_NOUNS = r"relays?|exits?|guards?|bridges?|clients?|users?|operators?|nodes?|servers?|hosts?|connections?|circuits?|instances?|authorities"
_SCALE_PLURAL_NOUNS = r"relays|exits|guards|bridges|clients|users|operators|nodes|servers|hosts|connections|circuits|instances|authorities"
_INVENTED_SCALE_WORD_RE = re.compile(
    rf"\b(?P<scale>(?:several\s+(?:hundred|thousand)|tens\s+of\s+thousands|hundreds\s+of\s+thousands|hundreds|thousands|millions|dozens))\s+"
    rf"(?:of\s+)?(?:[a-z]+\s+){{0,2}}?(?P<noun>{_SCALE_ENTITY_NOUNS})\b",
    re.IGNORECASE,
)
_INVENTED_LARGE_NUM_RE = re.compile(
    rf"\b(?P<num>\d{{1,3}}(?:,\d{{3}})+|\d{{3,}})\s+(?:(?:affected|active|honest|distinct|tor)\s+)?(?P<noun>{_SCALE_PLURAL_NOUNS})\b",
    re.IGNORECASE,
)
_SCALE_ID_PREFIX_RE = re.compile(r"(?:\b(?:proposal|trove|cve|issue|ticket|mr|pr|rfc|port|version|no|v)\.?\s*[-#:]?\s*$|[#-]\s*$|\d\.$)", re.IGNORECASE)
_PROOF_ENTITY_NUM_RE = re.compile(rf"\b(?P<num>\d+)\s+(?:[a-z]+\s+){{0,2}}?(?P<noun>{_SCALE_ENTITY_NOUNS})\b", re.IGNORECASE)
_BROWSER_DELIVERY_RE = re.compile(
    r"(?:\btor\s+browser(?:\s+users?)?(?:\s+and\s+[^.!?\n]{0,40})?\s+(?:will\s+(?:receive|get|ship|include|bundle|deliver)|"
    r"(?:receives?|gets?|ships?|includes?|bundles?|delivers?)\s+(?:the\s+|this\s+|a\s+)?(?:fix|patch|update|release))\b"
    r"|\b(?:fix|patch|update)\b[^.!?\n]{0,60}\b(?:will\s+be\s+|is\s+)?(?:shipped|delivered|included|bundled)\s+(?:in|with|to)\s+tor\s+browser\b)",
    re.IGNORECASE,
)
_BROWSER_SOURCE_DELIVERY_RE = re.compile(
    r"(?:\btor\s+browser(?:\s+users?)?[^.!?\n]{0,80}\b(?:will\s+(?:receive|get|ship|include|bundle|deliver)|"
    r"(?:receives?|gets?|ships?|shipped|includes?|included|bundles?|bundled|delivers?|delivered)\s+(?:the\s+|this\s+|a\s+)?(?:fix|patch|update|release))\b"
    r"|\b(?:fix|patch|update)\b[^.!?\n]{0,60}\b(?:shipped|delivered|included|bundled)\s+(?:in|with|to)\s+tor\s+browser\b)",
    re.IGNORECASE,
)
_UNTRUSTED_INCIDENT_RE = re.compile(r"\b(?:attack\w*|compromis\w*|deanonymiz\w*|exploit\w*|vulnerabilit\w*|bypass\w*|flood\w*|ddos|dos)\b")
_TOR_DEV_SPEC_RE = re.compile(r"\[rfc\]|\bproposal[\s#-]+\d+\b|\bproposals/\d+\b|\binternet-draft\b|\bdraft-[a-z0-9]+-[a-z0-9-]+\b|\bietf\s+rfc\b")
_SPEC_CANDIDATE_RE = re.compile(r"\b(?:propos\w*|rfc\b|internet-draft|draft\b|specif\w*|design\w*)\b")
_LIVE_INCIDENT_CLAIM_RE = re.compile(
    r"\b(?:was|were|is|are|been|being|ongoing|active|actively|observed|experienc\w*|suffer\w*|hit|hitting|under)\s+"
    r"(?:(?:\w+|[-/])\s+){0,3}(?:compromis\w*|hack\w*|breach\w*|tamper\w*|attack\w*|ddos|dos|flood\w*|exploit\w*|overload\w*)"
    r"|\b(?:operators?|relay\s+operators?|sender|author|post|message|thread)\s+"
    r"(?:reports?|reported|alleges?|alleged|claims?|claimed|describes?|described|suspects?|suspected)\s+"
    r"(?:[^.;!?\n]{0,60}\b)?(?:compromis\w*|hack\w*|breach\w*|tamper\w*|attack\w*|ddos|dos|flood\w*|overload\w*|bypass\w*|exploit\w*)"
    r"|\b(?:attackers?|adversar\w+|botnets?)\s+(?:(?:have|had|has|are|were|recently)\s+)?"
    r"(?:flooded|attacked|compromised|exploited|bypassed|tampered|breached|overloaded|disrupted|targeted|hit|hitting)\b"
)
_ASSERTED_EVENT_RE = re.compile(
    r"\b(?:(?:attackers?|adversar\w+|botnets?)\s+(?:floods?|attacks?|compromises?|exploits?|bypasses?|tampers?|breaches?|overloads?|disrupts?|targets?|hits?)"
    r"|(?:attack\w*|flood\w*|ddos|dos|exploit\w*|compromis\w*|breach\w*|tamper\w*)\s+(?:(?:have|had|has)\s+)?"
    r"(?:disrupt(?:ed|s)|target(?:ed|s)|overload(?:ed|s)|saturat(?:ed|es)|degrad(?:ed|es)|crash(?:ed|es)|struck|began|started|occurred|happened|hit|hits))\b"
)
_CONDITIONAL_PREFIX_RE = re.compile(r"\b(?:if|when|whenever|whether)\s+(?:(?:a|an|the)\s+)?$")
_CLAUSE_SPLIT_RE = re.compile(r"[.;!?]|\b(?:after|following|amid|during|because|since|while|whereas|although|though|but|yet)\b")
_DEFENSE_FRAMING_RE = re.compile(r"\b(?:propos\w*|rfc\b|internet-draft|draft\b|specif\w*|defen[cs]\w*|mitigat\w*|prevent\w*|protect\w*|counter\w*|resistan\w*|harden\w*|rate[- ]limit\w*)\b")
_BYPASS_FRAMING_RE = re.compile(r"\b(?:propos\w*|rfc\b|internet-draft|draft\b|specif\w*|prevent\w*|close\w*|fix\w*)\b")
_SCALE_RANKS = ("dozen", "hundred", "several_hundred", "thousand", "several_thousand", "ten_thousand", "hundred_thousand", "million")
_SCALE_RANK_IDX = {kind: idx for idx, kind in enumerate(_SCALE_RANKS)}
_SCALE_THRESHOLDS = {"dozen": 24, "hundred": 200, "several_hundred": 300, "thousand": 1000, "several_thousand": 3000, "ten_thousand": 20_000, "hundred_thousand": 200_000, "million": 1_000_000}


_LIVE_CONDITIONAL_SUBJECT_RE = re.compile(r"\b(?:if|when|whenever|whether)\s+(?:[a-z0-9_-]+\s+){0,4}$")


def _has_live_incident_claim(text: str) -> bool:
    for m in _LIVE_INCIDENT_CLAIM_RE.finditer(text):
        clause_before = re.split(r"[.!?;,]", text[max(0, m.start() - 48) : m.start()])[-1]
        if not _LIVE_CONDITIONAL_SUBJECT_RE.search(clause_before):
            return True
    return any(
        not _CONDITIONAL_PREFIX_RE.search(text[max(0, m.start() - 25) : m.start()]) for m in _ASSERTED_EVENT_RE.finditer(text)
    )


def _is_tor_dev_spec(sources: list[dict], candidate_text: str) -> bool:
    norm_cand = plain_for_guard(candidate_text)
    if not _SPEC_CANDIDATE_RE.search(norm_cand):
        return False
    for source in sources:
        if "tor-dev@lists.torproject.org" not in str(source.get("url") or "").lower():
            continue
        source_text = plain_for_guard((source.get("title") or "") + "\n" + "\n".join(p["text"] for p in source.get("passages") or ()))
        if _TOR_DEV_SPEC_RE.search(source_text) or _TOR_DEV_SPEC_RE.search(norm_cand):
            return True
    return False


def _untrusted_incident_mention(raw_text: str) -> bool:
    if _has_live_incident_claim(plain_for_guard(raw_text)):
        return True
    for line in raw_text.split("\n"):
        field = plain_for_guard(line)
        if _has_live_incident_claim(field):
            return True
        for match in _UNTRUSTED_INCIDENT_RE.finditer(field):
            clause = _CLAUSE_SPLIT_RE.split(field[max(0, match.start() - 65) : match.start()])[-1]
            framing = _BYPASS_FRAMING_RE if match.group(0).startswith("bypass") else _DEFENSE_FRAMING_RE
            if not framing.search(clause):
                return True
    return False


def _has_ungrounded_merged_release_claim(texts: tuple[str, ...], all_proof: str) -> bool:
    if is_action_stated_in_source(all_proof, "released", base_forms={"released": "release"}):
        return False
    for raw in texts:
        text = plain_for_guard(raw)
        for match in _UNGROUNDED_RELEASED_RE.finditer(text):
            clause_before = re.split(r"[.!?;,]|\b(?:and|but|while|whereas|although|though)\b", text[max(0, match.start() - 80) : match.start()])[-1]
            if not _UNGROUNDED_RELEASED_EXCUSE_RE.search(clause_before):
                return True
    return False


def _norm_scale_noun(noun: str) -> str:
    low = noun.lower()
    return "authority" if low == "authorities" else (low[:-1] if low.endswith("s") else low)


def _scale_word_kind(raw_scale: str) -> str:
    joined = " ".join(raw_scale.lower().split())
    for phrase, kind in (
        ("hundreds of thousands", "hundred_thousand"),
        ("tens of thousands", "ten_thousand"),
        ("several thousand", "several_thousand"),
        ("several hundred", "several_hundred"),
    ):
        if phrase in joined:
            return kind
    for kind in ("million", "thousand", "hundred", "dozen"):
        if kind in joined:
            return kind
    return joined


def _has_invented_scale_count(texts: tuple[str, ...], all_proof: str) -> bool:
    norm_proof = re.sub(r"(?<=\d),(?=\d{3}\b)", "", all_proof)
    proof_entity_pairs = {
        (int(m.group("num")), _norm_scale_noun(m.group("noun")))
        for m in _PROOF_ENTITY_NUM_RE.finditer(norm_proof)
        if not _SCALE_ID_PREFIX_RE.search(norm_proof[max(0, m.start() - 24) : m.start()])
    }
    proof_scale_pairs = {(_scale_word_kind(m.group("scale")), _norm_scale_noun(m.group("noun"))) for m in _INVENTED_SCALE_WORD_RE.finditer(norm_proof)}
    for raw in texts:
        text = plain_for_guard(raw)
        for match in _INVENTED_SCALE_WORD_RE.finditer(text):
            kind = _scale_word_kind(match.group("scale"))
            cand_noun = _norm_scale_noun(match.group("noun"))
            threshold, cand_rank = _SCALE_THRESHOLDS.get(kind), _SCALE_RANK_IDX.get(kind)
            if threshold is not None and cand_rank is not None:
                grounded_scale = any(pnoun == cand_noun and _SCALE_RANK_IDX.get(pkind, -1) >= cand_rank for pkind, pnoun in proof_scale_pairs)
                grounded_num = any(n >= threshold and pnoun == cand_noun for n, pnoun in proof_entity_pairs)
                if not (grounded_scale or grounded_num):
                    return True
        for match in _INVENTED_LARGE_NUM_RE.finditer(text):
            if _SCALE_ID_PREFIX_RE.search(text[max(0, match.start() - 24) : match.start()]):
                continue
            num_val = int(match.group("num").replace(",", ""))
            cand_noun = _norm_scale_noun(match.group("noun"))
            if num_val >= 100 and (num_val, cand_noun) not in proof_entity_pairs:
                return True
    return False


_BROWSER_DELIVERY_NEG_RE = re.compile(
    r"(?:\b(?:not|never|no|neither|nor|without|unless|will\s+not|won['’]?t|does\s+not|doesn['’]?t|"
    r"did\s+not|didn['’]?t|is\s+not|isn['’]?t|are\s+not|aren['’]?t)\s*(?:be\s+|been\s+)?)$",
    re.IGNORECASE,
)
_BROWSER_DELIVERY_INNER_NEG_RE = re.compile(
    r"\b(?:(?:will|would|could|should|may|might|does|did|is|are|was|were)\s+(?:not|never)"
    r"|won['’]?t|doesn['’]?t|didn['’]?t|isn['’]?t|aren['’]?t"
    r"|never\s+(?:receiv|get|ship|includ|bundl|deliver)\w*"
    r"|not\s+(?:yet\s+|(?:be|been)\s+)?(?:receiv|get|ship|includ|bundl|deliver)\w*)\b",
    re.IGNORECASE,
)
_BROWSER_DELIVERY_SENT_REJECT_RE = re.compile(
    r"\bno\s+(?:fix|patch|update|release)\b[^.!?\n]{0,40}\b(?:ship|shipped|deliver|delivered|includ|included|receiv)\w*\b",
    re.IGNORECASE,
)
_CAND_BROWSER_DELIVERY_NEG_RE = re.compile(
    r"\b(?:not|never|no(?!\s+(?:doubt|wonder|question)\b)|won['’]?t|will\s+not|doesn['’]?t|does\s+not|cannot|can['’]?t|"
    r"unlikely\s+to|without(?!\s+(?:a\s+)?doubt\b)|neither|nor)\b(?:\s+\w+){0,4}\s*$",
    re.IGNORECASE,
)


def _has_ungrounded_browser_delivery(texts: tuple[str, ...], _sources: list[dict], all_proof: str) -> bool:
    if has_unnegated_match(
        all_proof,
        _BROWSER_SOURCE_DELIVERY_RE,
        neg_prefix_re=_BROWSER_DELIVERY_NEG_RE,
        window_chars=48,
        match_disqualifier_re=_BROWSER_DELIVERY_INNER_NEG_RE,
        sentence_reject_re=_BROWSER_DELIVERY_SENT_REJECT_RE,
    ):
        return False
    for raw in texts:
        if not isinstance(raw, str) or not raw:
            continue
        plain_raw = plain_for_guard(raw)
        for match in _BROWSER_DELIVERY_RE.finditer(plain_raw):
            prefix = plain_raw[max(0, match.start() - 32) : match.start()]
            clause = re.split(
                r"[.;!?,]|\b(?:and|but|while|whereas|although|though|however|yet)\b",
                prefix,
                flags=re.IGNORECASE,
            )[-1]
            if not _CAND_BROWSER_DELIVERY_NEG_RE.search(clause):
                return True
    return False


def release_labels_match_state(candidate: dict) -> bool:
    """Release labels require a tagged or released state for automatic publication."""
    return candidate["state"] in {"released", "tagged"} or (candidate["category"] != "release" and "release" not in candidate["tags"])


_DIRAUTH_CONTEXT_RE = re.compile(
    r"(?:\b(?:dirauth|directory\s+authorit(?:y|ies)|authorit(?:y|ies)|v3ident)\b|^\s*dirauth:)",
    re.IGNORECASE | re.MULTILINE,
)
_DIRAUTH_ANAPHORIC_RELAY_CAND_RE = re.compile(
    r"\b(?:the|this|that)\s+(?:(?:exit|guard|bridge)\s+)?relay\b",
    re.IGNORECASE,
)
_DIRAUTH_SINGULAR_RELAY_PROOF_RE = re.compile(
    r"\b(?:the|this|that|an?)\s+(?:(?:exit|guard|bridge)\s+)?relay\b",
    re.IGNORECASE,
)


_NAMED_OTHER_RELAY_FOLLOW_RE = re.compile(
    r"^\s+(?:`[A-Za-z0-9_.-]{2,}`|\"[A-Za-z0-9_.-]{2,}\"|'[A-Za-z0-9_.-]{2,}'|\$[0-9A-F]{16,40}\b"
    r"|(?!(?:is|are|was|were|has|have|had|will|would|can|could|may|might|must|should|did|does|do|"
    r"that|which|who|and|or|but|in|on|at|to|from|with|for|of|under|when|if)\b)[A-Z][A-Za-z0-9_.-]{2,}\b)"
)


def _has_dirauth_role_relabel(texts: tuple[str, ...], packet: dict | None, all_proof: str) -> bool:
    sources = packet.get("sources") or () if isinstance(packet, dict) else ()
    title_ctx = "\n".join(str(s.get("title") or "") for s in sources if isinstance(s, dict))
    source_context = plain_for_guard(f"{title_ctx}\n{all_proof}")
    if not _DIRAUTH_CONTEXT_RE.search(source_context):
        return False
    cand_plains = [plain_for_guard(t) for t in texts if isinstance(t, str) and t]
    if not cand_plains:
        return False
    mentioned = {
        m.group(0).casefold()
        for blob in (*cand_plains, source_context)
        for m in DIRAUTH_NICKNAME_RE.finditer(blob)
    }
    if not mentioned:
        return False
    if not _DIRAUTH_SINGULAR_RELAY_PROOF_RE.search(all_proof):
        for raw, cand in zip((t for t in texts if isinstance(t, str) and t), cand_plains):
            search_from = 0
            for match in _DIRAUTH_ANAPHORIC_RELAY_CAND_RE.finditer(cand):
                # Allow "the relay Alpha" when followed by a distinct non-dirauth relay identifier.
                after_cand = cand[match.end() :]
                raw_idx = raw.lower().find(match.group(0).lower(), search_from)
                if raw_idx >= 0:
                    search_from = raw_idx + len(match.group(0))
                after_raw = raw[raw_idx + len(match.group(0)) :] if raw_idx >= 0 else after_cand
                named_m = _NAMED_OTHER_RELAY_FOLLOW_RE.match(after_raw)
                if named_m and named_m.group(0).strip(" `\"'").casefold() not in mentioned:
                    continue
                return True
    for nick in mentioned:
        esc = re.escape(nick)
        app_pats = (
            re.compile(rf"\b{esc}(?:\s+(?:is|was)\s+|,\s*|\s+)(?:an?\s+)?(?:(?:exit|guard|bridge)\s+)?relay\b", re.IGNORECASE),
            re.compile(rf"\b(?:exit|guard|bridge)\s+relay\s+{esc}\b", re.IGNORECASE),
        )
        if any(pat.search(t) and not pat.search(all_proof) for pat in app_pats for t in cand_plains):
            return True
    return False


_UNIVERSAL_SCOPE_NARROW_RE = re.compile(
    r"\b(?:affects?\s+only|only\s+affects?|limited\s+to\s+only|only\s+impacts?|impacts?\s+only|"
    r"(?:is|are)\s+not\s+affected|does\s+not\s+affect|do\s+not\s+affect)\b",
    re.IGNORECASE,
)
_SCOPE_ATTRIBUTION_CUE_RE = re.compile(
    r"\b(?:says|said|reports|reported|notes|noted|writes|wrote|claims|claimed|"
    r"according\s+to|commenter|reproduce)\b",
    re.IGNORECASE,
)
_COMMENT_NARROWING_RE = re.compile(
    r"\b(?:only\s+on|only\s+affects?|not\s+on|not\s+affected|unaffected)\b",
    re.IGNORECASE,
)
_AFFIRMATIVE_SCOPE_CAND_RE = re.compile(
    r"\b(?:affects?\s+only|only\s+affects?|limited\s+to\s+only|only\s+impacts?|impacts?\s+only)\b",
    re.IGNORECASE,
)
_NEGATIVE_SCOPE_CAND_RE = re.compile(
    r"\b(?:(?:is|are)\s+not\s+affected|does\s+not\s+affect|do\s+not\s+affect)\b",
    re.IGNORECASE,
)
_SCOPE_CLAUSE_SPLIT_RE = re.compile(
    r"\s*[;,]\s*|\s+\b(?:but|while|though|although|yet|whereas)\b\s*|"
    r"\s+\band\b(?=\s+(?:(?!\band\b).){1,80}\b(?:not\s+(?:affected|on|in)|unaffected|does\s+not\s+affect|do\s+not\s+affect|only\s+(?:on|affects?|impacts?|in)|affects?\s+only|impacts?\s+only)\b)",
    re.IGNORECASE,
)
_SETTLED_SCOPE_NARROW_RE = re.compile(
    r"\b(?:only\s+(?:on|affects?|impacts?|in)|"
    r"(?P<neg>(?:(?:is|are|was|were)\s+not\s+affected|does\s+not\s+affect|do\s+not\s+affect|not\s+affected|unaffected))|"
    r"not\s+(?:on|in)\s+(?P<not_on_span>(?:(?!\b(?:but|while|though|although|yet|whereas)\b)[^.!?\n;,])+))",
    re.IGNORECASE,
)
_SCOPE_TOKEN_STOPWORDS = frozenset({
    "the", "and", "only", "not", "this", "that", "these", "those", "with", "from", "into",
    "affect", "affects", "affected", "impact", "impacts", "impacted", "branch", "branches",
    "release", "releases", "version", "versions", "issue", "crash", "relay", "relays",
    "confirmed", "test", "tests", "yet", "for", "are", "was", "were", "or",
})
_TENTATIVE_FIRST_PERSON_NARROW_RE = re.compile(
    r"\b(?:i\s+(?:can|could)\s+reproduce\b[^.!?\n]{0,80}\bonly\s+(?:on|in|with)\b"
    r"|i\s+only\s+(?:see|reproduce|observe|hit|notice|ran\s+into)\b[^.!?\n]{0,40}\b(?:on|in|with)\b)",
    re.IGNORECASE,
)


def _scope_tokens(text: str) -> set[str]:
    return {
        tok for tok in re.findall(r"[a-z0-9]+(?:[._-][a-z0-9]+)*", text.casefold())
        if len(tok) >= 2 and tok not in _SCOPE_TOKEN_STOPWORDS
    }


def _clause_supported_by_proof_clauses(
    c_tokens: set[str],
    *,
    want_neg: bool,
    proof_clauses: list[str],
) -> bool:
    for pc in proof_clauses:
        pc_tokens = _scope_tokens(pc)
        for m in _SETTLED_SCOPE_NARROW_RE.finditer(pc):
            if (not_on_span := m.group("not_on_span")) is not None:
                if want_neg and c_tokens and (_scope_tokens(not_on_span) & c_tokens):
                    return True
                continue
            if m.group("neg") is not None:
                if want_neg and (not c_tokens or (c_tokens & pc_tokens)):
                    return True
                continue
            if not want_neg and (not c_tokens or (c_tokens & pc_tokens)):
                return True
    return False


def _trusted_scope_supports_sentence(sent: str, trusted_proofs: list[str]) -> bool:
    proof_clauses = [
        c.strip()
        for proof in trusted_proofs
        for c in _SCOPE_CLAUSE_SPLIT_RE.split(proof)
        if c and c.strip()
    ]
    if not proof_clauses:
        return False
    cand_clauses = [c.strip() for c in _SCOPE_CLAUSE_SPLIT_RE.split(sent) if c and c.strip() and _UNIVERSAL_SCOPE_NARROW_RE.search(c)]
    if not cand_clauses:
        return False
    for clause in cand_clauses:
        c_tokens = _scope_tokens(clause)
        c_aff = bool(_AFFIRMATIVE_SCOPE_CAND_RE.search(clause))
        c_neg = bool(_NEGATIVE_SCOPE_CAND_RE.search(clause))
        if not c_aff and not c_neg:
            return False
        if c_aff and not _clause_supported_by_proof_clauses(c_tokens, want_neg=False, proof_clauses=proof_clauses):
            return False
        if c_neg and not _clause_supported_by_proof_clauses(c_tokens, want_neg=True, proof_clauses=proof_clauses):
            return False
    return True


def _has_unattributed_commenter_scope_narrowing(texts: tuple[str, ...], packet: dict | None, prepared: dict) -> bool:
    sources = packet.get("sources") or () if isinstance(packet, dict) else ()
    if not sources or not all(
        isinstance(s, dict) and s.get("kind") == "gitlab_issue" and s.get("authority") != "official"
        for s in sources
    ):
        return False
    prep = prepared if isinstance(prepared, dict) else {}
    trusted_users = tor_core_user_set(prep.get("tor_core_users")) | dirauth_user_set(prep.get("dirauth_users"))
    desc_parts: list[str] = []
    trusted_parts: list[str] = []
    untrusted_parts: list[str] = []
    authors: set[str] = set()
    for src in sources:
        if isinstance(title := src.get("title"), str) and title:
            desc_parts.append(title)
        for p in src.get("passages") or ():
            if isinstance(p, str):
                if p:
                    desc_parts.append(p)
            elif isinstance(p, dict):
                p_text = str(p.get("text") or "")
                if "author" in p:
                    author_raw = str(p.get("author") or "").strip().lstrip("@")
                    if author_raw:
                        authors.add(author_raw.casefold())
                    if p_text:
                        if author_raw.casefold() not in trusted_users or _TENTATIVE_FIRST_PERSON_NARROW_RE.search(p_text):
                            untrusted_parts.append(p_text)
                        else:
                            trusted_parts.append(plain_for_guard(p_text))
                elif p_text:
                    desc_parts.append(p_text)
    desc_proof = plain_for_guard("\n".join(desc_parts))
    untrusted_proof = plain_for_guard("\n".join(untrusted_parts))
    if not untrusted_proof or _COMMENT_NARROWING_RE.search(desc_proof) or not _COMMENT_NARROWING_RE.search(untrusted_proof):
        return False
    author_res = [
        re.compile(rf"(?<![a-z0-9_-])@?{re.escape(a)}(?![a-z0-9_-])", re.IGNORECASE)
        for a in authors
        if len(a) >= 2
    ]
    for raw in texts:
        if not isinstance(raw, str) or not raw:
            continue
        for raw_sent in re.split(r"(?<=[.!?])\s+|\n+", raw):
            sent = plain_for_guard(raw_sent)
            if not sent or not _UNIVERSAL_SCOPE_NARROW_RE.search(sent):
                continue
            if _SCOPE_ATTRIBUTION_CUE_RE.search(sent) or any(pat.search(sent) for pat in author_res):
                continue
            if trusted_parts and _trusted_scope_supports_sentence(sent, trusted_parts):
                continue
            return True
    return False


def final_holds(candidate: dict, prepared: dict, packet: dict | None = None) -> list[str]:
    """Return `review_gate.HOLDS` reasons blocking publication, or `[]` when clean."""
    pkt = packet if packet is not None else prepared["packet"]
    sources = pkt["sources"]
    prior = (prepared.get("coverage") or {}).get("prior_story") or {} if prepared.get("mode") == "update" else None
    limits = allow_enriched_tag_confirmed(label_limits(sources), sources, prepared)
    limits = restrict_tag_only_release_state(limits, sources, prior=prior)
    trove_item = any(is_trove_item(source) or source.get("mandatory_news_rule") == "trove" for source in sources)
    official_release = any(
        is_official_release_announcement(source) or (source.get("authority") == "official" and source.get("kind") == "tag")
        for source in sources
    )
    merged = plain_for_guard("\n".join(source["title"] for source in sources if source.get("kind") == "gitlab_mr" and source.get("upstream_state") == "merged"))
    all_proof = plain_for_guard("\n".join(
        passage["text"] for source in sources for passage in source["passages"] if not passage.get("metadata")
    ))
    if prepared.get("mode") == "update":
        if prior.get("confidence") == "confirmed" and "confirmed" not in limits["confidence"]:
            limits = {**limits, "confidence": [*limits["confidence"], "confirmed"]}
        entry = candidate["updates"][-1]
        exact_urls = {canonical_url(source["url"]) for source in entry["sources"]}
        cited_urls = {url.split("#", 1)[0] for url in exact_urls}
        cited_sources = [(source, source_url) for source in sources if (source_url := canonical_url(source["url"])).split("#", 1)[0] in cited_urls]
        cited_units = [source for source, _ in cited_sources]
        if cited_units:
            limits = {**limits, "state": label_limits(cited_units)["state"]}
            limits = restrict_tag_only_release_state(limits, cited_units, prior=prior)
        widen_update_state(limits, cited_units or sources, prior, candidate.get("sources"))
        claimed = claimed_done_verbs(entry["text"]) if any(source.get("kind") == "gitlab_issue" for source, _ in cited_sources) else []
        proof = plain_for_guard("\n".join(
            passage["text"] for source, source_url in cited_sources for passage in source["passages"]
            if not passage.get("metadata") and (canonical_url(passage["url"]) if "url" in passage else source_url) in exact_urls
        ))
        lead = plain_for_guard(entry["text"])
        texts = (entry["text"],)
        untrusted_claim = False
    else:
        proof = all_proof
        texts = (candidate["title"], candidate["summary"], candidate["why_it_matters"])
        payload_meta = prepared.get("payload")
        is_issue_editorial = (
            payload_meta["editorial_kind"] == "gitlab_issue"
            if isinstance(payload_meta, dict) and "editorial_kind" in payload_meta
            else (bool(sources) and all(s.get("kind") == "gitlab_issue" for s in sources))
        )
        claimed = claimed_done_verbs(*texts) if is_issue_editorial else []
        prior_state = prepared.get("prior_state")
        if prior_state in {"resolved", "fixed"} and any(s.get("upstream_state") in {"closed", "merged"} for s in sources):
            excused_words = {"resolved"} | ({"fixed"} if prior_state == "fixed" else set())
            claimed = [word for word in claimed if word not in excused_words]
        lead = plain_for_guard(candidate["title"])
        community_list = bool(sources) and all(
            source.get("authority") == "community" and _url_host(source.get("url")) == LIST_ARCHIVE_HOST
            for source in sources
        )
        cand_full = "\n".join(texts)
        untrusted_claim = (community_list and _untrusted_incident_mention(cand_full)) or (
            community_list
            and bool({"security", "dos"} & {candidate["category"], *(candidate.get("tags") or ())})
            and not _is_tor_dev_spec(sources, cand_full)
        )
    has_compromise_doubt = bool(_HEDGED.search(all_proof) or _NEGATED_COMPROMISE_RE.search(all_proof))
    unhedged_badexit_compromise = (
        "badexit" in all_proof
        and has_compromise_doubt
        and any(_COMPROMISE.search(cleaned := _NEGATED_COMPROMISE_RE.sub(" ", plain_for_guard(t))) and not _QUALIFIED.search(cleaned) for t in texts)
    )
    cleaned_lead = _NEGATED_COMPROMISE_RE.sub(" ", lead)
    compromise_headline = bool((has_compromise_doubt and _COMPROMISE.search(cleaned_lead) and not _QUALIFIED.search(cleaned_lead)) or unhedged_badexit_compromise)
    is_alert = candidate.get("origin") == "network-health"
    is_update = prepared.get("mode") == "update"
    products = candidate.get("products", ())
    merged_prose_release = not is_alert and not is_update and limits["state"] == ["merged"] and _has_ungrounded_merged_release_claim(texts, all_proof)
    return [
        reason
        for reason, held in (
            ("completed_action", any(not (is_action_stated_in_source(proof, word, base_forms=DONE) or is_action_stated_in_source(merged, DONE[word], base_forms=DONE) or is_action_stated_in_source(merged, word, base_forms=DONE)) for word in claimed)),
            ("compromise_headline", compromise_headline),
            ("confirmed_source", not is_alert and candidate["confidence"] not in limits["confidence"]),
            ("merge_state", not is_alert and limits["state"] == ["merged"] and candidate["state"] != "merged"),
            ("release_state", (not is_alert and limits["state"] != ["merged"] and candidate["state"] == "released" and "released" not in limits["state"]) or merged_prose_release),
            ("shouting_caps", not is_alert and any(has_shouting_caps(text) for text in texts)),
            ("malformed_version", not is_alert and any(has_malformed_tor_version(text, products) for text in texts)),
            ("untrusted_operator_claim", not is_alert and untrusted_claim),
            ("trove_category", not is_alert and not is_update and trove_item and candidate.get("category") not in ({"security", "release"} if official_release else {"security"})),
            ("unsubstantiated_developer_role", not is_alert and has_unsubstantiated_developer_role(candidate, pkt, update=is_update) is not None),
            ("invented_count", not is_alert and _has_invented_scale_count(texts, all_proof)),
            ("ungrounded_delivery", not is_alert and _has_ungrounded_browser_delivery(texts, sources, all_proof)),
            ("dirauth_role_relabel", not is_alert and _has_dirauth_role_relabel(texts, pkt, all_proof)),
            ("unattributed_scope_narrowing", not is_alert and not is_update and _has_unattributed_commenter_scope_narrowing(texts, pkt, prepared)),
        )
        if held
    ]
