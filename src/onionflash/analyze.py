"""Schema-constrained advisory analysis; source data cannot invoke tools."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import json
import re
import socket
import threading

from . import comments as _comments, util as _util
from .comments import analysis_context
from .pipeline import prepare_thread_digest
from .llm import (
    AnalysisError, CompletionClient, CompletionDeferred, _unquoted_source_text,
    apply_label_limits, bind_advisory_id_in_title, capitalize_title_lead, generation_options,
    has_deictic_relative_time, has_handle_led_title, has_malformed_tor_version,
    has_meta_impact_opener, has_platform_component_conflation, has_shouting_caps,
    has_tracker_opener, has_tracker_summary_opener, has_unattributed_advice,
    is_action_stated_in_source, is_complete_sentence, is_excused_done_verb,
    is_generic_impact_boilerplate, is_incomplete_or_filler_impact, is_quoted_list_post,
    is_redundant_impact, label_limits, normalize_priority, shorten_commit_hashes,
    strip_at_handles, strip_meta_impact_opener, strip_title_backticks, strip_unreleased_tag,
    tag_name, unquoted_mail_text, validate_schema_field, widen_release_state_for_update,
)
from .schema import CATEGORIES, CONFIDENCES, FIELD_LIMITS, PRIORITIES, PRODUCTS, SOFTWARE, STATES, UPDATE_CHARS
from .source_packet import OPTIONAL_SOURCE_FIELDS
from .deterministic.guards import (
    POLISH_DONE_BASE as _POLISH_DONE_BASE,
    claimed_done_verbs as _det_claimed_done_verbs,
    is_action_stated_in_source as _det_is_action_stated_in_source,
    plain_for_guard as _audit_plain,
)
from .deterministic.labels import (
    allow_enriched_tag_confirmed as _allow_enriched_tag_confirmed,
    normalize_draft_state as _det_normalize_draft_state,
    restrict_tag_only_release_state as _restrict_tag_only_release_state,
)
from .nondeterministic.prompts import (
    STORY_FOCUS_HINTS as _STORY_FOCUS_HINTS,
    UPDATE_FOCUS_HINTS as _UPDATE_FOCUS_HINTS,
    UPDATE_RULES,
    build_impact_reask_prompt,
    build_metadata_impact_prompt,
    build_polish_prompt,
    build_selector_prompt,
    build_writer_prompt as _writer_prompt,
)
from .transport import FetchError, HttpClient
from .util import (
    LIST_ARCHIVE_HOST, _url_host, digest, effective_authority, gitlab_repo_name,
    mandatory_news_rule, normalize_evidence as _plain, saved_object, software_from_url,
    tag_enrichment_kind,
)

PROMPT_VERSION = "onionflash-29"
# Change this when update input filtering changes, independently of prompt prose.
UPDATE_INPUT_VERSION = 2
WRITER_REASONING_OPTIONS = {
    "max_output_tokens": 32768, "max_response_bytes": 2097152,
    "enable_thinking": True, "temperature": 1.0,
    "top_p": 0.95, "top_k": 20, "min_p": 0.0,
    "presence_penalty": 0.0, "repetition_penalty": 1.0, "reasoning_effort": "xhigh",
}


def writer_settings(settings: dict) -> dict:
    """Apply the optional writer profile without changing other completion stages."""
    enabled = settings.get("writer_reasoning", False)
    if type(enabled) is not bool:
        raise ValueError("llm.writer_reasoning must be a boolean")
    result = copy.deepcopy(settings)
    if enabled:
        if settings.get("send_chat_template_kwargs") is not True:
            raise ValueError("llm.writer_reasoning requires llm.send_chat_template_kwargs")
        result.update(WRITER_REASONING_OPTIONS)
    return result

MIN_EVIDENCE_CHARS = 8
MAX_EVIDENCE_CHOICES = 128
SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "publish": {"type": "boolean"},
        "title": {"type": "string", "maxLength": 110},
        "summary": {"type": "string", "maxLength": 1200},
        "why_it_matters": {"type": "string", "maxLength": 500},
        "category": {"type": "string", "enum": CATEGORIES},
        "priority": {"type": "string", "enum": PRIORITIES},
        "confidence": {"type": "string", "enum": CONFIDENCES},
        "state": {"type": "string", "enum": STATES},
        "products": {
            "type": "array",
            "items": {"type": "string", "enum": PRODUCTS},
            "maxItems": 5,
        },
        "tags": {
            "type": "array",
            "items": {"type": "string", "enum": CATEGORIES},
            "maxItems": 8,
        },
        "evidence": {
            "type": "array",
            "items": {"type": "string", "minLength": MIN_EVIDENCE_CHARS, "maxLength": 500},
            "maxItems": 3,
        },
    },
}
SCHEMA["required"] = list(SCHEMA["properties"])
UPDATE_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "publish": SCHEMA["properties"]["publish"],
        "update": {"type": "string", "maxLength": UPDATE_CHARS},
        "confidence": SCHEMA["properties"]["confidence"],
        "state": SCHEMA["properties"]["state"],
        "evidence": SCHEMA["properties"]["evidence"],
    },
    "required": ["publish", "update", "confidence", "state", "evidence"],
}
POLISH_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "title": {"type": "string", "minLength": 1, "maxLength": 110},
        "summary": {"type": "string", "minLength": 1, "maxLength": 1200},
        "why_it_matters": {"type": "string", "maxLength": 500},
    },
    "required": ["title", "summary", "why_it_matters"],
}
POLISH_PROMPT = build_polish_prompt()
METADATA_IMPACT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "category": {"type": "string", "enum": CATEGORIES},
        "priority": {"type": "string", "enum": PRIORITIES},
        "confidence": {"type": "string", "enum": CONFIDENCES},
        "state": {"type": "string", "enum": STATES},
        "products": {
            "type": "array",
            "items": {"type": "string", "enum": PRODUCTS},
            "maxItems": 5,
        },
        "tags": {
            "type": "array",
            "items": {"type": "string", "enum": CATEGORIES},
            "maxItems": 8,
        },
        "why_it_matters": {"type": "string", "maxLength": 500},
    },
    "required": ["category", "priority", "confidence", "state", "products", "tags", "why_it_matters"],
}
METADATA_IMPACT_PROMPT = build_metadata_impact_prompt()
IMPACT_REASK_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {"why_it_matters": {"type": "string", "maxLength": 500}},
    "required": ["why_it_matters"],
}
IMPACT_REASK_PROMPT = build_impact_reask_prompt()
SELECTOR_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "winner": {"type": "integer", "enum": [1, 2, 3]},
        "reason": {"type": "string", "minLength": 1, "maxLength": 240},
    },
    "required": ["winner", "reason"],
}
SELECTOR_PROMPT = build_selector_prompt()
SYSTEM_PROMPT = _writer_prompt(
    comments="""material disagreement or limitations from the supplied comments, with attribution;
do not repeat only the initial allegation. A later comment or timestamp does not
make an old event current.""",
    claim_check="""Across title, summary, why_it_matters and update, trace each claim to the supplied
passage that states it and identifies its speaker or entity. Keep entity names and
stated role terms; do not substitute an unstated role for a name. Use each
statement's own author field or source text for attribution; assignment, source
hosting and apparent expertise do not establish a role. Check the claim against
those passages and its governing context before returning: preserve its actor,
modality, scope, conditions, status and material disagreement.

""",
    causal_check="""Preserve negation and the direction of causal relationships when paraphrasing or
joining clauses. Keep a defect, its effect and a proposed correction distinct;
preserve whether each condition holds now or would hold only after a change.

""",
    impact="""For an ordinary draft with title and summary, retain a central explicitly stated
consequence when it explains the event, together with its material qualifications
and stated lifecycle. In update mode, this retention rule does not require repeating
old consequences: report only what the supplied source adds, as the update rules require.

why_it_matters is required for every substantive story whenever a concrete operational,
consensus, guard-selection, connectivity, crash, security or user consequence (or explicit reader
action) is explicitly stated or directly supported by the unquoted source text (preserving
prerequisites, opt-in flags, channel/platform scope, affected audience, material disagreement and
uncertainty). Write one concise, distinct sentence naming the concrete affected audience and risk
or action directly — do NOT open why_it_matters with meta wrappers ("The announcement says/notes...",
"The release notes...", "The advisory explains...", "The post states...", "The merged fix ensures...")
when stating confirmed or hedged consequences (keep "The report says..." / "The issue says..."
attribution only on unhedged reported claims) — rather than speculative consequences not stated
in source, generic feature/release recaps, or standalone generic upgrade exhortations lacking a
specific consequence clause, version, or CVE/TROVE. Leave why_it_matters empty ("") ONLY when no
concrete distinct impact is supported or on untrusted community lists.torproject.org posts.""",
)
UPDATE_PROMPT = _writer_prompt(
    comments="""material maintainer disagreement or limitations; do not repeat only the initial
allegation. A later comment or timestamp does not make an old event current.""",
    impact="""If one sentence of the supplied title, content or a comment body states an
attributed source consequence or reader action, include it faithfully in the `update`
sentence itself (preserving the source's attribution, audience, hedges and scope); leave it
out when no single source sentence states one (do not add any extra output field).""",
) + "\n" + UPDATE_RULES


def prior_context(prior: dict) -> dict:
    """Bounded published story context for writer update mode and its cache key."""
    updates = [{"at": entry["at"], "text": entry["text"]} for entry in (prior.get("updates") or [])[-10:]]
    context = {key: prior[key] for key in ("title", "summary", "why_it_matters", "confidence", "state", "updated_at")}
    if updates:
        context["updates"] = updates
    return context


def _all_merge_sources(prior: dict) -> bool:
    sources = prior.get("sources")
    return bool(sources) and all("/-/merge_requests/" in s.get("url", "") for s in sources)


def _digest_mode(best_of: int, quote_digest: bool | None, *, default_quote_digest: bool = False) -> str:
    """Return `'llm'`, `'deterministic'`, or `'none'` for effective thread digest selection."""
    if quote_digest is True:
        return "llm"
    if quote_digest is False:
        return "none"
    if quote_digest is None:
        if default_quote_digest:
            return "llm"
        return "deterministic" if best_of > 1 else "none"
    raise ValueError("quote_digest must be a boolean or None")


def _llm_contract(effective: dict) -> dict:
    """Return the normalized model and decoding contract fields included in cache keys."""
    return {
        "model": effective["model"],
        "base_url": effective["base_url"],
        "fallback_base_urls": effective["fallback_base_urls"],
        "generation": generation_options(effective),
        "max_response_bytes": effective["max_response_bytes"],
    }


def _row_comments_truncated(row: dict, item: dict | None) -> bool:
    if isinstance(item, dict):
        return bool(item.get("comments_truncated"))
    if isinstance(row.get("comments_truncated"), bool):
        return row["comments_truncated"]
    raw_payload = row.get("payload")
    if isinstance(raw_payload, str):
        parsed = saved_object(raw_payload.encode("utf-8", errors="replace"), allow_surrogates=True)
        if isinstance(parsed, dict):
            return bool(parsed.get("comments_truncated"))
    return False


def cache_key(
    row: dict,
    llm: dict,
    prior: dict | None = None,
    *,
    best_of: int = 1,
    quote_digest: bool | None = None,
    item: dict | None = None,
    metadata_impact_pass: bool = False,
) -> str:
    """Bind cached drafts to the active writer contract and update context."""
    if type(best_of) is not int or best_of < 1:
        raise ValueError("best_of must be a positive integer")
    if quote_digest is not None and type(quote_digest) is not bool:
        raise ValueError("quote_digest must be a boolean")
    if type(metadata_impact_pass) is not bool:
        raise ValueError("metadata_impact_pass must be a boolean")
    digest_mode = _digest_mode(best_of, quote_digest)
    prompt = SYSTEM_PROMPT if prior is None else UPDATE_PROMPT
    schema = SCHEMA if prior is None else UPDATE_SCHEMA
    effective = writer_settings(llm)
    contract = _llm_contract(effective)
    identity = [row["content_hash"], contract, PROMPT_VERSION, prompt,
                json.dumps(schema, ensure_ascii=False, allow_nan=False)]
    if prior is None:
        identity.extend([
            POLISH_PROMPT,
            json.dumps(POLISH_SCHEMA, ensure_ascii=False, allow_nan=False),
            IMPACT_REASK_PROMPT,
            json.dumps(IMPACT_REASK_SCHEMA, ensure_ascii=False, allow_nan=False),
        ])
        if metadata_impact_pass:
            metadata_effective = writer_settings({**llm, "writer_reasoning": False})
            identity.extend([
                "metadata_impact_pass",
                _llm_contract(metadata_effective),
                METADATA_IMPACT_PROMPT,
                json.dumps(METADATA_IMPACT_SCHEMA, ensure_ascii=False, allow_nan=False),
            ])
        if digest_mode != "none":
            identity.extend(["comments_truncated", _row_comments_truncated(row, item)])
    else:
        # Category and this source predicate also shape the update grammar.
        identity.extend([prior_context(prior), prior.get("category"), _all_merge_sources(prior), UPDATE_INPUT_VERSION])
        if digest_mode != "none":
            identity.extend(["comments_truncated", _row_comments_truncated(row, item)])
    if best_of != 1:
        selector_effective = (
            copy.deepcopy(effective)
            if effective.get("writer_reasoning")
            else {**writer_settings({**llm, "writer_reasoning": False}), "temperature": 0}
        )
        identity.extend([
            "best_of",
            best_of,
            _llm_contract(selector_effective),
            SELECTOR_PROMPT,
            json.dumps(SELECTOR_SCHEMA, ensure_ascii=False, allow_nan=False),
        ])
    if digest_mode == "deterministic":
        identity.extend(["quote_digest", "deterministic"])
    elif digest_mode == "llm":
        digest_effective = {**writer_settings({**llm, "writer_reasoning": False}), "temperature": 0}
        digest_effective["max_output_tokens"] = max(int(digest_effective["max_output_tokens"]), 1400)
        identity.extend([
            "quote_digest",
            _llm_contract(digest_effective),
            _comments.THREAD_DIGEST_PROMPT,
            json.dumps(_comments.THREAD_DIGEST_SCHEMA, ensure_ascii=False, allow_nan=False),
        ])
    return digest(identity)


# Spelled-out numbers count as digits, except "one", which is mostly a pronoun.
_NUMBER_WORDS = {word: str(value) for value, word in
                 enumerate("two three four five six seven eight nine ten eleven twelve".split(), 2)}
# Keep standard prerelease suffixes attached to dotted versions; a release
# candidate does not supply the corresponding final-version token.
_PRERELEASE = (r"[0-9][0-9a-z]*(?:\.[0-9][0-9a-z]*)+-(?:alpha|beta|rc|pre|dev)"
               r"(?:[0-9][0-9a-z]*)?(?:[.-][0-9a-z]+)*(?![0-9a-z])")
# Numeric components never repeat over their separators, including in suffixes.
# Thus 0.4.9 does not match 0.4.9.16, nor 15.0 match 15.0a3, with linear matching.
_NUMBER = re.compile(_PRERELEASE + r"|[0-9][0-9a-z]*(?:[.,][0-9][0-9a-z]*)*|\b(?:" + "|".join(_NUMBER_WORDS) + r")\b")


def _numbers(text: str) -> set[str]:
    """The numbers and versions in text; "three", "3" and "03" are one number. Leading zeros
    are stripped as text, because int() refuses the longest digit runs a source can hold."""
    tokens = (_NUMBER_WORDS.get(token, token) for token in _NUMBER.findall(_plain(text)))
    return {(token.lstrip("0") or "0") if token.isdigit() else token for token in tokens}


def _impact_context_text(item: dict) -> str:
    if is_quoted_list_post(item.get("url"), item.get("content", "")):
        return _plain(unquoted_mail_text(item["content"]))
    return _plain(item["title"] + "\n" + item["content"])


_COMMIT_SHA40_RE = re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])")


def _strip_verified_short_commits(impact: str, ctx: str) -> str:
    """Remove verified 8-char commit hash references from `impact` before numeric count comparison."""
    prefixes = {sha_match.group(0)[:8] for sha_match in _COMMIT_SHA40_RE.finditer(ctx)}
    if not prefixes:
        return impact
    cleaned = impact
    for prefix in sorted(prefixes):
        if prefix.isdigit():
            cleaned = re.sub(
                rf"(?:"
                rf"`{prefix}`"
                rf"|\b(?:commit|revision|rev)\s*(?:[:=#]|\s+)?{prefix}\b"
                rf"|@{prefix}\b"
                rf"|[([]\s*(?:at\s+)?{prefix}\s*[)\]]"
                rf"|\b(?:at|with|in|from|on|via|against|by)\s+{prefix}"
                rf"(?=$|[,.;:!?)\]]|\s+(?:when|because|while|as|and|or|which|that|to|for|on|in|due|before|after)\b)"
                rf")",
                " ",
                cleaned,
                flags=re.IGNORECASE,
            )
        else:
            cleaned = re.sub(rf"(?<![0-9a-f]){prefix}(?![0-9a-f])", " ", cleaned)
    return cleaned


def _impact_clearing_reasons(
    impact: str,
    item: dict,
    products: list[str] | tuple[str, ...],
    *,
    impact_context: str | None = None,
) -> set[str]:
    reasons: set[str] = set()
    ctx = _impact_context_text(item) if impact_context is None else impact_context
    allowed_numbers = _numbers(ctx)
    if _numbers(_strip_verified_short_commits(impact, ctx)) - allowed_numbers:
        reasons.add("numbers")
    if item.get("authority") == "community" and _url_host(item.get("url")) == LIST_ARCHIVE_HOST:
        reasons.add("community_list")
    if has_shouting_caps(impact):
        reasons.add("shouting")
    if has_malformed_tor_version(impact, products):
        reasons.add("malformed_version")
    if is_incomplete_or_filler_impact(impact) is not None:
        reasons.add("incomplete_or_filler")
    if has_unattributed_advice(impact, item):
        reasons.add("unattributed_advice")
    return reasons


def validate_analysis(result: dict, item: dict, schema: dict = SCHEMA) -> dict:
    """Validate draft structure and literal evidence; model review judges claims."""
    fields = schema["properties"]
    if not isinstance(result, dict) or set(result) != set(fields):
        raise AnalysisError("Model response fields do not match schema")
    if result["publish"] is not True:
        raise AnalysisError("Writer must return a draft for publication review")
    for key, rule in fields.items():
        result[key] = validate_schema_field(result[key], rule, empty=True, message=f"Invalid model {key}")
    if "title" in result:
        result["title"] = bind_advisory_id_in_title(
            capitalize_title_lead(strip_at_handles(strip_title_backticks(result["title"]))),
            (_unquoted_source_text(item),),
            max_len=fields["title"]["maxLength"],
        )
    if "summary" in result and result["summary"]:
        result["summary"] = strip_at_handles(result["summary"])
    if "why_it_matters" in result and result["why_it_matters"]:
        result["why_it_matters"] = strip_meta_impact_opener(
            strip_at_handles(result["why_it_matters"]),
            confidence=str(result.get("confidence") or "reported"),
        )
    evidence = result["evidence"]
    context = _plain(item["title"] + "\n" + item["content"])
    for index, quote in enumerate(evidence, 1):
        normalized = _plain(quote)
        if len(normalized) < MIN_EVIDENCE_CHARS:
            raise AnalysisError(f"Model evidence quote {index} is shorter than {MIN_EVIDENCE_CHARS} normalized characters",
                                code="writer.evidence_too_short")
        if normalized not in context:
            raise AnalysisError(f"Model evidence quote {index} is not an exact excerpt of supplied title or content",
                                code="writer.evidence_not_exact")
    required_text = ("update",) if "update" in fields else ("title", "summary")
    if not all(result[k] for k in required_text) or not evidence:
        raise AnalysisError("Published story needs text and source evidence")
    if "update" in fields and not is_complete_sentence(result["update"]):
        raise AnalysisError("Invalid model update: must be a complete punctuated sentence")
    impact_context = context
    if is_quoted_list_post(item.get("url"), item.get("content", "")):
        unquoted_ctx = _plain(unquoted_mail_text(item["content"]))
        if not any(_plain(quote) in unquoted_ctx for quote in evidence):
            raise AnalysisError(
                "Mailing-list reply draft must cite unquoted author text, not only quoted history",
                code="writer.quoted_only_evidence",
            )
        impact_context = unquoted_ctx
    if any(has_shouting_caps(result.get(key, "")) for key in ("title", "summary", "update")):
        raise AnalysisError("Model draft contains all-caps shouting")
    if "products" in result:
        inferred = (
            [item["product"] if item.get("product") in SOFTWARE else software_from_url(item.get("url"))]
            if item.get("kind") == "tag"
            else [software_from_url(item.get("url")), item.get("product") if item.get("product") in SOFTWARE else None]
        )
        merged = list(dict.fromkeys([*result["products"], *(slug for slug in inferred if slug)]))
        max_products = fields["products"].get("maxItems")
        result["products"] = merged[:max_products] if isinstance(max_products, int) else merged
    # The impact sentence may restate only numbers and versions from the title, content or comment
    # bodies the writer saw, and is cleared on untrusted list posts, shouting or malformed versions.
    impact = result.get("why_it_matters")
    if impact and _impact_clearing_reasons(
        impact,
        item,
        result.get("products") or [item.get("product", "")],
        impact_context=impact_context,
    ):
        result["why_it_matters"] = ""
    return result


def tag_update(item: dict, prior: dict) -> dict:
    """Literal dated update for an observed tag joining an existing story."""
    name = tag_name(item)
    return {
        "publish": True,
        "update": f"The upstream feed lists the tag “{name}”.",
        "confidence": prior["confidence"],
        "state": "tagged" if prior["state"] == "merged" else prior["state"],
        "evidence": [name],
    }


_TAG_LABELS = {
    "tor": "Tor",
    "arti": "Arti",
    "tor-browser": "Tor Browser",
    "snowflake": "Snowflake",
    "webtunnel": "WebTunnel",
    "lyrebird": "Lyrebird",
    "torspec": "Tor specification",
    "tails": "Tails",
    "oniux": "oniux",
    "orbot": "Orbot",
}


def tag_notice(item: dict) -> dict:
    """Report only the observed tag entry, without inferring a release."""
    name = tag_name(item)
    software = item["product"] if item["product"] in SOFTWARE else software_from_url(item.get("url"))
    if software is not None:
        label = _TAG_LABELS[software]
        products = [software]
    else:
        repo = gitlab_repo_name(item.get("url")) if item["product"] == "network" else None
        label = repo or "Upstream"
        products = [item["product"]]
    title_label = label if len(label) <= 64 else label[:63] + "…"
    prefix = f"{title_label} tag observed: "
    max_tag_len = max(1, min(96, SCHEMA["properties"]["title"]["maxLength"] - len(prefix)))
    display_name = name if len(name) <= max_tag_len else name[: max_tag_len - 1] + "…"
    summary = (
        f"The upstream {label} feed lists the tag “{name}”. This notice records the upstream tag entry linked below."
        if label != "Upstream"
        else f"The upstream feed lists the tag “{name}”. This notice records the upstream tag entry linked below."
    )
    return {
        "publish": True,
        "title": f"{prefix}{display_name}",
        "summary": summary,
        "why_it_matters": "",
        "category": "release",
        "priority": "normal",
        "confidence": "reported",
        "state": "tagged",
        "products": products,
        "tags": ["release"],
        "evidence": [name],
    }


_ADVISORY_ID_RE = re.compile(r"\b(?:TROVE|CVE)-\d{4}-\d+\b", re.IGNORECASE)
def _claimed_done_words(*texts: str) -> set[str]:
    """Return unexcused completed-action verbs present across draft or polished text fields."""
    return set(_det_claimed_done_verbs(*texts, include_merged=True))


def _word_stated_in_source(source_plain: str, word: str) -> bool:
    """Return whether `word` appears un-negated and non-future in `source_plain`."""
    return _det_is_action_stated_in_source(source_plain, word, base_forms=_POLISH_DONE_BASE)


_NON_VULN_SURVEY_TITLE_RE = re.compile(
    r"\b(?:user\s+survey|annual\s+survey|survey\s+results?|survey\s+report|community\s+survey|census)\b",
    re.IGNORECASE,
)
_SURVEY_VULN_SIGNAL_RE = re.compile(
    r"\b(?:"
    r"vulnerabilit\w*|exploit\w*|compromis\w*|breach\w*|deanonymiz\w*|"
    r"ddos|denial[- ]of[- ]service|zero[- ]day|remote\s+code|arbitrar\w*\s+code|rce|"
    r"buffer\s+overflow|use[- ]after[- ]free|out[- ]of[- ]bounds|"
    r"auth(?:entication|orization)?[- ]bypass\w*|privilege\s+escalation|"
    r"hijack\w*|spoof\w*|tamper\w*|"
    r"(?:data|dns|ip|traffic|identity|memory|credential|key)?\s*leak(?:s|ed|ing|age)?|"
    r"expos(?:e|es|ed|ing)\s+(?:[a-z0-9_'’-]+\s+){0,4}(?:ip(?:\s+address(?:es)?)?|identit\w*|traffic|location|keys?|credentials?|metadata)|"
    r"security\s+(?:bug|flaw|issue|defect|exposure|risk|incident|advisory|regression)|"
    r"(?:dns|traffic)\s+requests?\s+outside\s+tor"
    r")\b"
    r"|(?-i:\bDoS\b)",
    re.IGNORECASE,
)
_CLIENT_SOFTWARE_PRODUCTS = frozenset({"tor-browser", "tails", "orbot", "oniux"})
_SOFTWARE_TITLE_RE = {
    "tor": re.compile(r"\b(?:c-?tor|tor|dirauth|directory\s+authorit\w*|bridge\s+authorit\w*)\b", re.IGNORECASE),
    "arti": re.compile(r"\barti\b", re.IGNORECASE),
    "tor-browser": re.compile(r"\btor[- ]browser\b", re.IGNORECASE),
    "snowflake": re.compile(r"\bsnowflake\b", re.IGNORECASE),
    "webtunnel": re.compile(r"\bwebtunnel\b", re.IGNORECASE),
    "lyrebird": re.compile(r"\blyrebird\b", re.IGNORECASE),
    "torspec": re.compile(r"\b(?:torspec|tor[- ]spec(?:ification)?)\b", re.IGNORECASE),
    "tails": re.compile(r"\btails\b", re.IGNORECASE),
    "oniux": re.compile(r"\boniux\b", re.IGNORECASE),
    "orbot": re.compile(r"\borbot\b", re.IGNORECASE),
}


def _title_names_software(title: str, products: list[str] | tuple[str, ...] | None) -> bool:
    """Return whether `title` names any concrete software slug in `products` (True when none apply)."""
    concrete = [slug for slug in (products or ()) if slug in _SOFTWARE_TITLE_RE]
    if not concrete:
        return True
    return any(_SOFTWARE_TITLE_RE[slug].search(title) for slug in concrete)


def _is_non_vuln_survey_post(result: dict, source: dict) -> bool:
    """Return whether `source`/`result` is a user/community survey or census without vulnerability signals."""
    titles = f"{source.get('title') or ''}\n{result.get('title') or ''}"
    if not _NON_VULN_SURVEY_TITLE_RE.search(titles):
        return False
    if _util.trove_ids(source) or _util.cve_ids(source) or _util.is_hackerone_item(source):
        return False
    return not _SURVEY_VULN_SIGNAL_RE.search(_util._source_full_text(source))


def _normalize_non_vuln_survey_labels(result: dict, source: dict, schema: dict) -> None:
    """Reclassify non-vulnerability survey/census stories off `security` across all story-draft paths."""
    if not (result.get("category") == "security" or "security" in result.get("tags", ())):
        return
    if not _is_non_vuln_survey_post(result, source):
        return
    allowed_categories = schema["properties"]["category"]["enum"]
    tags = [tag for tag in result["tags"] if tag != "security"]
    if result["category"] == "security":
        products = set(result.get("products") or ())
        if products & _CLIENT_SOFTWARE_PRODUCTS and "feature" in allowed_categories:
            replacement = "feature"
        elif "network" in allowed_categories:
            replacement = "network"
        else:
            replacement = next((cat for cat in allowed_categories if cat != "security"), allowed_categories[0])
        result["category"] = replacement
        if replacement not in tags and replacement in SCHEMA["properties"]["tags"]["items"]["enum"]:
            tags = [replacement, *tags][: SCHEMA["properties"]["tags"]["maxItems"]]
    if not tags and result["category"] in SCHEMA["properties"]["tags"]["items"]["enum"]:
        tags = [result["category"]]
    result["tags"] = tags


def _normalize_priority_label(result: dict, source: dict, schema: dict) -> None:
    """Apply calibrated priority floor/cap rules within schema bounds."""
    if "priority" not in result:
        return
    allowed_priorities = schema.get("properties", {}).get("priority", {}).get("enum")
    calibrated = normalize_priority(result, source)
    if not allowed_priorities or calibrated in allowed_priorities:
        result["priority"] = calibrated


def _normalize_editorial_state(result: dict, source: dict, schema: dict) -> None:
    """Enforce state precision on non-MR version-fix items and closed-as-fixed GitLab issues."""
    allowed_states = tuple(schema.get('properties', {}).get('state', {}).get('enum') or ())
    _det_normalize_draft_state(result, source, allowed_states=allowed_states)


def _normalize_editorial_labels(result: dict, source: dict, schema: dict) -> None:
    """Enforce deterministic merged-MR/official-feed confidence, state, dirauth, and non-vuln survey label guardrails."""
    sources = [source]
    if (
        source.get("authority") == "official"
        and source.get("kind") == "feed"
        and not _util.should_confirm_official_feed(source)
        and "reported" in schema["properties"]["confidence"]["enum"]
    ):
        result["confidence"] = "reported"
    elif (
        (_util.should_confirm_merged_mr(sources) or _util.should_confirm_official_feed(source))
        and "confirmed" in schema["properties"]["confidence"]["enum"]
    ):
        result["confidence"] = "confirmed"
    allowed_categories = schema["properties"]["category"]["enum"]
    if _util.is_dirauth_category_story(sources) and "directory-authority" in allowed_categories:
        old_cat = result["category"]
        result["category"] = "directory-authority"
        if old_cat != "directory-authority":
            kept = [tag for tag in result["tags"] if tag not in {"directory-authority", old_cat}]
            result["tags"] = ["directory-authority", *kept][: SCHEMA["properties"]["tags"]["maxItems"]]
    else:
        has_signal = _util.has_dirauth_signal(source)
        tags = list(result["tags"]) if has_signal else [tag for tag in result["tags"] if tag != "directory-authority"]
        if result["category"] == "directory-authority":
            fallback = next((tag for tag in tags if tag != "directory-authority" and tag in allowed_categories), None)
            if fallback is None:
                fallback = next(
                    (cat for cat in ("network", "protocol", "relay", "feature") if cat in allowed_categories),
                    next((cat for cat in allowed_categories if cat != "directory-authority"), allowed_categories[0]),
                )
            result["category"] = fallback
            if fallback not in tags:
                tags = [fallback, *tags][: SCHEMA["properties"]["tags"]["maxItems"]]
        if not tags and result["category"] in SCHEMA["properties"]["tags"]["items"]["enum"]:
            tags = [result["category"]]
        result["tags"] = tags
    if "products" in result:
        max_products = schema.get("properties", {}).get("products", {}).get("maxItems")
        inferred_products = _util.infer_story_products(
            result["products"],
            sources=sources,
            title=result.get("title") or "",
            summary=result.get("summary") or "",
        )
        result["products"] = inferred_products[:max_products] if isinstance(max_products, int) else inferred_products
    _normalize_non_vuln_survey_labels(result, source, schema)
    _normalize_editorial_state(result, source, schema)
    _normalize_priority_label(result, source, schema)


def _slot_prompt(base_prompt: str, slot_index: int, *, is_update: bool) -> str:
    """Append subtle per-slot drafting focus hints for Best-of-k diversity."""
    hints = _UPDATE_FOCUS_HINTS if is_update else _STORY_FOCUS_HINTS
    return base_prompt + hints[slot_index % len(hints)]


def _apply_source_tag_limits(
    limits: dict, bounded: dict, *, prior: dict | None = None, source: dict | None = None
) -> dict:
    """Permit `confirmed` only on enriched official tags and keep tag-only/prerelease stories off `released`."""
    src = source or bounded
    is_tag = bounded.get('kind') == 'tag'
    is_gh_pre_or_bare = _util.is_github_prerelease_item(src) or _util.is_unenriched_github_bare_tag(src)
    if not is_tag and not is_gh_pre_or_bare:
        return limits
    out = _allow_enriched_tag_confirmed(dict(limits), [bounded]) if is_tag else dict(limits)
    if is_gh_pre_or_bare:
        if out['state'] != ['merged'] and 'tagged' not in out['state']:
            out['state'] = [s for s in STATES if s in set(out['state']) | {'tagged'}]
        if prior is None or prior.get('confidence') != 'confirmed':
            conf = [c for c in out['confidence'] if c != 'confirmed']
            out['confidence'] = conf or ['reported']
    return _restrict_tag_only_release_state(out, [{'kind': 'tag'}] if is_tag or is_gh_pre_or_bare else [], prior=prior)


class Analyzer(CompletionClient):
    """Produce one structurally valid draft; final publication review is separate."""

    stage = "writer"  # names the stage in the codes of failed requests
    clears = 0  # 1 when validation cleared the latest draft's impact sentence, for the decision log

    def __init__(
        self,
        config: dict,
        deadline: float | None = None,
        *,
        editorial_polish: bool = False,
        best_of: int = 1,
        quote_digest: bool = False,
        metadata_impact_pass: bool = False,
        request_semaphore: threading.Semaphore | None = None,
    ):
        if type(best_of) is not int or best_of < 1:
            raise ValueError("best_of must be a positive integer")
        if type(quote_digest) is not bool:
            raise ValueError("quote_digest must be a boolean")
        if type(metadata_impact_pass) is not bool:
            raise ValueError("metadata_impact_pass must be a boolean")
        self._base_config = copy.deepcopy(config)
        super().__init__({**config, "llm": writer_settings(config["llm"])}, deadline=deadline)
        self._polish_llm = writer_settings({**config["llm"], "writer_reasoning": False})
        self.editorial_polish = bool(editorial_polish)
        self.best_of = best_of
        self.quote_digest = quote_digest
        self.metadata_impact_pass = metadata_impact_pass
        self._request_semaphore = request_semaphore
        self._state_lock = threading.Lock()
        self._client_lock = threading.Lock()

    def _use_parallel_workers(self) -> bool:
        """Return whether concurrent calls can open isolated per-worker CompletionClients."""
        return (
            type(self).complete is CompletionClient.complete
            and "complete" not in self.__dict__
            and (
                self.client is None
                or (
                    isinstance(self.client, HttpClient)
                    and not self.client._injected_transport
                    and self.client.policy.resolver is socket.getaddrinfo
                )
            )
        )

    def _non_thinking_llm(self, *, min_output_tokens: int = 0) -> dict:
        """Build non-thinking stage settings inheriting any runtime endpoint/model overrides."""
        inherited = {
            key: copy.deepcopy(self.llm[key])
            for key in (
                "base_url", "fallback_base_urls", "pool_base_urls", "max_concurrent_requests",
                "model", "api_key_env",
                "allowed_networks", "allow_http", "timeout_seconds",
                "connect_timeout_seconds", "total_timeout_seconds",
                "send_chat_template_kwargs",
            )
            if key in self.llm
        }
        settings = {**self._polish_llm, **inherited}
        if min_output_tokens:
            settings["max_output_tokens"] = max(int(settings["max_output_tokens"]), min_output_tokens)
        return settings

    def _selector_llm_settings(self) -> dict:
        """Return selector generation settings preserving writer reasoning when enabled."""
        if self.llm.get("writer_reasoning"):
            return copy.deepcopy(self.llm)
        return {**self._non_thinking_llm(), "temperature": 0}

    def _slot_llm_settings(self, slot_index: int) -> dict:
        """Return per-candidate generation settings keeping slot 0 as the baseline profile."""
        if slot_index == 0:
            return self.llm
        if self.llm.get("writer_reasoning"):
            temps = (1.0, 0.85, 1.0)
            return {**self.llm, "temperature": temps[slot_index % len(temps)]}
        temps = (0.0, 0.25, 0.45)
        base_temp = float(self.llm.get("temperature", 0.0))
        if base_temp > 0.0:
            temp = min(1.0, base_temp + 0.15 * slot_index)
        elif slot_index < len(temps):
            temp = temps[slot_index]
        else:
            temp = min(0.65, 0.45 + 0.1 * (slot_index - 2))
        return {**self.llm, "temperature": temp}

    def _complete_with_settings(
        self,
        llm_settings: dict,
        prompt: str,
        payload: dict,
        schema: dict,
        name: str,
        *,
        allow_direct: bool = False,
    ) -> dict:
        """Run one completion safely under either isolated worker clients or a locked shared client."""
        def _invoke() -> dict:
            if allow_direct and llm_settings is self.llm:
                return self.complete(prompt, payload, schema, name)
            if self._use_parallel_workers():
                worker = CompletionClient({**self._base_config, "llm": llm_settings}, deadline=self.deadline)
                worker.clock = self.clock
                try:
                    return worker.complete(prompt, payload, schema, name)
                finally:
                    with self._state_lock:
                        self.calls += worker.calls
                    worker.close()
            with self._client_lock:
                prev_llm = self.llm
                self.llm = llm_settings
                try:
                    return self.complete(prompt, payload, schema, name)
                finally:
                    self.llm = prev_llm

        if self._request_semaphore is None:
            return _invoke()
        with self._request_semaphore:
            return _invoke()

    def _validate_candidate(
        self,
        reply: dict,
        source: dict,
        base_schema: dict,
        schema: dict,
        *,
        is_update: bool,
    ) -> tuple[dict, int, str]:
        """Validate one candidate draft against schema, literal evidence, and source label limits."""
        candidate = copy.deepcopy(reply) if isinstance(reply, dict) else reply
        if not is_update and isinstance(candidate, dict):
            source_texts = (_unquoted_source_text(source),)
            for field in ("title", "summary", "why_it_matters"):
                if isinstance(candidate.get(field), str) and candidate[field]:
                    candidate[field] = strip_at_handles(shorten_commit_hashes(candidate[field]))
            if isinstance(candidate.get("title"), str) and candidate["title"]:
                candidate["title"] = bind_advisory_id_in_title(
                    capitalize_title_lead(strip_title_backticks(candidate["title"])),
                    source_texts,
                    max_len=base_schema["properties"]["title"]["maxLength"],
                )
            if isinstance(candidate.get("why_it_matters"), str) and candidate["why_it_matters"]:
                candidate["why_it_matters"] = strip_meta_impact_opener(
                    candidate["why_it_matters"],
                    confidence=str(candidate.get("confidence") or "reported"),
                )
        stated = candidate.get("why_it_matters") if isinstance(candidate, dict) else None
        result = validate_analysis(candidate, source, base_schema)
        if any(
            key in schema["properties"] and result[key] not in schema["properties"][key]["enum"]
            for key in ("confidence", "state", "category")
        ):
            raise AnalysisError("Writer labels exceed this source's limits")
        clears = 0
        stated_clean = stated.strip() if isinstance(stated, str) else ""
        if not is_update:
            strip_unreleased_tag(result)
            clears = int(result["why_it_matters"] != stated_clean)
        return result, clears, stated_clean

    def _build_thread_digest(
        self, item: dict, notes: list[dict], *, is_update: bool, use_llm: bool
    ) -> dict | None:
        """Build a bounded, quote-verified digest for long or truncated comment threads."""
        if (
            is_update
            and not item.get("comments_truncated")
            and len(notes) < 2
            and sum(len(note["body"]) for note in notes) < 4500
        ):
            return None
        if not use_llm:
            return prepare_thread_digest(item, llm_call=None)

        digest_llm = {**self._non_thinking_llm(min_output_tokens=1400), "temperature": 0}

        def _digest_call(d_prompt: str, d_payload: dict, d_schema: dict, d_name: str) -> dict:
            if self.deadline is not None and self.clock() >= self.deadline:
                raise CompletionDeferred("Run completion admission window has ended")
            return self._complete_with_settings(digest_llm, d_prompt, d_payload, d_schema, d_name)

        return prepare_thread_digest(item, llm_call=_digest_call)

    @staticmethod
    def _candidate_craft_score(
        candidate: dict, source: dict | None = None, *, raw_title: str | None = None
    ) -> tuple:
        """Score one story draft deterministically on headline/prose craft (lower is better)."""
        title = str(candidate.get("title") or "")
        summary = str(candidate.get("summary") or "")
        wim = str(candidate.get("why_it_matters") or "")
        conflated = (
            has_platform_component_conflation(f"{title}\n{summary}\n{wim}", source)
            if source is not None
            else False
        )
        handle_led = has_handle_led_title(title) or (
            isinstance(raw_title, str) and has_handle_led_title(raw_title)
        )
        return (
            has_tracker_opener(title),
            handle_led,
            has_tracker_summary_opener(summary),
            conflated,
            any(has_deictic_relative_time(t) for t in (title, summary, wim) if t),
            is_generic_impact_boilerplate(summary, wim),
            bool(wim.strip()) and is_redundant_impact(summary, wim),
            not _title_names_software(title, candidate.get("products")),
            len(title) > 95,
        )

    def _select_winner(
        self,
        candidates: list[dict],
        bounded: dict,
        prior: dict | None,
        *,
        is_update: bool,
        source: dict | None = None,
        raw_titles: list[str] | tuple[str, ...] | None = None,
    ) -> int:
        """Pick the strongest validated draft via the editorial selector, falling back cleanly."""
        if len(candidates) <= 1:
            return 0
        craft_source = source if source is not None else bounded
        fallback_idx = (
            0
            if is_update
            else min(
                range(len(candidates)),
                key=lambda i: self._candidate_craft_score(
                    candidates[i],
                    craft_source,
                    raw_title=(raw_titles[i] if raw_titles is not None and i < len(raw_titles) else None),
                ),
            )
        )
        if self.deadline is not None and self.clock() >= self.deadline:
            return fallback_idx
        selector_schema = copy.deepcopy(SELECTOR_SCHEMA)
        selector_schema["properties"]["winner"]["enum"] = list(range(1, len(candidates) + 1))
        selector_payload = {
            "mode": "update" if is_update else "story",
            "source": bounded,
            **({"prior_story": prior_context(prior)} if is_update and prior is not None else {}),
            "candidates": [
                {"index": index, "draft": draft}
                for index, draft in enumerate(candidates, 1)
            ],
        }
        selector_llm = self._selector_llm_settings()
        try:
            reply = self._complete_with_settings(
                selector_llm, SELECTOR_PROMPT, selector_payload, selector_schema, "onionflash_select"
            )
        except (CompletionDeferred, AnalysisError, FetchError):
            return fallback_idx
        max_reason_len = SELECTOR_SCHEMA["properties"]["reason"].get("maxLength", 240)
        if not isinstance(reply, dict) or set(reply) != {"winner", "reason"}:
            return fallback_idx
        winner = reply.get("winner")
        if type(winner) is not int or not (1 <= winner <= len(candidates)):
            return fallback_idx
        reason = reply.get("reason")
        if not isinstance(reason, str) or not (1 <= len(reason.strip()) <= max_reason_len):
            return fallback_idx
        return winner - 1

    def _reask_why_it_matters(self, draft: dict, stated: str, bounded: dict, source: dict) -> str:
        """Issue one bounded non-thinking re-ask to attribute or empty an unattributed impact sentence."""
        reask_llm = {**self._non_thinking_llm(), "temperature": 0}
        reask_payload = {
            "draft": {
                "title": draft["title"],
                "summary": draft["summary"],
                "rejected_why_it_matters": stated,
            },
            "source": bounded,
        }
        try:
            reply = self._complete_with_settings(
                reask_llm, IMPACT_REASK_PROMPT, reask_payload, IMPACT_REASK_SCHEMA, "onionflash_impact_reask"
            )
        except (CompletionDeferred, AnalysisError, FetchError):
            return ""
        if not isinstance(reply, dict) or set(reply) != {"why_it_matters"}:
            return ""
        try:
            rewritten = validate_schema_field(
                reply["why_it_matters"],
                IMPACT_REASK_SCHEMA["properties"]["why_it_matters"],
                empty=True,
                message="Invalid model why_it_matters",
            )
        except AnalysisError:
            return ""
        if (
            not rewritten
            or len(rewritten) > FIELD_LIMITS["why_it_matters"]
            or not is_complete_sentence(rewritten)
            or _impact_clearing_reasons(rewritten, source, draft.get("products") or [source.get("product", "")])
        ):
            return ""
        return rewritten

    @staticmethod
    def _resolve_non_redundant_impact(
        candidate_wim: str,
        fallback_wim: str,
        summary: str,
        source: dict,
        products: list[str] | tuple[str, ...],
    ) -> tuple[str, str]:
        """Reject redundant/filler/boilerplate `why_it_matters` from passes, falling back or clearing."""
        cand = candidate_wim.strip()
        if not cand:
            return "", ""
        if (
            not is_redundant_impact(summary, cand)
            and not is_generic_impact_boilerplate(summary, cand)
            and is_incomplete_or_filler_impact(cand) is None
        ):
            return cand, cand
        fb = shorten_commit_hashes(fallback_wim.strip()) if isinstance(fallback_wim, str) and fallback_wim.strip() else ""
        if (
            fb
            and fb != cand
            and not is_redundant_impact(summary, fb)
            and not is_generic_impact_boilerplate(summary, fb)
            and is_incomplete_or_filler_impact(fb) is None
            and not _impact_clearing_reasons(fb, source, products)
        ):
            return fb, fb
        return "", cand

    @staticmethod
    def _editorial_warnings(draft: dict) -> list[str]:
        warnings: list[str] = []
        if has_meta_impact_opener(str(draft.get("why_it_matters") or "")):
            warnings.append("meta_impact_opener")
        if any(
            has_deictic_relative_time(str(draft.get(field) or ""))
            for field in ("title", "summary", "why_it_matters")
        ):
            warnings.append("deictic_relative_time")
        return warnings

    def _polish_with_stated(self, draft: dict, bounded: dict, source: dict, base_schema: dict = SCHEMA) -> tuple[dict, str]:
        """Run non-thinking copy-editor polish on `title`, `summary`, and `why_it_matters` and validate against `source`."""
        polish_payload = {
            "draft": {
                key: draft[key]
                for key in ("title", "summary", "why_it_matters", "category", "confidence", "state", "products", "tags", "evidence")
            },
            "source": bounded,
        }
        if warnings := self._editorial_warnings(draft):
            polish_payload["editorial_warnings"] = warnings
        reply = self._complete_with_settings(
            self._non_thinking_llm(), POLISH_PROMPT, polish_payload, POLISH_SCHEMA, "onionflash_polish"
        )
        if not isinstance(reply, dict) or not reply or (set(reply) - set(POLISH_SCHEMA["properties"])):
            raise AnalysisError("Polish response fields do not match schema")
        merged = copy.deepcopy(draft)
        for key, rule in POLISH_SCHEMA["properties"].items():
            if key in reply:
                cleaned = validate_schema_field(
                    reply[key], rule, empty=key == "why_it_matters", message=f"Invalid model {key}",
                )
                if cleaned:
                    val = shorten_commit_hashes(cleaned)
                    if key == "title":
                        val = strip_title_backticks(val)
                        if not val:
                            raise AnalysisError("Invalid model title")
                    merged[key] = val
        if not has_tracker_opener(str(draft.get("title") or "")) and has_tracker_opener(merged["title"]):
            raise AnalysisError("Polish introduced tracker-log headline opener")
        if not has_handle_led_title(str(draft.get("title") or "")) and has_handle_led_title(merged["title"]):
            raise AnalysisError("Polish introduced handle-led headline opener")
        if not has_tracker_summary_opener(str(draft.get("summary") or "")) and has_tracker_summary_opener(
            merged["summary"]
        ):
            raise AnalysisError("Polish introduced tracker-log summary opener")
        draft_prose = "\n".join(str(draft.get(k) or "") for k in ("title", "summary", "why_it_matters"))
        merged_prose = "\n".join(str(merged.get(k) or "") for k in ("title", "summary", "why_it_matters"))
        if (
            not has_platform_component_conflation(draft_prose, source)
            and has_platform_component_conflation(merged_prose, source)
        ):
            raise AnalysisError("Polish introduced platform component conflation")
        if (
            not has_deictic_relative_time(_unquoted_source_text(source))
            and not any(has_deictic_relative_time(str(draft.get(k) or "")) for k in ("title", "summary", "why_it_matters"))
            and any(has_deictic_relative_time(str(merged.get(k) or "")) for k in ("title", "summary", "why_it_matters"))
        ):
            raise AnalysisError("Polish introduced deictic relative-time wording")
        source_texts = (_unquoted_source_text(source),)
        merged["title"] = bind_advisory_id_in_title(
            capitalize_title_lead(strip_at_handles(merged["title"])),
            source_texts,
            max_len=POLISH_SCHEMA["properties"]["title"]["maxLength"],
        )
        if not merged["title"]:
            raise AnalysisError("Invalid model title")
        merged["summary"] = strip_at_handles(merged["summary"])
        if merged.get("why_it_matters"):
            merged["why_it_matters"] = strip_meta_impact_opener(
                strip_at_handles(merged["why_it_matters"]),
                confidence=str(merged.get("confidence") or "reported"),
            )
        draft_ids = {m.upper() for m in _ADVISORY_ID_RE.findall(str(draft.get("title") or ""))}
        merged_ids = {m.upper() for m in _ADVISORY_ID_RE.findall(str(merged.get("title") or ""))}
        if draft_ids - merged_ids:
            raise AnalysisError("Polish dropped advisory identifier")
        if source.get("kind") == "gitlab_issue":
            draft_done = _claimed_done_words(
                str(draft.get("title") or ""),
                str(draft.get("summary") or ""),
                str(draft.get("why_it_matters") or ""),
            )
            merged_done = _claimed_done_words(
                str(merged.get("title") or ""),
                str(merged.get("summary") or ""),
                str(merged.get("why_it_matters") or ""),
            )
            source_plain = _audit_plain(f"{source.get('title') or ''}\n{source.get('content') or ''}")
            for word in merged_done - draft_done:
                if not _word_stated_in_source(source_plain, word):
                    raise AnalysisError("Polish introduced unstated completed-action verb")
        products = merged.get("products") or [source.get("product", "")]
        merged["why_it_matters"], stated = self._resolve_non_redundant_impact(
            str(merged.get("why_it_matters") or ""),
            str(draft.get("why_it_matters") or ""),
            merged["summary"],
            source,
            products,
        )
        draft_prose = "\n".join(str(draft.get(k) or "") for k in ("title", "summary", "why_it_matters"))
        merged_prose = "\n".join(str(merged.get(k) or "") for k in ("title", "summary", "why_it_matters"))
        if (
            not has_platform_component_conflation(draft_prose, source)
            and has_platform_component_conflation(merged_prose, source)
        ):
            raise AnalysisError("Metadata/impact introduced platform component conflation")
        return validate_analysis(merged, source, base_schema), stated

    def _refine_metadata_and_impact(
        self,
        draft: dict,
        bounded: dict,
        source: dict,
        base_schema: dict = SCHEMA,
        label_schema: dict | None = None,
    ) -> tuple[dict, str]:
        """Run focused non-thinking metadata & impact pass and validate against source label limits."""
        mi_schema = copy.deepcopy(METADATA_IMPACT_SCHEMA)
        limits = _apply_source_tag_limits(label_limits([source or bounded]), bounded, source=source)
        if (
            bounded.get("authority") == "official"
            and bounded.get("kind") == "feed"
            and not _util.should_confirm_official_feed(source or bounded)
            and "reported" in limits.get("confidence", ())
        ):
            limits["confidence"] = [c for c in limits["confidence"] if c != "confirmed"] or ["reported"]
        apply_label_limits(mi_schema["properties"], limits)
        mi_payload = {
            "draft": {
                key: draft[key]
                for key in ("title", "summary", "why_it_matters", "category", "priority",
                            "confidence", "state", "products", "tags", "evidence")
            },
            "source": bounded,
        }
        if warnings := self._editorial_warnings(draft):
            mi_payload["editorial_warnings"] = warnings
        reply = self._complete_with_settings(
            self._non_thinking_llm(), METADATA_IMPACT_PROMPT, mi_payload, mi_schema, "onionflash_metadata_impact"
        )
        if not isinstance(reply, dict) or set(reply) != set(METADATA_IMPACT_SCHEMA["properties"]):
            raise AnalysisError("Metadata/impact response fields do not match schema")
        merged = copy.deepcopy(draft)
        for key, rule in mi_schema["properties"].items():
            merged[key] = validate_schema_field(
                reply[key], rule, empty=key == "why_it_matters", message=f"Invalid model {key}",
            )
        for field in ("title", "summary", "why_it_matters"):
            if isinstance(merged.get(field), str) and merged[field]:
                merged[field] = strip_at_handles(shorten_commit_hashes(merged[field]))
        if isinstance(merged.get("title"), str) and merged["title"]:
            merged["title"] = capitalize_title_lead(strip_title_backticks(merged["title"]))
        if any(
            key in mi_schema["properties"] and merged[key] not in mi_schema["properties"][key]["enum"]
            for key in ("confidence", "state", "category")
        ):
            raise AnalysisError("Metadata/impact labels exceed this source's limits")
        strip_unreleased_tag(merged)
        _normalize_editorial_labels(merged, source, label_schema or mi_schema)
        source_texts = (_unquoted_source_text(source),)
        if isinstance(merged.get("title"), str) and merged["title"]:
            merged["title"] = bind_advisory_id_in_title(
                merged["title"],
                source_texts,
                max_len=base_schema["properties"]["title"]["maxLength"],
            )
        if not has_deictic_relative_time(str(draft.get("why_it_matters") or "")) and has_deictic_relative_time(
            str(merged.get("why_it_matters") or "")
        ):
            raise AnalysisError("Metadata/impact introduced deictic relative time")
        conf = str(merged.get("confidence") or "reported")
        cand_wim = strip_meta_impact_opener(str(merged.get("why_it_matters") or ""), confidence=conf)
        fb_wim = strip_meta_impact_opener(str(draft.get("why_it_matters") or ""), confidence=conf)
        products = merged.get("products") or [source.get("product", "")]
        merged["why_it_matters"], stated = self._resolve_non_redundant_impact(
            cand_wim,
            fb_wim,
            merged["summary"],
            source,
            products,
        )
        draft_prose = "\n".join(str(draft.get(k) or "") for k in ("title", "summary", "why_it_matters"))
        merged_prose = "\n".join(str(merged.get(k) or "") for k in ("title", "summary", "why_it_matters"))
        if (
            not has_platform_component_conflation(draft_prose, source)
            and has_platform_component_conflation(merged_prose, source)
        ):
            raise AnalysisError("Metadata/impact introduced platform component conflation")
        return validate_analysis(merged, source, base_schema), stated

    def polish_draft(self, draft: dict, bounded: dict, source: dict, base_schema: dict = SCHEMA) -> dict:
        """Polish `title`, `summary`, and `why_it_matters` while retaining validated labels and evidence."""
        polished, _ = self._polish_with_stated(draft, bounded, source, base_schema)
        return polished

    def analyze(
        self,
        item: dict,
        prior: dict | None = None,
        *,
        best_of: int | None = None,
        quote_digest: bool | None = None,
    ) -> dict:
        """Return a bounded draft with literal evidence, never a publication decision."""
        with self._state_lock:
            self.clears = 0
        effective_best_of = self.best_of if best_of is None else best_of
        if type(effective_best_of) is not int or effective_best_of < 1:
            raise ValueError("best_of must be a positive integer")
        if quote_digest is not None and type(quote_digest) is not bool:
            raise ValueError("quote_digest must be a boolean")
        digest_mode = _digest_mode(effective_best_of, quote_digest, default_quote_digest=self.quote_digest)
        is_update = prior is not None
        if item["kind"] == "tag" and item.get("tag_enriched") is not True:
            return tag_update(item, prior) if is_update else tag_notice(item)
        auth = effective_authority(item, getattr(self, "dirauth_users", None), getattr(self, "tor_core_users", None))
        bounded = {
            **{key: item.get(key) for key in ("title", "kind", "product", "published_at", "updated_at", "labels", "upstream_state")},
            "authority": auth,
            **{opt: item[opt] for opt in OPTIONAL_SOURCE_FIELDS if isinstance(item.get(opt), str) and item[opt]},
        }
        if item.get("tag_enriched") is True:
            bounded["tag_enriched"] = True
            if kind := tag_enrichment_kind(item):
                bounded["tag_enrichment_kind"] = kind
        if item.get("prerelease") is True:
            bounded["prerelease"] = True
        if item.get("github_bare_tag") is True:
            bounded["github_bare_tag"] = True
        if (rule := mandatory_news_rule({**item, "authority": auth})) is not None:
            bounded["mandatory_news_rule"] = rule
        bounded["content"], notes = analysis_context(item)
        quoted_list = is_quoted_list_post(item.get("url"), bounded["content"])
        if quoted_list and (unquoted := unquoted_mail_text(bounded["content"])):
            bounded["unquoted_content"] = unquoted
        if notes:
            bounded["public_comments"] = notes
        if not is_update and isinstance(item.get("thread_root"), dict) and item["thread_root"]:
            bounded["thread_root"] = copy.deepcopy(item["thread_root"])
        # Evidence may quote the description window or any note body the writer saw.
        source = {**item, "authority": bounded["authority"], "content": "\n".join([bounded["content"], *(note["body"] for note in notes)])}
        base_schema = UPDATE_SCHEMA if is_update else SCHEMA
        schema = _writer_schema(bounded, base_schema, prior=prior, quoted_list=quoted_list, source=source)
        if digest_mode != "none":
            if (digest_block := self._build_thread_digest(
                item, notes, is_update=is_update, use_llm=(digest_mode == "llm")
            )) is not None:
                bounded["thread_digest"] = digest_block
        payload = {**bounded, "prior_story": prior_context(prior)} if is_update else bounded
        prompt, schema_name = (UPDATE_PROMPT, "onionflash_update") if is_update else (SYSTEM_PROMPT, "onionflash_news")
        if effective_best_of == 1:
            reply = self._complete_with_settings(self.llm, prompt, payload, schema, schema_name, allow_direct=True)
            result, clears, stated_clean = self._validate_candidate(reply, source, base_schema, schema, is_update=is_update)
        else:
            self._admit()

            def _run_slot(slot_index: int) -> tuple[tuple[dict, int, str, str] | None, BaseException | None]:
                slot_prompt = _slot_prompt(prompt, slot_index, is_update=is_update)
                slot_llm = self._slot_llm_settings(slot_index)
                try:
                    slot_reply = self._complete_with_settings(slot_llm, slot_prompt, payload, schema, schema_name)
                    raw_title = str(slot_reply.get("title") or "") if isinstance(slot_reply, dict) else ""
                    validated = self._validate_candidate(slot_reply, source, base_schema, schema, is_update=is_update)
                    return (*validated, raw_title), None
                except BaseException as exc:
                    if not isinstance(exc, Exception):
                        raise
                    return None, exc

            if self._use_parallel_workers():
                with ThreadPoolExecutor(max_workers=min(effective_best_of, 4)) as pool:
                    futures = [pool.submit(_run_slot, idx) for idx in range(effective_best_of)]
                    outcomes = [f.result() for f in futures]
            else:
                outcomes = [_run_slot(idx) for idx in range(effective_best_of)]

            valid = [outcome for outcome, err in outcomes if err is None and outcome is not None]
            errors = [err for _, err in outcomes if err is not None]
            if not valid:
                retryable = next((e for e in errors if isinstance(e, AnalysisError) and e.retryable), None)
                first_analysis = next((e for e in errors if isinstance(e, AnalysisError)), None)
                non_deferred = next((e for e in errors if not isinstance(e, CompletionDeferred)), None)
                raise (retryable or first_analysis or non_deferred or errors[0])
            if len(valid) == 1:
                result, clears, stated_clean, _ = valid[0]
            else:
                winner_idx = self._select_winner(
                    [cand for cand, _, _, _ in valid],
                    bounded,
                    prior,
                    is_update=is_update,
                    source=source,
                    raw_titles=[rt for _, _, _, rt in valid],
                )
                result, clears, stated_clean, _ = valid[winner_idx]

        if not is_update:
            if (
                stated_clean
                and result["why_it_matters"] == ""
                and _impact_clearing_reasons(
                    stated_clean, source, result.get("products") or [source.get("product", "")]
                ) == {"unattributed_advice"}
                and (self.deadline is None or self.clock() < self.deadline)
            ):
                rewritten = self._reask_why_it_matters(result, stated_clean, bounded, source)
                if rewritten:
                    result["why_it_matters"] = strip_at_handles(shorten_commit_hashes(rewritten))
                    clears = 0
                else:
                    clears = 1
            if getattr(self, "metadata_impact_pass", False):
                _normalize_editorial_labels(result, source, schema)
                if self.deadline is None or self.clock() < self.deadline:
                    try:
                        refined, mi_stated = self._refine_metadata_and_impact(
                            result, bounded, source, base_schema, schema
                        )
                    except CompletionDeferred:
                        pass
                    except AnalysisError as exc:
                        if exc.retryable:
                            raise
                    else:
                        result = refined
                        clears = int(clears or (result["why_it_matters"] != mi_stated.strip()))
            with self._state_lock:
                self.clears = clears
            if getattr(self, "editorial_polish", False):
                _normalize_editorial_labels(result, source, schema)
                if self.deadline is None or self.clock() < self.deadline:
                    try:
                        polished, polish_stated = self._polish_with_stated(result, bounded, source, base_schema)
                    except CompletionDeferred:
                        pass
                    except AnalysisError as exc:
                        if exc.retryable:
                            raise
                    else:
                        strip_unreleased_tag(polished)
                        result = polished
                        with self._state_lock:
                            self.clears = int(self.clears or (result["why_it_matters"] != polish_stated.strip()))
            _normalize_non_vuln_survey_labels(result, source, schema)
            _normalize_editorial_state(result, source, schema)
            _normalize_priority_label(result, source, schema)
            if isinstance(result.get("title"), str) and result["title"]:
                result["title"] = bind_advisory_id_in_title(
                    result["title"],
                    (_unquoted_source_text(source),),
                    max_len=base_schema["properties"]["title"]["maxLength"],
                )
            if result.get("why_it_matters"):
                result["why_it_matters"] = strip_meta_impact_opener(
                    str(result["why_it_matters"]),
                    confidence=str(result.get("confidence") or "reported"),
                )
            if result.get("why_it_matters"):
                products = result.get("products") or [source.get("product", "")]
                resolved_wim, wim_stated = self._resolve_non_redundant_impact(
                    str(result["why_it_matters"]),
                    "",
                    result["summary"],
                    source,
                    products,
                )
                if resolved_wim != result["why_it_matters"]:
                    result["why_it_matters"] = resolved_wim
                    if wim_stated:
                        with self._state_lock:
                            self.clears = 1
        return result


def _writer_schema(
    bounded: dict,
    base_schema: dict = SCHEMA,
    *,
    prior: dict | None = None,
    quoted_list: bool | None = None,
    source: dict | None = None,
) -> dict:
    """Constrain quote copying to literal spans of the exact supplied context, and labels to its limits."""
    if quoted_list is None:
        quoted_list = "unquoted_content" in bounded or is_quoted_list_post(bounded.get("url"), bounded.get("content", ""))
    maximum = base_schema["properties"]["evidence"]["items"]["maxLength"]
    excerpts = []
    notes = [note["body"] for note in bounded.get("public_comments", [])]
    for index_text, text in enumerate((bounded["title"], bounded["content"], *notes)):
        is_body = quoted_list and index_text == 1
        groups, pending, normalized_size, prev_quoted = [], [], 0, None
        for line in text.splitlines(keepends=True):
            line_quoted = line.lstrip().startswith(">") if is_body else False
            if is_body and pending and line_quoted != prev_quoted:
                if normalized_size >= MIN_EVIDENCE_CHARS:
                    groups.append("".join(pending))
                pending, normalized_size, prev_quoted = [], 0, None
            size = len(_plain(line))
            if not size and not pending:
                continue
            if not pending:
                prev_quoted = line_quoted
            pending.append(line)
            if size:
                normalized_size += size + bool(normalized_size)
            if normalized_size >= MIN_EVIDENCE_CHARS:
                groups.append("".join(pending))
                pending, normalized_size, prev_quoted = [], 0, None
        if pending:
            tail = "".join(pending) if is_body else text[-maximum:]
            if len(_plain(tail)) >= MIN_EVIDENCE_CHARS:
                groups.append(tail)
            elif not is_body and len(_plain(text)) >= MIN_EVIDENCE_CHARS:
                groups.append(text[-maximum:])
        for line in groups:
            line = line.strip()
            for offset in range(0, len(line), maximum):
                end = min(offset + maximum, len(line))
                # Keep a short final tail available by overlapping its predecessor.
                start = max(0, end - maximum) if end - offset < MIN_EVIDENCE_CHARS else offset
                excerpt = line[start:end].strip()
                if len(excerpt) >= MIN_EVIDENCE_CHARS and len(_plain(excerpt)) >= MIN_EVIDENCE_CHARS:
                    excerpts.append(excerpt)
    excerpts = list(dict.fromkeys(excerpts))
    if not excerpts:
        raise AnalysisError("Source has no qualifying literal evidence excerpt", code="writer.no_literal_evidence")
    unquoted_plain = _plain(unquoted_mail_text(bounded["content"])) if quoted_list else ""
    if quoted_list and not any(_plain(exc) in unquoted_plain for exc in excerpts):
        raise AnalysisError(
            "Mailing-list reply has no qualifying unquoted author excerpt",
            code="writer.quoted_only_evidence",
        )
    if len(excerpts) > MAX_EVIDENCE_CHOICES:
        # Bound grammar size while retaining options throughout the input,
        # including the first title, unquoted reply text, and the last supplied comment.
        if not unquoted_plain:
            unquoted_raw = bounded.get("unquoted_content")
            unquoted_plain = _plain(unquoted_raw) if isinstance(unquoted_raw, str) and unquoted_raw else ""
        priority = [exc for exc in excerpts if _plain(exc) in unquoted_plain][: MAX_EVIDENCE_CHOICES // 2] if unquoted_plain else []
        rest = [exc for exc in excerpts if exc not in set(priority)]
        slots = MAX_EVIDENCE_CHOICES - len(priority)
        sampled = ([rest[i * (len(rest) - 1) // (slots - 1)] for i in range(slots)]
                   if slots > 1 and len(rest) > slots else rest[:slots])
        excerpts = priority + sampled
    schema = copy.deepcopy(base_schema)
    schema["properties"]["publish"]["enum"] = [True]
    schema["properties"]["evidence"]["items"]["enum"] = excerpts
    if "update" in schema["properties"]:
        schema["properties"]["update"]["minLength"] = 1
    else:
        schema["properties"]["title"]["minLength"] = schema["properties"]["summary"]["minLength"] = 1
    schema["properties"]["evidence"]["minItems"] = 1
    limits = _apply_source_tag_limits(label_limits([source or bounded]), bounded, prior=prior, source=source)
    if prior is not None:
        if prior.get("confidence") == "confirmed":
            limits["confidence"] = ["confirmed"]
        if not (prior.get("state") == "merged" and _all_merge_sources(prior)):
            has_tag = bounded.get("kind") == "tag" or prior.get("state") == "tagged" or "tagged" in limits["state"]
            allow_released = "released" in limits["state"]
            limits["state"] = [
                s for s in STATES
                if (has_tag or s != "tagged") and (allow_released or s != "released")
            ]
            widen_release_state_for_update(limits, prior)
        if prior.get("category") == "release":
            release_states = [s for s in limits["state"] if s in {"released", "tagged"}]
            if release_states:
                limits["state"] = release_states
    apply_label_limits(schema["properties"], limits)
    return schema
