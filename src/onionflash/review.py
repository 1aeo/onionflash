"""One source-bound review of the exact assembled public story, without tools."""

from __future__ import annotations

import copy
import json
import re
import threading

from .analyze import SCHEMA as DRAFT_SCHEMA, _numbers as _impact_numbers
from .llm import (AnalysisError, CompletionClient, apply_label_limits, has_malformed_tor_version,
                  has_shouting_caps, has_unattributed_advice, is_action_stated_in_source,
                  is_complete_sentence, is_excused_done_verb, is_incomplete_or_filler_impact,
                  is_quoted_list_post, label_limits, repair_schema, strip_unreleased_tag,
                  unquoted_mail_text, validate_schema_field, validate_text,
                  widen_release_state_for_update)
from .deterministic.guards import (
    DONE,
    developer_role_issue,
    final_holds,
    has_unsubstantiated_developer_role,
    release_labels_match_state,
)
from .deterministic.labels import (
    allow_enriched_tag_confirmed as _allow_enriched_tag_confirmed,
    cited_packet_sources as _cited_packet_sources,
    repair_limits,
    restrict_tag_only_release_state as _restrict_tag_only_release_state,
    widen_update_state as _widen_update_state,
    within_label_limits,
)
from .deterministic.prose import (
    has_unhedged_conditional_impact,
    is_redundant_impact,
    normalize_story_prose as _normalize_story_prose,
)
from .deterministic.sources import source_full_text as _source_full_text, source_impact_text as _source_impact_text
from .render import prepare_story
from .schema import FIELD_LIMITS, LABEL_FIELDS, SEMANTIC_FIELDS as EDITABLE, STATES, STORY_ID_RE, UPDATE_CHARS
from .util import (
    LIST_ARCHIVE_HOST, _url_host, canonical_url, digest, is_official_release_announcement,
    is_trove_item, normalize_evidence, strict_json,
)
from .nondeterministic.review_prompts import (
    CONCISE_RETRY_PROMPT,
    NEWS_TIEBREAK_PROMPT,
    ROUTING_PROMPT,
    SPECIALIST_DOMAINS,
    SPECIALIST_PROMPTS,
    SPECIALISTS,
    SYSTEM_PROMPT,
    UPDATE_SPECIALIST_PROMPTS,
    UPDATE_SYSTEM_PROMPT,
    UPDATE_VERIFY_PROMPT,
    VALIDATION_REASK_PROMPT,
    VERIFY_PROMPT,
    _PERSONAL_ROLE_RULE,
    _SHARED_PREAMBLE,
    _SHARED_VERDICT_RULES,
)

REVIEW_VERSION = "onionflash-review-27"
CRITERIA = ("source_support", "actor_and_action", "status", "uncertainty_attribution",
            "scope_timing", "operational_advice", "technical_details", "news_value", "new_information")
EDITORIAL_CRITERIA = frozenset({"news_value", "new_information"})
FACTUAL_CRITERIA = tuple(criterion for criterion in CRITERIA if criterion not in EDITORIAL_CRITERIA)
VERDICTS = ("approve", "revise", "hold", "skip")
FIELDS = {key: copy.deepcopy(DRAFT_SCHEMA["properties"][key]) for key in EDITABLE}
for field in ("title", "summary", "why_it_matters"):
    FIELDS[field]["maxLength"] = FIELD_LIMITS[field]
UPDATE_EDITABLE = ("update", *LABEL_FIELDS)
UPDATE_FIELDS = {"update": {"type": "string", "maxLength": UPDATE_CHARS},
                 **{key: copy.deepcopy(FIELDS[key]) for key in LABEL_FIELDS}}
UPDATE_REPAIR = repair_schema(UPDATE_FIELDS, UPDATE_EDITABLE)
REFS = {"type": "array", "items": {"type": "string", "maxLength": 32}, "maxItems": 12}
# The reply is generated in property order, so each check states its reason before
# its outcome, and every criterion comes before the verdict.
CHECK = {"type": "object", "additionalProperties": False, "properties": {
    "reason": {"type": "string", "maxLength": 240}, "source_refs": REFS,
    "outcome": {"type": "string", "enum": ["pass", "fail", "insufficient"]}},
    "required": ["reason", "source_refs", "outcome"]}
SCHEMA = {"type": "object", "additionalProperties": False, "properties": {
    "criteria": {"type": "object", "additionalProperties": False,
                 "properties": {key: CHECK for key in CRITERIA}, "required": list(CRITERIA)},
    "verdict": {"type": "string", "enum": list(VERDICTS)},
    "same_story": {"anyOf": [{"type": "null"}, {"type": "string", "maxLength": 64}]},
    # Strict endpoints require every object property. Null means no edit; the
    # validated application response exposes only the actual changed fields.
    "repair": repair_schema(FIELDS, EDITABLE),
}, "required": ["criteria", "verdict", "same_story", "repair"]}

# The problem that review_gate.next_step names when it asks a review to repair release labels.
RELEASE_ISSUE = ("A release category or tag needs state released or tagged: remove the release labels, "
                 "or correct the state, as the packet supports.")


class ReviewError(AnalysisError):
    """An unusable review reply counts against the item, like an invalid draft."""

    code = "review.invalid_reply"


INCONSISTENT_VERDICT = "Review verdict is inconsistent with its criterion outcomes"


class InconsistentReview(ReviewError):
    """An invalid verdict may carry a structurally checked, untrusted edit only."""

    def __init__(
        self,
        proposal=None,
        *,
        same_story: str | None = None,
        consistent_routing: bool = False,
        failed_criteria: tuple[str, ...] = (),
    ):
        super().__init__(INCONSISTENT_VERDICT)
        self.proposal = copy.deepcopy(proposal)
        self.same_story = same_story
        self.consistent_routing = consistent_routing
        self.failed_criteria = tuple(failed_criteria)


class ReviewLimitReached(ReviewError):
    """No further endpoint request fits the item's durable review budget."""

    code = "review.request_limit"


OUTPUT_TOKENS = 2800  # room for every criterion and a repair
CONCISE_RETRY_OUTPUT_TOKENS = 3200
THINKING_OUTPUT_TOKENS = 8192
THINKING_RESPONSE_BYTES = 131072


def _llm(config: dict) -> dict:
    """The writer's endpoint and transport policy, timeout included, with the review model."""
    llm_cfg = config["llm"]
    thinking = bool(llm_cfg.get("enable_thinking"))
    max_tokens = (
        max(int(llm_cfg.get("max_output_tokens", 0)), THINKING_OUTPUT_TOKENS)
        if thinking
        else max(int(llm_cfg.get("max_output_tokens", 0)), OUTPUT_TOKENS)
    )
    out = {
        **llm_cfg,
        "model": config["review"]["model"] or llm_cfg["model"],
        "max_output_tokens": max_tokens,
    }
    if thinking:
        out["max_response_bytes"] = max(int(llm_cfg.get("max_response_bytes", 0)), THINKING_RESPONSE_BYTES)
    return out


def policy_hash(config: dict) -> str:
    """The prompt, schema and model identity; the source and binding hashes bind the packet and coverage."""
    llm = _llm(config)
    identity = {key: llm[key] for key in ("model", "base_url", "fallback_base_urls", "max_output_tokens",
                                         "enable_thinking", "send_chat_template_kwargs")}
    if llm.get("pool_base_urls"):
        identity["pool_base_urls"] = list(llm["pool_base_urls"])
    return digest([REVIEW_VERSION, SYSTEM_PROMPT, VERIFY_PROMPT, ROUTING_PROMPT, UPDATE_SYSTEM_PROMPT,
                   UPDATE_VERIFY_PROMPT, SPECIALISTS, SPECIALIST_PROMPTS, UPDATE_SPECIALIST_PROMPTS,
                   NEWS_TIEBREAK_PROMPT, RELEASE_ISSUE, INCONSISTENT_VERDICT, VALIDATION_REASK_PROMPT,
                   CONCISE_RETRY_PROMPT, SCHEMA, UPDATE_REPAIR, identity, CompletionClient.REQUEST_POLICY])


def _text(value, maximum: int) -> None:
    validate_text(value, maximum, error=ReviewError, message="Invalid review text")


def _packet_refs(packet: dict) -> set[str]:
    """The app builds the packet within its bounds (source_packet.build_packet)."""
    sources = packet["sources"]
    return {source["id"] for source in sources} | {passage["id"] for source in sources for passage in source["passages"]}


def _coverage_ids(coverage: dict | None) -> tuple[str | None, list[str], set[str]]:
    if not coverage:
        return None, [], set()
    prior = coverage.get("prior_story")
    prior_id = (prior["id"] if isinstance(prior, dict) and not prior.get("retracted")
                and isinstance(prior.get("id"), str) else None)
    live, retracted = set(), set()
    for row in coverage.get("recent") or ():
        if isinstance(row, dict) and isinstance(row.get("id"), str):
            (retracted if row.get("retracted") else live).add(row["id"])
    live.discard(prior_id)
    return prior_id, sorted(live), retracted


def _repair_fields(repair: dict, *, update: bool = False) -> dict:
    """Check and normalize editable field shapes and values without granting factual approval."""
    editable = UPDATE_EDITABLE if update else EDITABLE
    rules = UPDATE_FIELDS if update else FIELDS
    if not isinstance(repair, dict) or not repair or set(repair) - set(editable):
        raise ReviewError("Repair contains unsupported or immutable fields")
    normalized = {
        key: validate_schema_field(value, rules[key], empty=key == "why_it_matters",
                                   error=ReviewError, message="Invalid repair field")
        for key, value in repair.items()
    }
    try:
        strict_json(normalized)
    except (ValueError, TypeError, RecursionError):
        raise ReviewError("Repair is not valid UTF-8 JSON") from None
    return normalized


def apply_repair(candidate: dict, repair: dict, *, update: bool = False, packet: dict | None = None) -> dict:
    """Normalize a minimal semantic repair BEFORE its independent verification."""
    edits = _repair_fields(repair, update=update)
    if (impact := edits.get("why_it_matters")):
        products = edits.get("products") or candidate.get("products") or ()
        if (
            has_shouting_caps(impact)
            or has_malformed_tor_version(impact, products)
            or is_incomplete_or_filler_impact(impact) is not None
        ):
            raise ReviewError("Invalid repair field")
    source_texts = (_source_full_text(packet, unquoted=True),) if isinstance(packet, dict) else ()
    eff_conf = str(edits.get('confidence') or candidate.get('confidence') or 'reported')
    prose_edits = {k: edits[k] for k in ('title', 'summary', 'why_it_matters', 'update') if k in edits}
    if prose_edits:
        norm_edits = _normalize_story_prose(
            prose_edits,
            source_texts=source_texts,
            confidence=eff_conf,
            max_title_len=FIELDS['title']['maxLength'],
            summary_context=str(edits.get('summary') or candidate.get('summary') or ''),
            clear_redundant_impact=('why_it_matters' in prose_edits),
            capitalize_title=('title' in prose_edits),
            strip_meta_impact=False,
        )
        edits.update(norm_edits)
    explicit_tags = "tags" in edits
    updated = copy.deepcopy(candidate)
    if update:
        if not updated.get("updates"):
            raise ReviewError("Update repair requires a candidate update entry")
        if updated.get("origin") == "network-health" and set(edits) - {"update"}:
            raise ReviewError("Repair cannot change fixed-text alert labels")
        if (text := edits.pop("update", None)) is not None:
            if not is_complete_sentence(text):
                raise ReviewError("Update repair must be a complete sentence")
            updated["updates"][-1]["text"] = text
    if (
        not explicit_tags
        and "category" in edits
        and edits["category"] != candidate.get("category")
        and isinstance(updated.get("tags"), list)
    ):
        updated["tags"] = [t for t in updated["tags"] if t != candidate.get("category")]
    updated.update(edits)
    if not update and "summary" in edits and "why_it_matters" not in edits and updated.get("why_it_matters"):
        if is_redundant_impact(updated["summary"], updated["why_it_matters"]):
            updated["why_it_matters"] = ""
    if not explicit_tags:
        strip_unreleased_tag(updated)
    try:
        normalized = prepare_story(updated, editorial=updated.get("editorial"))
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise ReviewError("Repair does not form a valid public story") from exc
    if normalized == candidate:
        raise ReviewError("Repair does not change the candidate")
    return normalized


def _validate(result: dict, refs: set[str], *, wire: bool = False, update: bool = False,
              coverage: dict | None = None, packet: dict | None = None) -> dict:
    """Validate a complete review. A saved one may also keep model_verdict, the model's
    own verdict where Reviewer.review replaced it."""
    saved = set() if wire else {"model_verdict"}
    if (not isinstance(result, dict) or set(result) - saved != set(SCHEMA["properties"])
            or result["verdict"] not in VERDICTS or result.get("model_verdict", result["verdict"]) not in VERDICTS
            or not isinstance(result["criteria"], dict) or set(result["criteria"]) != set(CRITERIA)):
        raise ReviewError("Review response fields do not match schema")
    same_story = result["same_story"]
    if same_story is not None and (not isinstance(same_story, str) or not STORY_ID_RE.fullmatch(same_story)):
        raise ReviewError("Invalid same_story identifier")
    prior_id, recent_ids, _ = _coverage_ids(coverage)
    if same_story is not None and same_story == prior_id:
        same_story = None
    elif same_story is not None and coverage is not None and same_story not in recent_ids:
        raise ReviewError("Review same_story is not listed in coverage")

    failed = set()
    criteria_out: dict[str, dict] = {}
    for criterion, check in result["criteria"].items():
        if (not isinstance(check, dict) or set(check) != set(CHECK["properties"])
                or check["outcome"] not in ("pass", "fail", "insufficient")):
            raise ReviewError("Invalid review criterion")
        _text(check["reason"], CHECK["properties"]["reason"]["maxLength"])
        values = check["source_refs"]
        if (not isinstance(values, list) or len(values) > 12
                or any(not isinstance(v, str) or v not in refs for v in values)):
            raise ReviewError("Review cites an unknown or invalid source reference")
        criteria_out[criterion] = {**check, "source_refs": list(dict.fromkeys(values))}
        if check["outcome"] != "pass":
            failed.add(criterion)
    verdict, repair = result["verdict"], result["repair"]
    editable = UPDATE_EDITABLE if update else EDITABLE
    routable_recent_ids = (
        {
            row["id"]
            for row in (coverage.get("recent") or ())
            if isinstance(row, dict)
            and isinstance(row.get("id"), str)
            and not row.get("retracted")
            and row.get("origin") != "network-health"
            and row["id"] != prior_id
        }
        if coverage is not None
        else set()
    )
    valid_recent_route = bool(
        not update
        and prior_id is None
        and same_story is not None
        and (coverage is None or same_story in routable_recent_ids)
        and criteria_out["source_support"]["source_refs"]
    )
    empty_repair = repair is None or (
        verdict == "revise"
        and isinstance(repair, dict)
        and set(repair) == set(editable)
        and not any(value is not None for value in repair.values())
    )
    if verdict == "approve":
        if failed:
            factual_failed = tuple(sorted(c for c in FACTUAL_CRITERIA if c in failed))
            raise InconsistentReview(
                same_story=same_story if valid_recent_route else None,
                consistent_routing=bool(valid_recent_route and not (failed - {"new_information"})),
                failed_criteria=factual_failed,
            )
        if repair is not None or not criteria_out["source_support"]["source_refs"]:
            raise ReviewError("Review approval requires all criteria to pass without edits")
    elif not failed:
        if wire and valid_recent_route and verdict in {"skip", "revise"} and empty_repair:
            return {
                **result,
                "verdict": "approve",
                "model_verdict": verdict,
                "criteria": criteria_out,
                "same_story": same_story,
                "repair": None,
            }
        proposal = None
        if verdict == "revise" and isinstance(repair, dict) and set(repair) == set(editable):
            edits = {key: value for key, value in repair.items() if value is not None}
            try:
                proposal = _repair_fields(edits, update=update)
            except ReviewError:
                pass
        raise InconsistentReview(
            proposal,
            same_story=same_story if valid_recent_route else None,
            consistent_routing=valid_recent_route,
        )
    if not wire and verdict == "skip" and not any(result["criteria"][name]["outcome"] == "fail" for name in EDITORIAL_CRITERIA):
        # Reviewer.review holds a reply's skip like this, so a saved one is damaged.
        raise ReviewError("Review skip requires a failed editorial criterion")
    if verdict == "revise" and repair is not None:
        # The gate applies a repair only when it will verify it; an unusable one holds.
        if (not isinstance(repair, dict) or set(repair) - set(editable)
                or (wire and set(repair) != set(editable))):
            raise ReviewError("Review repair fields do not match schema")
        repair = {key: value for key, value in repair.items() if value is not None}
        if "why_it_matters" in repair:
            impact = validate_text(
                repair["why_it_matters"], FIELD_LIMITS["why_it_matters"], empty=True,
                error=ReviewError, message="Invalid repair field",
            )
            repair["why_it_matters"] = impact
            if impact and packet is not None:
                impact_ctx = _source_impact_text(packet)
                sources = packet.get("sources") or ()
                community_list = bool(sources) and all(
                    isinstance(s, dict) and s.get("authority") == "community" and _url_host(s.get("url")) == LIST_ARCHIVE_HOST
                    for s in sources
                )
                pkt_products = list(dict.fromkeys(
                    s["product"] for s in sources if isinstance(s, dict) and isinstance(s.get("product"), str) and s["product"]
                ))
                products = repair["products"] if isinstance(repair.get("products"), list) else pkt_products
                if (
                    community_list
                    or (_impact_numbers(impact) - _impact_numbers(impact_ctx))
                    or has_shouting_caps(impact)
                    or has_malformed_tor_version(impact, products)
                    or is_incomplete_or_filler_impact(impact) is not None
                    or has_unattributed_advice(impact, packet)
                ):
                    repair["why_it_matters"] = ""
            elif impact and (
                has_shouting_caps(impact)
                or has_malformed_tor_version(impact, repair["products"] if isinstance(repair.get("products"), list) else ())
                or is_incomplete_or_filler_impact(impact) is not None
            ):
                repair["why_it_matters"] = ""
    elif repair is not None:
        raise ReviewError("Only a revise verdict can propose repair")
    return {**result, "criteria": criteria_out, "same_story": same_story, "repair": repair}


def validate_review(result: dict, packet: dict, *, update: bool = False, coverage: dict | None = None) -> dict:
    """Validate saved/API responses with the same rubric and source-reference rules."""
    return _validate(result, _packet_refs(packet), update=update, coverage=coverage, packet=packet)


_UNRELATED_EVENT_RE = re.compile(
    r"\b(?:unrelated|wrongly\s+attached|different\s+(?:event|story|product|incident))\b",
    re.IGNORECASE,
)
_NEGATED_UNRELATED_RE = re.compile(
    r"\b(?:not|never|no|isn['’]?t|aren['’]?t|wasn['’]?t|weren['’]?t)\s+(?:an?\s+)?$",
    re.IGNORECASE,
)


def _mentions_unrelated_event(reason: str) -> bool:
    """Return whether `reason` makes an un-negated claim of an unrelated story or incident."""
    return any(
        not _NEGATED_UNRELATED_RE.search(reason[max(0, match.start() - 24) : match.start()])
        for match in _UNRELATED_EVENT_RE.finditer(reason)
    )


def _skip_stands(criteria: dict, coverage: dict | None, same_story: str | None = None, *, update: bool = False) -> bool:
    """A skip needs a failed editorial criterion. Duplication is decided only from the
    coverage background, so a skip for new_information alone must name a story there
    (or target a live prior_story in update mode unless an unrelated event is flagged)."""
    failed = {name for name in EDITORIAL_CRITERIA if criteria[name]["outcome"] == "fail"}
    if not failed:
        return False
    prior_id, recent_ids, retracted_ids = _coverage_ids(coverage)
    live_ids = ([prior_id] if prior_id else []) + recent_ids
    reason = criteria["new_information"]["reason"]
    names_live = any(sid == same_story or sid in reason for sid in live_ids)
    if "new_information" in failed and not names_live and any(sid in reason for sid in retracted_ids):
        return False
    unrelated = update and _mentions_unrelated_event(reason)
    if failed != {"new_information"}:
        return not ("new_information" in failed and unrelated)
    if names_live:
        return not unrelated
    return bool(update and prior_id and not unrelated)


class Reviewer(CompletionClient):
    """Stateless final-story and latest-update publication reviewer."""

    stage = "review"

    def __init__(self, config: dict, deadline: float | None = None):
        self._retry_tls = threading.local()
        super().__init__({**config, "llm": _llm(config)}, deadline=deadline)

    @property
    def llm(self) -> dict:
        """Return thread-local concise-retry LLM overrides when active, else the base review config."""
        tls = getattr(self, "_retry_tls", None)
        return (getattr(tls, "llm", None) if tls is not None else None) or self._llm_cfg

    @llm.setter
    def llm(self, value: dict) -> None:
        """Update the base review LLM configuration."""
        self._llm_cfg = value

    def _complete_concise(self, prompt: str, payload: dict, schema: dict, *, on_request=None) -> dict:
        retry_llm = {
            **self._llm_cfg,
            "enable_thinking": False,
            "writer_reasoning": False,
            "max_output_tokens": CONCISE_RETRY_OUTPUT_TOKENS,
        }
        retry_llm.pop("reasoning_effort", None)
        retry_llm.pop("thinking_budget", None)
        tls = getattr(self, "_retry_tls", None)
        if tls is None:
            tls = self._retry_tls = threading.local()
        tls.llm = retry_llm
        try:
            return self.complete(prompt + CONCISE_RETRY_PROMPT, payload, schema, "onionflash_review", on_request=on_request)
        finally:
            tls.llm = None

    def review(self, candidate_public: dict, packet: dict, *, coverage: dict | None = None, verification: bool = False,
               issue: str | None = None, update: bool = False, validation_error: str | None = None,
               specialist: str | None = None, tiebreaker: bool = False, on_request=None,
               concise_retry: bool = False) -> dict:
        """Review one exact candidate without carrying forward earlier model replies; `issue` names a
        problem the application found in it."""
        if specialist is not None and specialist not in SPECIALISTS:
            raise ReviewError(f"Unknown review specialist: {specialist!r}")
        refs = _packet_refs(packet)
        schema = copy.deepcopy(SCHEMA)
        if update:
            schema["properties"]["repair"] = copy.deepcopy(UPDATE_REPAIR)
        prior_id, recent_ids, retracted_ids = _coverage_ids(coverage)
        schema["properties"]["same_story"] = (
            {"anyOf": [{"type": "null"}, {"type": "string", "enum": recent_ids}]}
            if recent_ids else {"type": "null", "enum": [None]}
        )
        if refs:
            # Constrain guided generation to real references as well as checking
            # them afterward; this avoids wasting retries on invented passage IDs.
            for check in schema["properties"]["criteria"]["properties"].values():
                check["properties"]["source_refs"]["items"]["enum"] = sorted(refs)
        # A repair offers only the labels this packet allows.
        repair = schema["properties"]["repair"]["anyOf"][1]["properties"]
        update_sources = (candidate_public.get("updates") or [{}])[-1].get("sources") if update else None
        limits = repair_limits(
            packet, coverage, update=update, candidate_sources=candidate_public.get("sources"),
            update_sources=update_sources,
        )
        apply_label_limits(repair, limits, nullable=True)
        # Each call starts with the rubric, exact candidate and bounded context.
        # A prior model response, critique or approval is never part of its history.
        payload = {"candidate": candidate_public}
        if update:
            payload["review_scope"] = "latest_update"
        if coverage is not None:
            wire_coverage = coverage
            if update and coverage.get("prior_story"):
                # The candidate already carries the prior text and updates; avoid duplicating them.
                prior = coverage["prior_story"]
                wire_coverage = {**coverage, "prior_story": {
                    key: prior[key] for key in ("id", "state", "confidence", "updated_at", "associated") if key in prior}}
            payload["coverage_background"] = wire_coverage
        payload["packet"] = packet
        if issue is None and (bad_role := has_unsubstantiated_developer_role(candidate_public, packet, update=update)) is not None:
            issue = developer_role_issue(bad_role)
        if issue is not None:
            payload["application_issue"] = issue
        if validation_error is not None:
            if validation_error != INCONSISTENT_VERDICT:
                raise ReviewError("Unknown review validation feedback")
            payload["validation_error"] = validation_error
        prompt = ((UPDATE_VERIFY_PROMPT if verification else UPDATE_SYSTEM_PROMPT) if update
                  else (VERIFY_PROMPT if verification else SYSTEM_PROMPT))
        if not update and (coverage or {}).get("recent"):
            prompt = prompt + ROUTING_PROMPT
        if specialist is not None:
            spec_prompt = UPDATE_SPECIALIST_PROMPTS.get(specialist, SPECIALIST_PROMPTS[specialist]) if update else SPECIALIST_PROMPTS[specialist]
            prompt = prompt + "\n" + spec_prompt
        if tiebreaker:
            prompt = prompt + "\n" + NEWS_TIEBREAK_PROMPT
        if validation_error is not None:
            prompt += VALIDATION_REASK_PROMPT
        if concise_retry:
            result = self._complete_concise(prompt, payload, schema, on_request=on_request)
        else:
            try:
                result = self.complete(prompt, payload, schema, "onionflash_review", on_request=on_request)
            except AnalysisError as exc:
                if (
                    exc.code != "review.truncated"
                    or validation_error is not None
                    or getattr(on_request, "is_worker_pool", False)
                    or getattr(on_request, "is_correction", False)
                ):
                    raise
                try:
                    result = self._complete_concise(prompt, payload, schema, on_request=on_request)
                except ReviewLimitReached:
                    raise exc from None
        result = _validate(result, refs, wire=True, update=update, coverage=coverage, packet=packet)
        if result["repair"] is not None and not within_label_limits(result["repair"], limits):
            raise ReviewError("Review repair labels exceed this packet's limits")
        if (not update and prior_id is None and result["verdict"] == "skip" and result["same_story"] is None
                and result["criteria"]["news_value"]["outcome"] == "pass"
                and result["criteria"]["new_information"]["outcome"] == "fail"):
            if inferred := _unique_live_story_id(
                result["criteria"]["new_information"]["reason"], recent_ids, retracted_ids
            ):
                result = {**result, "same_story": inferred}
        if result["verdict"] == "skip" and not _skip_stands(result["criteria"], coverage, result.get("same_story"), update=update):
            # The record keeps the verdict that this fixed rule replaced.
            result = {**result, "verdict": "hold", "same_story": None, "model_verdict": "skip"}
        if (
            not update
            and result["verdict"] == "approve"
            and isinstance(impact := candidate_public.get("why_it_matters"), str)
            and impact.strip()
        ):
            defect = is_incomplete_or_filler_impact(impact)
            unattributed = defect is None and has_unattributed_advice(impact, packet)
            unhedged_optin = (
                defect is None
                and not unattributed
                and has_unhedged_conditional_impact(impact, packet, candidate_public)
            )
            if defect is not None or unattributed or unhedged_optin:
                if defect is not None:
                    crit = "source_support"
                    msg = "why_it_matters is incomplete or generic filler unsupported by packet evidence."
                elif unattributed:
                    crit = "operational_advice"
                    msg = "why_it_matters states operator or user advice absent from packet passages."
                else:
                    crit = "uncertainty_attribution"
                    msg = (
                        "why_it_matters states a conditional/experimental reported defect as unqualified fact "
                        "without attribution, hedges, or preconditions."
                    )
                updated_criteria = copy.deepcopy(result["criteria"])
                updated_criteria[crit] = {**updated_criteria[crit], "outcome": "fail", "reason": msg}
                result = {
                    **result,
                    "criteria": updated_criteria,
                    "verdict": "revise",
                    "repair": {"why_it_matters": ""},
                    "model_verdict": result.get("model_verdict", "approve"),
                }
        return result


def _unique_live_story_id(reason: str, recent_ids, retracted_ids) -> str | None:
    named = [rid for rid in recent_ids if rid in reason]
    return named[0] if len(named) == 1 and not any(rid in reason for rid in retracted_ids) else None


def _merge_refs(*ref_lists: list[str]) -> list[str]:
    return list(dict.fromkeys(ref for refs in ref_lists for ref in refs))[:12]


def _in_specialist_domain(specialist: str, criterion: str, verdict_result: dict) -> bool:
    if criterion in SPECIALIST_DOMAINS[specialist]:
        return True
    if specialist == "attribution_scope_advice" and criterion in {"source_support", "uncertainty_attribution"}:
        repair = verdict_result.get("repair")
        if isinstance(repair, dict) and "why_it_matters" in repair:
            return True
        reason = verdict_result["criteria"][criterion]["reason"].casefold()
        return any(
            tok in reason
            for tok in (
                "why_it_matters",
                "why it matters",
                "impact",
                "fragment",
                "incomplete",
                "filler",
                "unattributed",
                "overclaim",
                "network-wide",
                "incident",
                "requested",
            )
        )
    return False


def merge_specialist_verdicts(
    verdicts: list[dict],
    candidate: dict,
    packet: dict,
    *,
    update: bool = False,
    coverage: dict | None = None,
    specialists: tuple[str, ...] | list[str] = SPECIALISTS,
) -> dict:
    """Synthesize specialist verification verdicts fail-closed while preserving precision."""
    spec_names = tuple(specialists)
    if (
        not isinstance(verdicts, list)
        or not verdicts
        or len(verdicts) != len(spec_names)
        or len(set(spec_names)) != len(spec_names)
        or set(spec_names) - set(SPECIALISTS)
    ):
        raise ReviewError("Invalid specialist verdicts")
    validated = [validate_review(copy.deepcopy(v), packet, update=update, coverage=coverage) for v in verdicts]
    pairs = list(zip(spec_names, validated))
    maj = 2 if len(pairs) == 3 else len(pairs)
    prior_id, recent_ids, retracted_ids = _coverage_ids(coverage)
    update_sources = (candidate.get("updates") or [{}])[-1].get("sources") if update else None
    limits = repair_limits(
        packet, coverage, update=update, candidate_sources=candidate.get("sources"), update_sources=update_sources,
    )

    criteria_out: dict[str, dict] = {}
    for criterion in FACTUAL_CRITERIA:
        failers = [(spec, res) for spec, res in pairs if res["criteria"][criterion]["outcome"] != "pass"]
        primary_failers = [(spec, res) for spec, res in failers if _in_specialist_domain(spec, criterion, res)]
        if primary_failers or len(failers) >= maj:
            pool = primary_failers or failers
            chosen = next((res for _, res in pool if res["criteria"][criterion]["outcome"] == "fail"), pool[0][1])
            criteria_out[criterion] = {
                "reason": chosen["criteria"][criterion]["reason"],
                "source_refs": _merge_refs(*(res["criteria"][criterion]["source_refs"] for _, res in failers)),
                "outcome": chosen["criteria"][criterion]["outcome"],
            }
        else:
            passers = [(spec, res) for spec, res in pairs if res["criteria"][criterion]["outcome"] == "pass"]
            primary_passers = [(spec, res) for spec, res in passers if criterion in SPECIALIST_DOMAINS[spec]]
            chosen = (primary_passers or passers)[0][1]
            criteria_out[criterion] = {
                "reason": chosen["criteria"][criterion]["reason"],
                "source_refs": _merge_refs(*(res["criteria"][criterion]["source_refs"] for _, res in passers)),
                "outcome": "pass",
            }

    def _pick(group: list[tuple[str, dict]], preferred: str = "novelty_news") -> dict:
        return next((res for spec, res in group if spec == preferred), group[0][1])

    unrelated_holds = [
        (spec, res) for spec, res in pairs
        if update and res["verdict"] == "hold" and _mentions_unrelated_event(res["criteria"]["new_information"]["reason"])
    ]
    ni_fails = [(spec, res) for spec, res in pairs if res["criteria"]["new_information"]["outcome"] == "fail"]
    ni_nonpass = [(spec, res) for spec, res in pairs if res["criteria"]["new_information"]["outcome"] != "pass"]
    nv_fails = [(spec, res) for spec, res in pairs if res["criteria"]["news_value"]["outcome"] == "fail"]
    nv_nonpass = [(spec, res) for spec, res in pairs if res["criteria"]["news_value"]["outcome"] != "pass"]
    ed_passers = [
        (spec, res) for spec, res in pairs
        if res["criteria"]["news_value"]["outcome"] == "pass"
        and res["criteria"]["new_information"]["outcome"] == "pass"
    ]

    if unrelated_holds:
        chosen_ni = _pick(unrelated_holds)
        ni_outcome = chosen_ni["criteria"]["new_information"]["outcome"]
        criteria_out["new_information"] = {
            "reason": chosen_ni["criteria"]["new_information"]["reason"],
            "source_refs": _merge_refs(*(res["criteria"]["new_information"]["source_refs"] for _, res in unrelated_holds)),
            "outcome": ni_outcome if ni_outcome != "pass" else "fail",
        }
    elif len(ni_fails) >= maj:
        chosen_ni = _pick(ni_fails)
        criteria_out["new_information"] = {
            "reason": chosen_ni["criteria"]["new_information"]["reason"],
            "source_refs": _merge_refs(*(res["criteria"]["new_information"]["source_refs"] for _, res in ni_fails)),
            "outcome": "fail",
        }
    elif len(ni_nonpass) >= maj:
        chosen_ni = _pick(ni_nonpass)
        criteria_out["new_information"] = {
            "reason": chosen_ni["criteria"]["new_information"]["reason"],
            "source_refs": _merge_refs(*(res["criteria"]["new_information"]["source_refs"] for _, res in ni_nonpass)),
            "outcome": "insufficient",
        }
    else:
        ni_passers = [(spec, res) for spec, res in pairs if res["criteria"]["new_information"]["outcome"] == "pass"]
        chosen_ni = _pick(ni_passers)
        criteria_out["new_information"] = {
            "reason": chosen_ni["criteria"]["new_information"]["reason"],
            "source_refs": _merge_refs(*(res["criteria"]["new_information"]["source_refs"] for _, res in ni_passers)),
            "outcome": "pass",
        }

    if len(nv_fails) >= maj:
        chosen_nv = _pick(nv_fails)
        criteria_out["news_value"] = {
            "reason": chosen_nv["criteria"]["news_value"]["reason"],
            "source_refs": _merge_refs(*(res["criteria"]["news_value"]["source_refs"] for _, res in nv_fails)),
            "outcome": "fail",
        }
    elif len(nv_nonpass) >= maj:
        chosen_nv = _pick(nv_nonpass)
        criteria_out["news_value"] = {
            "reason": chosen_nv["criteria"]["news_value"]["reason"],
            "source_refs": _merge_refs(*(res["criteria"]["news_value"]["source_refs"] for _, res in nv_nonpass)),
            "outcome": "insufficient",
        }
    elif criteria_out["new_information"]["outcome"] == "pass" and len(ed_passers) < maj and not unrelated_holds:
        chosen_nv = _pick(nv_nonpass or ni_nonpass)
        criteria_out["news_value"] = {
            "reason": (chosen_nv["criteria"]["news_value"]["reason"]
                       if nv_nonpass else "Specialists disagreed on news value and novelty."),
            "source_refs": _merge_refs(*(res["criteria"]["news_value"]["source_refs"] for _, res in (nv_nonpass or pairs))),
            "outcome": "insufficient",
        }
    else:
        nv_passers = [(spec, res) for spec, res in pairs if res["criteria"]["news_value"]["outcome"] == "pass"]
        chosen_nv = _pick(nv_passers)
        criteria_out["news_value"] = {
            "reason": chosen_nv["criteria"]["news_value"]["reason"],
            "source_refs": _merge_refs(*(res["criteria"]["news_value"]["source_refs"] for _, res in nv_passers)),
            "outcome": "pass",
        }

    agreed_same_story = None
    if recent_ids:
        votes: dict[str, int] = {}
        for _, res in pairs:
            sid = res.get("same_story")
            if isinstance(sid, str) and sid in recent_ids:
                votes[sid] = votes.get(sid, 0) + 1
            elif not update and prior_id is None and res["criteria"]["new_information"]["outcome"] == "fail":
                if inferred := _unique_live_story_id(
                    res["criteria"]["new_information"]["reason"], recent_ids, retracted_ids
                ):
                    votes[inferred] = votes.get(inferred, 0) + 1
        top = [sid for sid, count in votes.items() if count >= maj]
        if len(top) == 1:
            agreed_same_story = top[0]

    failed_factual = [c for c in FACTUAL_CRITERIA if criteria_out[c]["outcome"] != "pass"]
    failed_editorial = [c for c in EDITORIAL_CRITERIA if criteria_out[c]["outcome"] != "pass"]
    merged: dict = {"criteria": criteria_out, "verdict": "hold", "same_story": None, "repair": None}

    if not failed_factual and not failed_editorial:
        standalone_approvers = sum(
            1 for _, res in pairs
            if res["verdict"] == "approve" and res.get("model_verdict") not in {"skip", "revise"}
        )
        wire_norm_model_verdict = next(
            (res["model_verdict"] for _, res in pairs
             if res["verdict"] == "approve" and res.get("model_verdict") in {"skip", "revise"}),
            None,
        )
        approvers = (
            standalone_approvers
            if agreed_same_story is None
            else sum(
                1 for _, res in pairs
                if res["verdict"] == "approve"
                and (
                    res.get("model_verdict") not in {"skip", "revise"}
                    or res.get("same_story") == agreed_same_story
                )
            )
        )
        if approvers < maj:
            non_approving = [
                (crit, res["criteria"][crit])
                for _, res in pairs
                if res["verdict"] != "approve"
                for crit in CRITERIA
                if res["criteria"][crit]["outcome"] != "pass"
            ]
            if non_approving:
                crit, chosen_crit = non_approving[0]
                criteria_out[crit] = dict(chosen_crit)
            else:
                criteria_out["source_support"] = {
                    **criteria_out["source_support"],
                    "outcome": "insufficient",
                    "reason": "Fewer than two specialists approved the candidate.",
                }
        elif not criteria_out["source_support"]["source_refs"]:
            criteria_out["source_support"] = {
                **criteria_out["source_support"],
                "outcome": "insufficient",
                "reason": "No packet source reference cited.",
            }
        else:
            merged = {"criteria": criteria_out, "verdict": "approve", "same_story": agreed_same_story, "repair": None}
            if standalone_approvers < maj and wire_norm_model_verdict is not None:
                merged["model_verdict"] = wire_norm_model_verdict
    elif not unrelated_holds and any(criteria_out[c]["outcome"] == "fail" for c in EDITORIAL_CRITERIA):
        if _skip_stands(criteria_out, coverage, agreed_same_story, update=update):
            merged = {"criteria": criteria_out, "verdict": "skip", "same_story": agreed_same_story, "repair": None}
        else:
            merged["model_verdict"] = "skip"
    elif failed_factual and not unrelated_holds:
        active_pairs = [(spec, res) for spec, res in pairs
                        if any(res["criteria"][c]["outcome"] != "pass" for c in failed_factual)]
        combined: dict = {}
        repair_ok = all(
            res["verdict"] == "revise"
            and isinstance(res.get("repair"), dict)
            and bool(res["repair"])
            and within_label_limits(res["repair"], limits)
            for _, res in active_pairs
        )
        if repair_ok:
            for _, res in active_pairs:
                for key, value in res["repair"].items():
                    if key in combined and combined[key] != value:
                        if key == "why_it_matters" and (combined[key] == "" or value == ""):
                            combined[key] = ""
                        else:
                            repair_ok = False
                            break
                    else:
                        combined[key] = value
                if not repair_ok:
                    break
        if repair_ok and combined and within_label_limits(combined, limits):
            try:
                apply_repair(candidate, combined, update=update)
            except ReviewError:
                pass
            else:
                merged = {"criteria": criteria_out, "verdict": "revise", "same_story": agreed_same_story,
                          "repair": combined}

    return validate_review(merged, packet, update=update, coverage=coverage)
