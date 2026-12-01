"""Explicit seam orchestrating deterministic and non-deterministic Onion Flash quality paths."""

from __future__ import annotations

from .deterministic.guards import final_holds
from .deterministic.labels import (
    normalize_draft_state,
    normalize_priority,
    reconcile_story_target_state,
    strip_unreleased_tag,
)
from .deterministic.prose import normalize_story_prose
from .deterministic.triage import evaluate_pre_draft_skip
from .nondeterministic.digest import build_long_thread_digest


def pre_draft_triage(
    db,
    item: dict,
    existing: dict | None = None,
    *,
    row: dict | None = None,
    dirauth_users: frozenset[str] | set[str] | None = None,
    tor_core_users: frozenset[str] | set[str] | None = None,
) -> tuple[str, str] | None:
    """Run all deterministic pre-draft skip gates before invoking any non-deterministic LLM call."""
    return evaluate_pre_draft_skip(
        db,
        item,
        existing,
        row=row,
        dirauth_users=dirauth_users,
        tor_core_users=tor_core_users,
    )


def prepare_thread_digest(item: dict, *, llm_call=None, **kwargs) -> dict | None:
    """Build an optional LLM-assisted, quote-verified chronological thread digest."""
    return build_long_thread_digest(item, llm_call=llm_call, **kwargs)


def normalize_draft_candidate(
    draft: dict,
    source: dict,
    *,
    update: bool = False,
    prior: dict | None = None,
    title_limit: int = 110,
    allowed_states: tuple[str, ...] | set[str] = (),
) -> dict:
    """Apply deterministic prose, priority, tag, and closed-issue state normalization to an LLM draft."""
    result = dict(draft)
    summary_text = result.get("summary") or (prior.get("summary", "") if isinstance(prior, dict) else "")
    source_texts: list[str] = []
    if isinstance(source.get("title"), str):
        source_texts.append(source["title"])
    for key in ("unquoted_content", "content", "source_content"):
        if isinstance(source.get(key), str) and source[key]:
            source_texts.append(source[key])
            break
    for comment in source.get("public_comments") or ():
        if isinstance(comment, dict) and isinstance(comment.get("body"), str):
            source_texts.append(comment["body"])

    if update:
        normalized_prose = normalize_story_prose(
            {"update": result.get("update", "")},
            source_texts=source_texts,
            confidence=str(result.get("confidence", "reported")),
            max_title_len=title_limit,
            clear_redundant_impact=False,
        )
        result["update"] = normalized_prose["update"]
    else:
        normalized_prose = normalize_story_prose(
            {
                "title": result.get("title", ""),
                "summary": result.get("summary", ""),
                "why_it_matters": result.get("why_it_matters", ""),
            },
            source_texts=source_texts,
            confidence=str(result.get("confidence", "reported")),
            max_title_len=title_limit,
            summary_context=summary_text,
            clear_redundant_impact=True,
        )
        for field in ("title", "summary", "why_it_matters"):
            result[field] = normalized_prose[field]
        result["priority"] = normalize_priority(result, source)
        strip_unreleased_tag(result)

    if allowed_states:
        normalize_draft_state(result, source, allowed_states=allowed_states)
    return result


def verify_candidate_holds(candidate: dict, prepared: dict, packet: dict | None = None) -> list[str]:
    """Run deterministic fail-closed final holds on a draft or repaired candidate."""
    return final_holds(candidate, prepared, packet)


def resolve_story_target_state(payload: dict, linked_rows: list) -> str | None:
    """Compute any deterministic lifecycle state reconciliation for an existing published story."""
    return reconcile_story_target_state(payload, linked_rows)


__all__ = [
    "normalize_draft_candidate",
    "pre_draft_triage",
    "prepare_thread_digest",
    "resolve_story_target_state",
    "verify_candidate_holds",
]
