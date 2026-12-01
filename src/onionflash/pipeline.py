"""Explicit seam orchestrating deterministic and non-deterministic Onion Flash quality paths."""

from __future__ import annotations

from .deterministic.labels import reconcile_story_target_state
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


def resolve_story_target_state(payload: dict, linked_rows: list) -> str | None:
    """Compute any deterministic lifecycle state reconciliation for an existing published story."""
    return reconcile_story_target_state(payload, linked_rows)


__all__ = [
    "pre_draft_triage",
    "prepare_thread_digest",
    "resolve_story_target_state",
]
