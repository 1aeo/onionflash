"""Durable stages for reviewing the exact candidate before its guarded commit.

The existing item queue owns scheduling and backoff. These private tables keep
one unfinished job per item, overwritten when its inputs change or an operator
retries the item, and the receipt of its recorded decision until that decision
commits; they are not a cache of writer responses for arbitrary future items.
New jobs bind input_hash to a validated source snapshot, kept in the draft
record until the prepared envelope supplies it. Older representations must
also prove their source before a mismatch can reset automatic review work.
"""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import re
import threading

from . import candidate as candidate_mod, decisions, editorial, review, source_packet
from .analyze import MIN_EVIDENCE_CHARS, cache_key
from .comments import note_key
from .deterministic.sources import is_dirauth_operational_relevant as _dirauth_operational_relevant
from .deterministic.triage import (
    developed_at,
    duplicate_issue_refs as _duplicate_issue_refs,
    evaluate_pre_draft_skip as _eval_deterministic_skip,
    evaluate_recency_skip as _eval_recency_skip,
    has_operator_retry as _has_operator_retry,
    is_security_disclosure as _security_disclosure,
    low_signal_mr_or_spec_skip,
    repeats_covered_update,
    stale_release_issue_skip,
)
from .llm import AnalysisError, CompletionDeferred, RequestObserver, is_quoted_list_post, unquoted_mail_text
from .schema import CATEGORIES, CONFIDENCES, PRIORITIES, PRODUCTS, STATES
from .store import ITEM_SAFE_COLUMNS, decode_item_row, item_hash, item_hash_fields, set_job_stage
from .util import (
    _DIRAUTH_LABELS, _GITLAB_OWN, _PRODUCT_NAMES, after, cve_ids, digest,
    dirauth_user_set, effective_authority, folded_labels, gitlab_refs, has_invalid_text_chars,
    is_dirauth_item, is_hackerone_item, is_housekeeping_item, is_sha256, is_trove_item,
    is_within_skipped_cooldown as _is_within_skipped_cooldown, parse_point_version as _parse_point_version,
    mandatory_news_rule, normalize_evidence, now_iso, parse_utc, release_mentions,
    safe_canonical_url, saved_object, strict_json, supports_kwarg, thread_subject,
    tor_core_user_set, trove_ids,
)

from .nondeterministic.review_specialists import (
    _WorkerRequestObserver,
    _call_reviewer_worker,
    _concise_worker_retry,
    _enter_specialist_budget_hold,
    _finish_specialist_wave,
    _has_specialist_evidence,
    _invoke_reviewer,
    _parallel_initial_review,
    _parallel_specialist_verify,
    _pending_specialist_wave_data,
    _reask_specialist_worker,
    _recover_specialist_inconsistency,
    _require_specialist_support,
    _resolve_specialist_wave,
    _resume_specialist_reask,
    _run_pending_specialist_reasks,
    _run_specialist_verify,
    _sequential_specialist_verify,
    _specialist_request_numbers,
    _specialist_same_story_consensus,
    _step_specialist_verify,
    _validated_recovered_specialist_target,
    _writer_cache_options,
    _writer_metadata_impact,
)
from .review_jobs import (
    ReviewRequests,
    _approval_key,
    _carried_requests,
    _check_approval,
    _cov_key,
    _load_job,
    _max_review_requests,
    _new_coverage,
    _new_record,
    _policy_copies,
    _prune,
    _save,
    _saved_job,
    _valid_coverage_entry,
    _valid_item_fingerprints,
    _valid_item_hashes,
    _valid_saved_draft,
    _valid_timestamp,
    approval,
    approve,
    initial_review_state,
    reset_review_work,
    status,
)

REVIEW_STATE_VERSION = 2
MAX_APPROVALS = 2000  # cached approvals kept besides those unfinished jobs pin
# An item starts a new story only if its newest dated development is at most this many days older
# than the collection of its current revision: the same window the collector's lookback uses.
NEW_STORY_DAYS = 14
OLD_ISSUE_DAYS = 90
HIGH_SECURITY_SEVERITIES = frozenset({"severity::high", "severity::critical"})
# The repairs that may follow the first review, a release-label repair request counting as one, each
# checked by another fresh verification, plus at most one 3rd tiebreaker vote on news_value:
# an item gets at most MAX_VERIFY_REPAIRS + 3 review requests (or +3 beyond all waves under specialists).
MAX_VERIFY_REPAIRS = 5
MAX_REVIEW_REQUESTS = MAX_VERIFY_REPAIRS + 3
MAX_SPECIALIST_REVIEW_REQUESTS = (MAX_VERIFY_REPAIRS + 1) * len(review.SPECIALISTS) + 3
OFFICIAL_AUTHORITIES = frozenset({"official", "hackerone", "dirauth-operator"})
OUTCOME_STAGES = {"approve": "approved", "skip": "skipped", "hold": "held", "route": "routed"}
# Each hold reason and its operator text, which follows "Final review held: " in last_error. A hold
# is logged as held.<stage>.<reason>, the stage being gate, review, verification or final_check.
HOLDS = {
    "missing_sources": "required source material is unavailable",
    "repeat_hold": "operator review is required",
    "model_hold": "review did not approve the candidate",
    "tag_repair": "review proposed editing a literal tag notice",
    "unusable_repair": "review proposed an unusable repair",
    "repeated_repair": "review proposed a text already reviewed",
    "disagreed_news": "the reviews disagree on news value",
    "official_not_news": "review found an official item not newsworthy",
    "repairs_exhausted": "review still refused after the repair limit",
    "release_labels": "release labels need a released or tagged state",
    "specialist_budget": "specialist verification could not complete all lenses",
    # review.final_holds, which holds a verified approval
    "completed_action": "the story reports a completed action that its sources do not",
    "compromise_headline": "the headline drops the sources' doubt about a compromise",
    "confirmed_source": "confirmed needs an official announcement or a merged merge request",
    "merge_state": "a story told only by merge requests must be marked merged",
    "release_state": "an issue-only candidate cannot be marked released",
    "shouting_caps": "the candidate contains unnormalized all-caps shouting",
    "malformed_version": "the candidate cites a nonexistent three-part C-Tor version",
    "untrusted_operator_claim": "an uncorroborated mailing-list incident claim needs a trusted source",
    "unsubstantiated_developer_role": "the candidate invents a developer title unsupported by the packet",
    "trove_category": "a verified TROVE advisory must be categorized as security",
    "invented_count": "the candidate states a large scale count absent from its sources",
    "ungrounded_delivery": "the candidate claims downstream product delivery unsupported by its sources",
    "dirauth_role_relabel": "the candidate relabels a directory authority as a generic relay",
    "unattributed_scope_narrowing": "the candidate states an unattributed commenter scope narrowing as settled fact",
}


def _collection_users(config):
    coll = config.get("collection") or {} if isinstance(config, dict) else {}
    return coll.get("dirauth_gitlab_users"), coll.get("tor_core_gitlab_users")


def _is_specialist_record(record) -> bool:
    return isinstance(record, dict) and record.get("specialists") == len(review.SPECIALISTS)


def _prepare(store, config, row, draft, at):
    kwargs = {}
    if "prepare_candidate" not in vars(store):
        kwargs["dirauth_users"], kwargs["tor_core_users"] = _collection_users(config)
    return store.prepare_candidate(row, draft, at, **kwargs)


_VERSION_TOKEN = re.compile(r"\b\d+\.\d+(?:\.\d+)*(?:-[a-z0-9.]+)?\b", re.I)
_PROPOSAL_TOKEN = re.compile(r"\bproposal\s+\d{3,4}\b|\b(?:cve-\d{4}-\d+|trove-\d{4}-\d{3,5})\b", re.I)
_SPECIFIC_WORD = re.compile(r"[a-z0-9]{4,}")
_GENERIC_WORDS = frozenset({
    "tor", "arti", "tails", "browser", "onion", "flash", "project", "release", "released",
    "update", "updated", "issue", "merge", "request", "report", "reported", "network",
    "relay", "relays", "service", "services", "version", "versions", "security",
    "fix", "fixes", "fixed", "change", "changes", "support", "default", "with", "from",
    "that", "this", "after", "when", "into", "over", "under", "their", "have", "were",
})


def _story_text(story: dict) -> str:
    updates = " ".join(str(e.get("text") or "") for e in (story.get("updates") or ()) if isinstance(e, dict))
    return "\n".join(str(p or "") for p in (story.get("title"), story.get("summary"), story.get("latest_update"), updates) if p)


def _story_urls(story: dict) -> set[str]:
    return {u for src in (story.get("sources") or ()) if isinstance(src, dict) and (u := safe_canonical_url(src.get("url")))}


def _story_gitlab_refs(story: dict, *, text: str | None = None) -> set[str]:
    """Project-qualified GitLab issue and merge-request URLs derived from citation URLs."""
    text = _story_text(story) if text is None else text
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
        if (match := _GITLAB_OWN.match(clean := safe_canonical_url(raw_url)))
    }
    if len(projects) == 1:
        [context_url] = projects.values()
        refs.update(*gitlab_refs({"url": context_url, "title": "", "content": text}))
    return refs


def _specific_story_overlap(story_a: dict, story_b: dict) -> bool:
    """Require concrete shared identifiers before merging two published stories."""
    urls_a, urls_b = _story_urls(story_a), _story_urls(story_b)
    text_a, text_b = _story_text(story_a), _story_text(story_b)
    refs_a, refs_b = _story_gitlab_refs(story_a, text=text_a), _story_gitlab_refs(story_b, text=text_b)
    prods_a, prods_b = set(story_a.get("products") or ()), set(story_b.get("products") or ())
    if prods_a and prods_b and not (prods_a & prods_b) and not (urls_a & urls_b) and not (refs_a & refs_b):
        return False
    if story_b.get("related") or (urls_a & urls_b) or (refs_a & refs_b):
        return True
    if ({m.casefold() for m in _PROPOSAL_TOKEN.findall(text_a)}
            & {m.casefold() for m in _PROPOSAL_TOKEN.findall(text_b)}):
        return True
    vers_a = {m.casefold() for m in _VERSION_TOKEN.findall(text_a)}
    vers_b = {m.casefold() for m in _VERSION_TOKEN.findall(text_b)}
    if vers_a & vers_b:
        return True
    if vers_a and vers_b:
        return False
    subj_a, _ = thread_subject({"title": story_a.get("title") or ""})
    subj_b, _ = thread_subject({"title": story_b.get("title") or ""})
    if subj_a and subj_a == subj_b:
        return True
    words_a = {w for w in _SPECIFIC_WORD.findall(text_a.casefold()) if w not in _GENERIC_WORDS}
    words_b = {w for w in _SPECIFIC_WORD.findall(text_b.casefold()) if w not in _GENERIC_WORDS}
    return len(words_a & words_b) >= 2


def _live_recent(coverage: dict, target_id: str) -> dict | None:
    target = next((row for row in (coverage.get("recent") or ())
                   if isinstance(row, dict) and row.get("id") == target_id and not row.get("retracted")), None)
    return None if target is None or target.get("origin") == "network-health" else target


def _can_auto_merge_review(candidate: dict, prepared: dict, result: dict) -> bool:
    coverage = prepared.get("coverage") or {}
    prior = coverage.get("prior_story")
    target_id = result.get("same_story")
    if (not isinstance(prior, dict) or not isinstance(target_id, str)
            or not target_id or target_id == prior.get("id")
            or result["verdict"] not in {"approve", "revise", "skip"}):
        return False
    if (target := _live_recent(coverage, target_id)) is None:
        return False
    prior_view = {**prior, "title": prior.get("title") or candidate.get("title", ""),
                  "summary": prior.get("summary") or candidate.get("summary", ""),
                  "products": prior.get("products") or candidate.get("products", []),
                  "sources": candidate.get("sources") or prior.get("sources") or []}
    return _specific_story_overlap(prior_view, target)


def _auto_merge_pair(store, a_id: str, b_id: str) -> tuple[str, str] | None:
    """Return (newer_duplicate_id, earlier_survivor_id) when both published stories can auto-merge."""
    if not isinstance(a_id, str) or not isinstance(b_id, str) or not a_id or not b_id or a_id == b_id:
        return None
    tables = {r[0] for r in store.db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('public_catalog','public_render_queue')"
    )}
    if "public_catalog" not in tables:
        return None
    render_guard = (
        "AND NOT EXISTS (SELECT 1 FROM public_render_queue q WHERE q.story_id=s.id AND q.last_error IS NOT NULL)"
        if "public_render_queue" in tables else ""
    )
    rows = {
        row["id"]: row
        for row in store.db.execute(
            f"""SELECT s.id,s.cluster_key,s.published_at,CAST(s.payload AS BLOB) AS payload,c.added_at
                FROM stories s JOIN public_catalog c ON c.story_id=s.id
                LEFT JOIN editorial_controls e ON e.story_id=s.id
                WHERE s.id IN (?,?) AND COALESCE(e.retracted,0)=0 AND COALESCE(e.locked,0)=0
                  AND NOT EXISTS (SELECT 1 FROM story_aliases a WHERE a.story_id=s.id) {render_guard}""",
            (a_id, b_id),
        ).fetchall()
    }
    if len(rows) != 2:
        return None
    pa, pb = saved_object(rows[a_id]["payload"]), saved_object(rows[b_id]["payload"])
    if pa is None or pb is None:
        return None
    cka, ckb = rows[a_id]["cluster_key"], rows[b_id]["cluster_key"]
    if (pa.get("origin") == "network-health" or pb.get("origin") == "network-health"
            or cka.startswith("network:") or ckb.startswith("network:")
            or (cka.startswith("release:") and ckb.startswith("release:") and cka != ckb)
            or not _specific_story_overlap(pa, pb)):
        return None
    (surv_p, surv_id), (dup_p, dup_id) = sorted(
        ((pa, a_id), (pb, b_id)),
        key=lambda pair: (pair[0].get("added_at") or rows[pair[1]]["added_at"] or rows[pair[1]]["published_at"], rows[pair[1]]["published_at"], pair[1]),
    )
    if (pa.get("network") or pb.get("network")
            or dup_p.get("updates")
            or (dup_p.get("confidence") == "confirmed" and surv_p.get("confidence") != "confirmed")
            or len(_story_urls(dup_p) - _story_urls(surv_p)) > 1):
        return None
    return dup_id, surv_id


_DIRAUTH_TOPIC_RE = re.compile(
    r"\b(?:dirauth|directory authorit\w*|authorit(?:y|ies)|dirvote|consensus|voting|vote|bwauth|"
    r"bandwidth\s+authorit\w*|relay\s+descriptor|bridge\s+authorit\w*|dannenberg|moria1|serge|"
    r"maatuska|longclaw|gabelmoo|faravahar|bastet|sekhmet|dizum|tor26)\b",
    re.I,
)


def _dirauth_operational_relevant(item: dict) -> bool:
    if folded_labels(item) & _DIRAUTH_LABELS:
        return True
    title = item["title"] if isinstance(item.get("title"), str) else ""
    body = next((item[k] for k in ("source_content", "content") if isinstance(item.get(k), str)), "")
    return bool(_DIRAUTH_TOPIC_RE.search(f"{title}\n{body}"))


def _news(result, *, mandatory: bool = False) -> bool:
    new_info = result["criteria"]["new_information"]["outcome"] == "pass"
    return new_info and (mandatory or result["criteria"]["news_value"]["outcome"] == "pass")


def _is_covered_release_duplicate_skip(prepared: dict, result: dict) -> bool:
    """Allow an official duplicate release mirror setting `same_story` to skip when already released."""
    target_id = result.get("same_story")
    row_cluster = (prepared.get("row") or {}).get("cluster_key") or ""
    if not (isinstance(target_id, str) and target_id and row_cluster.startswith("release:")):
        return False
    target = _live_recent(prepared.get("coverage") or {}, target_id)
    if target is None or target.get("state") != "released":
        return False
    return (candidate_mod.release_story_key("", target) or "") == row_cluster


def _can_route(candidate: dict, prepared: dict, result: dict, target_id) -> bool:
    """Route a new item only when its overlap and publication policy allow attachment."""
    if not isinstance(target_id, str) or not target_id:
        return False
    if prepared.get("mode", "story") != "story" or prepared["row"].get("story_id"):
        return False
    coverage = prepared.get("coverage") or {}
    verdict = result["verdict"]
    if (coverage.get("prior_story") is not None
            or verdict not in {"approve", "revise", "skip"}
            or (verdict == "skip" and result["criteria"]["new_information"]["outcome"] != "fail")):
        return False
    item = json.loads(prepared["row"]["payload"])
    cluster_key = prepared.get("cluster_key") or prepared["row"].get("cluster_key") or ""
    if (item.get("kind") == "tag" or item.get("origin") == "network-health"
            or cluster_key.startswith(("release:", "network:"))):
        return False
    if (target := _live_recent(coverage, target_id)) is None:
        return False
    release_hint = prepared["row"].get("cluster_key") or ""
    if (item.get("kind") == "feed" and item.get("authority") == "official"
            and release_hint.startswith("release:") and target.get("state") == "released"
            and result["criteria"]["new_information"]["outcome"] == "pass"):
        # New official announcement facts merit their own article after the release
        # is already covered; a positive novelty judgment must not become an update.
        return False
    if release_hint.startswith("release:") and target.get("state") in {"tagged", "released"}:
        if (candidate_mod.release_story_key("", target) or "") != release_hint:
            return False
    cand_products = set(candidate.get("products") or ())
    if isinstance(item.get("product"), str) and item["product"]:
        cand_products.add(item["product"])
    related_reason = target.get("related")
    if cand_products & set(target.get("products") or ()) or (related_reason and related_reason != "shared authority"):
        return True
    if set().union(*gitlab_refs(item)) & set().union(*gitlab_refs({"url": "", "title": "", "content": _story_text(target)})):
        return True
    target_text = _story_text(target)
    target_probe = {"title": target.get("title") or "", "content": target_text}
    if set(release_mentions(item)) & set(release_mentions(target_probe)):
        return True
    if (set(trove_ids(item)) & set(trove_ids(target_probe))) or (set(cve_ids(item)) & set(cve_ids(target_probe))):
        return True
    item_search = candidate_mod._item_search_text(item)
    cand_text = "\n".join(str(candidate.get(k) or "") for k in ("title", "summary", "why_it_matters"))
    if candidate_mod.shared_dirauth_event(f"{item_search}\n{cand_text}", target_text, item=item, target=target):
        return True
    item_text = "\n".join(
        str(p or "")
        for p in (
            item.get("title"),
            item.get("source_content") if isinstance(item.get("source_content"), str) else item.get("content"),
            *(n.get("body") for n in (item.get("public_comments") or ()) if isinstance(n, dict)),
        )
        if p
    )
    combined_text = f"{item_text}\n{cand_text}"
    item_vers = {m.casefold() for m in _VERSION_TOKEN.findall(combined_text)}
    target_vers = {m.casefold() for m in _VERSION_TOKEN.findall(target_text)}
    if (shared_vers := item_vers & target_vers) and (
        target.get("state") in {"tagged", "released"} or target.get("category") == "release"
    ):
        target_prods = {p for p in (target.get("products") or ()) if p != "network"}
        if any(
            candidate_mod.item_mentions_product_version(combined_text, prod, ver)
            for prod in target_prods
            for ver in shared_vers
        ):
            return True
        if any(
            re.search(rf"\b{pat}\b" + (r"(?!\s+project\b)" if prod == "tor" else ""), combined_text, re.I)
            and any(
                not candidate_mod.version_claimed_by_other_product(combined_text, prod, ver)
                for ver in shared_vers
            )
            for prod in target_prods
            if (pat := _PRODUCT_NAMES.get(prod))
        ):
            return True
    item_subj, _ = thread_subject(item)
    target_subj, _ = thread_subject({"url": item.get("url"), "title": target.get("title")})
    return bool(item_subj and item_subj == target_subj)


def _is_official(item: dict, prepared: dict) -> bool:
    """Return whether `item` holds official, HackerOne, or relevant dirauth standing."""
    eff_auth = effective_authority(item, prepared.get("dirauth_users"), prepared.get("tor_core_users"))
    recent_dev = (
        developed_at(item) >= after(-NEW_STORY_DAYS * 86400, item["updated_at"])
        or _security_disclosure(item)
        or (prepared.get("coverage") or {}).get("prior_story") is not None
    )
    is_dirauth_rel = (
        (eff_auth == "dirauth-operator" or is_dirauth_item(item, prepared.get("dirauth_users")))
        and recent_dev
        and _dirauth_operational_relevant(item)
    )
    return (
        eff_auth in (OFFICIAL_AUTHORITIES - {"dirauth-operator"})
        or is_hackerone_item(item)
        or is_dirauth_rel
    ) and item.get("kind") != "tag"


def _is_editorial_news_tie(reviews: list[dict], *, mandatory: bool) -> bool:
    """Return True only when review and verification split strictly on news_value."""
    if mandatory or len(reviews) != 2:
        return False
    first, second = reviews
    if first.get("tiebreaker") or second.get("tiebreaker"):
        return False
    if first.get("stage") != "review" or second.get("stage") != "verification":
        return False
    res0, res1 = first["result"], second["result"]
    failed0 = {name for name, check in res0["criteria"].items() if check["outcome"] != "pass"}
    failed1 = {name for name, check in res1["criteria"].items() if check["outcome"] != "pass"}
    if "new_information" in failed0 or "new_information" in failed1:
        return False
    if (
        second.get("specialists")
        and res0["verdict"] == "approve"
        and not failed0
        and res1["verdict"] == "hold"
        and failed1 == {"news_value"}
        and res1["criteria"]["news_value"]["outcome"] == "insufficient"
    ):
        return True
    if "hold" in (res0["verdict"], res1["verdict"]):
        return False
    pair = ((res0["verdict"], failed0), (res1["verdict"], failed1))
    return pair in (
        (("approve", set()), ("skip", {"news_value"})),
        (("skip", {"news_value"}), ("approve", set())),
    )


def next_step(reviews, candidate, prepared, *, specialists: int = 1):
    """What follows the latest review of `candidate`, decided from the chain of reviews alone.

    ("route", story_id) attaches an unmapped item to an existing story, ("verify", text) sends text
    to a fresh verification, ("tiebreak", text) asks a third verification pass to break a news_value
    tie, ("repair", text) asks a review to repair its release labels, ("approve" | "skip", candidate)
    commits, and ("hold", (stage, reason)) holds. The evaluation follows the same steps.
    """
    latest = reviews[-1]
    result, stage, later = latest["result"], latest["stage"], len(reviews) > 1
    item = json.loads(prepared["row"]["payload"])
    eff_auth = effective_authority(item, prepared.get("dirauth_users"), prepared.get("tor_core_users"))
    mandatory = mandatory_news_rule({**item, "authority": eff_auth}) is not None
    verdict = result["verdict"]
    failed = {name for name, check in result["criteria"].items() if check["outcome"] != "pass"}
    official = _is_official(item, prepared)
    cand_hash = latest.get("candidate_hash")
    needs_specialist_verify = (
        specialists > 1
        and stage == "verification"
        and not latest.get("specialists")
        and not (
            latest.get("tiebreaker")
            and any(
                entry.get("stage") == "verification"
                and entry.get("candidate_hash") == cand_hash
                and entry.get("specialists")
                for entry in reviews[:-1]
            )
        )
    )
    is_tiebreak_pair = _is_editorial_news_tie(reviews[:2], mandatory=mandatory)
    if len(reviews) == 3 and (latest.get("tiebreaker") or is_tiebreak_pair):
        new_info_ok = result["criteria"]["new_information"]["outcome"] == "pass"
        if not new_info_ok:
            if result.get("same_story") and _can_route(candidate, prepared, result, result.get("same_story")):
                return "route", result["same_story"]
            return "hold", ("verification", "disagreed_news")
        if result["criteria"]["news_value"]["outcome"] == "insufficient" and failed & review.EDITORIAL_CRITERIA == {"news_value"}:
            return "hold", ("verification", "disagreed_news")
        votes = sum(_news(entry["result"], mandatory=mandatory) for entry in reviews[:3])
        if votes <= 1:
            if official:
                return "hold", ("verification", "official_not_news")
            return "skip", candidate
    else:
        if len(reviews) == 2 and _is_editorial_news_tie(reviews, mandatory=mandatory):
            return "tiebreak", candidate
        has_tiebreak = len(reviews) > 3 and (reviews[2].get("tiebreaker") or is_tiebreak_pair)
        news_anchor = reviews[2] if has_tiebreak else reviews[0]
        anchor_repaired_new_info = (
            not has_tiebreak
            and news_anchor["result"]["verdict"] == "revise"
            and news_anchor["result"]["criteria"]["new_information"]["outcome"] != "pass"
            and latest.get("candidate_hash") != news_anchor.get("candidate_hash")
            and result["criteria"]["new_information"]["outcome"] == "pass"
        )
        anchor_news = (
            (mandatory or news_anchor["result"]["criteria"]["news_value"]["outcome"] == "pass")
            if anchor_repaired_new_info
            else _news(news_anchor["result"], mandatory=mandatory)
        )
        if later and _news(result, mandatory=mandatory) != anchor_news:
            return "hold", (stage, "disagreed_news")
    if _can_route(candidate, prepared, result, result.get("same_story")):
        return "route", result["same_story"]
    def _approve_or_repair(need_verify: bool, check_refs: bool = False):
        if check_refs and not result["criteria"]["source_support"]["source_refs"]:
            return "hold", (stage, "model_hold")
        if (stage == "verification" or check_refs) and (held := review.final_holds(candidate, prepared)):
            return "hold", ("final_check", held[0])
        if not review.release_labels_match_state(candidate):
            # A review told the problem may repair it, if the repair can still be verified within the limit.
            if latest.get("issue") or len(reviews) > MAX_VERIFY_REPAIRS:
                return "hold", (stage, "release_labels")
            return "repair", candidate
        return ("verify" if need_verify else "approve"), candidate

    if mandatory and failed == {"news_value"} and verdict in {"skip", "revise", "hold"}:
        if stage == "review" and not later:
            return "verify", candidate
        if stage == "verification":
            return _approve_or_repair(needs_specialist_verify, check_refs=True)
        return "hold", (stage, "model_hold")
    # An official item that fails only news value is the operator's to judge, once a fresh
    # verification has passed its facts; a duplicate still skips.
    disputed = official and failed & review.EDITORIAL_CRITERIA == {"news_value"}
    if disputed:
        if stage == "verification" and failed == {"news_value"}:
            return "hold", (stage, "official_not_news")
        if verdict != "revise":
            return ("hold", (stage, "model_hold")) if later else ("verify", candidate)
    elif verdict == "skip":
        if (
            (mandatory or result["criteria"]["news_value"]["outcome"] == "insufficient")
            and result["criteria"]["new_information"]["outcome"] != "fail"
        ):
            return "hold", (stage, "model_hold")
        if not official or (
            result["criteria"]["new_information"]["outcome"] == "fail"
            and (
                prepared.get("mode") == "update"
                or not result.get("same_story")
                or _is_covered_release_duplicate_skip(prepared, result)
            )
        ):
            return (
                "verify"
                if (needs_specialist_verify or (stage == "review" and not later and _can_auto_merge_review(candidate, prepared, result)))
                else "skip"
            ), candidate
        if result.get("same_story") and stage == "review" and not later:
            return "verify", candidate
    if verdict == "approve":
        if result.get("model_verdict") in {"skip", "revise"}:
            return "hold", (stage, "model_hold")
        return _approve_or_repair(stage == "review" or needs_specialist_verify)
    if verdict != "revise" or (later and failed & review.EDITORIAL_CRITERIA and not disputed):
        return "hold", (stage, "release_labels" if latest.get("issue") else "model_hold")
    if _literal_tag(prepared):
        return "hold", (stage, "tag_repair")
    if len(reviews) > MAX_VERIFY_REPAIRS + 1:
        return "hold", (stage, "repairs_exhausted")
    try:
        repaired = review.apply_repair(candidate, result["repair"], update=prepared.get("mode") == "update", packet=prepared.get("packet"))
    except review.ReviewError:
        # After a disputed official item's first review, the unchanged text goes to its fresh verification.
        return ("verify", candidate) if disputed and not later else ("hold", (stage, "unusable_repair"))
    if latest.get("issue") and not review.release_labels_match_state(repaired):
        return "hold", (stage, "release_labels")  # the repair request left the labels in place
    if digest(repaired) in {entry["candidate_hash"] for entry in reviews}:
        return "hold", (stage, "repeated_repair")  # every text of the chain was refused once already
    return "verify", repaired


def _next_step(reviews, candidate, prepared, *, specialists: int = 1):
    if specialists != 1 and supports_kwarg(next_step, "specialists"):
        return next_step(reviews, candidate, prepared, specialists=specialists)
    return next_step(reviews, candidate, prepared)


def _context(prepared, policy):
    """Bind a proposal to sources, coverage and the current candidate assembly."""
    source, coverage = digest(prepared["packet"]), digest(prepared.get("coverage"))
    binding = digest(prepared["binding"]) if "binding" in prepared else digest([prepared.get("mode", "story"), prepared["row"], prepared["payload"]])
    for key, value in (("source_hash", source), ("coverage_hash", coverage), ("binding_hash", binding)):
        if key in prepared and prepared[key] != value:
            raise AnalysisError("Saved proposal binding is damaged", code="app.damaged_job")
    return {"source_hash": source, "coverage_hash": coverage, "binding_hash": binding, "policy_hash": policy}


def pending_proposal(record):
    """Return the active pending untrusted repair proposal on `record`, if any."""
    return next((proposal for proposal in record.get("untrusted_proposals", [])
                 if proposal["disposition"] == "pending"), None)


def proposal_needs_check(record):
    """Earlier verified facts cannot clear a later invalid proposal attempt."""
    active = [p for p in record.get("untrusted_proposals", []) if p["disposition"] != "discarded_context"]
    latest = max((entry.get("request", 0) for entry in record["reviews"]), default=0)
    return bool(pending_proposal(record)) or bool(active and latest <= active[-1]["request"])


def _entry_stage(entry: dict) -> str:
    if entry.get("issue") == "release_labels":
        return "repair"
    if entry.get("tiebreaker"):
        return "tiebreak"
    return "verify" if entry["stage"] == "verification" else "review"


def _active_events(record: dict) -> list[tuple]:
    return ([(entry.get("request"), False, entry) for entry in record["reviews"]]
            + [(p["request"], True, p) for p in record["untrusted_proposals"] if p["disposition"] != "discarded_context"])


def _agreed_same_story(reviews: list[dict]) -> str | None:
    if len(reviews) >= 2 and reviews[-1]["stage"] == "verification":
        first, final = reviews[0]["result"].get("same_story"), reviews[-1]["result"].get("same_story")
        if isinstance(first, str) and first and first == final:
            return first
    return None


def _validate_reask(record, stage):
    """Bind correction slots to rejected replies and observed responses."""
    budget, proposals = record["request_budget"], record["untrusted_proposals"]
    correction = budget["validation_reask"]
    is_specialist = record.get("specialists") == len(review.SPECIALISTS)
    triggers = [proposal for proposal in proposals if proposal["reask_trigger"]]
    responses = [(entry, False) for entry in record["reviews"]]
    responses += [(proposal, True) for proposal in proposals]
    if any(type(entry.get("reask_response", False)) is not bool for entry, _ in responses):
        raise ValueError()
    upgrade_at = record.get("specialist_upgrade_at")
    if correction is None:
        if triggers or any(entry.get("reask_response", False) for entry, _ in responses):
            raise ValueError()
        for proposal in proposals:
            if proposal["accepted"]:
                continue
            gov_cap = (
                MAX_REVIEW_REQUESTS
                if type(upgrade_at) is int and proposal["request"] <= upgrade_at
                else _max_review_requests(record)
            )
            exhausted_at = budget["reserved"] if is_specialist else proposal["request"]
            if exhausted_at < gov_cap:
                raise ValueError()
        return
    if is_specialist:
        matching_triggers = [t for t in triggers if t["request"] == correction["trigger"]]
        if len(matching_triggers) != 1 or matching_triggers[0]["accepted"]:
            raise ValueError()
        trigger = matching_triggers[0]
    else:
        if len(triggers) != 1 or triggers[0]["request"] != correction["trigger"] or triggers[0]["accepted"]:
            raise ValueError()
        trigger = triggers[0]
    active = trigger["disposition"] != "discarded_context"
    observed = correction["response"]
    for entry, untrusted in responses:
        marked = entry.get("reask_response", False)
        req_num = entry.get("request")
        if is_specialist and isinstance(req_num, int) and req_num < trigger["request"]:
            continue
        if marked != (req_num == observed):
            raise ValueError()
        if req_num in correction["attempts"] and not marked:
            raise ValueError()  # A transport retry cannot follow a received semantic reply.
        if marked:
            actual_context = entry["context"] if untrusted else {key: entry.get(key) for key in trigger["context"]}
            actual_stage = entry["stage"] if untrusted else _entry_stage(entry)
            before_hash = entry["candidate_before_hash"] if untrusted else entry["candidate_hash"]
            if (actual_context != trigger["context"] or actual_stage != trigger["stage"]
                    or before_hash != trigger["candidate_before_hash"]
                    or (untrusted and entry["mode"] != trigger["mode"])):
                raise ValueError()
    wave = record.get("pending_specialist_wave") if is_specialist else None
    if active and observed is None:
        expected_reserved = correction["attempts"][-1] if correction["attempts"] else correction["trigger"]
        if isinstance(wave, dict):
            wave_reqs = [c["request"] for c in (wave.get("completed") or ()) if isinstance(c, dict) and isinstance(c.get("request"), int)]
            expected_reserved = max([correction["trigger"], *correction["attempts"], *wave_reqs])
        if budget["reserved"] != expected_reserved:
            raise ValueError()
    if (active and observed is not None and not any(entry.get("request") == observed for entry, _ in responses)
            and stage in {"approved", "skipped", "routed", "held", "locked"}
            and not (is_specialist and stage == "held" and record.get("hold_code") == "specialist_budget")):
        raise ValueError()


def _pending_reask(record, stage, candidate, prepared):
    """Resume only confirmed transport failures; an unknown or invalid reply is terminal."""
    _, is_proposal, latest = max(_active_events(record), default=(0, False, None), key=lambda event: event[0])
    if not is_proposal or latest["accepted"]:
        return False
    correction = record["request_budget"]["validation_reask"]
    if correction is None or correction["trigger"] != latest["request"]:
        raise review.InconsistentReview()
    if (latest["stage"] != stage or latest["mode"] != prepared.get("mode", "story")
            or latest["candidate_before_hash"] != digest(candidate)
            or latest["context"] != _context(prepared, record["policy_hash"])):
        raise AnalysisError("Validation correction target changed", code="app.damaged_job")
    if correction["response"] is not None:
        raise review.ReviewError("Validation correction did not yield a usable review")
    if correction["attempts"] and not correction["transport_failed"]:
        raise review.ReviewError("Interrupted validation correction cannot be repeated")
    return True


def _other_active_requests(record: dict, proposals: list[dict], *, exclude=None) -> set[int]:
    return (
        {e.get("request") for e in record.get("reviews", ()) if e is not exclude}
        | {p.get("request") for p in proposals if p.get("disposition") != "discarded_context"}
    )


def _validate_specialist_entry(record: dict, entry: dict, proposals: list[dict]) -> None:
    """Validate one saved 3-specialist verification entry and cross-check it against its merged result."""
    if (not _is_specialist_record(record)
            or entry.get("stage") != "verification"
            or "tiebreaker" in entry or "issue" in entry
            or not isinstance(entry["specialists"], list)
            or [spec.get("specialist") for spec in entry["specialists"] if isinstance(spec, dict)] != list(review.SPECIALISTS)):
        raise ValueError()
    other_requests = _other_active_requests(record, proposals, exclude=entry)
    spec_reqs: list[int] = []
    for spec in entry["specialists"]:
        if (not isinstance(spec, dict)
                or set(spec) != {"specialist", "request", "verdict", "same_story", "failed"}
                or type(spec["request"]) is not int or not 1 <= spec["request"] <= entry["request"]
                or spec["request"] in other_requests
                or spec["verdict"] not in review.VERDICTS
                or (spec["verdict"] == "approve") != (not spec["failed"])
                or (spec["same_story"] is not None
                    and (not isinstance(spec["same_story"], str) or not review.STORY_ID_RE.fullmatch(spec["same_story"])))
                or not isinstance(spec["failed"], list)
                or any(crit not in review.CRITERIA for crit in spec["failed"])):
            raise ValueError()
        spec_reqs.append(spec["request"])
    if len(set(spec_reqs)) != len(spec_reqs):
        raise ValueError()
    merged = entry["result"]
    merged_criteria = merged["criteria"]
    maj = 2 if len(entry["specialists"]) == 3 else len(entry["specialists"])
    for crit in review.FACTUAL_CRITERIA:
        in_domain_fail = any(crit in review.SPECIALIST_DOMAINS[spec["specialist"]] and crit in spec["failed"] for spec in entry["specialists"])
        majority_fail = sum(crit in spec["failed"] for spec in entry["specialists"]) >= maj
        if (in_domain_fail or majority_fail) and (merged_criteria[crit]["outcome"] == "pass" or merged["verdict"] == "approve"):
            raise ValueError()


def validate_review_state(record, stage, candidate, prepared, *, allow_cached=True):
    """Fail closed on damaged bookkeeping before it can reach a cached approval."""
    req_budget = ReviewRequests(record)
    budget = req_budget.state
    proposals = record["untrusted_proposals"]
    dispositions = {"pending", "superseded_unverified", "discarded_context", "unusable", "literal_tag", "labels", "repeated",
                    "checked_approve", "checked_revise", "checked_hold", "checked_skip"}
    fields = {"error", "request", "stage", "mode", "candidate_before_hash", "candidate_after_hash", "context", "changed_fields", "repair",
              "accepted", "disposition", "reask_trigger", "reask_response"}
    try:
        if stage == "drafted":
            if (prepared is not None or record["reviews"] or "candidate" in record
                    or any(p.get("disposition") != "discarded_context" for p in proposals)):
                raise ValueError()
        elif not isinstance(prepared, dict):
            raise ValueError()
        if len(proposals) > req_budget.max_requests:
            raise ValueError()
        for entry in record["reviews"]:
            if (not isinstance(entry, dict) or entry.get("stage") not in {"review", "verification"}
                    or not is_sha256(entry.get("candidate_hash"))
                    or ("tiebreaker" in entry and (entry["tiebreaker"] is not True
                                                  or entry.get("stage") != "verification"
                                                  or "issue" in entry))):
                raise ValueError()
            review.validate_review(entry["result"], prepared["packet"],
                                   update=prepared.get("mode") == "update", coverage=prepared.get("coverage"))
            if "specialists" in entry:
                _validate_specialist_entry(record, entry, proposals)
        for proposal in proposals:
            if (not isinstance(proposal, dict) or set(proposal) != fields
                    or proposal["error"] != review.INCONSISTENT_VERDICT
                    or type(proposal["request"]) is not int or not 1 <= proposal["request"] <= budget["reserved"]
                    or proposal["stage"] not in {"review", "verify", "repair", "tiebreak"}
                    or proposal["mode"] not in {"story", "update"}
                    or not is_sha256(proposal["candidate_before_hash"])
                    or (proposal["candidate_after_hash"] is not None and not is_sha256(proposal["candidate_after_hash"]))
                    or type(proposal["accepted"]) is not bool or proposal["disposition"] not in dispositions
                    or type(proposal["reask_trigger"]) is not bool
                    or not isinstance(proposal["context"], dict)
                    or set(proposal["context"]) != {"source_hash", "coverage_hash", "binding_hash", "policy_hash"}
                    or not all(is_sha256(value) for value in proposal["context"].values())
                    or not isinstance(proposal["changed_fields"], list)
                    or proposal["changed_fields"] != sorted(set(proposal["changed_fields"]))
                    or set(proposal["changed_fields"]) - set(candidate_mod.UPDATE_FIELDS if proposal["mode"] == "update" else review.EDITABLE)):
                raise ValueError()
            accepted = proposal["accepted"]
            if proposal["repair"] is not None:
                if review._repair_fields(proposal["repair"], update=proposal["mode"] == "update") != proposal["repair"]:
                    raise ValueError()
            if ((accepted and (proposal["candidate_after_hash"] is None or not proposal["changed_fields"]))
                    or (proposal["disposition"] != "discarded_context"
                        and accepted == (proposal["disposition"] in {"unusable", "literal_tag", "labels", "repeated"}))):
                raise ValueError()
            if proposal["disposition"].startswith("checked_"):
                verdict = proposal["disposition"].removeprefix("checked_")
                if not any(entry["stage"] == "verification"
                        and entry["candidate_hash"] == proposal["candidate_after_hash"]
                        and type(entry.get("request")) is int and proposal["request"] < entry["request"] <= budget["reserved"]
                        and entry["result"]["verdict"] == verdict
                        and all(entry.get(key) == value for key, value in proposal["context"].items())
                        for entry in record["reviews"]):
                    raise ValueError()
        if [p["request"] for p in proposals] != budget["inconsistent_requests"]:
            raise ValueError()
        _validate_reask(record, stage)
        if stage == "drafted":
            return
        if stage == "locked":
            if (not prepared.get("locked") or candidate is not None or prepared.get("candidate") is not None
                    or record.get("outcome") != "locked" or record["reviews"]
                    or any(p["disposition"] != "discarded_context" for p in proposals)):
                raise ValueError()
            _context(prepared, record["policy_hash"])
            return
        waiting = [p for p in proposals if p["disposition"] == "pending"]
        if len(waiting) > 1:
            raise ValueError()
        if waiting:
            if (stage != "verify" or waiting[0]["candidate_after_hash"] != digest(candidate)
                    or waiting[0]["context"] != _context(prepared, record["policy_hash"])
                    or any(entry["candidate_hash"] == waiting[0]["candidate_after_hash"]
                           and entry.get("request", 0) > waiting[0]["request"] for entry in record["reviews"])):
                raise ValueError()
        if "pending_specialist_wave" in record:
            wave = record["pending_specialist_wave"]
            correction = budget["validation_reask"]
            base_keys = {"trigger", "candidate_hash", "context", "failed_specialist", "completed"}
            multi_keys = base_keys | {"pending_specialists"}
            has_multi = isinstance(wave, dict) and set(wave) == multi_keys
            if (stage != "verify" or not _is_specialist_record(record)
                    or correction is None
                    or not isinstance(wave, dict)
                    or set(wave) not in (base_keys, multi_keys)
                    or wave["trigger"] != correction["trigger"]
                    or wave["candidate_hash"] != digest(candidate)
                    or wave["context"] != _context(prepared, record["policy_hash"])
                    or wave["failed_specialist"] not in review.SPECIALISTS
                    or not isinstance(wave["completed"], list)):
                raise ValueError()
            comp_specs = [c.get("specialist") for c in wave["completed"] if isinstance(c, dict)]
            if len(comp_specs) != len(wave["completed"]) or len(set(comp_specs)) != len(comp_specs):
                raise ValueError()
            if has_multi:
                pend_specs = wave["pending_specialists"]
                if (not isinstance(pend_specs, list)
                        or any(s not in review.SPECIALISTS for s in pend_specs)
                        or len(set(pend_specs)) != len(pend_specs)
                        or wave["failed_specialist"] in pend_specs
                        or wave["failed_specialist"] in comp_specs
                        or set(comp_specs) & set(pend_specs)
                        or set(comp_specs) | {wave["failed_specialist"]} | set(pend_specs) != set(review.SPECIALISTS)):
                    raise ValueError()
            elif comp_specs != [s for s in review.SPECIALISTS if s != wave["failed_specialist"]]:
                raise ValueError()
            other_requests = _other_active_requests(record, proposals)
            wave_reqs: list[int] = []
            max_comp_req = budget["reserved"] if has_multi else wave["trigger"] - 1
            for comp in wave["completed"]:
                if (not isinstance(comp, dict) or set(comp) != {"specialist", "request", "result"}
                        or type(comp["request"]) is not int or not 1 <= comp["request"] <= max_comp_req
                        or comp["request"] in other_requests):
                    raise ValueError()
                review.validate_review(comp["result"], prepared["packet"],
                                       update=prepared.get("mode") == "update", coverage=prepared.get("coverage"))
                wave_reqs.append(comp["request"])
            if len(set(wave_reqs)) != len(wave_reqs):
                raise ValueError()
        if "pending_hold" in record:
            if (stage != "verify" or record["pending_hold"] != "specialist_budget"
                    or record.get("specialists") != len(review.SPECIALISTS)
                    or budget["reserved"] < req_budget.max_requests
                    or "pending_specialist_wave" in record):
                raise ValueError()
        if "recovered_specialist_wave" in record and (
            stage not in {"verify", "routed", "held"}
            or (stage == "held" and record.get("hold_code") not in {"model_hold", "repeat_hold"})
            or "pending_specialist_wave" in record
        ):
            raise ValueError()
        _validate_candidate_path(record, stage, candidate, prepared, allow_cached=allow_cached)
    except (ValueError, TypeError, KeyError, AttributeError, review.ReviewError):
        raise AnalysisError("Saved review proposal state is damaged", code="app.damaged_job") from None


def _validate_candidate_path(record, stage, candidate, prepared, *, allow_cached):
    """Reconstruct the exact edited text; removing a pending flag cannot bless it."""
    context = _context(prepared, record["policy_hash"])
    mode = prepared.get("mode", "story")
    current = prepared.get("candidate", record.get("candidate"))
    cur_hash = digest(current)
    expected_stage, trusted, seen = "review", [], {cur_hash}
    last_action, last_value = None, None
    events = _active_events(record)
    if (any(type(number) is not int or not 1 <= number <= record["request_budget"]["reserved"] for number, _, _ in events)
            or len({number for number, _, _ in events}) != len(events)):
        raise ValueError()
    for _, proposal, entry in sorted(events, key=lambda value: value[0]):
        if proposal:
            if (entry["context"] != context or entry["stage"] != expected_stage
                    or entry["mode"] != mode or entry["candidate_before_hash"] != cur_hash):
                raise ValueError()
            if entry["candidate_after_hash"] is not None:
                after = review.apply_repair(current, entry["repair"], update=entry["mode"] == "update", packet=prepared.get("packet"))
                after_hash = digest(after)
                if (after_hash != entry["candidate_after_hash"]
                        or entry["changed_fields"] != sorted(key for key in current if after.get(key) != current[key])):
                    raise ValueError()
            if entry["accepted"]:
                if (_literal_tag(prepared) or after_hash in seen
                        or not _allowed_proposal(current, after, prepared, entry["repair"])):
                    raise ValueError()
                current, cur_hash, expected_stage = after, after_hash, "verify"
                seen.add(cur_hash)
        else:
            if (_entry_stage(entry) != expected_stage or entry["candidate_hash"] != cur_hash
                    or any(entry.get(key) != value for key, value in context.items())):
                raise ValueError()
            trusted.append(entry)
            action, value = _next_step(trusted, current, prepared, specialists=record.get("specialists", 1))
            last_action, last_value = action, value
            if action in {"verify", "repair", "tiebreak"}:
                val_hash = digest(value)
                if val_hash != cur_hash and val_hash in seen:
                    expected_stage = "held"
                else:
                    current, cur_hash, expected_stage = value, val_hash, action
                    seen.add(cur_hash)
            else:
                expected_stage = OUTCOME_STAGES[action]
    if (cur_hash != digest(candidate)
            or (not allow_cached and digest(record.get("candidate")) != digest(candidate))):
        raise ValueError()
    # A zero-call cache hit records its validated proof separately from the
    # current chain. It does not manufacture current-chain reviewer requests.
    cached_terminal = False
    if stage in {"approved", "skipped"} or "approval" in record:
        key = _approval_key(candidate, context, record["policy_hash"])
        if record.get("approval_key") != key:
            raise ValueError()
        if "approval" in record:
            proof = record["approval"]
            proof_stage = stage
            if stage == "held" and (
                record.get("hold_code") in review.final_holds(candidate, prepared)
                or (record.get("hold_code") == "repeat_hold" and bool(review.final_holds(candidate, prepared)))
            ):
                proof_stage = "approved"
            if (not allow_cached or proposal_needs_check(record) or proof_stage not in {"approved", "skipped"}
                    or record.get("outcome") != stage or not isinstance(proof, dict)
                    or proof.get("policy_hash") != record["policy_hash"] or proof.get("approval_key") != key
                    or proof.get("outcome") != proof_stage):
                raise ValueError()
            validate_review_state(proof, proof_stage, candidate, prepared, allow_cached=False)
            cached_terminal = True
    # A completed approval may now hit a final guard. Its validated receipt
    # still lets the normal cache path record that hold without a model call.
    guarded_approval = (stage == "approved" and expected_stage == "held" and last_action == "hold"
                        and last_value[0] == "final_check")
    merged_handoff = (stage == "routed" and expected_stage in {"approved", "skipped"}
                      and record.get("merged_duplicate") == prepared.get("story_id")
                      and (agreed := _agreed_same_story(trusted)) is not None
                      and agreed == record.get("routed_to")
                      and _can_auto_merge_review(candidate, prepared, trusted[-1]["result"]))
    recovered_route = False
    recovered_hold = False
    if stage in {"verify", "routed", "held"} and "recovered_specialist_wave" in record:
        if (
            "pending_specialist_wave" not in record
            and record.get("specialists") == len(review.SPECIALISTS)
            and expected_stage == "verify"
            and any(p.get("reask_response") and not p.get("accepted") and p.get("context") == context
                    for p in record.get("untrusted_proposals", ()))
        ):
            recomputed_target = _validated_recovered_specialist_target(record, current, prepared, context)
            if stage == "verify":
                recovered_hold = True
            elif stage == "routed" and isinstance(record.get("routed_to"), str):
                recovered_route = recomputed_target is not None and record["routed_to"] == recomputed_target
            elif stage == "held" and record.get("hold_code") in {"model_hold", "repeat_hold"}:
                recovered_hold = recomputed_target is None
    if stage == "routed" and last_action == "route" and record.get("routed_to") != last_value:
        raise ValueError()
    if (stage != expected_stage and not guarded_approval and not cached_terminal and not merged_handoff
            and not recovered_route and not recovered_hold
            and not (stage == "held" and record.get("hold_code") in {"missing_sources", "repeat_hold", "specialist_budget"})):
        raise ValueError()


def _literal_tag(prepared):
    payload = json.loads(prepared["row"]["payload"])
    if payload.get("tag_enriched") is True:
        return False
    kind = payload.get("kind") if prepared.get("mode") == "update" else prepared["payload"]["editorial_kind"]
    return kind == "tag"


def _allowed_proposal(before, after, prepared, repair):
    """Check proposed labels without reclassifying read-only update context."""
    update = prepared.get("mode") == "update"
    try:
        candidate_mod.validate_approved(before, after, "update" if update else "story")
    except candidate_mod.ReviewRequired:
        return False
    update_sources = (before.get("updates") or [{}])[-1].get("sources") if update else None
    limits = review.repair_limits(
        prepared["packet"], prepared.get("coverage"), update=update,
        candidate_sources=before.get("sources"), update_sources=update_sources,
    )
    return review.within_label_limits(repair, limits) and (update or review.within_label_limits(after, limits))


def _seen_candidates(record, candidate, prepared):
    context = _context(prepared, record["policy_hash"])
    return {digest(candidate), *(entry["candidate_hash"] for entry in record["reviews"]),
            *(value for proposal in record.get("untrusted_proposals", [])
              if proposal["context"] == context and proposal["disposition"] != "discarded_context"
              for value in (proposal["candidate_before_hash"], proposal["candidate_after_hash"]) if value)}


def recovery_status(record):
    """Report protocol failures separately from legitimate final review decisions."""
    proposals = record.get("untrusted_proposals", [])
    terminal = record.get("outcome") in {"approved", "skipped", "held", "locked", "routed"}
    unresolved = bool(proposals) and (proposal_needs_check(record) or not terminal
        or record.get("hold_code") in {"unusable_repair", "repeated_repair", "repairs_exhausted", "release_labels"})
    return {"raw_inconsistency_count": len(proposals), "accepted_proposal_count": sum(p["accepted"] for p in proposals),
            "unresolved_inconsistency": unresolved}


def _new_validation_reask(trigger: int) -> dict:
    return {"trigger": trigger, "attempts": [], "response": None, "transport_failed": False}


def _untrusted_proposal_event(request_num: int, stage: str, mode: str, before_hash: str, context: dict, *,
                              reask_trigger: bool = False, reask_response: bool = False) -> dict:
    return {
        "error": review.INCONSISTENT_VERDICT,
        "request": request_num,
        "stage": stage,
        "mode": mode,
        "candidate_before_hash": before_hash,
        "candidate_after_hash": None,
        "context": context,
        "changed_fields": [],
        "repair": None,
        "accepted": False,
        "disposition": "unusable",
        "reask_trigger": reask_trigger,
        "reask_response": reask_response,
    }


def _handle_inconsistent_review(stage, candidate, prepared, record, requests, failed, seen, waiting, *, correction, on_reask=None):
    """Record an inconsistent review reply and return ('verify', repaired) or ('reask', candidate)."""
    event = _untrusted_proposal_event(
        requests.state["reserved"], stage, prepared.get("mode", "story"), digest(candidate),
        _context(prepared, record["policy_hash"]), reask_response=correction,
    )
    requests.state["inconsistent_requests"].append(event["request"])
    record.setdefault("untrusted_proposals", []).append(event)
    try:
        if _literal_tag(prepared):
            event["disposition"] = "literal_tag"
            raise review.ReviewError("Literal tags cannot use untrusted edits")
        is_update = prepared.get("mode") == "update"
        proposed = review._repair_fields(failed.proposal, update=is_update)
        repaired = review.apply_repair(candidate, proposed, update=is_update, packet=prepared.get("packet"))
        event["candidate_after_hash"] = digest(repaired)
        event["changed_fields"] = sorted(key for key in candidate if repaired.get(key) != candidate[key])
        event["repair"] = proposed
        if not _allowed_proposal(candidate, repaired, prepared, event["repair"]):
            event["disposition"] = "labels"
            raise review.ReviewError("Untrusted edit exceeds packet label limits")
        if event["candidate_after_hash"] in seen:
            event["disposition"] = "repeated"
            raise review.ReviewError("Untrusted edit repeats a reviewed candidate")
    except review.ReviewError:
        if requests.state["validation_reask"] is None and requests.state["reserved"] < requests.max_requests:
            event["reask_trigger"] = True
            requests.state["validation_reask"] = _new_validation_reask(event["request"])
            if on_reask is not None:
                on_reask(event["request"])
            requests.persist()
            return "reask", candidate
        requests.persist()
        raise failed
    if waiting is not None:
        waiting["disposition"] = "superseded_unverified"
    event.update(accepted=True, disposition="pending")
    return "verify", repaired


def _record_review_and_step(
    record, candidate, prepared, entry: dict, *, waiting=None, seen=None, stage_label=None, specialists: int | None = None,
):
    if waiting is not None:
        if entry["stage"] != "verification" or entry["candidate_hash"] != waiting["candidate_after_hash"]:
            raise AnalysisError("Proposal verification identity changed", code="app.damaged_job")
        waiting["disposition"] = "checked_" + entry["result"]["verdict"]
    record["reviews"].append(entry)
    spec_count = record.get("specialists", 1) if specialists is None else specialists
    action, value = _next_step(record["reviews"], candidate, prepared, specialists=spec_count)
    if action in {"verify", "repair"} and digest(value) != digest(candidate):
        seen_set = _seen_candidates(record, candidate, prepared) if seen is None else seen
        if digest(value) in seen_set:
            label = stage_label or ("verification" if entry["stage"] == "verification" else "review")
            return "hold", (label, "repeated_repair")
    return action, value


def _issue_for_review(stage: str, candidate: dict, prepared: dict) -> str | None:
    if stage == "repair":
        return review.RELEASE_ISSUE
    bad_role = review.has_unsubstantiated_developer_role(
        candidate, prepared["packet"], update=prepared.get("mode") == "update",
    )
    return review.developer_role_issue(bad_role) if bad_role is not None else None


def advance_review(reviewer, stage, candidate, prepared, record, requests):
    """Runtime and evaluation share the same untrusted-proposal transition.

    An untrusted edit still requires its fresh verification. A validation
    correction keeps the current stage and candidate; invalid criteria never
    become a disagreement anchor.
    """
    validate_review_state(record, stage, candidate, prepared)
    correction = _pending_reask(record, stage, candidate, prepared)
    seen = _seen_candidates(record, candidate, prepared)
    waiting = pending_proposal(record)
    before, failed = requests.actual, None
    try:
        result = reviewer.review(candidate, prepared["packet"], coverage=prepared["coverage"],
                                 verification=stage in {"verify", "tiebreak"},
                                 issue=_issue_for_review(stage, candidate, prepared),
                                 on_request=requests.callback(correction=correction),
                                 **({"validation_error": review.INCONSISTENT_VERDICT} if correction else {}),
                                 **({"update": True} if prepared.get("mode") == "update" else {}),
                                 **({"tiebreaker": True}
                                    if stage == "tiebreak" and supports_kwarg(reviewer.review, "tiebreaker")
                                    else {}))
    except review.InconsistentReview as exc:
        if requests.actual == before:
            raise
        failed = exc
    if correction and requests.state["validation_reask"]["response"] != requests.state["reserved"]:
        raise AnalysisError("Validation response was not observed", code="app.damaged_job")
    if failed is not None:
        outcome = _handle_inconsistent_review(
            stage, candidate, prepared, record, requests, failed, seen, waiting, correction=correction,
        )
        if outcome[0] == "reask":
            # The correction keeps this exact stage and candidate. Invalid
            # criteria are still absent from the trusted review history.
            return advance_review(reviewer, stage, candidate, prepared, record, requests)
        # The caller persists this audit, exact candidate and verify stage before
        # requesting its next step. No invalid reply is appended to reviews.
        return outcome
    entry = {"stage": "verification" if stage in {"verify", "tiebreak"} else "review",
             **({"issue": "release_labels"} if stage == "repair" else {}),
             **({"tiebreaker": True} if stage == "tiebreak" else {}),
             **({"reask_response": True} if correction else {}),
             "candidate_hash": digest(candidate), "request": requests.state["reserved"], "result": result,
             **_context(prepared, record["policy_hash"])}
    return _record_review_and_step(
        record, candidate, prepared, entry, waiting=waiting, seen=seen,
        stage_label="verification" if stage in {"verify", "tiebreak"} else "review",
    )


def _verified(reviews) -> bool:
    """Whether the latest review is a fresh verification that passed every factual criterion and cites a source."""
    criteria = reviews[-1]["result"]["criteria"] if reviews and reviews[-1]["stage"] == "verification" else None
    return bool(criteria and criteria["source_support"]["source_refs"]) and all(
        check["outcome"] == "pass" for name, check in criteria.items() if name not in review.EDITORIAL_CRITERIA)


def _ignore_at_gate(store, row: dict, observed: str, error: str, code: str, *,
                    clear_story: bool = False, verified_pending: bool = False, before_log=None, **details) -> str:
    def _apply() -> str:
        if not verified_pending:
            store.require_pending_item(row, "Source item changed before gate skip")
        story_clause = ",story_id=NULL" if clear_story else ""
        if not store.db.execute(
            f"""UPDATE items SET status='ignored'{story_clause},next_attempt_at=NULL,last_error=?
                WHERE id=? AND content_hash=? AND status='pending'""",
            (error, row["id"], row["content_hash"]),
        ).rowcount:
            return "stale"
        store.db.execute("DELETE FROM review_jobs WHERE item_id=?", (row["id"],))
        if before_log is not None:
            before_log()
        decisions.record(store.db, row["id"], code, observed, **details)
        return "ignored"

    if verified_pending:
        return _apply()
    try:
        with store.db:
            return _apply()
    except candidate_mod.StaleCandidate:
        return "stale"


def _attach_item(store, row: dict, draft: dict, writer_key: str, routed_record: dict, observed: str,
                 target_id: str, note: str, *, require_unmapped: bool = False) -> None:
    guard = " AND story_id IS NULL" if require_unmapped else ""
    updated = store.db.execute(
        f"""UPDATE items SET status='pending',story_id=?,attempts=0,rejections=0,
            next_attempt_at=NULL,last_error=?
            WHERE id=? AND content_hash=? AND status='pending'{guard}""",
        (target_id, note, row["id"], row["content_hash"]),
    ).rowcount
    if updated != 1:
        raise candidate_mod.StaleCandidate("Source item changed before routing")
    store.record_analysis(row, draft, writer_key, observed, review_record=routed_record)
    _save_handoff(store, row, routed_record, observed)


def _hold(store, row, draft, writer_key, record, observed, stage, reason):
    """One semantic hold is terminal; only source change/operator retry requeues."""
    record.pop("pending_specialist_wave", None)
    record.pop("pending_hold", None)
    record.update(outcome="held", hold_code=reason, hold_reason=HOLDS[reason],
                  verified_facts=not proposal_needs_check(record) and _verified(record["reviews"]))
    with store.db:
        store.require_pending_item(row, "Source item changed before hold completed")
        if not store.db.execute("""UPDATE items SET status='rejected',attempts=attempts+1,
            rejections=MAX(rejections,3),next_attempt_at=NULL,last_error=?
            WHERE id=? AND content_hash=? AND status='pending'""",
            ("Final review held: " + HOLDS[reason], row["id"], row["content_hash"])).rowcount:
            raise candidate_mod.StaleCandidate("Source item changed before hold completed")
        store.record_analysis(row, draft, writer_key, observed, review_record=record)
        set_job_stage(store.db, row["id"], "held", record, observed)
        decisions.record(store.db, row["id"], f"held.{stage}.{reason}", observed, review=record)


def _route(store, row, draft, writer_key, record, observed, target, _stage=None) -> str:
    """Attach an unmapped item to `target` once and clear its standalone draft for update review."""
    with store.db:
        store.require_pending_item(row, "Source item changed before routing")
        found = store.db.execute(
            """SELECT CASE WHEN typeof(s.payload)='text' THEN CAST(s.payload AS BLOB) END AS payload
               FROM stories s LEFT JOIN editorial_controls e ON e.story_id=s.id
               WHERE s.id=? AND COALESCE(e.retracted,0)=0""",
            (target,),
        ).fetchone()
        target_payload = saved_object(found["payload"] if found else None)
        if (
            target_payload is None
            or target_payload.get("origin") == "network-health"
            or editorial.retired(store.db, story_id=target) is not None
        ):
            raise candidate_mod.StaleCandidate("Target story changed before routing")
        routed_record = {**record, "outcome": "routed", "routed_to": target}
        _attach_item(store, row, draft, writer_key, routed_record, observed,
                     target, candidate_mod.UNVERIFIED_ROUTE, require_unmapped=True)
        record.update(outcome="routed", routed_to=target)
        return "routed"


def _try_auto_merge(config, store, pair: tuple[str, str], *, propagate: bool,
                    prepared: dict | None = None, draft: dict | None = None,
                    writer_key: str | None = None, record: dict | None = None,
                    observed: str | None = None) -> bool:
    dup_id, survivor_id = pair

    def _guard(db) -> None:
        if propagate:
            candidate_mod.verify_prepared_binding(db, prepared)
        if _auto_merge_pair(store, dup_id, survivor_id) != pair:
            raise candidate_mod.StaleCandidate("Duplicate stories changed before automatic merge")

    if propagate:
        routed_record = {**record, "candidate": record.get("candidate", prepared["candidate"]), "outcome": "routed", "routed_to": survivor_id, "merged_duplicate": dup_id}
        complete = lambda _db: _attach_item(
            store, prepared["row"], draft, writer_key, routed_record, observed,
            survivor_id, "Attached to survivor story after duplicate merge",
        )
    else:
        complete = None
    try:
        editorial.merge(
            store.db, dup_id, survivor_id,
            reason="Combined duplicate coverage of the same event",
            base_url=config["site"]["base_url"],
            observed=now_iso(),
            automatic=True,
            _guard=_guard,
            _complete=complete,
        )
    except (candidate_mod.StaleCandidate, editorial.RetiredStory):
        if propagate:
            raise
        return False
    except ValueError:
        return False
    if propagate:
        record.update(candidate=routed_record["candidate"], outcome="routed", routed_to=survivor_id, merged_duplicate=dup_id)
    return True


def _save_handoff(store, row, record, observed):
    """Keep the exact old proof and budget until the routed item is prepared again."""
    if not set_job_stage(store.db, row["id"], "routed", record, observed):
        raise AnalysisError("Review handoff has no durable job", code="app.damaged_job")


def _deterministic_skip(config, store, row, item, observed, *, existing=candidate_mod._UNSET) -> str | None:
    """Ignore quoted-only replies, housekeeping items, and covered duplicate GitLab issues before any model call."""
    coll = config.get('collection') or {} if isinstance(config, dict) else {}
    dirauth_users = coll.get('dirauth_gitlab_users')
    tor_core_users = coll.get('tor_core_gitlab_users')
    if existing is candidate_mod._UNSET:
        existing = candidate_mod.existing_story(store.db, row)
    if (
        _eval_deterministic_skip(
            store.db, item, existing, row=row, dirauth_users=dirauth_users, tor_core_users=tor_core_users
        )
        is None
    ):
        return None
    try:
        with store.db:
            current = store.require_pending_item(row, "Source item changed before deterministic gate skip")
            try:
                curr_item = json.loads(current["payload"])
            except (ValueError, TypeError):
                return "stale"
            curr_existing = candidate_mod.existing_story(store.db, current)
            hit = _eval_deterministic_skip(
                store.db, curr_item, curr_existing, row=current, dirauth_users=dirauth_users, tor_core_users=tor_core_users
            )
            if hit is None:
                return "stale"
            code, reason = hit
            return _ignore_at_gate(store, row, observed, reason, code, verified_pending=True)
    except candidate_mod.StaleCandidate:
        return "stale"


def _not_recent(config, store, row, item, observed, *, existing=candidate_mod._UNSET) -> str | None:
    """Ignore, before any model call, an item that would start a story from an old development."""
    raw_dirauth, raw_tor_core = _collection_users(config)
    dirauth_users = dirauth_user_set(raw_dirauth)
    tor_core_users = tor_core_user_set(raw_tor_core)
    if existing is candidate_mod._UNSET:
        existing = candidate_mod.existing_story(store.db, row)
    if _eval_recency_skip(store.db, row, item, existing=existing, dirauth_users=dirauth_users, tor_core_users=tor_core_users) is None:
        return None

    def _maybe_check_comments() -> None:
        if item.get('kind') == 'gitlab_issue' and 'comments_source_key' not in item:
            from .comments import request_check
            request_check(store.db, config, row, observed)

    try:
        with store.db:
            current = store.require_pending_item(row, "Source item changed before recency skip")
            try:
                curr_payload = json.loads(current["payload"])
                curr_story = candidate_mod.existing_story(store.db, current)
                skip_info = _eval_recency_skip(
                    store.db, current, curr_payload, existing=curr_story, dirauth_users=dirauth_users, tor_core_users=tor_core_users
                )
            except editorial.RetiredStory:
                raise
            except (ValueError, TypeError, KeyError):
                return "stale"
            if skip_info is None:
                return "stale"
            current_developed, skip_reason = skip_info
            if skip_reason == 'non_material_old_issue':
                reason = (
                    f"Not recent: issue published {curr_payload['published_at']} is over {OLD_ISSUE_DAYS} days "
                    f"before collection with no material recent comment (newest {current_developed})"
                )
                extra_detail = {"skip_reason": skip_reason}
            else:
                reason = f"Not recent: newest dated development {current_developed} is over {NEW_STORY_DAYS} days before collection"
                extra_detail = {}
            return _ignore_at_gate(
                store, row, observed, reason, 'skipped.gate.not_recent',
                verified_pending=True, before_log=_maybe_check_comments,
                developed_at=current_developed, collected_at=current['last_seen'], **extra_detail,
            )
    except candidate_mod.StaleCandidate:
        return "stale"


def process_item(config, store, row, writer, reviewer, observed=None, *, allow_network=True,
                 parallel_verify=False, reviewer_factory=None, specialists: int = 1):
    """Resume writer → exact-candidate review → fresh verification of each approved or repaired text → commit.

    Transport errors leave the current stage durable and raise a retryable
    AnalysisError for the existing queue's backoff. An unusable reply keeps the
    stage too, but its AnalysisError counts toward the item's three failures, as
    a saved job that cannot be read does. next_step bounds the repairs; a hold
    marks the item rejected immediately.
    """
    if specialists not in (1, len(review.SPECIALISTS)):
        raise ValueError("specialists must be 1 or 3")
    observed = observed or now_iso()
    report = {"status": "pending", "writer_calls": 0, "review_calls": 0, "cache_hit": False}

    def _ignore_retired() -> dict:
        status_out = _ignore_at_gate(store, row, observed, "Retired story; never recreated",
                                     "skipped.gate.retired_story", clear_story=True)
        return {**report, "status": status_out}

    try:
        existing = candidate_mod.existing_story(store.db, row)
        if existing is None and editorial.retired(
                store.db, story_id=digest(row["cluster_key"])[:24], cluster_key=row["cluster_key"]) is not None:
            raise editorial.RetiredStory("Story is retired")
        job, saved_draft, saved_prepared, saved_record, same_source = _saved_job(store, row, config)
        item_payload = json.loads(row["payload"])
        skipped = _not_recent(config, store, row, item_payload, observed, existing=existing)
        if skipped:
            return {**report, "status": skipped}
        skipped_det = _deterministic_skip(config, store, row, item_payload, observed, existing=existing)
        if skipped_det:
            return {**report, "status": skipped_det}
        if existing is not None and candidate_mod.relation(json.loads(existing["payload"]), item_payload, store.db) == "citation":
            cited = store.add_citation(row, existing["id"], observed)
            return {**report, "status": cited["status"]}
        own_state, writer_item = candidate_mod.own_update_input(store.db, row, item_payload, existing=existing)
        if own_state == "skip":
            status_out = _ignore_at_gate(store, row, observed, "No new content after story update",
                                         "skipped.gate.no_new_content")
            return {**report, "status": status_out}
        policy = review.policy_hash(config)
        prior = candidate_mod.update_target(store.db, row, existing=existing)
    except editorial.RetiredStory:
        return _ignore_retired()
    except candidate_mod.StaleCandidate:
        return {**report, "status": "stale"}

    writer_best_of, writer_quote_digest = _writer_cache_options(writer)
    writer_metadata_impact = _writer_metadata_impact(writer)
    writer_key = cache_key(
        row, config["llm"], prior, best_of=writer_best_of, quote_digest=writer_quote_digest, item=writer_item,
        metadata_impact_pass=writer_metadata_impact,
    )
    locked_reuse = (job is not None and existing is not None and editorial.is_locked(store.db, existing["id"])
                    and same_source and saved_draft is not None)
    carry = None
    if (job is not None and job["policy_hash"] == policy and same_source
            and (job["writer_key"] != writer_key or job["stage"] == "routed")):
        carry = _carried_requests(saved_record)
    if job is not None and same_source and job["stage"] != "routed" and (job["writer_key"] == writer_key or locked_reuse):
        writer_key = job["writer_key"]
        draft, old, record = saved_draft, saved_prepared, saved_record
        prepared_at = job["prepared_at"]
    else:
        job, draft, old = None, None, None
        record = _new_record(row, **(carry or {}))
        prepared_at = observed
    prepared = None

    def _save_job(stg: str, *, env: bool = True, **kw) -> None:
        _save(store, row, writer_key, policy, stg, draft, prepared if env else None,
              record, observed, prepared_at=prepared_at, **kw)

    def _hold_item(stg: str, reason: str, **extra) -> dict:
        _hold(store, row, draft, writer_key, record, observed, stg, reason)
        return {**report, "status": "held", **extra}

    def _commit_decision(decision: str, key: str, *, fresh: bool = False, **extra) -> dict:
        record["outcome"] = OUTCOME_STAGES[decision]
        receipt = None
        if fresh:
            record.update(candidate=candidate, approval_key=key)
            receipt_result = (
                record["reviews"][-1]["result"]
                if record["reviews"][-1]["result"]["verdict"] == decision
                else next(
                    (entry["result"] for entry in reversed(record["reviews"]) if entry["result"]["verdict"] == decision),
                    None,
                )
                if decision == "skip"
                else None
            )
            if decision == "skip" and receipt_result is None:
                last_res = record["reviews"][-1]["result"]
                if any(last_res["criteria"][name]["outcome"] == "fail" for name in review.EDITORIAL_CRITERIA):
                    receipt_result = {
                        **last_res,
                        "verdict": "skip",
                        "same_story": None,
                        "repair": None,
                        "model_verdict": last_res["verdict"],
                    }
            if decision == "skip" and receipt_result is not None and receipt_result.get("same_story") is not None:
                receipt_result = {**receipt_result, "same_story": None}
            if receipt_result is not None:
                receipt = (key, digest(candidate), prepared["source_hash"], policy, prepared["binding_hash"],
                           strict_json(receipt_result), strict_json(record), observed, observed)
        _save_job(record["outcome"], approval_key=key, approval_receipt=receipt)
        committed = store.commit_candidate(prepared, candidate, writer_key, now_iso(), approval_key=key,
                                           policy_hash=policy, review_record=record, decision=decision)
        return {**report, "status": committed["status"], **extra}

    try:
        if draft is None:
            is_literal_tag = item_payload["kind"] == "tag" and item_payload.get("tag_enriched") is not True
            if not allow_network and not is_literal_tag:
                return {**report, "status": "deferred"}
            report["writer_calls"] += not is_literal_tag
            draft = writer.analyze(writer_item) if prior is None else writer.analyze(writer_item, prior=prior)
            record["writer"] = {"key": writer_key}  # The draft itself is saved in the job, then in analyses.
            if getattr(writer, "clears", 0):  # writer validation cleared the draft's impact sentence
                record["writer"]["clears"] = writer.clears  # kept until an operator retry resets the record
            _save_job("drafted", env=False)
        prepared = _prepare(store, config, row, draft, prepared_at)
        same = (
            old is not None
            and job["policy_hash"] == policy
            and all(old[k] == prepared[k] for k in ("candidate_hash", "source_hash", "binding_hash"))
            and dirauth_user_set(old.get("dirauth_users")) == dirauth_user_set(prepared.get("dirauth_users"))
            and tor_core_user_set(old.get("tor_core_users")) == tor_core_user_set(prepared.get("tor_core_users"))
        )
        stage = job["stage"] if same else "review"
        fresh_prepared = {
            key: prepared[key]
            for key in ("mode", "candidate", "packet", "coverage", "candidate_hash", "source_hash", "coverage_hash",
                        "binding_hash", "dirauth_users", "tor_core_users")
            if key in prepared
        }
        fresh = _new_record(row, record["writer"], policy_hash=policy, prepared=fresh_prepared)
        # A coverage change invalidates old reviews, not the request budget of
        # this source revision and policy. Explicit operator retry starts afresh.
        if (job is not None and job["policy_hash"] == policy) or carry is not None:
            fresh.update(_carried_requests(record))
        record = record if same else fresh
        candidate = record.get("candidate", prepared["candidate"])
        validate_review_state(record, stage, candidate, prepared)
        _save_job(stage, approval_key=job["approval_key"] if same else None)
        if prepared.get("locked"):
            record["outcome"] = "locked"
            store.commit_candidate(prepared, prepared["candidate"], writer_key, now_iso(), review_record=record)
            return {**report, "status": record["outcome"]}
        if prepared["packet"]["missing_sources"]:
            return _hold_item("gate", "missing_sources")
        if stage == "held":
            # The same candidate held before: a source reverted to a held revision,
            # or an item was requeued without reset_review_work. Do not review it again.
            return _hold_item("gate", "repeat_hold")
        effective_specialists = max(
            specialists,
            record.get("specialists", 1) if isinstance(record.get("specialists"), int) else 1,
        )
        key = _approval_key(candidate, prepared, policy)
        cached = None if proposal_needs_check(record) else store.db.execute(
            """SELECT CASE WHEN typeof(result_json)='text' THEN CAST(result_json AS BLOB) END AS result_blob,
               CASE WHEN typeof(review_record_json)='text' THEN CAST(review_record_json AS BLOB) END AS record_blob
               FROM review_approvals WHERE key=?""",
            (key,),
        ).fetchone()
        cached_proof = None
        cached_verdict = None
        if cached is not None:
            try:
                raw_verdict, proof = saved_object(cached["result_blob"]), saved_object(cached["record_blob"])
                if raw_verdict is None or proof is None:
                    raise ValueError()
                verdict = review.validate_review(raw_verdict, prepared["packet"],
                                                 update=prepared.get("mode") == "update", coverage=prepared["coverage"])
                eff_auth = effective_authority(item_payload, prepared.get("dirauth_users"), prepared.get("tor_core_users"))
                mandatory_skip = (
                    verdict["verdict"] == "skip"
                    and mandatory_news_rule({**item_payload, "authority": eff_auth}) is not None
                    and verdict["criteria"]["new_information"]["outcome"] == "pass"
                )
                if (proof.get("policy_hash") != policy
                        or verdict["verdict"] not in {"approve", "skip"} or verdict.get("same_story") is not None
                        or mandatory_skip):
                    raise ValueError()
                validate_review_state(proof, OUTCOME_STAGES[verdict["verdict"]], candidate, prepared, allow_cached=False)
            except (AnalysisError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
                with store.db:
                    store.db.execute("DELETE FROM review_approvals WHERE key=?", (key,))
            else:
                if _has_specialist_evidence(proof, digest(candidate), effective_specialists, verdict_name=verdict["verdict"]):
                    cached_proof = proof
                    cached_verdict = verdict
        if cached_proof is not None and cached_verdict is not None:
            record["approval"] = cached_proof
            record["approval_key"] = key
            if cached_verdict["verdict"] == "approve" and (held := review.final_holds(candidate, prepared)):
                return _hold_item("final_check", held[0], cache_hit=True)
            return _commit_decision(cached_verdict["verdict"], key, cache_hit=True)
        if (
            stage == "approved"
            and not proposal_needs_check(record)
            and not record.get("pending_hold")
            and record.get("outcome") == "approved"
            and record.get("approval_key") == key
            and job["approval_key"] == key
            and _has_specialist_evidence(record, digest(candidate), effective_specialists, verdict_name="approve")
            and record.get("reviews")
            and record["reviews"][-1]["result"]["verdict"] != "approve"
            and mandatory_news_rule({
                **item_payload,
                "authority": effective_authority(item_payload, prepared.get("dirauth_users"), prepared.get("tor_core_users")),
            }) is not None
            and _next_step(record["reviews"], candidate, prepared, specialists=record.get("specialists", 1)) == ("approve", candidate)
        ):
            if held := review.final_holds(candidate, prepared):
                return _hold_item("final_check", held[0])
            return _commit_decision("approve", key)
        if stage in {"approved", "skipped"}:  # without a usable receipt, review the writer's draft again
            stage, candidate, record = "review", prepared["candidate"], fresh
        if effective_specialists > 1 and record.get("specialists") != effective_specialists:
            upgrade_at = record["request_budget"]["reserved"]
            if (
                (stage == "tiebreak" or any(entry.get("tiebreaker") for entry in record["reviews"]))
                and not any(entry.get("specialists") for entry in record["reviews"])
            ):
                stage, candidate, record = "review", prepared["candidate"], fresh
            if upgrade_at > 0 and "specialist_upgrade_at" not in record:
                record["specialist_upgrade_at"] = upgrade_at
            record["specialists"] = effective_specialists
        requests = ReviewRequests(record, lambda: _save_job(stage), specialists=effective_specialists)

        def _enter_verify() -> None:
            nonlocal stage
            stage = "verify"
            record["candidate"] = candidate

        needed_initial = (len(review.SPECIALISTS) + 2) if effective_specialists > 1 else 3
        use_parallel = (
            parallel_verify
            and stage == "review"
            and not record["reviews"]
            and allow_network
            and reviewer_factory is not None
            and requests.state["reserved"] + needed_initial <= requests.max_requests
            and not proposal_needs_check(record)
            and not record.get("pending_hold")
        )
        while True:
            if not allow_network:
                return {**report, "status": "deferred"}
            try:
                if use_parallel:
                    use_parallel = False
                    action, value = _parallel_initial_review(
                        reviewer_factory, candidate, prepared, record, requests,
                        on_verify=_enter_verify,
                        save_verify=lambda: _save_job("verify"),
                        specialists=effective_specialists,
                        reviewer=reviewer,
                    )
                elif effective_specialists > 1 and stage == "verify":
                    if "recovered_specialist_wave" in record:
                        target_id = _validated_recovered_specialist_target(
                            record, candidate, prepared, _context(prepared, policy),
                        )
                        action, value = (
                            ("route", target_id)
                            if target_id is not None
                            else ("hold", ("verification", "model_hold"))
                        )
                    else:
                        action, value = _step_specialist_verify(
                            reviewer_factory, reviewer, candidate, prepared, record, requests,
                            specialists=effective_specialists, parallel_verify=parallel_verify,
                        )
                else:
                    action, value = advance_review(reviewer, stage, candidate, prepared, record, requests)
            except review.ReviewLimitReached as exc:
                with store.db:
                    store.require_pending_item(row, "Source item changed before review limit rejection")
                    store.reject(row["id"], str(exc), "failed." + exc.code, observed)
                raise
            finally:
                report["review_calls"] = requests.actual
            if action == "route":
                record["candidate"] = candidate
                status_out = _route(store, row, draft, writer_key, record, observed, value)
                return {**report, "status": status_out}
            if action == "hold":
                if value == ("verification", "specialist_budget") and (waiting := pending_proposal(record)) is not None:
                    waiting["disposition"] = "superseded_unverified"
                return _hold_item(*value)
            if action in {"approve", "skip"}:
                agreed_same = _agreed_same_story(record["reviews"]) if prepared["coverage"].get("prior_story") is not None else None
                agreed_dup = _auto_merge_pair(store, prepared["story_id"], agreed_same) if agreed_same else None
                if (
                    agreed_dup is not None
                    and agreed_dup[0] == prepared["story_id"]
                    and _can_auto_merge_review(candidate, prepared, record["reviews"][-1]["result"])
                    and _try_auto_merge(
                        config, store, agreed_dup, propagate=True, prepared=prepared,
                        draft=draft, writer_key=writer_key, record=record, observed=observed,
                    )
                ):
                    return {**report, "status": "routed"}
                out = _commit_decision(action, _approval_key(candidate, prepared, policy), fresh=True)
                if agreed_dup is not None:
                    _try_auto_merge(config, store, agreed_dup, propagate=False)
                return out
            stage, candidate = action, value  # the next review: a verification or a release-label repair
            record["candidate"] = candidate
            _save_job(stage)
    except CompletionDeferred:
        return {**report, "status": "deferred", "budget_reached": True}
    except editorial.RetiredStory:
        return _ignore_retired()
    except (candidate_mod.StaleCandidate, candidate_mod.ReviewRequired):
        return {**report, "status": "stale"}
    finally:
        _prune(store, MAX_APPROVALS)


