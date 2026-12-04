"""Specialist verification waves, parallel initial review, and consensus/budget helpers."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import sys
import threading
from typing import TYPE_CHECKING

from .. import review
from ..llm import AnalysisError, RequestObserver
from ..util import digest, supports_kwarg

if TYPE_CHECKING:
    from ..review_jobs import ReviewRequests


def _rg():
    rg = sys.modules.get("onionflash.review_gate")
    if rg is not None:
        return rg
    from .. import review_gate

    return review_gate


class _WorkerRequestObserver(RequestObserver):
    """Thread-safe in-memory request observer backed by a pre-reserved pool."""

    is_worker_pool = True

    def __init__(self, lock: threading.Lock, shared_used: list[int], max_pool: int):
        self._lock = lock
        self._shared_used = shared_used
        self._max_pool = max_pool
        self.used = 0
        self._can_refund = False

    def __call__(self, delta: int) -> None:
        with self._lock:
            if delta == 1:
                if self._shared_used[0] >= self._max_pool:
                    raise review.ReviewLimitReached("Review request budget exhausted")
                self._shared_used[0] += 1
                self.used += 1
                self._can_refund = True
            elif delta == -1 and self._can_refund:
                self._shared_used[0] -= 1
                self.used -= 1
                self._can_refund = False
            else:
                raise ValueError("Invalid review request accounting")

    def response_received(self) -> None:
        """Disallow post-response refunds once a completion response has been received."""
        with self._lock:
            self._can_refund = False

    def transport_failed(self) -> None:
        """Disallow refunds once a transport attempt has already been dispatched."""
        with self._lock:
            self._can_refund = False


def _writer_cache_options(writer) -> tuple[int, bool | None]:
    """Return `(best_of, quote_digest)` matching how `writer` builds drafts."""
    best_of = getattr(writer, "best_of", 1)
    if type(best_of) is not int or best_of < 1:
        best_of = 1
    quote_digest = True if getattr(writer, "quote_digest", None) is True else None
    return best_of, quote_digest


def _writer_metadata_impact(writer) -> bool:
    """Return whether `writer` explicitly runs the focused metadata and impact pass."""
    return getattr(writer, "metadata_impact_pass", False) is True


def _require_specialist_support(rev) -> None:
    if rev is None or not supports_kwarg(rev.review, "specialist"):
        raise TypeError("Reviewer does not accept required 'specialist' keyword argument")


def _invoke_reviewer(rev, close_after: bool, invoke):
    if close_after and hasattr(rev, "__enter__") and hasattr(rev, "__exit__"):
        with rev:
            return invoke()
    try:
        return invoke()
    finally:
        if close_after and hasattr(rev, "close"):
            rev.close()


def _call_reviewer_worker(reviewer_factory, candidate, prepared, obs: _WorkerRequestObserver, *,
                          is_verify: bool, specialist: str | None = None, close_worker: bool = True):
    rg = _rg()
    try:
        rev = reviewer_factory()
        kwargs = {
            "coverage": copy.deepcopy(prepared["coverage"]),
            "verification": is_verify,
            "on_request": obs,
            **({"update": True} if prepared.get("mode") == "update" else {}),
        }

        def _invoke():
            if specialist is not None:
                rg._require_specialist_support(rev)
                kwargs["specialist"] = specialist
            issue = rg._issue_for_review("verify" if is_verify else "review", candidate, prepared)
            if issue is not None and supports_kwarg(rev.review, "issue"):
                kwargs["issue"] = issue
            return rev.review(copy.deepcopy(candidate), copy.deepcopy(prepared["packet"]), **kwargs), None

        return rg._invoke_reviewer(rev, close_worker, _invoke)
    except Exception as exc:
        return None, exc


def _reask_specialist_worker(reviewer_factory, reviewer, candidate, prepared, requests, *, specialist: str):
    """Run one validation-reask call for the single failed specialist lens."""
    rg = _rg()
    obs = requests.callback(correction=True)
    close_after = reviewer_factory is not None
    rev = reviewer_factory() if close_after else reviewer
    kwargs = {
        "coverage": copy.deepcopy(prepared["coverage"]),
        "verification": True,
        "specialist": specialist,
        "validation_error": review.INCONSISTENT_VERDICT,
        "on_request": obs,
        **({"update": True} if prepared.get("mode") == "update" else {}),
    }

    def _invoke():
        rg._require_specialist_support(rev)
        issue = rg._issue_for_review("verify", candidate, prepared)
        if issue is not None and supports_kwarg(rev.review, "issue"):
            kwargs["issue"] = issue
        return rev.review(copy.deepcopy(candidate), copy.deepcopy(prepared["packet"]), **kwargs)

    try:
        res = rg._invoke_reviewer(rev, close_after, _invoke)
    except review.InconsistentReview as exc:
        return None, exc
    except Exception:
        reask = requests.state["validation_reask"]
        if reask is not None and reask["response"] is not None and requests.record.pop("pending_specialist_wave", None) is not None:
            requests.persist()
        raise
    if requests.state["validation_reask"]["response"] != requests.state["reserved"]:
        raise AnalysisError("Validation response was not observed", code="app.damaged_job")
    return res, None


def _specialist_request_numbers(base_offset: int, s_used_list: list[int], max_req: int) -> list[int]:
    running = base_offset
    req_nums: list[int] = []
    for used in s_used_list:
        running += used
        req_nums.append(max(1, min(max_req, running)))
    return req_nums


def _pending_specialist_wave_data(
    spec_results: list[dict], s_used_list: list[int], base_offset: int, trigger_req: int,
    failed_idx: int, cand_hash: str, ctx: dict,
    *, spec_req_overrides: dict[int, int] | None = None,
) -> dict:
    running = base_offset
    completed: list[dict] = []
    upper = max(1, trigger_req - 1)
    overrides = spec_req_overrides or {}
    for idx, (specialist, used, res) in enumerate(zip(review.SPECIALISTS, s_used_list, spec_results)):
        if idx == failed_idx:
            if failed_idx in overrides:
                running += used
            continue
        running += used
        override = overrides.get(idx)
        req_num = override if isinstance(override, int) and 1 <= override <= upper else max(1, min(upper, running))
        completed.append({"specialist": specialist, "request": req_num, "result": copy.deepcopy(res)})
    return {
        "trigger": trigger_req,
        "candidate_hash": cand_hash,
        "context": copy.deepcopy(ctx),
        "failed_specialist": review.SPECIALISTS[failed_idx],
        "completed": completed,
    }


def _finish_specialist_wave(by_spec: dict[str, tuple[int, dict]], candidate, prepared, record,
                            cand_hash: str, final_req: int, ctx: dict, waiting, *, reasked: bool):
    """Merge completed specialist replies into one trusted verification entry and choose next step."""
    rg = _rg()
    spec_results = [by_spec[spec][1] for spec in review.SPECIALISTS]
    merged = review.merge_specialist_verdicts(
        spec_results, candidate, prepared["packet"],
        update=prepared.get("mode") == "update", coverage=prepared["coverage"],
    )
    meta = [
        {
            "specialist": spec,
            "request": by_spec[spec][0],
            "verdict": by_spec[spec][1]["verdict"],
            "same_story": by_spec[spec][1].get("same_story"),
            "failed": [crit for crit in review.CRITERIA if by_spec[spec][1]["criteria"][crit]["outcome"] != "pass"],
        }
        for spec in review.SPECIALISTS
    ]
    ver_entry = {
        "stage": "verification",
        **({"reask_response": True} if reasked else {}),
        "candidate_hash": cand_hash,
        "request": final_req,
        "result": merged,
        "specialists": meta,
        **ctx,
    }
    return rg._record_review_and_step(record, candidate, prepared, ver_entry, waiting=waiting)


def _enter_specialist_budget_hold(record: dict, waiting: dict | None, requests: ReviewRequests):
    """Persist an explicit budget-hold transition so a resume completes the hold without calling `_pending_reask`."""
    record.pop("pending_specialist_wave", None)
    if waiting is not None:
        waiting["disposition"] = "superseded_unverified"
    record["pending_hold"] = "specialist_budget"
    requests.persist()
    return "hold", ("verification", "specialist_budget")


def _specialist_same_story_consensus(
    completed: list[dict], exc: review.InconsistentReview, candidate: dict, prepared: dict,
) -> str | None:
    """Return an agreed live recent story ID across completed specialists and an inconsistent reask."""
    rg = _rg()
    if prepared.get("mode", "story") != "story":
        return None
    prior_id, recent_ids, retracted_ids = review._coverage_ids(prepared.get("coverage"))
    if prior_id is not None or not recent_ids:
        return None
    if getattr(exc, "failed_criteria", ()) or any(
        comp["result"]["criteria"][crit]["outcome"] != "pass"
        for comp in completed
        for crit in review.FACTUAL_CRITERIA
    ):
        return None
    votes: dict[str, int] = {}
    recent_set = set(recent_ids)
    for comp in completed:
        res = comp["result"]
        if res["verdict"] == "hold":
            continue
        sid = res.get("same_story")
        if isinstance(sid, str) and sid in recent_set:
            votes[sid] = votes.get(sid, 0) + 1
        elif res["criteria"]["new_information"]["outcome"] == "fail":
            reason = res["criteria"]["new_information"]["reason"]
            named = [rid for rid in recent_ids if rid in reason]
            if len(named) == 1 and not any(r in reason for r in retracted_ids):
                votes[named[0]] = votes.get(named[0], 0) + 1
    exc_sid = getattr(exc, "same_story", None)
    if isinstance(exc_sid, str) and exc_sid in recent_set and getattr(exc, "consistent_routing", False):
        votes[exc_sid] = votes.get(exc_sid, 0) + 1
    top = [sid for sid, count in votes.items() if count >= 2]
    if len(top) != 1:
        return None
    target_id = top[0]
    probe = {"verdict": "approve", "same_story": target_id, "criteria": {"new_information": {"outcome": "pass"}}}
    return target_id if rg._can_route(candidate, prepared, probe, target_id) else None


def _validated_recovered_specialist_target(record: dict, candidate: dict, prepared: dict, context: dict) -> str | None:
    """Validate persisted specialist-wave recovery evidence and recompute its consensus `same_story` target."""
    rg = _rg()
    rec_wave = record.get("recovered_specialist_wave")
    expected_keys = {
        "candidate_hash", "context", "completed", "exc_same_story", "consistent_routing", "exc_failed_criteria",
    }
    if (
        not isinstance(rec_wave, dict)
        or set(rec_wave) != expected_keys
        or rec_wave["candidate_hash"] != digest(candidate)
        or rec_wave["context"] != context
        or not isinstance(rec_wave["completed"], list)
        or not (0 <= len(rec_wave["completed"]) < len(review.SPECIALISTS))
        or type(rec_wave["consistent_routing"]) is not bool
        or not isinstance(rec_wave["exc_failed_criteria"], list)
        or any(not isinstance(c, str) or c not in review.FACTUAL_CRITERIA for c in rec_wave["exc_failed_criteria"])
    ):
        raise ValueError()
    exc_sid = rec_wave["exc_same_story"]
    if exc_sid is not None and (
        not isinstance(exc_sid, str)
        or not review.STORY_ID_RE.fullmatch(exc_sid)
        or not rec_wave["consistent_routing"]
    ):
        raise ValueError()
    comp_specs = [comp.get("specialist") for comp in rec_wave["completed"] if isinstance(comp, dict)]
    if (
        len(comp_specs) != len(rec_wave["completed"])
        or len(set(comp_specs)) != len(comp_specs)
        or any(spec not in review.SPECIALISTS for spec in comp_specs)
    ):
        raise ValueError()
    proposals = record.get("untrusted_proposals", ())
    other_requests = (
        {e.get("request") for e in record.get("reviews", ())}
        | {p.get("request") for p in proposals if p.get("disposition") != "discarded_context"}
    )
    reserved = record["request_budget"]["reserved"]
    wave_reqs: list[int] = []
    for comp in rec_wave["completed"]:
        if (
            not isinstance(comp, dict)
            or set(comp) != {"specialist", "request", "result"}
            or type(comp["request"]) is not int
            or not 1 <= comp["request"] <= reserved
            or comp["request"] in other_requests
        ):
            raise ValueError()
        review.validate_review(
            comp["result"], prepared["packet"],
            update=prepared.get("mode") == "update", coverage=prepared.get("coverage"),
        )
        wave_reqs.append(comp["request"])
    if len(set(wave_reqs)) != len(wave_reqs):
        raise ValueError()
    exc_stub = review.InconsistentReview(
        same_story=exc_sid,
        consistent_routing=rec_wave["consistent_routing"],
        failed_criteria=tuple(rec_wave["exc_failed_criteria"]),
    )
    return rg._specialist_same_story_consensus(rec_wave["completed"], exc_stub, candidate, prepared)


def _recover_specialist_inconsistency(
    completed: list[dict], exc: review.InconsistentReview, candidate: dict, prepared: dict,
    record: dict, waiting: dict | None, *, cand_hash: str, ctx: dict,
):
    """Turn an unrecoverable specialist validation reask into a safe route or fail-closed model hold."""
    rg = _rg()
    if waiting is not None:
        waiting["disposition"] = "superseded_unverified"
    consistent_routing = bool(getattr(exc, "consistent_routing", False))
    exc_sid = getattr(exc, "same_story", None)
    exc_failed = [c for c in getattr(exc, "failed_criteria", ()) if c in review.FACTUAL_CRITERIA]
    record["recovered_specialist_wave"] = {
        "candidate_hash": cand_hash,
        "context": copy.deepcopy(ctx),
        "completed": copy.deepcopy(completed),
        "exc_same_story": exc_sid if (isinstance(exc_sid, str) and consistent_routing) else None,
        "consistent_routing": consistent_routing,
        "exc_failed_criteria": sorted(set(exc_failed)),
    }
    target_id = rg._specialist_same_story_consensus(completed, exc, candidate, prepared)
    if target_id is not None:
        return "route", target_id
    return "hold", ("verification", "model_hold")


def _run_pending_specialist_reasks(reviewer_factory, reviewer, candidate, prepared, record, requests,
                                   *, waiting=None, cand_hash: str, ctx: dict):
    """Drain all queued inconsistent specialists in `pending_specialist_wave`, up to budget."""
    rg = _rg()
    seen: set[str] | None = None
    while "pending_specialist_wave" in record:
        reask_state = requests.state["validation_reask"]
        if reask_state is not None and reask_state["response"] is not None:
            record.pop("pending_specialist_wave", None)
            if waiting is not None:
                waiting["disposition"] = "superseded_unverified"
            requests.persist()
            raise review.ReviewError("Validation correction did not yield a usable review")
        wave = record["pending_specialist_wave"]
        if requests.state["reserved"] >= requests.max_requests:
            return rg._enter_specialist_budget_hold(record, waiting, requests)
        trigger_req = wave["trigger"]
        failed_specialist = wave["failed_specialist"]
        completed_snapshot = list(wave.get("completed") or ())
        reask_res, reask_exc = rg._reask_specialist_worker(
            reviewer_factory, reviewer, candidate, prepared, requests,
            specialist=failed_specialist,
        )
        if reask_exc is not None:
            record.pop("pending_specialist_wave", None)
            if requests.state["reserved"] > trigger_req:
                if seen is None:
                    seen = rg._seen_candidates(record, candidate, prepared)
                try:
                    return rg._handle_inconsistent_review(
                        "verify", candidate, prepared, record, requests, reask_exc,
                        seen, waiting, correction=True,
                    )
                except review.InconsistentReview:
                    recovered = rg._recover_specialist_inconsistency(
                        completed_snapshot, reask_exc, candidate, prepared, record, waiting,
                        cand_hash=cand_hash, ctx=ctx,
                    )
                    requests.persist()
                    return recovered
            requests.persist()
            raise reask_exc
        reask_req = requests.state["reserved"]
        wave["completed"].append({
            "specialist": failed_specialist,
            "request": reask_req,
            "result": copy.deepcopy(reask_res),
        })
        remaining = list(wave.get("pending_specialists") or ())
        if not remaining:
            by_spec = {entry["specialist"]: (entry["request"], entry["result"]) for entry in wave["completed"]}
            record.pop("pending_specialist_wave", None)
            return rg._finish_specialist_wave(
                by_spec, candidate, prepared, record, cand_hash, reask_req, ctx, waiting, reasked=True,
            )
        if requests.state["reserved"] >= requests.max_requests:
            return rg._enter_specialist_budget_hold(record, waiting, requests)
        wave["failed_specialist"] = remaining[0]
        wave["pending_specialists"] = remaining[1:]
        requests.state["validation_reask"] = rg._new_validation_reask(trigger_req)
        requests.persist()
    raise AnalysisError("Pending specialist wave ended unexpectedly", code="app.damaged_job")


def _resume_specialist_reask(reviewer_factory, reviewer, candidate, prepared, record, requests):
    """Resume an interrupted specialist validation reask using saved sibling specialist replies."""
    rg = _rg()
    wave = record.get("pending_specialist_wave")
    cand_hash = digest(candidate)
    ctx = rg._context(prepared, record["policy_hash"])
    if not isinstance(wave, dict) or wave.get("candidate_hash") != cand_hash or wave.get("context") != ctx:
        raise AnalysisError("Validation correction wave changed", code="app.damaged_job")
    waiting = rg.pending_proposal(record)
    return rg._run_pending_specialist_reasks(
        reviewer_factory, reviewer, candidate, prepared, record, requests,
        waiting=waiting, cand_hash=cand_hash, ctx=ctx,
    )


def _concise_worker_retry(
    reviewer_factory,
    reviewer,
    candidate,
    prepared,
    requests,
    *,
    is_verify: bool,
    specialist: str | None = None,
):
    """Run one durable concise retry on the main thread when a parallel worker truncated."""
    rg = _rg()
    use_factory = reviewer_factory is not None
    rev = reviewer_factory() if use_factory else reviewer
    if rev is None or not supports_kwarg(rev.review, "concise_retry"):
        if use_factory and hasattr(rev, "close"):
            rev.close()
        return None, None
    if specialist is not None:
        rg._require_specialist_support(rev)
    kwargs = {
        "coverage": copy.deepcopy(prepared["coverage"]),
        "verification": is_verify,
        "on_request": requests.callback(),
        "concise_retry": True,
        **({"update": True} if prepared.get("mode") == "update" else {}),
    }
    if specialist is not None:
        kwargs["specialist"] = specialist
    issue = rg._issue_for_review("verify" if is_verify else "review", candidate, prepared)
    if issue is not None and supports_kwarg(rev.review, "issue"):
        kwargs["issue"] = issue

    def _invoke():
        return rev.review(copy.deepcopy(candidate), copy.deepcopy(prepared["packet"]), **kwargs)

    try:
        return rg._invoke_reviewer(rev, use_factory, _invoke), None
    except Exception as exc:
        return None, exc


def _resolve_specialist_wave(spec_outcomes, s_used_list: list[int], candidate, prepared, record, requests,
                             *, base_offset: int, cand_hash: str, ctx: dict, waiting=None,
                             on_non_inconsistent=None, reviewer_factory=None, reviewer=None):
    rg = _rg()
    outcomes = list(spec_outcomes)
    results = [r for r, _ in outcomes]
    excs = [e for _, e in outcomes]
    spec_req_overrides: dict[int, int] = {}

    def _is_non_inconsistent(idx: int, exc: Exception | None) -> bool:
        return exc is not None and (
            not isinstance(exc, review.InconsistentReview)
            or (s_used_list[idx] <= 0 and idx not in spec_req_overrides)
        )

    non_inconsistent = [(idx, exc) for idx, exc in enumerate(excs) if _is_non_inconsistent(idx, exc)]
    if non_inconsistent and all(getattr(exc, "code", None) == "review.truncated" for _, exc in non_inconsistent):
        for idx, orig_exc in list(non_inconsistent):
            if requests.state["reserved"] >= requests.max_requests:
                break
            retry_res, retry_exc = rg._concise_worker_retry(
                reviewer_factory, reviewer, candidate, prepared, requests,
                is_verify=True, specialist=review.SPECIALISTS[idx],
            )
            if retry_res is None and retry_exc is None:
                break
            results[idx] = retry_res
            excs[idx] = retry_exc
            spec_req_overrides[idx] = requests.state["reserved"]
        non_inconsistent = [(idx, exc) for idx, exc in enumerate(excs) if _is_non_inconsistent(idx, exc)]
    if non_inconsistent:
        if on_non_inconsistent is not None:
            on_non_inconsistent()
        else:
            requests.persist()
        raise non_inconsistent[0][1]

    inconsistent = [(idx, exc) for idx, exc in enumerate(excs)
                    if isinstance(exc, review.InconsistentReview) and (s_used_list[idx] > 0 or idx in spec_req_overrides)]
    if not inconsistent:
        max_req = requests.state["reserved"]
        raw_reqs = rg._specialist_request_numbers(base_offset, s_used_list, max_req)
        by_spec = {
            spec: (spec_req_overrides.get(idx, req), res)
            for idx, (spec, req, res) in enumerate(zip(review.SPECIALISTS, raw_reqs, results))
        }
        return rg._finish_specialist_wave(
            by_spec, candidate, prepared, record, cand_hash, max_req, ctx, waiting, reasked=False,
        )

    if len(inconsistent) == 1 and requests.state["validation_reask"] is None:
        if requests.state["reserved"] >= requests.max_requests:
            return rg._enter_specialist_budget_hold(record, waiting, requests)
        failed_idx, inc_exc = inconsistent[0]
        seen = rg._seen_candidates(record, candidate, prepared)
        spec_results = list(results)

        def _attach_pending_wave(trigger_req_num: int) -> None:
            record["pending_specialist_wave"] = rg._pending_specialist_wave_data(
                spec_results, s_used_list, base_offset, trigger_req_num, failed_idx, cand_hash, ctx,
                spec_req_overrides=spec_req_overrides,
            )

        step = rg._handle_inconsistent_review(
            "verify", candidate, prepared, record, requests, inc_exc,
            seen, waiting, correction=False, on_reask=_attach_pending_wave,
        )
        if step[0] == "verify":
            return step
        return rg._run_pending_specialist_reasks(
            reviewer_factory, reviewer, candidate, prepared, record, requests,
            waiting=waiting, cand_hash=cand_hash, ctx=ctx,
        )

    raw_reqs = rg._specialist_request_numbers(base_offset, s_used_list, requests.state["reserved"])
    wave_reqs = [spec_req_overrides.get(idx, req) for idx, req in enumerate(raw_reqs)]
    ordered_inconsistent = sorted(inconsistent, key=lambda pair: (wave_reqs[pair[0]], pair[0]))
    can_reask = requests.state["reserved"] < requests.max_requests
    trigger_pos = ordered_inconsistent[-1][0]
    mode = prepared.get("mode", "story")
    proposals = record.setdefault("untrusted_proposals", [])
    for idx, _exc in ordered_inconsistent:
        req_num = wave_reqs[idx]
        requests.state["inconsistent_requests"].append(req_num)
        proposals.append(rg._untrusted_proposal_event(
            req_num, "verify", mode, cand_hash, copy.deepcopy(ctx),
            reask_trigger=bool(can_reask and idx == trigger_pos),
        ))
    if not can_reask:
        return rg._enter_specialist_budget_hold(record, waiting, requests)

    trigger_req = wave_reqs[trigger_pos]
    requests.state["validation_reask"] = rg._new_validation_reask(trigger_req)
    failed_set = {idx for idx, _ in ordered_inconsistent}
    completed = [
        {
            "specialist": review.SPECIALISTS[idx],
            "request": wave_reqs[idx],
            "result": copy.deepcopy(results[idx]),
        }
        for idx in range(len(review.SPECIALISTS))
        if idx not in failed_set
    ]
    pending_specs = [review.SPECIALISTS[idx] for idx, _ in ordered_inconsistent]
    record["pending_specialist_wave"] = {
        "trigger": trigger_req,
        "candidate_hash": cand_hash,
        "context": copy.deepcopy(ctx),
        "failed_specialist": pending_specs[0],
        "completed": completed,
        "pending_specialists": pending_specs[1:],
    }
    requests.persist()
    return rg._run_pending_specialist_reasks(
        reviewer_factory, reviewer, candidate, prepared, record, requests,
        waiting=waiting, cand_hash=cand_hash, ctx=ctx,
    )


def _run_specialist_verify(
    reviewer_factory, reviewer, candidate, prepared, record, requests, *, specialists: int = 3, parallel: bool
):
    """Execute specialist verification passes either concurrently or sequentially using shared admission state."""
    rg = _rg()
    if specialists != len(review.SPECIALISTS):
        raise ValueError("specialists must match review.SPECIALISTS")
    rg.validate_review_state(record, "verify", candidate, prepared)
    waiting = rg.pending_proposal(record)
    base_reserved = requests.state["reserved"]
    spec_count = len(review.SPECIALISTS)
    for _ in range(spec_count):
        requests.callback()(1)
    lock = threading.Lock()
    shared_used = [0]
    obs_specs = [rg._WorkerRequestObserver(lock, shared_used, spec_count) for _ in review.SPECIALISTS]
    cand_hash = digest(candidate)
    ctx = rg._context(prepared, record["policy_hash"])
    if parallel:
        with ThreadPoolExecutor(max_workers=spec_count) as pool:
            futs = [
                pool.submit(rg._call_reviewer_worker, reviewer_factory, candidate, prepared, obs, is_verify=True, specialist=spec)
                for spec, obs in zip(review.SPECIALISTS, obs_specs)
            ]
            outcomes = [fut.result() for fut in futs]
    else:
        outcomes = [
            rg._call_reviewer_worker(
                lambda: reviewer, candidate, prepared, obs, is_verify=True, specialist=spec, close_worker=False,
            )
            for spec, obs in zip(review.SPECIALISTS, obs_specs)
        ]
    s_used_list = [obs.used for obs in obs_specs]
    total_s_used = sum(s_used_list)
    requests.actual += total_s_used - spec_count
    requests.state["reserved"] = base_reserved + total_s_used
    return rg._resolve_specialist_wave(
        outcomes, s_used_list, candidate, prepared, record, requests,
        base_offset=base_reserved, cand_hash=cand_hash, ctx=ctx, waiting=waiting,
        reviewer_factory=reviewer_factory if parallel else None, reviewer=reviewer,
    )


def _parallel_specialist_verify(reviewer_factory, candidate, prepared, record, requests, *,
                                reviewer=None, specialists: int = 3):
    """Run all specialist verification passes concurrently and synthesize their verdicts fail-closed."""
    return _rg()._run_specialist_verify(
        reviewer_factory, reviewer, candidate, prepared, record, requests, specialists=specialists, parallel=True
    )


def _sequential_specialist_verify(reviewer, candidate, prepared, record, requests, *, specialists: int = 3):
    """Run all specialist verification passes sequentially using `reviewer` without closing it."""
    return _rg()._run_specialist_verify(
        None, reviewer, candidate, prepared, record, requests, specialists=specialists, parallel=False
    )


def _parallel_initial_review(reviewer_factory, candidate, prepared, record, requests, *, on_verify, save_verify,
                             specialists: int = 1, reviewer=None):
    """Run initial review and speculative verification concurrently without SQLite calls in worker threads."""
    rg = _rg()
    if specialists not in (1, len(review.SPECIALISTS)):
        raise ValueError("specialists must be 1 or 3")
    base_reserved = requests.state["reserved"]
    lock = threading.Lock()
    shared_used = [0]
    cand_hash = digest(candidate)
    ctx = rg._context(prepared, record["policy_hash"])

    multi = specialists == len(review.SPECIALISTS)
    spec_names = review.SPECIALISTS if multi else (None,)
    total_slots = 1 + len(spec_names)
    for _ in range(total_slots):
        requests.callback()(1)
    obs_rev = rg._WorkerRequestObserver(lock, shared_used, total_slots)
    obs_specs = [rg._WorkerRequestObserver(lock, shared_used, total_slots) for _ in spec_names]
    with ThreadPoolExecutor(max_workers=total_slots) as pool:
        fut_rev = pool.submit(rg._call_reviewer_worker, reviewer_factory, candidate, prepared, obs_rev, is_verify=False)
        fut_specs = [
            pool.submit(rg._call_reviewer_worker, reviewer_factory, candidate, prepared, obs, is_verify=True, specialist=spec)
            for spec, obs in zip(spec_names, obs_specs)
        ]
        rev_res, rev_exc = fut_rev.result()
        spec_outcomes = [fut.result() for fut in fut_specs]

    r_used = obs_rev.used
    s_used_list = [obs.used for obs in obs_specs]
    total_s_used = sum(s_used_list)
    requests.actual += r_used + total_s_used - total_slots
    requests.state["reserved"] = base_reserved + r_used + total_s_used
    rev_req = base_reserved + r_used
    rev_retried = False
    if (
        rev_exc is not None
        and getattr(rev_exc, "code", None) == "review.truncated"
        and requests.state["reserved"] < requests.max_requests
    ):
        retry_res, retry_exc = rg._concise_worker_retry(
            reviewer_factory, reviewer, candidate, prepared, requests, is_verify=False,
        )
        if retry_res is not None or retry_exc is not None:
            rev_res, rev_exc = retry_res, retry_exc
            rev_req = requests.state["reserved"]
            rev_retried = True
    if rev_exc is not None:
        if isinstance(rev_exc, review.InconsistentReview) and r_used > 0:
            step = rg._handle_inconsistent_review(
                "review", candidate, prepared, record, requests, rev_exc,
                rg._seen_candidates(record, candidate, prepared), None, correction=False,
            )
            return ("review", candidate) if step[0] == "reask" else step
        requests.persist()
        raise rev_exc

    rev_entry = {"stage": "review", "candidate_hash": cand_hash, "request": rev_req, "result": rev_res, **ctx}
    action, value = rg._record_review_and_step(
        record, candidate, prepared, rev_entry, specialists=specialists, stage_label="review",
    )
    if not (action == "verify" and digest(value) == cand_hash):
        return action, value

    on_verify()
    if rev_retried:
        return "verify", value
    if multi:
        return rg._resolve_specialist_wave(
            spec_outcomes, s_used_list, candidate, prepared, record, requests,
            base_offset=base_reserved + r_used, cand_hash=cand_hash, ctx=ctx,
            on_non_inconsistent=save_verify, reviewer_factory=reviewer_factory, reviewer=reviewer,
        )

    ver_res, ver_exc = spec_outcomes[0]
    v_used = s_used_list[0]
    ver_req = base_reserved + r_used + v_used
    if (
        ver_exc is not None
        and getattr(ver_exc, "code", None) == "review.truncated"
        and requests.state["reserved"] < requests.max_requests
    ):
        retry_res, retry_exc = rg._concise_worker_retry(
            reviewer_factory, reviewer, candidate, prepared, requests, is_verify=True,
        )
        if retry_res is not None or retry_exc is not None:
            ver_res, ver_exc = retry_res, retry_exc
            ver_req = requests.state["reserved"]
    if ver_exc is not None:
        if isinstance(ver_exc, review.InconsistentReview) and v_used > 0:
            step = rg._handle_inconsistent_review(
                "verify", candidate, prepared, record, requests, ver_exc,
                rg._seen_candidates(record, candidate, prepared), None, correction=False,
            )
            return ("verify", candidate) if step[0] == "reask" else step
        save_verify()
        raise ver_exc

    ver_entry = {"stage": "verification", "candidate_hash": cand_hash, "request": ver_req, "result": ver_res, **ctx}
    return rg._record_review_and_step(
        record, candidate, prepared, ver_entry, specialists=specialists, stage_label="verification",
    )


def _step_specialist_verify(reviewer_factory, reviewer, candidate, prepared, record, requests, *,
                            specialists: int = 3, parallel_verify: bool = True):
    """Run or resume a multi-specialist verification pass within budget."""
    rg = _rg()
    if record.get("pending_hold") == "specialist_budget":
        return "hold", ("verification", "specialist_budget")
    if rg._pending_reask(record, "verify", candidate, prepared):
        reask_factory = reviewer_factory if (parallel_verify and reviewer_factory is not None) else None
        if record.get("pending_specialist_wave"):
            if (
                requests.state["reserved"] < requests.max_requests
                and (reask_factory is not None or (reviewer is not None and supports_kwarg(reviewer.review, "specialist")))
            ):
                return rg._resume_specialist_reask(
                    reask_factory, reviewer, candidate, prepared, record, requests,
                )
            return "hold", ("verification", "specialist_budget")
        if requests.state["reserved"] < requests.max_requests:
            return rg.advance_review(reviewer, "verify", candidate, prepared, record, requests)
        return "hold", ("verification", "specialist_budget")
    if requests.state["reserved"] + len(review.SPECIALISTS) > requests.max_requests:
        return "hold", ("verification", "specialist_budget")
    if parallel_verify and reviewer_factory is not None:
        return rg._parallel_specialist_verify(
            reviewer_factory, candidate, prepared, record, requests,
            reviewer=reviewer, specialists=specialists,
        )
    if reviewer is not None and supports_kwarg(reviewer.review, "specialist"):
        return rg._sequential_specialist_verify(
            reviewer, candidate, prepared, record, requests,
            specialists=specialists,
        )
    return "hold", ("verification", "specialist_budget")


def _has_specialist_evidence(rec: dict, cand_hash: str, required: int, *, verdict_name: str | None = None) -> bool:
    if required <= 1:
        return True
    if rec.get("specialists") != required:
        return False
    verifications = [
        entry for entry in rec.get("reviews", ())
        if isinstance(entry, dict)
        and entry.get("stage") == "verification"
        and entry.get("candidate_hash") == cand_hash
    ]
    if verdict_name == "approve" or verifications:
        if not verifications:
            return False
        def _valid_specs(entry: dict) -> bool:
            specs = entry.get("specialists")
            return isinstance(specs, list) and [
                s.get("specialist") for s in specs if isinstance(s, dict)
            ] == list(review.SPECIALISTS)

        if verifications[-1].get("tiebreaker") is True:
            if not any(not entry.get("tiebreaker") and _valid_specs(entry) for entry in verifications[:-1]):
                return False
        elif not _valid_specs(verifications[-1]):
            return False
    return True


__all__ = [
    "_WorkerRequestObserver",
    "_call_reviewer_worker",
    "_concise_worker_retry",
    "_enter_specialist_budget_hold",
    "_finish_specialist_wave",
    "_has_specialist_evidence",
    "_invoke_reviewer",
    "_parallel_initial_review",
    "_parallel_specialist_verify",
    "_pending_specialist_wave_data",
    "_reask_specialist_worker",
    "_recover_specialist_inconsistency",
    "_require_specialist_support",
    "_resolve_specialist_wave",
    "_resume_specialist_reask",
    "_run_pending_specialist_reasks",
    "_run_specialist_verify",
    "_sequential_specialist_verify",
    "_specialist_request_numbers",
    "_specialist_same_story_consensus",
    "_step_specialist_verify",
    "_validated_recovered_specialist_target",
    "_writer_cache_options",
    "_writer_metadata_impact",
]
