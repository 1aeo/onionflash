"""Durable SQLite review job state, request budget tracking, and approval ledger."""

from __future__ import annotations

import copy
import sys

from . import candidate as candidate_mod, review, source_packet
from .llm import AnalysisError, RequestObserver
from .schema import CATEGORIES, CONFIDENCES, PRIORITIES, PRODUCTS, STATES
from .store import ITEM_SAFE_COLUMNS, decode_item_row, item_hash, item_hash_fields
from .util import (
    digest,
    dirauth_user_set,
    has_invalid_text_chars,
    is_sha256,
    parse_utc,
    saved_object,
    strict_json,
    tor_core_user_set,
)


def _rg():
    rg = sys.modules.get("onionflash.review_gate")
    if rg is not None:
        return rg
    from . import review_gate

    return review_gate


def initial_review_state():
    """Only newly created chains initialize these fields; saved chains require them."""
    return {"request_budget": {"reserved": 0, "inconsistent_requests": [], "validation_reask": None},
            "untrusted_proposals": []}


def _new_record(input_row: dict, writer=None, **extra) -> dict:
    rg = _rg()
    return {"schema_version": rg.REVIEW_STATE_VERSION, "writer": writer, "input_hash": input_row["content_hash"],
            "input_proof": 1, "input_row": input_row, "reviews": [], **rg.initial_review_state(), **extra}


def _load_job(db, item_id: str):
    job = db.execute(
        """SELECT writer_key,policy_hash,stage,approval_key,prepared_at,
           draft_json IS NOT NULL AS has_draft,envelope_json IS NOT NULL AS has_envelope,
           CASE WHEN typeof(draft_json)='text' THEN CAST(draft_json AS BLOB) END AS draft,
           CASE WHEN typeof(envelope_json)='text' THEN CAST(envelope_json AS BLOB) END AS envelope,
           CASE WHEN typeof(record_json)='text' THEN CAST(record_json AS BLOB) END AS record
           FROM review_jobs WHERE item_id=?""",
        (item_id,),
    ).fetchone()
    if job is None:
        return None, None, None, None
    return job, *(saved_object(job[k]) for k in ("draft", "envelope", "record"))


def _max_review_requests(record=None, *, specialists: int = 1) -> int:
    rg = _rg()
    if specialists == len(review.SPECIALISTS) or rg._is_specialist_record(record):
        return rg.MAX_SPECIALIST_REVIEW_REQUESTS
    return rg.MAX_REVIEW_REQUESTS


def _carried_requests(record):
    """A different automatic review target invalidates proof, not spent requests."""
    rg = _rg()
    rg.ReviewRequests(record)
    extra = {"specialists": record["specialists"]} if rg._is_specialist_record(record) else {}
    if type(record.get("specialist_upgrade_at")) is int and extra:
        extra["specialist_upgrade_at"] = record["specialist_upgrade_at"]
    return {**extra,
            "request_budget": copy.deepcopy(record["request_budget"]),
            "untrusted_proposals": [{**copy.deepcopy(proposal), "disposition": "discarded_context"}
                                    for proposal in record["untrusted_proposals"]]}


def status(store):
    """Read compact stage/cache counts without loading bodies."""
    stages = store.db.execute(
        """SELECT stage,COUNT(*) FROM review_jobs WHERE NOT EXISTS (
               SELECT 1 FROM items i WHERE i.id=review_jobs.item_id AND i.status IN ('published','ignored','dismissed')
           ) GROUP BY stage"""
    )
    return {"stages": dict(stages),
            "approval_cache_entries": store.db.execute("SELECT COUNT(*) FROM review_approvals").fetchone()[0]}


def _valid_timestamp(value: object) -> bool:
    try:
        parse_utc(value)
        return True
    except ValueError:
        return False


def _valid_saved_draft(draft: object) -> bool:
    if not isinstance(draft, dict) or draft.get("publish", True) is not True:
        return False
    evidence = draft.get("evidence")
    if not isinstance(evidence, list) or any(not isinstance(q, str) or has_invalid_text_chars(q) for q in evidence):
        return False
    fields = set(draft) - {"publish"}
    if "update" in draft:
        return (
            fields == {"update", "confidence", "state", "evidence"}
            and isinstance(draft["update"], str)
            and bool(draft["update"].strip())
            and not has_invalid_text_chars(draft["update"])
            and draft["confidence"] in CONFIDENCES
            and draft["state"] in STATES
        )
    return (
        fields == {*candidate_mod.SEMANTIC_FIELDS, "evidence"}
        and all(
            isinstance(draft[k], str) and (k == "why_it_matters" or bool(draft[k].strip())) and not has_invalid_text_chars(draft[k])
            for k in ("title", "summary", "why_it_matters")
        )
        and draft["category"] in CATEGORIES
        and draft["priority"] in PRIORITIES
        and draft["confidence"] in CONFIDENCES
        and draft["state"] in STATES
        and isinstance(draft["products"], list)
        and all(isinstance(p, str) and p in PRODUCTS for p in draft["products"])
        and isinstance(draft["tags"], list)
        and all(isinstance(t, str) and t in CATEGORIES for t in draft["tags"])
    )


def reset_review_work(store, item_id):
    """Explicit operator retry starts a new review, retaining its completed draft.

    The caller owns the transaction.
    """
    rg = _rg()
    job, draft, saved_env, saved_record = rg._load_job(store.db, item_id)
    if job is None:
        return
    raw_row = store.db.execute(f"SELECT {ITEM_SAFE_COLUMNS} FROM items WHERE id=?", (item_id,)).fetchone()
    item, item_payload = decode_item_row(raw_row)
    if item is None or item_payload is None:
        store.db.execute("DELETE FROM review_jobs WHERE item_id=?", (item_id,))
        return
    valid_hashes = rg._valid_item_hashes(item_payload)
    cur_hash = item["content_hash"]

    def _stale_row(r):
        return r is not None and (not isinstance(r, dict) or r.get("content_hash") != cur_hash)

    missing_proof = (
        isinstance(saved_record, dict)
        and saved_record.get("input_hash") is None
        and saved_record.get("input_row") is None
        and not (isinstance(saved_env, dict) and saved_env.get("row") is not None)
    )
    stale_source = (
        missing_proof
        or (
            isinstance(saved_record, dict)
            and (
                ((ih := saved_record.get("input_hash")) is not None and (not is_sha256(ih) or ih not in valid_hashes))
                or _stale_row(saved_record.get("input_row"))
            )
        )
        or (isinstance(saved_env, dict) and _stale_row(saved_env.get("row")))
    )
    if (
        stale_source
        or not rg._valid_saved_draft(draft)
        or not is_sha256(job["writer_key"])
        or not is_sha256(job["policy_hash"])
        or not rg._valid_timestamp(job["prepared_at"])
    ):
        store.db.execute("DELETE FROM review_jobs WHERE item_id=?", (item_id,))
        return
    record = rg._new_record(item, {"key": job["writer_key"]}, policy_hash=job["policy_hash"])
    store.db.execute(
        """UPDATE review_jobs SET stage='drafted',envelope_json=NULL,
        record_json=?,approval_key=NULL,updated_at=? WHERE item_id=?""",
        (strict_json(record), rg.now_iso(), item_id),
    )


def _save(store, row, writer_key, policy_hash, stage, draft, prepared, record, observed,
          *, prepared_at, approval_key=None, approval_receipt=None):
    with store.db:
        store.require_pending_item(row, "Source item changed before saving review state")
        if prepared is not None and record.get("input_proof") == 1:
            # The envelope already retains this source snapshot.
            record.pop("input_row", None)
        if approval_receipt is not None:
            # Receipt and the unfinished job's pin become durable together.
            store.db.execute("""INSERT OR REPLACE INTO review_approvals
                (key,candidate_hash,source_hash,policy_hash,binding_hash,result_json,
                 review_record_json,created_at,last_used_at) VALUES(?,?,?,?,?,?,?,?,?)""", approval_receipt)
        store.db.execute("""INSERT INTO review_jobs
            (item_id,writer_key,policy_hash,stage,draft_json,envelope_json,record_json,
             approval_key,prepared_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(item_id) DO UPDATE SET writer_key=excluded.writer_key,
            policy_hash=excluded.policy_hash,stage=excluded.stage,draft_json=excluded.draft_json,
            envelope_json=excluded.envelope_json,record_json=excluded.record_json,
            approval_key=excluded.approval_key,prepared_at=excluded.prepared_at,updated_at=excluded.updated_at""",
            (row["id"], writer_key, policy_hash, stage, strict_json(draft) if draft is not None else None,
             strict_json(prepared) if prepared is not None else None, strict_json(record), approval_key, prepared_at, observed))


def _policy_copies(record, policy):
    """Check retained policy metadata without interpreting older verdict schemas."""
    if not is_sha256(policy):
        raise ValueError()
    pending = [record]
    while pending:
        proof = pending.pop()
        if not isinstance(proof, dict) or ("policy_hash" in proof and proof["policy_hash"] != policy):
            raise ValueError()
        reviews, proposals = proof.get("reviews", []), proof.get("untrusted_proposals", [])
        if not isinstance(reviews, list) or not isinstance(proposals, list):
            raise ValueError()
        for entry in reviews:
            if not isinstance(entry, dict) or ("policy_hash" in entry and entry["policy_hash"] != policy):
                raise ValueError()
        for proposal in proposals:
            if not isinstance(proposal, dict):
                raise ValueError()
            context = proposal.get("context")
            if context is not None and (not isinstance(context, dict)
                    or ("policy_hash" in context and context["policy_hash"] != policy)):
                raise ValueError()
        if proof.get("approval") is not None:
            pending.append(proof["approval"])


def _valid_item_hashes(payload: dict) -> set[str]:
    """Return current and exact historical item_hash digests accepted for saved payloads."""
    hashes = {item_hash(payload)}
    if isinstance(payload.get("source_content"), str):
        hashes.add(item_hash({k: v for k, v in payload.items() if k != "source_content"}))
    if payload.get("dirauth_notes"):
        hashes.add(digest({**item_hash_fields(payload, include_sender_domain=False), "dirauth_notes": payload["dirauth_notes"]}))
    return hashes


def _valid_item_fingerprints(row: dict) -> set[str]:
    """Return current and transitional item_fingerprint digests accepted for saved envelopes."""
    payload = saved_object(row["payload"].encode("utf-8"))
    if payload is None:
        raise ValueError()
    meta = {key: row.get(key) for key in ("id", "url", "source_id", "content_hash", "cluster_key", "story_id", "status")}
    transitional_src = digest({key: payload.get(key) for key in (*source_packet.BASE_SOURCE_FIELDS, "author", "dirauth_notes")})
    return {candidate_mod.item_fingerprint(row), digest([meta, transitional_src])}


def _saved_job(store, row, config):
    """Validate saved identity before a mismatch can start a fresh automatic review."""
    rg = _rg()
    job, draft, prepared, record = rg._load_job(store.db, row["id"])
    if job is None:
        return None, None, None, None, False
    policy = review.policy_hash(config)
    try:
        if (record is None or (draft is not None) != bool(job["has_draft"])
                or (prepared is not None) != bool(job["has_envelope"])):
            raise ValueError()

        def _source_identity(value):
            if not isinstance(value, dict) or (payload := saved_object(value["payload"].encode("utf-8"))) is None:
                raise ValueError()
            if (value["id"] != row["id"] or payload.get("id") != value["id"]
                    or payload.get("url") != value["url"] or payload.get("source_id") != value["source_id"]
                    or not is_sha256(value["content_hash"])
                    or value["content_hash"] not in rg._valid_item_hashes(payload)):
                raise ValueError()
            return value["content_hash"], payload

        version, marker = record.get("schema_version"), record.get("input_proof")
        if type(version) is not int or version not in {1, rg.REVIEW_STATE_VERSION}:
            raise ValueError()
        if version == rg.REVIEW_STATE_VERSION:
            if type(marker) is not int or marker != 1:
                raise ValueError()
            rg.ReviewRequests(record)
            if not is_sha256(record.get("input_hash")):
                raise ValueError()
            proof_row = record.get("input_row") if prepared is None else prepared["row"]
        else:
            if {"input_proof", "request_budget", "untrusted_proposals"} & set(record):
                # These fields were never emitted by a merged version-one producer.
                raise ValueError()
            if "input_hash" in record and not is_sha256(record["input_hash"]):
                raise ValueError()
            if "input_row" in record and "input_hash" not in record:
                # Older records carried their complete source in the record.
                proof_row = record["input_row"]
            elif "input_hash" in record and "input_row" not in record and job["policy_hash"] != policy:
                # Compact legacy records can use their retained envelope as proof.
                # A hash alone cannot distinguish an old source from damaged state.
                if prepared is None:
                    raise AnalysisError("Saved source proof is unavailable; an explicit retry is required",
                                        code="app.source_proof_unavailable")
                proof_row = prepared["row"]
            else:
                raise ValueError()
        source_hash, proof_payload = _source_identity(proof_row)
        if "input_hash" in record and record["input_hash"] != source_hash:
            raise ValueError()
        for extra_row in (*([record["input_row"]] if "input_row" in record else ()), *([prepared["row"]] if prepared is not None else ())):
            if extra_row is not proof_row and (
                _source_identity(extra_row)[0] != source_hash
                or candidate_mod.item_fingerprint(extra_row) != candidate_mod.item_fingerprint(proof_row)
            ):
                raise ValueError()
        _, row_payload = _source_identity(row)
        same_source = item_hash(proof_payload) == item_hash(row_payload)
        if (not is_sha256(job["writer_key"])
                or not rg._valid_timestamp(job["prepared_at"])
                or not isinstance(record.get("writer"), dict) or record["writer"].get("key") != job["writer_key"]):
            raise ValueError()
        if prepared is not None:
            if not isinstance(prepared["binding"].get("item"), str) or prepared["binding"]["item"] not in rg._valid_item_fingerprints(prepared["row"]):
                raise ValueError()
        elif job["stage"] != "drafted":
            raise ValueError()
        if job["stage"] != "drafted" and record.get("policy_hash") != job["policy_hash"]:
            raise ValueError()
        rg._policy_copies(record, job["policy_hash"])
        if job["stage"] in {"approved", "skipped"} and job["approval_key"] != record.get("approval_key"):
            raise ValueError()
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
        raise AnalysisError("Saved review job is damaged", code="app.damaged_job") from None
    if job["policy_hash"] == policy:
        rg.validate_review_state(record, job["stage"], record.get("candidate", (prepared or {}).get("candidate")), prepared)
    return job, draft, prepared, record, same_source


def _approval_key(candidate, prepared, policy):
    return digest([digest(candidate), prepared["source_hash"], policy, prepared["binding_hash"]])


def _prune(store, maximum):
    with store.db:
        store.db.execute("""DELETE FROM review_approvals WHERE key IN (
            SELECT key FROM review_approvals
            WHERE key NOT IN (SELECT approval_key FROM review_jobs WHERE approval_key IS NOT NULL)
            ORDER BY last_used_at DESC,key LIMIT -1 OFFSET ?)
        """, (maximum,))


class ReviewRequests:
    """Reserve endpoint attempts before sending; interruptions never replenish them."""

    def __init__(self, record, persist=lambda: None, *, specialists: int = 1):
        rg = _rg()
        self.record, self.persist, self.actual = record, persist, 0
        if not isinstance(record, dict) or not isinstance(record.get("reviews"), list):
            raise AnalysisError("Saved review state is damaged", code="app.damaged_job")
        if "specialists" in record and (
            type(record["specialists"]) is not int or record["specialists"] != len(review.SPECIALISTS)
        ):
            raise AnalysisError("Saved review state is damaged", code="app.damaged_job")
        self.max_requests = rg._max_review_requests(record, specialists=specialists)
        if "request_budget" not in record or not isinstance(record.get("untrusted_proposals"), list):
            raise AnalysisError("Saved review ledger is missing", code="app.damaged_job")
        state = record["request_budget"]
        if (not isinstance(state, dict) or set(state) != {"reserved", "inconsistent_requests", "validation_reask"}
                or type(state.get("reserved")) is not int
                or not len(record["reviews"]) <= state["reserved"] <= self.max_requests
                or not isinstance(state.get("inconsistent_requests"), list)
                or any(type(n) is not int or not 1 <= n <= state["reserved"] for n in state["inconsistent_requests"])
                or state["inconsistent_requests"] != sorted(set(state["inconsistent_requests"]))):
            raise AnalysisError("Saved review request budget is damaged", code="app.damaged_job")
        if "specialist_upgrade_at" in record:
            upgrade_at = record["specialist_upgrade_at"]
            if (record.get("specialists") != len(review.SPECIALISTS)
                    or type(upgrade_at) is not int
                    or not 1 <= upgrade_at <= min(rg.MAX_REVIEW_REQUESTS, state["reserved"])):
                raise AnalysisError("Saved review state is damaged", code="app.damaged_job")
        is_specialist = record.get("specialists") == len(review.SPECIALISTS)
        correction = state["validation_reask"]
        if correction is not None:
            if (not isinstance(correction, dict)
                    or set(correction) != {"trigger", "attempts", "response", "transport_failed"}
                    or type(correction.get("trigger")) is not int
                    or not 1 <= correction["trigger"] < self.max_requests
                    or correction["trigger"] > state["reserved"]):
                raise AnalysisError("Saved validation correction is damaged", code="app.damaged_job")
            attempts = correction.get("attempts")
            attempts_ok = (
                isinstance(attempts, list)
                and all(type(n) is int and correction["trigger"] < n <= state["reserved"] for n in attempts)
                and (
                    attempts == sorted(set(attempts))
                    if is_specialist
                    else all(n == correction["trigger"] + idx for idx, n in enumerate(attempts, 1))
                )
            )
            if (not attempts_ok
                    or (correction.get("response") is not None
                        and (type(correction["response"]) is not int or not correction["attempts"]
                             or correction["response"] != correction["attempts"][-1]))
                    or type(correction.get("transport_failed")) is not bool
                    or (correction["response"] is not None and correction["transport_failed"])):
                raise AnalysisError("Saved validation correction is damaged", code="app.damaged_job")
        self.state = state

    def callback(self, *, correction=False):
        """Return a `RequestObserver` that reserves and persists review request slots."""
        requests = self

        class Counter(RequestObserver):
            """Track durable request slot reservations and transport outcomes for one call."""

            previous = None
            is_correction = bool(correction)

            def __call__(self, delta):
                state = requests.state
                reask = state["validation_reask"] if correction else None
                if correction and (reask is None or reask["response"] is not None):
                    raise AnalysisError("Validation correction is not pending", code="app.damaged_job")
                if delta == 1:
                    if state["reserved"] >= requests.max_requests:
                        raise review.ReviewLimitReached("Review request budget exhausted")
                    if correction and reask["attempts"] and not reask["transport_failed"]:
                        raise AnalysisError("Validation correction is already in flight", code="app.damaged_job")
                    self.previous = (state["reserved"], copy.deepcopy(reask))
                    state["reserved"] += 1
                    if correction:
                        reask["attempts"].append(state["reserved"])
                        reask["transport_failed"] = False
                elif delta == -1 and self.previous is not None:
                    state["reserved"] = self.previous[0]
                    if correction:
                        state["validation_reask"] = self.previous[1]
                    self.previous = None
                else:
                    raise ValueError("Invalid review request accounting")
                requests.persist()
                requests.actual += delta

            def response_received(self):
                """Persist receipt of a validation-reask HTTP response before JSON parsing."""
                if not correction:
                    return
                reask = requests.state["validation_reask"]
                if (reask is None or reask["response"] is not None or not reask["attempts"]
                        or reask["attempts"][-1] != requests.state["reserved"]):
                    raise AnalysisError("Validation response is not reserved", code="app.damaged_job")
                reask["response"] = requests.state["reserved"]
                reask["transport_failed"] = False
                requests.persist()

            def transport_failed(self):
                """Mark a validation-reask transport failure eligible for retry."""
                if not correction:
                    return
                reask = requests.state["validation_reask"]
                if reask is None or reask["response"] is not None:
                    raise AnalysisError("Validation response cannot be retried", code="app.damaged_job")
                reask["transport_failed"] = True
                requests.persist()

        return Counter()


def _valid_coverage_entry(entry: object) -> bool:
    return (
        isinstance(entry, dict)
        and isinstance(entry.get("id"), str)
        and isinstance(entry.get("title"), str)
        and (bool(entry.get("retracted")) or isinstance(entry.get("updated_at"), str))
    )


def _cov_key(entry: dict) -> tuple[str, str | None, bool]:
    updated_at = entry.get("updated_at") if isinstance(entry.get("updated_at"), str) else None
    return (entry["id"], updated_at, bool(entry.get("retracted")))


def _new_coverage(old_coverage, current_coverage) -> list[dict]:
    rg = _rg()
    old_recent = old_coverage.get("recent") if isinstance(old_coverage, dict) else None
    seen = {rg._cov_key(e) for e in (old_recent if isinstance(old_recent, list) else ()) if rg._valid_coverage_entry(e)}
    curr_recent = current_coverage.get("recent") if isinstance(current_coverage, dict) else None
    out = []
    for e in (curr_recent if isinstance(curr_recent, list) else ()):
        if not rg._valid_coverage_entry(e):
            continue
        cid, updated_at, retracted = rg._cov_key(e)
        if (cid, updated_at, retracted) not in seen:
            out.append({"id": cid, "title": e["title"], "updated_at": updated_at, **({"retracted": True} if retracted else {})})
    return out


def _check_approval(config, store, item_id: str) -> tuple[dict, tuple | None]:
    rg = _rg()
    editorial_failures: list[str] = []
    new_coverage: list[dict] = []

    def _refuse(reason: str, *, include_details: bool = True):
        return {
            "eligible": False,
            "reason": reason,
            "hash": None,
            "editorial_failures": list(editorial_failures) if include_details else [],
            "new_coverage": list(new_coverage) if include_details else [],
        }, None

    item_row = store.db.execute(f"SELECT {ITEM_SAFE_COLUMNS} FROM items WHERE id=?", (item_id,)).fetchone()
    job, draft, saved_env, record = rg._load_job(store.db, item_id)
    if item_row is None or item_row["status"] != "rejected" or job is None or job["stage"] != "held":
        return _refuse("Only a held final review can be approved")
    row, payload_obj = decode_item_row(item_row)
    if (payload_obj is None or draft is None or saved_env is None or record is None
            or not isinstance(job["writer_key"], str) or not job["writer_key"]
            or not isinstance(job["prepared_at"], str)
            or not isinstance(reviews := record.get("reviews"), list)):
        return _refuse("Saved review record cannot be read")
    try:
        if any(not isinstance(entry, dict) or entry["stage"] not in {"review", "verification"} for entry in reviews):
            return _refuse("Saved review record cannot be read")
        editorial_failures = [
            f"{entry['stage']}:{name}"
            for entry in reviews
            for name in ("news_value", "new_information")
            if entry["result"]["criteria"][name]["outcome"] != "pass"
        ]
    except (TypeError, KeyError, AttributeError):
        return _refuse("Saved review record cannot be read")
    policy = review.policy_hash(config)
    if (job["policy_hash"] != policy or record.get("policy_hash") != policy
            or any(entry.get("policy_hash") != policy for entry in reviews)):
        return _refuse("An earlier review policy or packet reviewed it; retry it")
    try:
        prepared = rg._prepare(store, config, row, draft, job["prepared_at"])
    except Exception:
        return _refuse("Its story or sources changed since the review; retry it")
    if prepared["locked"]:
        return _refuse("Its story is editorially locked")
    held_prepared = record.get("prepared")
    if not isinstance(held_prepared, dict):
        return _refuse("Saved review record cannot be read")
    new_coverage = rg._new_coverage(held_prepared.get("coverage"), prepared["coverage"])
    if prepared["packet"]["missing_sources"]:
        return _refuse("Final review held: " + rg.HOLDS["missing_sources"])
    saved_binding = saved_env.get("binding") if isinstance(saved_env.get("binding"), dict) else {}
    try:
        stale_binding = (
            prepared["story_id"] != saved_env.get("story_id")
            or dirauth_user_set(prepared.get("dirauth_users")) != dirauth_user_set(saved_env.get("dirauth_users"))
            or tor_core_user_set(prepared.get("tor_core_users")) != tor_core_user_set(saved_env.get("tor_core_users"))
            or any(prepared[k] != d.get(k) for d in (held_prepared, saved_env) for k in ("candidate_hash", "source_hash"))
            or any(prepared["binding"][key] != saved_binding.get(key)
                   for key in ("prior_story", "lock", "sources", "payload_hash",
                               *(["mode"] if "mode" in saved_binding else [])))
        )
    except (TypeError, KeyError, AttributeError):
        return _refuse("Saved review record cannot be read")
    if stale_binding:
        return _refuse("Its story or sources changed since the review; retry it")
    if any(entry.get("source_hash") != prepared["source_hash"] for entry in reviews):
        return _refuse("An earlier review policy or packet reviewed it; retry it")
    is_update = prepared.get("mode") == "update"
    try:
        validated = [review.validate_review(entry["result"], prepared["packet"],
                                            update=is_update, coverage=held_prepared.get("coverage"))
                     for entry in reviews]
    except (AnalysisError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return _refuse("Saved review record cannot be read")
    if any(result["criteria"]["new_information"]["outcome"] != "pass" for result in validated):
        return _refuse("A review failed new_information (already covered); dismiss it")
    candidate = record.get("candidate")
    try:
        candidate_mod.validate_approved(prepared["candidate"], candidate, "update" if is_update else "story")
    except candidate_mod.ReviewRequired as exc:
        msg = ("No fresh verification reviewed this exact text"
               if "complete public candidate" in str(exc) else "Saved review record cannot be read")
        return _refuse(msg)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return _refuse("Saved review record cannot be read")
    candidate_hash = digest(candidate)
    reviews_of_text = [(entry, result) for entry, result in zip(reviews, validated) if entry.get("candidate_hash") == candidate_hash]
    if not any(entry.get("stage") == "verification" for entry, _ in reviews_of_text):
        return _refuse("No fresh verification reviewed this exact text")
    failed_facts = [
        name for name in review.CRITERIA
        if name not in review.EDITORIAL_CRITERIA
        and any(result["criteria"][name]["outcome"] != "pass" for _, result in reviews_of_text)
    ]
    if failed_facts:
        return _refuse(f"A review failed {', '.join(failed_facts)}; dismiss or retry it")
    try:
        if (record.get("verified_facts") is not True or not rg._verified(reviews)
                or any(not result["criteria"]["source_support"]["source_refs"] for _, result in reviews_of_text)):
            return _refuse("No fresh verification with cited sources approved the facts; retry or dismiss it")
        if held := review.final_holds(candidate, prepared):
            return _refuse("Final review held: " + rg.HOLDS[held[0]])
        if not review.release_labels_match_state(candidate):
            return _refuse("Final review held: " + rg.HOLDS["release_labels"])
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return _refuse("Saved review record cannot be read")
    if not editorial_failures:
        return _refuse("Only a held news-value dispute can be approved")
    try:
        rg.validate_review_state(record, "held", record.get("candidate", saved_env.get("candidate")), saved_env)
        needs_check = rg.proposal_needs_check(record)
    except (AnalysisError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return _refuse("Saved proposal or review state cannot be read", include_details=False)
    if needs_check:
        return _refuse("An untrusted proposal still needs a fresh valid review", include_details=False)
    exact_entries = [entry for entry, _ in reviews_of_text]
    approval_hash = digest(["approve-as-reviewed", prepared["binding_hash"], candidate_hash, policy, digest(exact_entries)])
    return {"eligible": True, "reason": None, "hash": approval_hash,
            "editorial_failures": editorial_failures, "new_coverage": new_coverage}, (
        prepared, candidate, job["writer_key"], record)


def approval(config, store, item_id: str) -> dict:
    """Read-only eligibility and binding hash for `rejected approve`; never raises on damaged rows."""
    try:
        return _rg()._check_approval(config, store, item_id)[0]
    except (AnalysisError, ValueError, TypeError, KeyError, AttributeError, IndexError, UnicodeError, RecursionError):
        return {"eligible": False, "reason": "Saved review record cannot be read", "hash": None,
                "editorial_failures": [], "new_coverage": []}


def approve(config, store, item_id: str, approval_hash: str, reason: str, stamp: str) -> dict:
    """Publish an eligible held candidate exactly as reviewed, without model calls."""
    if store.db.execute("SELECT 1 FROM items WHERE id=?", (item_id,)).fetchone() is None:
        raise ValueError("Source item was not found")
    info, handle = _rg()._check_approval(config, store, item_id)
    if not info["eligible"]:
        raise ValueError(info["reason"])
    if info["hash"] != approval_hash:
        raise ValueError("Approval hash does not match the current candidate, coverage and policy; inspect the item before approving")
    prepared, candidate, writer_key, record = handle
    audit = copy.deepcopy(record)
    audit["outcome"] = "operator_approved"
    audit["operator_approval"] = {"reason": reason, "approved_at": stamp,
                                  "approval_hash": approval_hash, "new_coverage": info["new_coverage"]}
    try:
        committed = store.commit_candidate(prepared, candidate, writer_key, stamp, review_record=audit, operator=True)
    except (candidate_mod.StaleCandidate, candidate_mod.ReviewRequired) as exc:
        raise ValueError(str(exc)) from None
    return {"item_id": item_id, "content_hash": prepared["row"]["content_hash"], "action": "approve",
            "status": committed["status"], "story_id": committed["story_id"],
            "analysis_key": committed["analysis_key"], "publication_pending": True}


__all__ = [
    "ReviewRequests",
    "_approval_key",
    "_carried_requests",
    "_check_approval",
    "_cov_key",
    "_load_job",
    "_max_review_requests",
    "_new_coverage",
    "_new_record",
    "_policy_copies",
    "_prune",
    "_save",
    "_saved_job",
    "_valid_coverage_entry",
    "_valid_item_fingerprints",
    "_valid_item_hashes",
    "_valid_saved_draft",
    "_valid_timestamp",
    "approval",
    "approve",
    "initial_review_state",
    "reset_review_work",
    "status",
]
