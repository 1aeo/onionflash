"""Bounded, numbered evidence for final-story review; never generated prose."""

from __future__ import annotations

from collections.abc import Iterable
import re
import sqlite3

from .comments import analysis_context
from .llm import is_quoted_list_post, unquoted_mail_text
from .util import (
    GITLAB_PROJECT_PATH, canonical_url, digest, effective_authority, gitlab_url_variants,
    is_official_psa_announcement, mandatory_news_rule, plain_text, safe_canonical_url,
    saved_object, tag_enrichment_kind,
)


# The review packet's fixed bounds.
LIMITS = {"max_sources": 8, "max_source_chars": 24000, "max_passages": 64, "passage_chars": 1800}
BASE_SOURCE_FIELDS = (
    "id", "source_id", "url", "title", "content", "source_content", "kind", "authority", "product",
    "published_at", "updated_at", "labels", "upstream_state", "public_comments",
)
OPTIONAL_SOURCE_FIELDS = ("author", "sender_domain")
_BOOL_SOURCE_FLAGS = ("tag_enriched", "prerelease", "github_bare_tag")


def _source_flags(item: dict) -> dict:
    flags = {key: True for key in _BOOL_SOURCE_FLAGS if item.get(key) is True}
    if item.get("tag_enriched") is True and (kind := tag_enrichment_kind(item)):
        flags["tag_enrichment_kind"] = kind
    return flags


def source_fingerprint(item: dict) -> str:
    """Polling receipts and scheduling metadata do not change evidence identity."""
    return digest({**{key: item.get(key) for key in BASE_SOURCE_FIELDS},
                   **{opt: item[opt] for opt in OPTIONAL_SOURCE_FIELDS if item.get(opt)},
                   **_source_flags(item)})


def _source_body(item: dict | None) -> str | None:
    if item is None or not isinstance(item.get("title"), str):
        return None
    body = item.get("source_content", item.get("content"))
    # An explicit empty body is a valid title-only source. An absent body
    # is a compacted/missing snapshot, not evidence of an empty document.
    return body if isinstance(body, str) and (body.strip() or item["title"].strip()) else None


def _safe_canonical(url: str) -> str:
    return safe_canonical_url(url) or url


_GITLAB_PROJECT_PREFIX_RE = re.compile(rf"^(https://gitlab\.torproject\.org/)({GITLAB_PROJECT_PATH})(/-/.*)$")


def _citation_url_key(url: object) -> str:
    canon = safe_canonical_url(url)
    if not canon:
        return ""
    if match := _GITLAB_PROJECT_PREFIX_RE.match(canon):
        return f"{match.group(1)}{match.group(2).lower()}{match.group(3)}"
    return canon


def _matches_citation(item, source_id, url) -> bool:
    return (_source_body(item) is not None and (not source_id or item.get("id") == source_id)
            and bool(cu := _citation_url_key(url)) and _citation_url_key(item.get("url")) == cu)


def _load(db, source_id: str | None, url: str, analysis_key: str | None = None):
    # Saved copies are read as bytes, so a damaged one reads as missing instead of failing the query.
    query = "SELECT id,CAST(payload AS BLOB) AS payload FROM items WHERE "
    row = db.execute(query + "id=?", (source_id,)).fetchone() if source_id else None
    if row is None:
        variants = gitlab_url_variants(url)
        exact = tuple({url, *variants})
        row = db.execute(f"{query}url IN ({','.join('?' * len(exact))})", exact).fetchone()
        if row is None and any(_GITLAB_PROJECT_PREFIX_RE.match(v) for v in variants):
            lower = tuple({v.lower() for v in variants})
            target_key = _citation_url_key(url)
            candidates = db.execute(
                f"SELECT id,CASE WHEN typeof(url)='text' THEN url END AS url,CAST(payload AS BLOB) AS payload "
                f"FROM items WHERE LOWER(url) IN ({','.join('?' * len(lower))})",
                lower,
            ).fetchall()
            row = next((c for c in candidates if _citation_url_key(c["url"]) == target_key), None)
    raw_item = saved_object(row["payload"]) if row is not None else None
    raw_payload = row["payload"] if row is not None else None
    payload_hash = digest(raw_payload.hex()) if isinstance(raw_payload, (bytes, bytearray)) else None
    lookup = {"table": "item_lookup", "key": row["id"] if row else source_id or url, "by": "id" if row or source_id else "url",
              "hash": None if row is None else (source_fingerprint(raw_item) if raw_item is not None else payload_hash)}
    if _matches_citation(raw_item, source_id, url):
        return raw_item, [lookup], "current", None
    resolved_id = source_id or (row["id"] if row is not None else None)

    # Stable repository-entry IDs can move to a different immutable commit URL.
    # Keep the retained citation tied to its actual bytes, never the newer entry.
    def snapshot(analysis_row):
        """Decode and verify a historical analysis snapshot matching the requested citation."""
        if analysis_row is not None and _matches_citation(
            item := saved_object(analysis_row["source_payload"]), resolved_id, url
        ):
            return (
                item,
                [lookup, {"table": "analyses", "key": analysis_row["cache_key"], "hash": source_fingerprint(item)}],
                "historical-analysis",
                analysis_row["created_at"],
            )
        return None

    if analysis_key and (saved := snapshot(db.execute(
            "SELECT cache_key,CAST(source_payload AS BLOB) AS source_payload,created_at FROM analyses WHERE cache_key=?",
            (analysis_key,)).fetchone())):
        return saved
    if resolved_id:
        # Stream this one source's indexed history; a later snapshot at a
        # different URL must not hide an older exact citation match.
        for analysis_row in db.execute("""SELECT cache_key,CAST(source_payload AS BLOB) AS source_payload,created_at FROM analyses
                WHERE source_item_id=? AND source_payload IS NOT NULL
                ORDER BY created_at DESC,cache_key DESC""", (resolved_id,)):
            if saved := snapshot(analysis_row):
                return saved
    return None


def normalize_labels(value) -> list[str]:
    """Normalize at most 30 plain-text GitLab labels without stripping angle-bracket text."""
    if not isinstance(value, list):
        return []
    return [text for label in value[:30] if isinstance(label, str) and (text := plain_text(label, 100, html=False))]


def number_sources(entries: list[tuple[dict, list]]) -> list[dict]:
    """Assign sequential `S<i>` and `S<i>:P<j>` identifiers to sources and passages."""
    return [{**unit, "id": f"S{i}", "passages": [
        {**(p if isinstance(p, dict) else {"text": p}), "id": f"S{i}:P{j}"} for j, p in enumerate(passages, 1)]}
        for i, (unit, passages) in enumerate(entries, 1)]


def _passages(text, size, **note):
    """Split text into passages of at most size characters; a note's passages name it."""
    return [{**note, "text": text[start:start + size]} for start in range(0, len(text), size) if text[start:start + size].strip()]


def _metadata_passages(unit: dict) -> list[dict]:
    """Return one compact metadata passage bounded to `LIMITS['passage_chars']`."""
    if unit.get("kind") not in {"gitlab_issue", "gitlab_mr"}:
        return []
    state = unit.get("upstream_state").strip() if isinstance(unit.get("upstream_state"), str) else ""
    labels = [lbl.strip() for lbl in (unit.get("labels") or ()) if isinstance(lbl, str) and lbl.strip()]
    if not state and not labels:
        return []
    max_chars = LIMITS["passage_chars"]
    base_parts: list[str] = []
    if state:
        base_parts.append(f"state={state}")
    if state == "closed" and isinstance(closed_at := unit.get("closed_at"), str) and closed_at.strip():
        base_parts.append(f"closed_at={closed_at.strip()}")
    kept_labels: list[str] = []
    for lbl in labels:
        cand_parts = [*base_parts, f"labels={', '.join([*kept_labels, lbl])}"]
        if len(f"GitLab metadata: {'; '.join(cand_parts)}.") <= max_chars:
            kept_labels.append(lbl)
        else:
            break
    final_parts = [*base_parts]
    if kept_labels:
        final_parts.append(f"labels={', '.join(kept_labels)}")
    elif labels and not base_parts:
        prefix = "GitLab metadata: labels="
        final_parts.append(f"labels={labels[0][:max(0, max_chars - len(prefix) - 1)]}")
    if not final_parts:
        return []
    text = f"GitLab metadata: {'; '.join(final_parts)}."[:max_chars]
    return [{"text": text, "metadata": True}]


def _shares(needs, floors, budget):
    """Split budget smallest need first, so a source that needs less leaves the rest to the
    others. A source with a floor goes first, gets at least it and takes what the others
    leave; every source keeps two."""
    shares, order = [0] * len(needs), sorted(range(len(needs)), key=lambda index: (not floors[index], needs[index]))
    eff_floors = [min(need, floor) for need, floor in zip(needs, floors)]
    floors_fit = sum(eff_floors) <= budget
    for rank, index in enumerate(order):
        later = len(needs) - rank - 1
        later_floors = sum(eff_floors[i] for i in order[rank + 1:])
        fair = budget // (later + 1)
        if floors_fit:
            cap = max(0, budget - later_floors)
            fair = min(fair, cap)
            floor_alloc = min(floors[index], max(0, budget - max(2 * later, later_floors)))
        else:
            floor_alloc = min(floors[index], budget - 2 * later)
        shares[index] = min(needs[index], max(fair, floor_alloc))
        budget -= shares[index]
    for index in order:
        if budget <= 0:
            break
        if floors[index] and shares[index] < needs[index]:
            extra = min(needs[index] - shares[index], budget)
            shares[index] += extra
            budget -= extra
    for index in order:
        if budget <= 0:
            break
        if shares[index] < needs[index]:
            extra = min(needs[index] - shares[index], budget)
            shares[index] += extra
            budget -= extra
    return shares


def _thread_context_metadata(thread_root: dict | None) -> dict | None:
    if not isinstance(thread_root, dict):
        return None
    ctx = {
        "title": plain_text(thread_root.get("title") or "", 200, html=False),
        "published_at": plain_text(thread_root.get("published_at") or "", 64, html=False),
        "url": safe_canonical_url(thread_root.get("url")) or plain_text(thread_root.get("url") or "", 500, html=False),
        "excerpt": plain_text(thread_root.get("excerpt") or "", 360, html=False),
    }
    return ctx if any(ctx.values()) else None


def _item_notes(item: dict) -> list[dict]:
    """Return valid comment dicts from `item['public_comments']` (or `item['comments']`)."""
    raw = item.get("public_comments")
    if not isinstance(raw, list):
        raw = item.get("comments")
    if not isinstance(raw, list):
        return []
    return [
        note
        for note in raw
        if isinstance(note, dict) and isinstance(note.get("url"), str) and isinstance(note.get("body"), str)
    ]


def _resolve_item_notes(
    db,
    item: dict,
    source_id: str | None,
    pinned_note_keys: set[str],
) -> list[dict]:
    """Return `item` notes plus any pinned `#note_<id>` notes recovered from stored analysis snapshots."""
    notes = list(_item_notes(item))
    if not pinned_note_keys:
        return notes
    base_key = _citation_url_key((item.get("url") or "").split("#", 1)[0])
    if not base_key:
        return notes
    wanted_keys = {k for k in pinned_note_keys if "#note_" in k and k.split("#", 1)[0] == base_key}
    if not wanted_keys:
        return notes
    present_keys = {_citation_url_key(n["url"]) or _safe_canonical(n["url"]) for n in notes}
    missing_keys = wanted_keys - present_keys
    if not missing_keys or db is None:
        return notes
    resolved_id = item.get("id") or source_id
    if not resolved_id:
        return notes
    try:
        rows = db.execute(
            """SELECT CAST(source_payload AS BLOB) AS source_payload FROM analyses
               WHERE source_item_id=? AND source_payload IS NOT NULL
               ORDER BY created_at DESC, cache_key DESC""",
            (resolved_id,),
        ).fetchall()
    except sqlite3.Error:
        rows = ()
    for arow in rows:
        hist = saved_object(arow["source_payload"])
        if not isinstance(hist, dict):
            continue
        hist_base = _citation_url_key((hist.get("url") or "").split("#", 1)[0])
        if hist_base != base_key and hist.get("id") != resolved_id:
            continue
        for note in _item_notes(hist):
            nkey = _citation_url_key(note["url"]) or _safe_canonical(note["url"])
            if nkey in missing_keys:
                notes.append(note)
                present_keys.add(nkey)
                missing_keys.discard(nkey)
        if not missing_keys:
            break
    return notes


def build_packet(
    db,
    incoming: dict,
    payload: dict,
    public: dict,
    writer_id: str | None,
    *,
    update: bool = False,
    dirauth_users: Iterable[str] | None = None,
    tor_core_users: Iterable[str] | None = None,
    thread_root: dict | None = None,
    pinned_note_urls: Iterable[str] | None = None,
):
    """Assemble the bounded numbered source packet and durable bindings for final review."""
    missing, bindings, units, truncated = [], {}, [], False
    loaded_cache: dict[tuple[str | None, str, str | None], tuple | None] = {}
    resolved_notes_cache: dict[tuple[str | None, str], list[dict]] = {}
    pinned_ref_keys = {
        key
        for raw_url in (pinned_note_urls or ())
        if isinstance(raw_url, str) and raw_url and (key := _citation_url_key(raw_url) or _safe_canonical(raw_url))
    }
    pinned_note_keys = {k for k in pinned_ref_keys if "#note_" in k}
    pinned_sort_keys = pinned_ref_keys | {k.split("#", 1)[0] for k in pinned_note_keys}
    required_ids = {incoming["id"], writer_id}
    # Legacy grouped stories may predate writer provenance. Their complete
    # collected source set can still support a fresh review of the final prose;
    # every source then becomes required, within the same bounds.
    require_all = writer_id is None and payload.get("origin") != "network-health"
    # Required sources come first, so the max_sources cap below drops optional links before them.
    references = sorted(payload["sources"], key=lambda source: (
        source.get("source_item_id", source.get("id")) not in required_ids,
        source.get("source_item_id", source.get("id")) != writer_id,
        ((_citation_url_key(source["url"]) or _safe_canonical(source["url"])) not in pinned_sort_keys) if pinned_sort_keys else False,
        source["url"],
    ))
    public_urls = {_safe_canonical(source["url"]) for source in public["sources"]}
    update_urls = {_safe_canonical(source["url"]) for source in public["updates"][-1]["sources"]} if update and public.get("updates") else set()

    def _included(ref: dict) -> bool:
        sid = ref.get("source_item_id", ref.get("id"))
        ref_key = _citation_url_key(ref["url"]) or _safe_canonical(ref["url"])
        return (
            require_all
            or sid in required_ids
            or _safe_canonical(ref["url"]) in public_urls
            or ref_key in pinned_ref_keys
        )

    bare_parent_ids = {
        ref.get("id")
        for ref in references
        if not ref.get("network_key") and not ref.get("source_item_id") and ref.get("id") and _included(ref)
    }
    emitted_ids: set[str] = set()
    for source in references:
        if source.get("network_key") or not _included(source):
            continue
        source_id = source.get("source_item_id", source.get("id"))
        source_key = _citation_url_key(source["url"]) or _safe_canonical(source["url"])
        required = require_all or source_id in required_ids
        if source_id == incoming["id"]:
            loaded = (incoming, [{"table": "items", "key": incoming["id"], "hash": source_fingerprint(incoming)}], "current", None)
        else:
            load_key = (source_id, source["url"].split("#note_", 1)[0],
                        payload.get("editorial_analysis_key") if source_id == writer_id else None)
            if load_key not in loaded_cache:
                loaded_cache[load_key] = _load(db, *load_key)
            loaded = loaded_cache[load_key]
        if loaded is None:
            truncated = True
            if required:
                missing.append(source["url"])
            continue
        item, source_bindings, snapshot, captured = loaded
        if not source.get("source_item_id") and item.get("id") in emitted_ids:
            continue
        notes_cache_key = (item.get("id") or source_id, _citation_url_key((item.get("url") or "").split("#", 1)[0]))
        if notes_cache_key not in resolved_notes_cache:
            resolved_notes_cache[notes_cache_key] = _resolve_item_notes(db, item, source_id, pinned_note_keys)
        resolved_notes = resolved_notes_cache[notes_cache_key]
        if source.get("source_item_id"):
            # A cited note is supplied with the text of its parent issue.
            source_canon = _safe_canonical(source["url"])
            if not any((_citation_url_key(note["url"]) or _safe_canonical(note["url"])) == source_key
                       for note in resolved_notes):
                truncated = True
                if required and (not update or require_all or source_canon in update_urls):
                    missing.append(source["url"])
            if source_id in bare_parent_ids or source_id in emitted_ids or item.get("id") in emitted_ids:
                continue
        body = _source_body(item)
        if body is None:
            truncated = True
            if required:
                missing.append(source["url"])
            continue
        if source_id:
            emitted_ids.add(source_id)
        if item.get("id"):
            emitted_ids.add(item["id"])
        auth = effective_authority(item, dirauth_users, tor_core_users)
        auth_item = {**item, "authority": auth}
        rule = mandatory_news_rule(auth_item)
        unit = {
            **{key: item.get(key) for key in ("kind", "product", "published_at", "updated_at", "upstream_state")},
            "authority": auth, "labels": normalize_labels(item.get("labels")),
            "url": canonical_url(item["url"]), "title": item["title"], "snapshot": snapshot,
            **{opt: item[opt] for opt in OPTIONAL_SOURCE_FIELDS if isinstance(item.get(opt), str) and item[opt]},
            **_source_flags(item),
        }
        if rule is not None:
            unit["mandatory_news_rule"] = rule
        if is_official_psa_announcement(auth_item):
            unit["official_psa"] = True
        if item.get("closed_at"):
            unit["closed_at"] = item["closed_at"]
        if captured:
            unit["captured_at"] = captured
        if is_quoted_list_post(unit["url"], body) and (unquoted := unquoted_mail_text(body)):
            unit["unquoted_content"] = plain_text(unquoted, LIMITS["max_source_chars"], html=False)
        if item.get("id") == incoming.get("id") and (thread_ctx := _thread_context_metadata(thread_root)) is not None:
            unit["thread_context"] = thread_ctx
        # First the text a writer sees for this item: its title, pinned cited notes,
        # remaining notes and its description window; then the rest of the description.
        # A share too small for the whole source cuts description text before pinned notes.
        description, _ = analysis_context(item)
        size = LIMITS["passage_chars"]
        if pinned_note_keys:
            pinned_notes = [
                n for n in resolved_notes
                if (_citation_url_key(n["url"]) or _safe_canonical(n["url"])) in pinned_note_keys
            ]
            other_notes = [
                n for n in resolved_notes
                if (_citation_url_key(n["url"]) or _safe_canonical(n["url"])) not in pinned_note_keys
            ]
        else:
            pinned_notes, other_notes = [], resolved_notes
        title_passages = _passages(item["title"], size)
        pinned_passages = [
            passage for note in pinned_notes
            for passage in _passages(
                note["body"], size,
                author=note.get("author", ""), created_at=note.get("created_at", ""), url=note["url"],
            )
        ]
        other_note_passages = [
            passage for note in other_notes
            for passage in _passages(
                note["body"], size,
                author=note.get("author", ""), created_at=note.get("created_at", ""), url=note["url"],
            )
        ]
        view = title_passages + pinned_passages + other_note_passages + _passages(description, size)
        meta_passages = _metadata_passages(unit)
        tail_passages = _passages(body[len(description):], size)
        floor = (
            (view + meta_passages)
            if writer_id and item.get("id") == writer_id
            else (title_passages + pinned_passages + meta_passages if (pinned_passages or meta_passages) else [])
        )
        units.append((unit, view, meta_passages, tail_passages, required, source_bindings, floor))
    if writer_id and not any(ref.get("source_item_id", ref.get("id")) == writer_id for ref in references):
        missing.append("retained-writer-source-unavailable")
    cap = min(LIMITS["max_sources"], LIMITS["max_passages"] // 2, LIMITS["max_source_chars"] // 2)
    for unit, _, _, _, required, *_ in units[cap:]:
        if required:
            missing.append(unit["url"])
    truncated |= len(units) > cap
    units = units[:cap]
    # The source that wrote the story keeps at least the text its writer saw, and the
    # room the others leave. They share passages, then characters, each smallest need
    # first, so a source with many short notes keeps them while longer ones fill the
    # characters.
    evidences = [view + tail + meta for _, view, meta, tail, *_ in units]
    counts = _shares([len(ev) for ev in evidences], [len(wv) for *_, wv in units], LIMITS["max_passages"])
    chars = _shares([sum(len(p["text"]) for p in ev[:max(0, count - len(meta))]) + sum(len(p["text"]) for p in meta[:min(len(meta), count)])
                     for ev, count, (_, _, meta, *_) in zip(evidences, counts, units)],
                    [sum(len(p["text"]) for p in wv) for *_, wv in units], LIMITS["max_source_chars"])
    trimmed = []
    for index, (unit, view, meta_passages, tail_passages, _, source_bindings, _) in enumerate(units):
        for binding in source_bindings:
            bindings[(binding["table"], binding["key"])] = binding
        evidence = evidences[index]
        count_budget, char_budget = counts[index], chars[index]
        meta_chars = sum(len(p["text"]) for p in meta_passages)
        prose_count = max(0, count_budget - len(meta_passages))
        prose_chars = max(0, char_budget - meta_chars)
        passages: list[dict] = []
        for passage in (*view, *tail_passages):
            if len(passages) >= prose_count or prose_chars <= 0:
                break
            passages.append({**passage, "text": passage["text"][:prose_chars]})
            prose_chars -= len(passages[-1]["text"])
        rem_count = max(0, count_budget - len(passages))
        rem_chars = max(0, char_budget - sum(len(p["text"]) for p in passages))
        for passage in meta_passages:
            if rem_count <= 0 or rem_chars <= 0:
                break
            passages.append({**passage, "text": passage["text"][:rem_chars]})
            rem_chars -= len(passages[-1]["text"])
            rem_count -= 1
        truncated |= passages != evidence
        trimmed.append((unit, passages))
    return {"sources": number_sources(trimmed), "missing_sources": list(dict.fromkeys(missing)), "truncated": truncated}, list(bindings.values())
