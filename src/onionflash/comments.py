"""Optional, anonymous, fail-closed enrichment of configured public GitLab issues.

Only sanitized, explicitly public non-system notes cross the response boundary.
The bounded cache holds scheduling metadata, never raw GraphQL responses. Existing
published issues rotate through a bounded query, independently of REST lookback.
REST activity on an issue of any status requests a check.
"""

from __future__ import annotations

from contextlib import nullcontext
import hashlib
import json
import re
import time
from itertools import zip_longest
from urllib.parse import unquote, urlsplit

from .deterministic.sources import (
    CVE_RE,
    is_hackerone_item,
    source_item_text,
    tor_core_user_set,
    trove_ids,
)
from .transport import DeadlineReached, FetchError, HttpClient
from .util import (
    GITLAB_PROJECT_PATH, SKIPPED_COOLDOWN_CODES, after, backoff_until, canonical_url, digest,
    dirauth_user_set, effective_authority, folded_labels, gitlab_url_variants, has_invalid_text_chars,
    has_material_requeue_escalation, immediate_transaction, is_housekeeping_item,
    is_valid_gitlab_user, is_within_skipped_cooldown, item_cluster, normalize_evidence, now_iso,
    plain_text, safe_canonical_url, saved_object, timestamp, valid_note_list,
)


QUERY = """query PublicIssueNotes($project: ID!, $iid: String!, $size: Int!, $before: String = null) {
  project(fullPath: $project) {
    id fullPath visibility webUrl
    issue(iid: $iid) {
      iid confidential state closedAt webUrl
      notes(last: $size, before: $before) { pageInfo { hasPreviousPage startCursor } nodes { id body createdAt lastEditedAt internal system url author { username } } }
    }
  }
}"""
MR_QUERY = """query PublicMRNotes($project: ID!, $iid: String!, $size: Int!, $before: String = null) {
  project(fullPath: $project) {
    id fullPath visibility webUrl
    mergeRequest(iid: $iid) {
      iid state mergedAt webUrl
      notes(last: $size, before: $before) { pageInfo { hasPreviousPage startCursor } nodes { id body createdAt lastEditedAt internal system url author { username } } }
    }
  }
}"""
NOTE_WINDOW = 40  # the newest notes read per issue in one request, system notes included
MAX_NOTE_PAGES = 3  # maximum backward GraphQL pages fetched per item check
INPUT_CHARS = 14000  # the writer's fixed source window: description plus note bodies
MAX_COMMENTS, COMMENT_CHARS, TOTAL_CHARS = 12, 2000, 8000  # notes kept per issue, text per note and per issue
MAX_DIRAUTH_NOTES = 64  # durable authority-reply markers kept outside the newest-note body window
MAX_ISSUES_PER_RUN, MAX_ISSUES_PER_SOURCE = 12, 4  # checks per run and per project
CANDIDATE_DAYS = 14  # a pending issue seen this recently is a new candidate
RUN_BUDGET_SECONDS = 30  # the phase's share of the collection window
INTERVAL_SECONDS = 1800  # refresh after a verified check
CACHE_DAYS = 30  # scheduling metadata expires, which also ends retries of an issue that never verifies
BACKOFF_BASE_SECONDS, BACKOFF_CAP_SECONDS = 300, 21600  # failure backoff
from .nondeterministic.digest import (  # noqa: E402
    DIGEST_MAX_ANCHORS,
    DIGEST_MAX_DISAGREEMENTS,
    DIGEST_MAX_QUOTE_CHARS,
    DIGEST_MAX_TIMELINE,
    DIGEST_MIN_CHARS,
    DIGEST_MIN_COMMENTS,
    DIGEST_MIN_QUOTE_CHARS,
    DIGEST_TEXT_CHARS,
    NOTE_GID_RE,
    THREAD_DIGEST_PROMPT,
    THREAD_DIGEST_SCHEMA,
    _chronological_notes,
    _deterministic_long_thread_digest,
    _normalize_llm_digest,
    _unquoted_note_spans,
    _verify_digest_anchors,
    build_long_thread_digest as _build_long_thread_digest,
    note_key,
)


class CommentError(Exception):
    """Messages are fixed strings; never include upstream bodies or error text."""


class EndpointError(CommentError):
    """The answer is unusable for every issue of the project, not just this one."""


class _CommentWindow(list):
    """Verified newest-note slice carrying whether older public notes were excluded."""

    def __init__(
        self,
        notes,
        *,
        truncated: bool = False,
        window_notes=None,
        graphql_truncated: bool | None = None,
        graphql_floor_key: tuple[str, int, str] | None = None,
        seen_node_keys: set[str] | frozenset[str] = frozenset(),
        upstream_state: str = "",
        closed_at: str = "",
    ):
        super().__init__(notes)
        self.truncated = bool(truncated)
        self.window_notes = list(notes if window_notes is None else window_notes)
        self.graphql_truncated = self.truncated if graphql_truncated is None else bool(graphql_truncated)
        self.graphql_floor_key = graphql_floor_key
        self.seen_node_keys = frozenset(seen_node_keys)
        self.upstream_state = upstream_state
        self.closed_at = closed_at


def _identity(source):
    project = source.get("gitlab_project", "")
    if (
        not isinstance(project, str)
        or not re.fullmatch(GITLAB_PROJECT_PATH, project)
        or any(p in {".", ".."} for p in project.split("/"))
    ):
        raise CommentError("Comments require a configured project identity")
    kind = source.get("kind") or "gitlab_issue"
    if kind == "gitlab_mr":
        endpoint_pat = r"/api/v4/projects/([^/]+)/merge_requests"
    elif kind == "gitlab_issue":
        endpoint_pat = r"/api/v4/projects/([^/]+)/issues"
    else:
        raise CommentError("Comments require a GitLab issue or merge request source")
    rest = urlsplit(canonical_url(source["url"]))
    match = re.fullmatch(endpoint_pat, rest.path)
    if not match or (not match[1].isdigit() and unquote(match[1]) != project):
        raise CommentError("Configured REST project identity does not match")
    origin = f"https://{rest.netloc}"
    # GitLab serves the REST path above, and so GraphQL, at the origin's root.
    return project, origin, origin + "/api/graphql", match[1]


def _item_identity(source, item):
    project, origin, endpoint, project_id = _identity(source)
    source_kind = source.get("kind") or "gitlab_issue"
    item_kind = item.get("kind") or source_kind
    if item_kind != source_kind or item_kind not in {"gitlab_issue", "gitlab_mr"}:
        raise CommentError("Item kind does not match configured GitLab comment source")
    item_url = canonical_url(item["url"])
    parsed = urlsplit(item_url)
    if item_kind == "gitlab_mr":
        path_pat = re.escape("/" + project) + r"/-/merge_requests/(\d+)"
        err = "Merge request URL is outside its configured project"
    else:
        path_pat = re.escape("/" + project) + r"/-/(?:issues|work_items)/(\d+)"
        err = "Issue URL is outside its configured project"
    match = re.fullmatch(path_pat, parsed.path)
    if not match or parsed.query or parsed.fragment or f"https://{parsed.netloc}" != origin:
        raise CommentError(err)
    return project, origin, endpoint, project_id, match[1], item_url


_issue_identity = _item_identity


def prior_notes(raw_comments: object) -> dict[str, dict]:
    """Index saved public comments by normalized note key."""
    items = raw_comments if isinstance(raw_comments, list) else ()
    return {note_key(n["id"]): n for n in items if isinstance(n, dict) and isinstance(n.get("id"), str)}


def _note_sort_key(note: dict) -> tuple[str, int, str]:
    k = note_key(note["id"])
    return note["created_at"], int(k) if k.isascii() and k.isdigit() else -1, note["id"]


def _preserve_edited_at(note: dict, old_note: dict) -> None:
    note.pop("edited_at", None)
    if isinstance(old_note.get("edited_at"), str) and old_note["edited_at"] > note["created_at"]:
        note["edited_at"] = old_note["edited_at"]


def _body_sha256(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _valid_prior_comments(raw_comments: object) -> list[dict]:
    if isinstance(raw_comments, list) and all(
        isinstance(n, dict)
        and isinstance(n.get("id"), str)
        and isinstance(n.get("body"), str)
        and ("body_sha256" not in n or isinstance(n["body_sha256"], str))
        and ("body_clipped" not in n or type(n["body_clipped"]) is bool)
        for n in raw_comments
    ):
        return raw_comments
    return []


def _tail_was_clipped(notes: list[dict]) -> bool:
    if not notes or not isinstance(tail := notes[-1], dict):
        return False
    clipped = tail.get("body_clipped")
    if type(clipped) is bool:
        return clipped
    return sum(len(body) for n in notes if isinstance(n, dict) and isinstance(body := n.get("body"), str)) >= TOTAL_CHARS


def is_budget_clipped_prefix(prev_notes: dict[str, dict], curr_notes: list[dict]) -> bool:
    """Return True when the oldest retained note is an unedited prefix clipped by TOTAL_CHARS."""
    if not _tail_was_clipped(curr_notes):
        return False
    tail = curr_notes[-1]
    old = prev_notes.get(note_key(tail.get("id")))
    return (
        old is not None
        and isinstance(old_body := old.get("body"), str)
        and isinstance(new_body := tail.get("body"), str)
        and len(new_body) < len(old_body)
        and old_body.startswith(new_body)
    )


def budget_unchanged_note_ids(prev_comments: object, curr_notes: list[dict]) -> set[str]:
    """Return normalized note keys whose body length changed only from TOTAL_CHARS clipping."""
    prev_list = _valid_prior_comments(prev_comments)
    prev_map = prior_notes(prev_list)
    unchanged: set[str] = set()
    if is_budget_clipped_prefix(prev_map, curr_notes):
        unchanged.add(note_key(curr_notes[-1].get("id")))
    if (
        _tail_was_clipped(prev_list)
        and (tail_key := note_key((prev_tail := prev_list[-1]).get("id")))
        and isinstance(old_body := prev_tail.get("body"), str)
    ):
        old_sha = prev_tail.get("body_sha256") if isinstance(prev_tail.get("body_sha256"), str) else None
        for note in curr_notes:
            if (
                isinstance(note, dict)
                and note_key(note.get("id")) == tail_key
                and note.get("edited_at") == prev_tail.get("edited_at")
                and isinstance(new_body := note.get("body"), str)
                and len(new_body) > len(old_body)
                and new_body.startswith(old_body)
            ):
                curr_sha = note.get("body_sha256") if isinstance(note.get("body_sha256"), str) else _body_sha256(new_body)
                if old_sha is None or curr_sha == old_sha:
                    unchanged.add(tail_key)
    return unchanged


def _source_key(source):
    return digest([source["id"], *_identity(source)])


def _parse_notes_page(
    response,
    received: str,
    *,
    project: str,
    origin: str,
    project_id: str,
    iid: str,
    item_url: str,
    is_mr: bool,
):
    """Verify and extract one GraphQL notes page; any unusable part rejects the answer."""
    data = response.json()
    if not isinstance(data, dict) or data.get("errors") or not isinstance(data.get("data"), dict):
        raise EndpointError("GraphQL response unavailable")
    obj = data["data"].get("project")
    if (not isinstance(obj, dict) or obj.get("visibility") != "public"
            or obj.get("fullPath") != project or obj.get("webUrl") != origin + "/" + project
            or (project_id.isdigit() and obj.get("id") != "gid://gitlab/Project/" + project_id)):
        raise EndpointError("Public project identity not verified")
    if is_mr:
        target = obj.get("mergeRequest")
        if (
            not isinstance(target, dict)
            or target.get("iid") != iid
            or not isinstance(target.get("webUrl"), str)
            or canonical_url(target["webUrl"]) != item_url
        ):
            raise CommentError("Public merge request identity not verified")
        raw_state = target.get("state")
        norm_state = raw_state.strip().lower() if isinstance(raw_state, str) else ""
        upstream_state = norm_state if norm_state in {"opened", "closed", "merged"} else ""
        closed_at = ""
    else:
        target = obj.get("issue")
        if (
            not isinstance(target, dict)
            or target.get("confidential") is not False
            or target.get("iid") != iid
            or not isinstance(target.get("webUrl"), str)
            or canonical_url(target["webUrl"]) != item_url
        ):
            raise CommentError("Public issue identity not verified")
        raw_state = target.get("state")
        norm_state = raw_state.strip().lower() if isinstance(raw_state, str) else ""
        upstream_state = norm_state if norm_state in {"opened", "closed"} else ""
        raw_closed = target.get("closedAt")
        closed_ts = timestamp(raw_closed, "") if upstream_state == "closed" and isinstance(raw_closed, str) else ""
        closed_at = min(closed_ts, received) if closed_ts else ""
    connection = target.get("notes")
    if not isinstance(connection, dict) or not isinstance(connection.get("nodes"), list):
        raise CommentError("Public notes unavailable")
    page_notes: dict[str, dict] = {}
    page_floor_keys: list[tuple[str, int, str]] = []
    page_seen_keys: set[str] = set()
    raw_nodes = connection["nodes"]
    for note in raw_nodes:
        # Do not inspect, sanitize, log or persist a body before these flags.
        if not isinstance(note, dict):
            raise CommentError("Public note visibility is unknown")
        if note.get("internal") is True or note.get("system") is True:
            raw_id = note.get("id") if isinstance(note.get("id"), str) else ""
            if nkey := note_key(raw_id):
                page_seen_keys.add(nkey)
            if isinstance(raw_created := note.get("createdAt"), str):
                if (created_ts := timestamp(raw_created, "")) and created_ts <= received:
                    page_floor_keys.append(_note_sort_key({"id": raw_id, "created_at": created_ts}))
            continue
        if note.get("internal") is not False or note.get("system") is not False:
            raise CommentError("Public note visibility is unknown")
        ident = note.get("id")
        match = NOTE_GID_RE.fullmatch(ident) if isinstance(ident, str) else None
        if match is None:
            raise CommentError("Invalid public note identity")
        page_seen_keys.add(match[1])
        url = canonical_url(note.get("url", ""))
        if url != item_url + "#note_" + match[1]:
            raise CommentError("Public note URL does not match " + ("merge request" if is_mr else "issue"))
        author = note.get("author")
        if not isinstance(author, dict) or not isinstance(author.get("username"), str):
            raise CommentError("Public note attribution unavailable")
        if not isinstance(note.get("body"), str):
            raise CommentError("Invalid public note body")
        author, created = plain_text(author["username"], 100, html=False), timestamp(note.get("createdAt"))
        edited = min(max(timestamp(raw_edited), created), received) if (raw_edited := note.get("lastEditedAt")) is not None else created
        if not is_valid_gitlab_user(author):
            raise CommentError("Invalid public note attribution")
        body = plain_text(note["body"], COMMENT_CHARS, html=False)
        if created <= received:
            page_floor_keys.append(_note_sort_key({"id": ident, "created_at": created}))
        # Skip an empty note, and one dated after this response: it must not date or promote a story.
        if body and created <= received:
            entry = {"id": ident, "url": url, "title": "Public comment by @" + author,
                     "author": author, "created_at": created, "body": body}
            if edited > created:
                entry["edited_at"] = edited
            page_notes[match[1]] = entry
    return page_notes, page_floor_keys, page_seen_keys, connection.get("pageInfo"), raw_nodes, upstream_state, closed_at


def fetch_comments(client, source, item):
    """Read up to `MAX_NOTE_PAGES` newest-note pages; any unusable part rejects the answer."""
    project, origin, endpoint, project_id, iid, item_url = _item_identity(source, item)
    is_mr = (item.get("kind") or source.get("kind") or "gitlab_issue") == "gitlab_mr"
    req_base = (source.get("_request_urls") or {}).get(source["url"])
    request_endpoint = (
        f"https://{urlsplit(req_base).netloc}/api/graphql"
        if isinstance(req_base, str) and req_base
        else endpoint
    )
    query = MR_QUERY if is_mr else QUERY
    notes: dict[str, dict] = {}
    node_floor_keys: list[tuple[str, int, str]] = []
    seen_node_keys: set[str] = set()
    seen_cursors: set[str] = set()
    cursor: str | None = None
    page_count = 0
    upstream_state = ""
    closed_at = ""
    last_raw_nodes: list = []
    last_page_info: object = None
    while page_count < MAX_NOTE_PAGES:
        variables = {"project": project, "iid": iid, "size": NOTE_WINDOW}
        if cursor is not None:
            variables["before"] = cursor
        response = client.request(
            "POST",
            request_endpoint,
            headers={"Accept": "application/json"},
            json_body={"query": query, "variables": variables},
        )
        page_count += 1
        received = now_iso()
        page_notes, page_floor_keys, page_seen_keys, page_info, raw_nodes, page_state, page_closed = _parse_notes_page(
            response,
            received,
            project=project,
            origin=origin,
            project_id=project_id,
            iid=iid,
            item_url=item_url,
            is_mr=is_mr,
        )
        if page_count == 1:
            upstream_state, closed_at = page_state, page_closed
        for nkey, entry in page_notes.items():
            notes.setdefault(nkey, entry)
        node_floor_keys.extend(page_floor_keys)
        seen_node_keys.update(page_seen_keys)
        last_raw_nodes = raw_nodes
        last_page_info = page_info
        if page_count >= MAX_NOTE_PAGES or not raw_nodes:
            break
        if not isinstance(page_info, dict) or page_info.get("hasPreviousPage") is not True:
            break
        next_cursor = page_info.get("startCursor")
        if not isinstance(next_cursor, str) or not next_cursor.strip() or next_cursor in seen_cursors:
            break
        if len(notes) >= MAX_COMMENTS or sum(len(n["body"]) for n in notes.values()) >= TOTAL_CHARS:
            break
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    prev_list = _valid_prior_comments(item.get("public_comments"))
    prior = prior_notes(prev_list)
    prev_tail_key = note_key(prev_list[-1]["id"]) if _tail_was_clipped(prev_list) else ""
    window_notes = sorted(notes.values(), key=_note_sort_key, reverse=True)
    selected, remaining = [], TOTAL_CHARS
    clipped_baselines: dict[str, str | None] = {}
    for raw_note in window_notes:
        nkey = note_key(raw_note["id"])
        old_note = prior.get(nkey)
        raw_body = raw_note["body"]
        raw_sha_val: str | None = None

        def _raw_sha() -> str:
            nonlocal raw_sha_val
            if raw_sha_val is None:
                raw_sha_val = _body_sha256(raw_body)
            return raw_sha_val

        old_full_sha = None
        if old_note is not None:
            old_body = old_note.get("body") if isinstance(old_note.get("body"), str) else None
            old_full_sha = (
                old_note["body_sha256"]
                if isinstance(old_note.get("body_sha256"), str)
                else (_body_sha256(old_body) if nkey != prev_tail_key and old_body is not None else None)
            )
            if (
                old_body == raw_body
                or (old_full_sha is not None and old_full_sha == _raw_sha())
                or (
                    old_body is not None
                    and (
                        (
                            nkey == prev_tail_key
                            and raw_body.startswith(old_body)
                            and raw_note.get("edited_at") == old_note.get("edited_at")
                        )
                        or (
                            0 < remaining < len(old_body)
                            and len(raw_body) > remaining
                            and len(selected) < MAX_COMMENTS
                            and old_body.startswith(raw_body[:remaining])
                        )
                    )
                )
            ):
                _preserve_edited_at(raw_note, old_note)
        if remaining <= 0 or len(selected) >= MAX_COMMENTS:
            continue
        was_clipped = len(raw_body) > remaining
        clipped = {**raw_note, "body": raw_body[:remaining]}
        if was_clipped:
            clipped["body_clipped"] = True
            clipped["body_sha256"] = _raw_sha()
            clipped_baselines[nkey] = old_full_sha
        elif len(raw_body) == remaining:
            clipped["body_clipped"] = False
        remaining -= len(clipped["body"])
        selected.append(clipped)
    unchanged_ids = budget_unchanged_note_ids(prev_list, selected)
    for note in selected:
        old_note = prior.get(nkey := note_key(note["id"]))
        if old_note is not None and (old_note.get("body") == note["body"] or nkey in unchanged_ids):
            _preserve_edited_at(note, old_note)
            if nkey in clipped_baselines:
                # Keep the digest of the last unclipped or visibly exposed full body so
                # hidden-tail edits made while clipped are detected upon later unclipping.
                old_full_sha = clipped_baselines[nkey]
                if old_full_sha is not None:
                    note["body_sha256"] = old_full_sha
                else:
                    note.pop("body_sha256", None)
    if isinstance(last_page_info, dict):
        graphql_truncated = bool(last_page_info.get("hasPreviousPage"))
    else:
        graphql_truncated = len(last_raw_nodes) >= NOTE_WINDOW
    window_truncated = graphql_truncated or len(selected) < len(window_notes)
    return _CommentWindow(
        selected,
        truncated=window_truncated,
        window_notes=window_notes,
        graphql_truncated=graphql_truncated,
        graphql_floor_key=min(node_floor_keys, default=None),
        seen_node_keys=seen_node_keys,
        upstream_state=upstream_state,
        closed_at=closed_at,
    )


def analysis_context(item, *, include_url: bool = False):
    """Return the writer's description window and the notes it sees verbatim, newest first.

    Notes are structured entries, so a body cannot pose as another author's note.
    """
    notes = [
        {
            **{key: note[key] for key in ("author", "created_at", "body")},
            **({"url": note["url"]} if include_url and isinstance(note.get("url"), str) and note["url"] else {}),
        }
        for note in item.get("public_comments") or []
    ]
    room = max(0, INPUT_CHARS - sum(len(note["body"]) for note in notes))
    # Payloads stored before descriptions moved back to content keep it in source_content.
    return item.get("source_content", item.get("content", ""))[:room], notes


def build_long_thread_digest(
    item: dict,
    *,
    llm_call=None,
    min_comments: int = DIGEST_MIN_COMMENTS,
    min_chars: int = DIGEST_MIN_CHARS,
) -> dict | None:
    """Build a bounded, quote-verified chronological digest forwarding module prompt overrides."""
    return _build_long_thread_digest(
        item,
        llm_call=llm_call,
        min_comments=min_comments,
        min_chars=min_chars,
        prompt=THREAD_DIGEST_PROMPT,
        schema=THREAD_DIGEST_SCHEMA,
        comment_chars=COMMENT_CHARS,
    )


def _dirauth_marker(note: dict) -> dict:
    return {"id": note["id"], "author": note["author"], "created_at": note["created_at"]}


def _reconcile_dirauth_notes(
    item: dict,
    composed_notes: list[dict],
    dirauth_users,
    *,
    truncated: bool,
    floor_key: tuple[str, int, str] | None = None,
    seen_node_keys: set[str] | frozenset[str] = frozenset(),
) -> list[dict]:
    users = dirauth_user_set(dirauth_users)
    if not users:
        return []
    if truncated:
        present_keys = {note_key(n["id"]) for n in composed_notes if isinstance(n.get("id"), str)}
        effective_floor = (
            floor_key
            if floor_key is not None
            else min((_note_sort_key(n) for n in composed_notes), default=None)
        )
        retained = {
            nkey: _dirauth_marker(raw)
            for notes in (item.get("public_comments"), item.get("dirauth_notes")) if isinstance(notes, list)
            for raw in notes
            if isinstance(raw, dict) and all(isinstance(raw.get(f), str) and raw[f] for f in ("id", "author", "created_at"))
            and raw["author"].strip().lower() in users and (nkey := note_key(raw["id"]))
            and nkey not in present_keys and nkey not in seen_node_keys
            and (
                effective_floor is None
                or (
                    _note_sort_key(raw)[:2] < effective_floor[:2]
                    if floor_key is not None
                    else _note_sort_key(raw) <= effective_floor
                )
            )
        }
    else:
        retained = {}
    for note in composed_notes:
        if note["author"].strip().lower() in users and (nkey := note_key(note["id"])):
            retained[nkey] = _dirauth_marker(note)
    return sorted(retained.values(), key=_note_sort_key, reverse=True)[:MAX_DIRAUTH_NOTES]


def _compose(
    item,
    notes,
    checked,
    *,
    source_key,
    dirauth_users=None,
    tor_core_users=None,
    window_truncated: bool | None = None,
):
    truncated = bool(getattr(notes, "truncated", False) if window_truncated is None else window_truncated)
    result = dict(item)
    content = result.pop("source_content", result.get("content"))
    if not isinstance(content, str):
        raise CommentError("Saved issue description is unavailable")
    prev_list = _valid_prior_comments(item.get("public_comments"))
    prior = prior_notes(prev_list)
    budget_unchanged = budget_unchanged_note_ids(prev_list, notes)
    composed_notes = []
    for note in notes:
        entry = dict(note)
        nkey = note_key(entry.get("id"))
        old_note = prior.get(nkey)
        if old_note is not None and old_note.get("body") != entry.get("body") and nkey not in budget_unchanged:
            prev_edit = old_note.get("edited_at")
            prev_time = prev_edit if isinstance(prev_edit, str) and prev_edit else entry["created_at"]
            if not isinstance(entry.get("edited_at"), str) or entry["edited_at"] <= prev_time:
                entry["edited_at"] = max(checked, prev_time)
        composed_notes.append(entry)
    is_window = isinstance(notes, _CommentWindow)
    if is_window and window_truncated is None:
        dirauth_source, dirauth_truncated, dirauth_floor, seen_node_keys = (
            notes.window_notes, notes.graphql_truncated, notes.graphql_floor_key, notes.seen_node_keys
        )
    else:
        dirauth_source, dirauth_truncated, dirauth_floor, seen_node_keys = composed_notes, truncated, None, frozenset()
    dirauth_list = _reconcile_dirauth_notes(
        item, dirauth_source, dirauth_users,
        truncated=dirauth_truncated, floor_key=dirauth_floor, seen_node_keys=seen_node_keys,
    )
    # Callers pass a key only for a verified fetch or an already verified stored snapshot.
    result.update(
        content=content,
        public_comments=composed_notes,
        comments_checked_at=checked,
        comments_source_key=source_key,
        comments_truncated=truncated,
    )
    if dirauth_list:
        result["dirauth_notes"] = dirauth_list
    else:
        result.pop("dirauth_notes", None)
    fetched_state, fetched_closed = (notes.upstream_state, notes.closed_at) if is_window else ("", "")
    if result.get("kind") == "gitlab_mr":
        if fetched_state in {"opened", "closed", "merged"} and fetched_state != result.get("upstream_state"):
            result["upstream_state"] = fetched_state
            result.pop("closed_at", None)
            result["lifecycle_observed_at"] = checked
    elif fetched_state == "closed":
        was_closed = result.get("upstream_state") == "closed"
        closed_at = min(fetched_closed, checked) if fetched_closed else ""
        if not was_closed:
            result["upstream_state"] = "closed"
            if closed_at:
                result["closed_at"] = closed_at
            else:
                result.pop("closed_at", None)
            result["lifecycle_observed_at"] = closed_at or checked
        elif closed_at and closed_at != result.get("closed_at"):
            result["closed_at"] = closed_at
            result["lifecycle_observed_at"] = closed_at
    elif fetched_state == "opened" and result.get("upstream_state") == "closed":
        result["upstream_state"] = "opened"
        result.pop("closed_at", None)
        result["lifecycle_observed_at"] = checked
    if result.get("authority") == "development":
        result["authority"] = effective_authority(result, dirauth_users, tor_core_users)
    elif (
        result.get("authority") in {"dirauth-operator", "tor-core"}
        and (
            item.get("public_comments")
            or item.get("dirauth_notes")
            or result.get("public_comments")
            or result.get("dirauth_notes")
        )
    ):
        recomputed = effective_authority({**result, "authority": "development"}, dirauth_users, tor_core_users)
        if recomputed in {"development", "tor-core", "dirauth-operator"}:
            result["authority"] = recomputed
    return result


def _story_refs(story: dict) -> tuple[list[str], list[str]]:
    """Return `(item_ids, normalized_urls)` cited by one saved story dictionary."""
    ids: list[str] = []
    urls: list[str] = []

    def _collect_url(raw_url: object) -> None:
        if not isinstance(raw_url, str) or not raw_url:
            return
        clean = (safe_canonical_url(raw_url) or raw_url).split("#", 1)[0]
        if clean:
            urls.append(clean)

    for entry in story.get("sources") or ():
        if not isinstance(entry, dict):
            continue
        for key in ("id", "source_item_id"):
            val = entry.get(key)
            if isinstance(val, str) and val:
                ids.append(val)
        _collect_url(entry.get("url"))
    for upd in story.get("updates") or ():
        if not isinstance(upd, dict):
            continue
        for cs in upd.get("sources") or ():
            if isinstance(cs, dict):
                _collect_url(cs.get("url"))
    return ids, urls


def _story_citation_index(db) -> tuple[set[str], set[str], set[str]]:
    """Build `(cited_ids, cited_urls, live_clusters)` across all live saved stories once per pass."""
    cited_ids: set[str] = set()
    cited_urls: set[str] = set()
    live_clusters: set[str] = set()
    for cluster_key, blob in db.execute(
        """SELECT s.cluster_key, CAST(s.payload AS BLOB)
           FROM stories s LEFT JOIN editorial_controls e ON e.story_id=s.id
           WHERE COALESCE(e.retracted, 0) != 1 AND typeof(s.payload)='text'"""
    ):
        if isinstance(cluster_key, str) and cluster_key:
            live_clusters.add(cluster_key)
        story = saved_object(blob)
        if not isinstance(story, dict):
            continue
        ids, urls = _story_refs(story)
        cited_ids.update(ids)
        for url in urls:
            cited_urls.add(url)
            cited_urls.update(gitlab_url_variants(url))
    return cited_ids, cited_urls, live_clusters


def _item_matches_story_citations(cited_ids: set[str], cited_urls: set[str], item_id: str, item_url: str | None) -> bool:
    """Return whether `item_id` or `item_url` matches the precomputed story citation sets."""
    if item_id in cited_ids:
        return True
    if not isinstance(item_url, str) or not item_url:
        return False
    clean = (safe_canonical_url(item_url) or item_url).split("#", 1)[0]
    if clean in cited_urls:
        return True
    return any(variant in cited_urls for variant in gitlab_url_variants(item_url))


def _is_cited_by_any_story(db, item_id: str, item_url: str | None = None) -> bool:
    """Return whether any live row in `stories` cites `item_id` or `item_url`."""
    bases = gitlab_url_variants(item_url) if item_url else set()
    if not bases and isinstance(item_url, str) and item_url:
        bases = {(safe_canonical_url(item_url) or item_url).split("#", 1)[0]}
    for (blob,) in db.execute(
        """SELECT CAST(s.payload AS BLOB)
           FROM stories s LEFT JOIN editorial_controls e ON e.story_id=s.id
           WHERE COALESCE(e.retracted, 0) != 1 AND typeof(s.payload)='text'"""
    ):
        story = saved_object(blob)
        if not isinstance(story, dict):
            continue
        ids, urls = _story_refs(story)
        if item_id in ids or (bases and any(url in bases for url in urls)):
            return True
    return False


_HIGH_SIGNAL_MR_LABELS = frozenset({
    "security",
    "blocker",
    "dirauth",
    "directory authority",
    "directory authority (dirauth)",
    "trove",
    "bug",
    "regression",
    "critical",
    "apps::impact::high",
    "apps::type::bug",
})
_HIGH_SIGNAL_MR_LABEL_PREFIXES = ("severity::high", "severity::critical", "hackerone::")
_HIGH_SIGNAL_MR_LABEL_SUFFIXES = ("::security", "::bug", "::blocker")
_MR_SECURITY_REF_RE = re.compile(
    r"(?:"
    r"\b(?:TROVE-\d{4}-\d{3,5}|CVE-\d{4}-\d{4,7}|RUSTSEC-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b"
    r"|\[security\]"
    r"|\bsecurity\s*:"
    r"|\bsecurity\s+(?:fix\w*|patch\w*|updat\w*|advisor\w*|issue\w*|bug\w*|flaw\w*|vulnerabilit\w*|releas\w*|hardening|regression\w*|incident\w*|hole\w*|report\w*)\b"
    r"|\b(?:vulnerabilit\w*|exploit\w*|deanonymiz\w*|use[- ]after[- ]free|out[- ]of[- ]bounds|buffer[- ]+overflow\w*|sandbox\s+escape\w*|remote\s+code(?:\s+execution)?)\b"
    r")",
    re.I,
)


def _live_story_ids(db) -> set[str]:
    """Return story IDs for all non-retracted stories."""
    return {
        row[0]
        for row in db.execute(
            """SELECT s.id FROM stories s LEFT JOIN editorial_controls e ON e.story_id=s.id
               WHERE COALESCE(e.retracted, 0) != 1"""
        )
        if isinstance(row[0], str) and row[0]
    }


def _is_mr_cited_by_live_story(
    item_id: str,
    item_url: str | None,
    story_id: str | None,
    story_citations: tuple[set[str], set[str], set[str]],
    live_story_ids: set[str],
) -> bool:
    """Return whether a `gitlab_mr` item belongs to or is cited by a live published story."""
    if isinstance(story_id, str) and story_id and story_id in live_story_ids:
        return True
    cited_ids, cited_urls, _ = story_citations
    return _item_matches_story_citations(cited_ids, cited_urls, item_id, item_url)


def _is_high_signal_mr(item: dict, *, dirauth_users=None, tor_core_users=None) -> bool:
    """Return whether an uncited `gitlab_mr` carries non-housekeeping security/authority/bug signal."""
    if not isinstance(item, dict) or item.get("kind") != "gitlab_mr":
        return False
    if is_housekeeping_item(item, dirauth_users=dirauth_users, tor_core_users=tor_core_users) is not None:
        return False
    labels = folded_labels(item)
    if any(
        lbl in _HIGH_SIGNAL_MR_LABELS
        or lbl.startswith(_HIGH_SIGNAL_MR_LABEL_PREFIXES)
        or lbl.endswith(_HIGH_SIGNAL_MR_LABEL_SUFFIXES)
        for lbl in labels
    ):
        return True
    if trove_ids(item) or is_hackerone_item(item):
        return True
    text = source_item_text(item, include_comments=False, authored_passages=False)
    if CVE_RE.search(text) or _MR_SECURITY_REF_RE.search(text):
        return True
    author = item.get("author")
    if isinstance(author, str) and (clean_author := author.strip().lower()):
        if clean_author in dirauth_user_set(dirauth_users) or clean_author in tor_core_user_set(tor_core_users):
            return True
    return False


def _is_suppressed_dead_item(
    db,
    item_id: str,
    status_val: str | None,
    last_seen: str | None,
    old: dict | None,
    item: dict,
    observed: str,
    *,
    dirauth_users=None,
    tor_core_users=None,
) -> bool:
    """Return True when a standalone skipped/ignored/rejected item should not schedule a fresh comment check."""
    if isinstance(old, dict):
        new_state = item.get("upstream_state") if isinstance(item.get("upstream_state"), str) else ""
        old_state = old.get("upstream_state") if isinstance(old.get("upstream_state"), str) else ""
        base = old.get("_cooldown_baseline")
        base_state = base.get("upstream_state") if isinstance(base, dict) and isinstance(base.get("upstream_state"), str) else None
        if new_state and ((old_state and old_state != new_state) or (base_state is not None and base_state != new_state)):
            return False
    if isinstance(old, dict) and has_material_requeue_escalation(
        old,
        item,
        dirauth_users=dirauth_users,
        tor_core_users=tor_core_users,
    ):
        return False
    if is_housekeeping_item(item, dirauth_users=dirauth_users, tor_core_users=tor_core_users) is not None:
        return True
    latest = db.execute(
        "SELECT code, decided_at FROM decision_log WHERE item_id=? ORDER BY id DESC LIMIT 1",
        (item_id,),
    ).fetchone()
    if latest is None:
        return False
    code = latest["code"]
    if status_val == "rejected":
        return True
    if isinstance(code, str) and code in SKIPPED_COOLDOWN_CODES:
        return is_within_skipped_cooldown(latest["decided_at"], last_seen, observed)
    return False


def _has_live_story_cluster(db, cluster_key: str | None) -> bool:
    if not isinstance(cluster_key, str) or not cluster_key:
        return False
    return bool(
        db.execute(
            """SELECT 1 FROM stories s LEFT JOIN editorial_controls e ON e.story_id=s.id
               WHERE s.cluster_key=? AND COALESCE(e.retracted, 0) != 1 LIMIT 1""",
            (cluster_key,),
        ).fetchone()
    )


def merge_cached_comments(store, item, source, observed=None, *, dirauth_users=None, tor_core_users=None):
    """Keep the verified snapshot on a REST refresh; Store.ingest rejects stale revisions.

    REST activity after the last check, or a missing snapshot, requests a check at any status.
    """
    if item.get("kind") not in {"gitlab_issue", "gitlab_mr"} or not source.get("gitlab_project"):
        return item
    row = store.db.execute(
        "SELECT id,status,story_id,cluster_key,last_seen,CASE WHEN typeof(payload)='text' THEN CAST(payload AS BLOB) END AS payload FROM items WHERE url=?",
        (item["url"],),
    ).fetchone()
    if row is None:
        return item
    old = saved_object(row["payload"]) or {}
    key = _source_key(source)
    valid_notes = (
        isinstance(old.get("comments_checked_at"), str)
        and ("comments_truncated" not in old or type(old["comments_truncated"]) is bool)
        and valid_note_list(old.get("public_comments"), ("id", "url", "title", "author", "created_at", "body"), allow_none=False)
        and ("dirauth_notes" not in old or valid_note_list(old["dirauth_notes"], ("id", "author", "created_at"), allow_none=False))
    )
    current = valid_notes and old.get("comments_source_key") == key
    if observed and (not current or item["updated_at"] > old["comments_checked_at"]):
        if item.get("kind") == "gitlab_mr":
            cited = (
                (isinstance(row["story_id"], str) and row["story_id"] in _live_story_ids(store.db))
                or _is_cited_by_any_story(store.db, row["id"], item.get("url"))
            )
            suppress_request = not cited and (
                row["status"] not in {"pending", "rejected"}
                or not _is_high_signal_mr(item, dirauth_users=dirauth_users, tor_core_users=tor_core_users)
            )
        else:
            cluster = item_cluster(item) if isinstance(item.get("title"), str) and isinstance(item.get("content"), str) else row["cluster_key"]
            suppress_request = (
                row["story_id"] is None
                and row["status"] in {"skipped", "ignored", "rejected"}
                and not _is_cited_by_any_story(store.db, row["id"], item.get("url"))
                and not _has_live_story_cluster(store.db, cluster)
                and _is_suppressed_dead_item(
                    store.db,
                    row["id"],
                    row["status"],
                    row["last_seen"],
                    old if old else None,
                    item,
                    observed,
                    dirauth_users=dirauth_users,
                    tor_core_users=tor_core_users,
                )
            )
        if not suppress_request:
            with store.db:
                _request(store.db, row["id"], key, observed)
            if not current:
                store._comment_requests[row["id"]] = observed
    if not current:
        return item
    seeded_item = {**item, **({"dirauth_notes": old["dirauth_notes"]} if "dirauth_notes" in old else {})}
    if (
        isinstance(old.get("lifecycle_observed_at"), str)
        and old["lifecycle_observed_at"]
        and old.get("upstream_state") == item.get("upstream_state")
    ):
        seeded_item["lifecycle_observed_at"] = old["lifecycle_observed_at"]
    else:
        seeded_item.pop("lifecycle_observed_at", None)
    return _compose(
        seeded_item,
        old["public_comments"],
        old["comments_checked_at"],
        source_key=key,
        dirauth_users=dirauth_users,
        tor_core_users=tor_core_users,
        window_truncated=bool(old.get("comments_truncated")),
    )


def _request(db, item_id, key, observed):
    # next_fetch_at=checked_at marks a request; keep active failure history intact and pull forward deferred waits.
    db.execute(
        "INSERT OR REPLACE INTO comment_cache SELECT ?,?,?,?,0,NULL WHERE NOT EXISTS("
        "SELECT 1 FROM comment_cache c WHERE c.item_id=? AND c.source_key=? AND ("
        "c.failures>0 OR (c.next_fetch_at<=c.checked_at AND c.next_fetch_at<=? "
        "AND NOT EXISTS(SELECT 1 FROM comment_request_deferrals d WHERE d.item_id=c.item_id AND d.deferred_until>?))))",
        (item_id, key, observed, observed, item_id, key, observed, observed),
    )
    db.execute("DELETE FROM comment_request_deferrals WHERE item_id=?", (item_id,))


def request_check(db, config, row, observed):
    """Ask the next comments phase to check an unverified issue or high-signal MR (caller owns the transaction)."""
    source = next((s for s in config["sources"] if s["id"] == row["source_id"]), None)
    if (
        config["comments"]["enabled"]
        and source
        and source["enabled"]
        and source.get("gitlab_project")
        and source.get("kind") in {"gitlab_issue", "gitlab_mr"}
    ):
        if source.get("kind") == "gitlab_mr":
            parsed = saved_object(row["payload"]) if "payload" in row.keys() else None
            if parsed is not None:
                story_id = row["story_id"] if "story_id" in row.keys() else None
                cited = (
                    (isinstance(story_id, str) and story_id in _live_story_ids(db))
                    or _is_cited_by_any_story(db, row["id"], parsed.get("url"))
                )
                status_val = row["status"] if "status" in row.keys() else ""
                coll = config.get("collection") or {}
                if not cited and (
                    status_val not in {"pending", "rejected"}
                    or not _is_high_signal_mr(
                        parsed,
                        dirauth_users=coll.get("dirauth_gitlab_users"),
                        tor_core_users=coll.get("tor_core_gitlab_users"),
                    )
                ):
                    return
        _request(db, row["id"], _source_key(source), observed)


def _candidates(store, source, observed, key, *, dirauth_users=None, tor_core_users=None):
    """Requested checks, then half recent candidates, half rotating unlocked published history."""
    limit = MAX_ISSUES_PER_SOURCE
    is_mr = source.get("kind") == "gitlab_mr"
    state = store.db.execute("SELECT * FROM comment_sources WHERE source_id=? AND source_key=?", (source["id"], key)).fetchone()
    if state and state["next_fetch_at"] and state["next_fetch_at"] > observed:
        return []
    if not state:
        with store.db:
            store.db.execute("INSERT OR REPLACE INTO comment_sources(source_id,source_key) VALUES(?,?)", (source["id"], key))
    cursor, recent_first = (state["rotation_cursor"], bool(state["recent_first"])) if state else ("", False)
    due = "(c.item_id IS NULL OR c.source_key<>? OR c.next_fetch_at<=?)"
    unlocked = " AND NOT EXISTS(SELECT 1 FROM editorial_controls e WHERE e.story_id=i.story_id AND e.locked=1)"
    columns = "i.id,i.content_hash,CAST(i.payload AS BLOB) AS payload"
    select = f"SELECT {columns} FROM items i LEFT JOIN comment_cache c ON c.item_id=i.id WHERE i.source_id=? AND " + due + unlocked
    args = (source["id"], key, observed)
    # Serve explicit requests and unpublished retry backoffs; CROSS JOIN keeps comment_cache outer.
    cited_by_story = (
        "EXISTS("
        "  SELECT 1 FROM stories s LEFT JOIN editorial_controls le ON le.story_id=s.id"
        "  WHERE COALESCE(le.retracted,0)=0 AND typeof(s.payload)='text' AND ("
        "    instr(s.payload, i.id) > 0 OR instr(s.payload, i.url) > 0 "
        "    OR instr(s.payload, replace(i.url, '/-/work_items/', '/-/issues/')) > 0 "
        "    OR instr(s.payload, replace(i.url, '/-/issues/', '/-/work_items/')) > 0"
        "  )"
        ")"
    )
    rejected_standalone = (
        "i.story_id IS NULL AND i.status='rejected' "
        f"AND EXISTS(SELECT 1 FROM decision_log d WHERE d.item_id=i.id) AND NOT {cited_by_story} "
        "AND NOT EXISTS(SELECT 1 FROM stories ls LEFT JOIN editorial_controls le ON le.story_id=ls.id "
        "WHERE ls.cluster_key=i.cluster_key AND COALESCE(le.retracted,0)=0)"
    )
    requested = []
    suppressed_req_ids: list[str] = []
    batch_size = max(limit * 4, 100)
    offset = 0
    story_citations = _story_citation_index(store.db) if is_mr else None
    live_story_ids = _live_story_ids(store.db) if is_mr else set()
    req_rejected_filter = "" if is_mr else f" AND NOT ({rejected_standalone})"
    while len(requested) < limit:
        raw_requested = store.db.execute(
            f"SELECT {columns},i.status AS _status,i.story_id AS _story_id,i.url AS _url,"
            f"i.cluster_key AS _cluster_key,i.last_seen AS _last_seen "
            f"FROM comment_cache c CROSS JOIN items i ON i.id=c.item_id "
            f"LEFT JOIN comment_request_deferrals d ON d.item_id=c.item_id "
            f"WHERE c.next_fetch_at<=? AND (d.deferred_until IS NULL OR d.deferred_until<=?) AND i.source_id=?"
            f" AND (c.next_fetch_at<=c.checked_at OR (c.failures>0 AND i.story_id IS NULL))"
            f"{req_rejected_filter}"
            + unlocked +
            " ORDER BY i.status<>'pending',c.next_fetch_at,i.id LIMIT ? OFFSET ?",
            (observed, observed, source["id"], batch_size, offset),
        ).fetchall()
        if not raw_requested:
            break
        for req_row in raw_requested:
            entry = {k: req_row[k] for k in ("id", "content_hash", "payload")}
            if is_mr:
                parsed_req = saved_object(req_row["payload"])
                if parsed_req is not None:
                    assert story_citations is not None
                    cited = _is_mr_cited_by_live_story(
                        req_row["id"], req_row["_url"], req_row["_story_id"], story_citations, live_story_ids
                    )
                    if not cited and (
                        req_row["_status"] not in {"pending", "rejected"}
                        or not _is_high_signal_mr(
                            parsed_req, dirauth_users=dirauth_users, tor_core_users=tor_core_users
                        )
                    ):
                        suppressed_req_ids.append(req_row["id"])
                        continue
            elif req_row["_story_id"] is None and req_row["_status"] in {"skipped", "ignored", "rejected"}:
                if story_citations is None:
                    story_citations = _story_citation_index(store.db)
                cited_ids, cited_urls, live_clusters = story_citations
                if (
                    not _item_matches_story_citations(cited_ids, cited_urls, req_row["id"], req_row["_url"])
                    and req_row["_cluster_key"] not in live_clusters
                    and (parsed_req := saved_object(req_row["payload"])) is not None
                    and _is_suppressed_dead_item(
                        store.db,
                        req_row["id"],
                        req_row["_status"],
                        req_row["_last_seen"],
                        parsed_req,
                        parsed_req,
                        observed,
                        dirauth_users=dirauth_users,
                        tor_core_users=tor_core_users,
                    )
                ):
                    suppressed_req_ids.append(req_row["id"])
                    continue
            requested.append(entry)
            if len(requested) >= limit:
                break
        if len(raw_requested) < batch_size:
            break
        offset += len(raw_requested)
    if suppressed_req_ids:
        defer_to = after(INTERVAL_SECONDS, observed)
        with (nullcontext() if store.db.in_transaction else immediate_transaction(store.db)):
            store.db.executemany(
                "INSERT OR REPLACE INTO comment_request_deferrals(item_id, deferred_until) VALUES(?, ?)",
                [(iid, defer_to) for iid in suppressed_req_ids],
            )
    recent_cutoff = after(-CANDIDATE_DAYS * 86400, observed)
    if is_mr:
        assert story_citations is not None
        recent = []
        rec_offset = 0
        while len(recent) < limit:
            raw_recent = store.db.execute(
                f"SELECT {columns},i.story_id AS _story_id,i.url AS _url FROM items i LEFT JOIN comment_cache c ON c.item_id=i.id "
                f"WHERE i.source_id=? AND {due}{unlocked} AND i.status IN ('pending','rejected') AND i.last_seen>=? "
                "ORDER BY i.status<>'pending',i.priority_score DESC,i.last_seen DESC,i.id LIMIT ? OFFSET ?",
                (*args, recent_cutoff, batch_size, rec_offset),
            ).fetchall()
            if not raw_recent:
                break
            for rrow in raw_recent:
                parsed = saved_object(rrow["payload"])
                if parsed is None or (
                    _is_mr_cited_by_live_story(
                        rrow["id"], rrow["_url"], rrow["_story_id"], story_citations, live_story_ids
                    )
                    or _is_high_signal_mr(parsed, dirauth_users=dirauth_users, tor_core_users=tor_core_users)
                ):
                    recent.append({k: rrow[k] for k in ("id", "content_hash", "payload")})
                if len(recent) >= limit:
                    break
            if len(raw_recent) < batch_size:
                break
            rec_offset += len(raw_recent)
    else:
        recent = store.db.execute(
            select + " AND i.status='pending' AND i.last_seen>=? ORDER BY i.priority_score DESC,i.last_seen DESC,i.id LIMIT ?",
            (*args, recent_cutoff, limit),
        ).fetchall()
    developing_expr = (
        "EXISTS(SELECT 1 FROM stories s WHERE s.id=i.story_id AND typeof(s.payload)='text'"
        " AND json_valid(s.payload) AND json_type(s.payload)='object'"
        " AND json_extract(s.payload,'$.state')='developing')"
    )
    if is_mr:
        assert story_citations is not None
        live_story_cond = (
            "EXISTS(SELECT 1 FROM stories ls LEFT JOIN editorial_controls le ON le.story_id=ls.id "
            "WHERE ls.id=i.story_id AND COALESCE(le.retracted,0)=0)"
        )
        developing = store.db.execute(
            select + f" AND i.story_id IS NOT NULL AND {developing_expr} AND {live_story_cond} "
            "ORDER BY COALESCE(CASE WHEN c.source_key=? THEN c.checked_at END,'') ASC,i.last_seen DESC,i.id LIMIT ?",
            (*args, key, limit),
        ).fetchall()
        tail = []
        if len(developing) < limit:
            rem = limit - len(developing)
            seen_ids = {r["id"] for r in developing}
            tail_cond = (
                f"((i.story_id IS NOT NULL AND NOT {developing_expr} AND {live_story_cond}) "
                f"OR {cited_by_story})"
            )
            batch_size = max(rem * 4, 25)
            def _scan_mr_tail(op: str, bound: str, *, upper: str | None = None) -> None:
                after_id = bound
                while len(tail) < rem:
                    upper_sql = " AND i.id<=?" if upper is not None else ""
                    upper_args = (upper,) if upper is not None else ()
                    batch = store.db.execute(
                        f"SELECT {columns},i.story_id AS _story_id,i.url AS _url FROM items i LEFT JOIN comment_cache c ON c.item_id=i.id "
                        f"WHERE i.source_id=? AND {due}{unlocked} AND {tail_cond} AND i.id{op}?{upper_sql} ORDER BY i.id LIMIT ?",
                        (*args, after_id, *upper_args, batch_size),
                    ).fetchall()
                    if not batch:
                        break
                    after_id = batch[-1]["id"]
                    for trow in batch:
                        if trow["id"] in seen_ids:
                            continue
                        if _is_mr_cited_by_live_story(
                            trow["id"], trow["_url"], trow["_story_id"], story_citations, live_story_ids
                        ):
                            seen_ids.add(trow["id"])
                            tail.append({k: trow[k] for k in ("id", "content_hash", "payload")})
                            if len(tail) >= rem:
                                break
                    if len(batch) < batch_size:
                        break
            _scan_mr_tail(">", cursor)
            if len(tail) < rem:
                _scan_mr_tail(">", "", upper=cursor)
    else:
        developing = store.db.execute(
            select + f" AND i.story_id IS NOT NULL AND {developing_expr} "
            "ORDER BY COALESCE(CASE WHEN c.source_key=? THEN c.checked_at END,'') ASC,i.last_seen DESC,i.id LIMIT ?",
            (*args, key, limit),
        ).fetchall()
        tail = []
        if len(developing) < limit:
            rem = limit - len(developing)
            tail = store.db.execute(
                select + f" AND i.story_id IS NOT NULL AND NOT {developing_expr} AND i.id>? ORDER BY i.id LIMIT ?",
                (*args, cursor, rem),
            ).fetchall()
            if len(tail) < rem:
                tail += store.db.execute(
                    select + f" AND i.story_id IS NOT NULL AND NOT {developing_expr} AND i.id<=? ORDER BY i.id LIMIT ?",
                    (*args, cursor, rem - len(tail)),
                ).fetchall()
    groups = (
        [(row, False) for row in recent],
        [*((row, "developing") for row in developing), *((row, True) for row in tail)],
    )
    if not recent_first:
        groups = groups[::-1]
    selected = {row["id"]: {**dict(row), "_comments_history": None} for row in requested}
    for pair in zip_longest(*groups):
        for row, historical in filter(None, pair):
            selected.setdefault(row["id"], {**dict(row), "_comments_history": historical})
    return list(selected.values())[:limit]


def _finish_check(
    db, source_id: str, row: dict, key: str, checked_at: str, next_fetch_at: str, *, failures: int = 0, error: str | None = None
) -> None:
    history = row["_comments_history"]
    if history is True:
        db.execute("UPDATE comment_sources SET rotation_cursor=?,recent_first=1 WHERE source_id=?", (row["id"], source_id))
    elif history == "developing":
        db.execute("UPDATE comment_sources SET recent_first=1 WHERE source_id=?", (source_id,))
    elif history is not None:  # a requested check takes no rotation turn
        db.execute("UPDATE comment_sources SET recent_first=0 WHERE source_id=?", (source_id,))
    db.execute("INSERT OR REPLACE INTO comment_cache VALUES(?,?,?,?,?,?)", (row["id"], key, checked_at, next_fetch_at, failures, error))
    db.execute("DELETE FROM comment_request_deferrals WHERE item_id=?", (row["id"],))


def enrich_comments(config, store, observed, *, deadline=None):
    """Optional post-collection phase. Failures never block REST/feed processing."""
    report = {"enabled": bool(config.get("comments", {}).get("enabled")), "checked": 0, "changed": 0,
              "failed": 0, "skipped": 0, "budget_reached": False}
    if not report["enabled"]:
        return report
    deadline = min(deadline or float("inf"), time.monotonic() + RUN_BUDGET_SECONDS)
    sources = [
        s
        for s in config["sources"]
        if s.get("enabled", True) and s.get("kind") in {"gitlab_issue", "gitlab_mr"} and s.get("gitlab_project")
    ]
    last_source = store.get_meta("comments_source_cursor") or ""
    sources.sort(key=lambda s: (s["id"] <= last_source, s["id"]))
    with store.db:
        store.db.execute(f"DELETE FROM comment_sources WHERE source_id NOT IN ({','.join('?' * len(sources))})", [s["id"] for s in sources])
    # Fresh sessionless client refusing redirects so requests never leave the verified endpoint.
    dirauth_users = config.get("collection", {}).get("dirauth_gitlab_users")
    tor_core_users = config.get("collection", {}).get("tor_core_gitlab_users")
    client = HttpClient({**config["http"], "max_redirects": 0})
    client.deadline = deadline
    try:
        for source in sources:
            try:
                key = _source_key(source)
                rows = _candidates(
                    store, source, observed, key, dirauth_users=dirauth_users, tor_core_users=tor_core_users,
                )
            except (CommentError, ValueError):
                report["failed"] += 1
                continue
            for row in rows:
                if report["checked"] + report["skipped"] >= MAX_ISSUES_PER_RUN or time.monotonic() >= deadline:
                    report["budget_reached"] = True
                    return report
                store.set_meta(comments_source_cursor=source["id"])
                try:
                    item = saved_object(row["payload"]) if len(row["payload"]) <= 1048576 else None
                    if (
                        item is None
                        or item.get("kind") != source.get("kind")
                        or item.get("kind") not in {"gitlab_issue", "gitlab_mr"}
                        or not isinstance(item.get("title"), str)
                        or not isinstance(item.get("source_content", item.get("content")), str)
                    ):
                        raise ValueError
                    _item_identity(source, item)
                except (CommentError, ValueError, TypeError, KeyError, RecursionError):
                    report["skipped"] += 1
                    with store.db:
                        _finish_check(
                            store.db, source["id"], row, key, observed, after(INTERVAL_SECONDS, observed),
                            error="Saved issue description unavailable",
                        )
                    continue
                try:
                    enriched = _compose(
                        item, fetch_comments(client, source, item), observed,
                        source_key=key, dirauth_users=dirauth_users, tor_core_users=tor_core_users,
                    )
                except DeadlineReached:
                    report["budget_reached"] = True
                    return report
                except (CommentError, FetchError, ValueError, TypeError, KeyError) as exc:
                    # Keep the prior verified snapshot and its original verification time on failure.
                    report["checked"] += 1
                    report["failed"] += 1
                    is_endpoint = isinstance(exc, (FetchError, EndpointError))
                    with immediate_transaction(store.db):
                        cached = store.db.execute("SELECT failures,checked_at FROM comment_cache WHERE item_id=? AND source_key=?",
                                                  (row["id"], key)).fetchone() or (0, observed)
                        item_due = backoff_until(cached[0] + 1, BACKOFF_BASE_SECONDS, BACKOFF_CAP_SECONDS, observed)
                        _finish_check(
                            store.db, source["id"], row, key, cached[1], item_due,
                            failures=cached[0] + 1, error="Public comments unavailable",
                        )
                        if is_endpoint:
                            state = store.db.execute("SELECT failures FROM comment_sources WHERE source_id=?", (source["id"],)).fetchone()
                            failures = (state[0] if state else 0) + 1
                            due = backoff_until(failures, BACKOFF_BASE_SECONDS, BACKOFF_CAP_SECONDS, observed)
                            store.db.execute("UPDATE comment_sources SET failures=?,next_fetch_at=?,error=? WHERE source_id=?",
                                             (failures, due, "Public comments unavailable", source["id"]))
                    if is_endpoint:
                        break
                    continue
                report["checked"] += 1
                changed = bool(store.ingest(enriched, observed, dirauth_users=dirauth_users, tor_core_users=tor_core_users))
                report["changed"] += changed
                with store.db:
                    if not changed:
                        to_save = enriched
                        stored_old = saved_object(row["payload"])
                        if (
                            isinstance(stored_old, dict)
                            and isinstance(stored_old.get("_cooldown_baseline"), dict)
                            and "_cooldown_baseline" not in enriched
                        ):
                            to_save = {**enriched, "_cooldown_baseline": stored_old["_cooldown_baseline"]}
                        store.db.execute("UPDATE items SET payload=? WHERE id=? AND CAST(payload AS BLOB)=? AND content_hash=?",
                                         (json.dumps(to_save, ensure_ascii=False), row["id"], row["payload"], row["content_hash"]))
                    _finish_check(store.db, source["id"], row, key, observed, after(INTERVAL_SECONDS, observed))
                    store.db.execute("UPDATE comment_sources SET failures=0,next_fetch_at=NULL,error=NULL WHERE source_id=?", (source["id"],))
    finally:
        client.close()
        with store.db:
            store.db.execute("DELETE FROM comment_cache WHERE checked_at<?", (after(-CACHE_DAYS * 86400, observed),))
            store.db.execute(
                "DELETE FROM comment_request_deferrals WHERE item_id NOT IN (SELECT item_id FROM comment_cache)"
            )
    return report


def status(store):
    """Read scheduling status without opening connections."""
    # A requested check (next_fetch_at<=checked_at) has not run yet.
    rows = store.db.execute("""SELECT s.source_id AS id,s.failures,s.error,s.next_fetch_at,
        COUNT(c.item_id) AS cached_issues,MAX(CASE WHEN c.next_fetch_at>c.checked_at THEN c.checked_at END) AS last_checked_at
        FROM comment_sources s LEFT JOIN comment_cache c ON c.source_key=s.source_key
        GROUP BY s.source_id ORDER BY s.source_id""").fetchall()
    return {"watched_issues": store.db.execute("SELECT COUNT(*) FROM comment_cache").fetchone()[0],
            "sources": [dict(row) for row in rows]}
