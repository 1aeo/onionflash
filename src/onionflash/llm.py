"""Shared model completion client, error contract and deterministic helper re-exports."""

from __future__ import annotations

import codecs
from collections.abc import Iterable
import json
import os
import threading
import time

from .config import completion_budget_seconds
from .deterministic.guards import (
    DONE,
    claimed_done_verbs,
    developer_role_issue,
    has_unsubstantiated_developer_role,
    is_action_stated_in_source,
    is_excused_done_verb,
    release_labels_match_state,
)
from .deterministic.labels import (
    apply_label_limits,
    label_limits,
    normalize_priority,
    strip_unreleased_tag,
    widen_release_state_for_update,
)
from .deterministic.prose import (
    AnalysisError,
    bind_advisory_id_in_title,
    capitalize_title_lead,
    has_deictic_relative_time,
    has_handle_led_title,
    has_malformed_tor_version,
    has_meta_impact_opener,
    has_platform_component_conflation,
    has_shouting_caps,
    has_tracker_opener,
    has_tracker_summary_opener,
    has_unattributed_advice,
    has_unbound_advisory_id,
    is_complete_sentence,
    is_generic_impact_boilerplate,
    is_incomplete_or_filler_impact,
    is_redundant_impact,
    shorten_commit_hashes,
    strip_meta_impact_opener,
    strip_title_backticks,
    validate_schema_field,
    validate_text,
)
from .deterministic.sources import (
    is_dirauth_category_story,
    is_quoted_list_post,
    is_trove_item,
    should_confirm_merged_mr,
    should_confirm_official_feed,
    source_full_text,
    unquoted_mail_text,
    unquoted_text,
)
from .schema import CONFIDENCES, PRIORITIES, STATES
from .transport import DeadlineReached, FetchError, HttpClient, Response, is_event_stream
from .util import strict_json, strip_at_handles

_HTTP_CLIENT_CLASS = HttpClient


def _unquoted_source_text(packet_or_item: dict) -> str:
    """Return unquoted authored source text for compatibility callers."""
    return source_full_text(packet_or_item, unquoted=True)


class CompletionDeferred(Exception):
    """No request was sent because the run no longer admits completions."""


class RequestObserver:
    """A reservation callback may also persist transport outcomes before parsing."""

    def __call__(self, delta: int) -> None:
        raise NotImplementedError

    def response_received(self) -> None:
        """Record that an HTTP response arrived before parsing completion output."""

    def transport_failed(self) -> None:
        """Record that transport failed before an HTTP completion response arrived."""


def tag_name(item: dict) -> str:
    """Extract and bound a non-empty tag title for deterministic tag notices."""
    name = item["title"].strip()
    if not name or len(name) > 500:
        raise AnalysisError("Invalid tag name", code="app.invalid_tag_name")
    return name


def repair_schema(fields: dict, required: tuple[str, ...]) -> dict:
    """Build a strict nullable JSON schema for minimal semantic review repairs."""
    return {"anyOf": [{"type": "null"}, {"type": "object", "additionalProperties": False,
        "properties": {key: {"anyOf": [rule, {"type": "null"}]} for key, rule in fields.items()},
        "required": list(required)}]}


def json_object(text: str, code: str = "writer.invalid_json") -> dict:
    """Parse a strict UTF-8 JSON object without duplicate keys, surrogates or NaNs."""
    def _unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON field")
            result[key] = value
        return result

    try:
        result = json.loads(text, object_pairs_hook=_unique)
        strict_json(result)
    except (ValueError, TypeError, RecursionError) as exc:
        raise AnalysisError("Model returned invalid JSON", code=code) from exc
    if not isinstance(result, dict):
        raise AnalysisError("Model response is not an object", code=code)
    return result


def generation_options(settings: dict) -> dict:
    """The declared generation fields sent to the completion endpoint, without credentials."""
    options = {"temperature": settings.get("temperature", 0), "max_tokens": settings["max_output_tokens"]}
    for key in ("top_p", "top_k", "min_p", "presence_penalty", "repetition_penalty", "reasoning_effort"):
        if key in settings:
            options[key] = settings[key]
    if settings["send_chat_template_kwargs"]:
        options["chat_template_kwargs"] = {"enable_thinking": settings["enable_thinking"]}
    return options


SSE_WIRE_MULTIPLIER = 16
MIN_SSE_WIRE_BYTES = 32 * 1024 * 1024
MIN_SSE_LINE_BYTES = 262144


def parse_sse_completion(chunks: Iterable[bytes], *, max_content_bytes: int) -> bytes:
    """Assemble an OpenAI-compatible SSE chat completion stream into strict JSON bytes."""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
    line_limit = max(max_content_bytes, MIN_SSE_LINE_BYTES)
    line_parts: list[str] = []
    line_bytes = 0
    data_lines: list[str] = []
    parts: list[str] = []
    content_bytes = 0
    saw_content_str = False
    finish_reason: str | None = None
    skip_lf = False
    done = False

    def flush_event() -> bool:
        """Decode one accumulated SSE event payload; return False on [DONE]."""
        nonlocal content_bytes, saw_content_str, finish_reason
        if not data_lines:
            return True
        payload_str = "\n".join(data_lines)
        data_lines.clear()
        if payload_str.strip() == "[DONE]":
            return False
        try:
            chunk = json.loads(payload_str)
        except (ValueError, RecursionError):
            raise FetchError("invalid SSE response") from None
        if not isinstance(chunk, dict):
            raise FetchError("invalid SSE response")
        if chunk.get("error"):
            raise FetchError("upstream stream error")
        choices = chunk.get("choices")
        if choices == []:
            return True
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise FetchError("invalid SSE response")
        choice = choices[0]
        delta = choice.get("delta")
        if delta is not None:
            if not isinstance(delta, dict):
                raise FetchError("invalid SSE response")
            piece = delta.get("content")
            if piece is not None:
                if not isinstance(piece, str):
                    raise FetchError("invalid SSE response")
                saw_content_str = True
                try:
                    content_bytes += len(piece.encode("utf-8"))
                except UnicodeEncodeError:
                    raise FetchError("invalid SSE response") from None
                if content_bytes > max_content_bytes:
                    raise FetchError("response exceeds configured byte limit")
                parts.append(piece)
        reason = choice.get("finish_reason")
        if reason is not None:
            if not isinstance(reason, str):
                raise FetchError("invalid SSE response")
            if reason:
                finish_reason = reason
        return True

    def finish_line() -> bool:
        """Consume the current buffered SSE line and reset line state."""
        nonlocal line_bytes
        line = "".join(line_parts)
        line_parts.clear()
        line_bytes = 0
        if not line:
            return flush_event()
        if line.startswith(":"):
            return True
        field, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        if field == "data":
            data_lines.append(value)
        return True

    def append_segment(segment: str) -> None:
        """Append decoded text to the active SSE line within the per-line byte bound."""
        nonlocal line_bytes
        if not segment:
            return
        seg_bytes = len(segment.encode("utf-8"))
        if line_bytes + seg_bytes > line_limit:
            raise FetchError("response exceeds configured byte limit")
        line_bytes += seg_bytes
        line_parts.append(segment)

    def feed_text(text: str) -> None:
        """Split decoded UTF-8 text into CRLF/LF/CR SSE lines across chunk boundaries."""
        nonlocal skip_lf, done
        pos = 0
        total = len(text)
        while pos < total and not done:
            if skip_lf:
                skip_lf = False
                if text[pos] == "\n":
                    pos += 1
                    continue
            cr = text.find("\r", pos)
            lf = text.find("\n", pos)
            if cr == -1 and lf == -1:
                append_segment(text[pos:])
                break
            if cr != -1 and (lf == -1 or cr < lf):
                append_segment(text[pos:cr])
                if not finish_line():
                    done = True
                    return
                if cr + 1 < total and text[cr + 1] == "\n":
                    pos = cr + 2
                else:
                    skip_lf = cr + 1 == total
                    pos = cr + 1
            else:
                append_segment(text[pos:lf])
                if not finish_line():
                    done = True
                    return
                pos = lf + 1

    try:
        for raw_chunk in chunks:
            feed_text(decoder.decode(raw_chunk, final=False))
            if done:
                break
        if not done:
            feed_text(decoder.decode(b"", final=True))
    except UnicodeDecodeError:
        raise FetchError("invalid SSE response") from None

    if not done and line_parts and not finish_line():
        done = True
    if not done and data_lines:
        flush_event()

    if finish_reason is None:
        raise FetchError("incomplete SSE completion")
    body = {"choices": [{"finish_reason": finish_reason, "message": {"content": "".join(parts) if saw_content_str else None}}]}
    try:
        return strict_json(body, sort_keys=False).encode("utf-8")
    except (UnicodeEncodeError, ValueError, TypeError):
        raise FetchError("invalid SSE response") from None


class CompletionClient:
    """Shared chat-completion HTTP client with active endpoint pooling, failover and schema enforcement."""

    stage = "writer"
    POOL_COOLDOWN_SECONDS = 60.0
    REQUEST_POLICY = {"transport": {"retry_attempts": 1, "max_redirects": 0},
                      "deadline_refund": "before_dispatch_only",
                      "run_deadline": "admission_before_and_after_reservation"}

    _pool_lock = threading.Lock()
    _pool_state: dict[tuple[str, ...], dict] = {}

    @classmethod
    def _reset_pool_state(cls) -> None:
        """Clear shared endpoint pool counters (intended for unit tests)."""
        with cls._pool_lock:
            cls._pool_state.clear()

    @classmethod
    def _pool_urls(cls, llm_cfg: dict) -> tuple[str, ...]:
        pool = [u for u in (llm_cfg.get("pool_base_urls") or ()) if isinstance(u, str) and u]
        if not pool:
            return ()
        base = llm_cfg.get("base_url")
        raw = [base, *pool] if isinstance(base, str) and base else pool
        return tuple(dict.fromkeys(raw))

    @classmethod
    def _pool_claim_next(
        cls,
        pool_urls: tuple[str, ...],
        fallbacks_only: list[str],
        tried: set[str],
        now: float,
    ) -> tuple[str, int | None]:
        """Atomically select and claim the least-loaded healthy untried pool endpoint and its cooldown generation."""
        has_untried_fallback = any(fb not in tried for fb in fallbacks_only)
        with cls._pool_lock:
            entry = cls._pool_state.setdefault(
                pool_urls,
                {
                    "in_flight": {url: 0 for url in pool_urls},
                    "unhealthy_until": {},
                    "gen": {url: 0 for url in pool_urls},
                    "rr": 0,
                },
            )
            in_flight = entry["in_flight"]
            unhealthy = entry["unhealthy_until"]
            gens = entry["gen"]
            n = len(pool_urls)
            start = entry["rr"]
            rotated = [
                (idx, (start + idx) % n, url)
                for idx in range(n)
                if (url := pool_urls[(start + idx) % n]) not in tried
            ]
            if rotated:
                healthy = [(in_flight.get(url, 0), idx, pos, url) for idx, pos, url in rotated if unhealthy.get(url, 0.0) <= now]
                if healthy:
                    _, _, chosen_pos, chosen = min(healthy)
                    entry["rr"] = (chosen_pos + 1) % n
                    in_flight[chosen] = in_flight.get(chosen, 0) + 1
                    return chosen, gens.get(chosen, 0)
                if not has_untried_fallback:
                    _, _, _, chosen_pos, chosen = min(
                        (unhealthy[url], in_flight.get(url, 0), idx, pos, url) for idx, pos, url in rotated
                    )
                    entry["rr"] = (chosen_pos + 1) % n
                    in_flight[chosen] = in_flight.get(chosen, 0) + 1
                    return chosen, gens.get(chosen, 0)
        for fb in fallbacks_only:
            if fb not in tried:
                return fb, None
        raise RuntimeError("No untried endpoint available in pool")

    @classmethod
    def _pool_release(
        cls,
        pool_urls: tuple[str, ...],
        url: str,
        *,
        healthy: bool | None = None,
        now: float = 0.0,
        claim_gen: int | None = None,
    ) -> None:
        if not pool_urls or url not in pool_urls:
            return
        with cls._pool_lock:
            entry = cls._pool_state.get(pool_urls)
            if entry is None:
                return
            entry["in_flight"][url] = max(0, entry["in_flight"].get(url, 0) - 1)
            gens = entry.setdefault("gen", {u: 0 for u in pool_urls})
            if healthy is True:
                if claim_gen is None or gens.get(url, 0) == claim_gen:
                    entry["unhealthy_until"].pop(url, None)
            elif healthy is False:
                entry["unhealthy_until"][url] = max(
                    entry["unhealthy_until"].get(url, 0.0),
                    now + cls.POOL_COOLDOWN_SECONDS,
                )
                gens[url] = gens.get(url, 0) + 1

    def __init__(self, config: dict, deadline: float | None = None):
        self.deadline = deadline  # absolute monotonic admission boundary, not a transport cutoff
        self.clock = time.monotonic
        self.llm = config["llm"]
        # Each endpoint gets one metered request. Redirect hops cannot bypass
        # reservations; only explicitly configured fallbacks may send again.
        self.http_settings = {
            **config["http"],
            **{k: v for k, v in self.llm.items() if k in config["http"]},
            # The fixed total must not cut short a longer configured response timeout.
            "total_timeout_seconds": completion_budget_seconds(self.llm),
            **self.REQUEST_POLICY["transport"],
        }
        self.client: HttpClient | None = None
        self.calls = 0  # requests sent, for the run report
        self.dirauth_users = (config.get("collection") or {}).get("dirauth_gitlab_users")
        self.tor_core_users = (config.get("collection") or {}).get("tor_core_gitlab_users")

    def __enter__(self) -> CompletionClient:
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying HTTP client if one was opened."""
        if self.client is not None:
            self.client.close()

    def _admit(self, failure: AnalysisError | None = None) -> None:
        if self.deadline is not None and self.clock() >= self.deadline:
            if failure is not None:
                raise failure
            raise CompletionDeferred("Run completion admission window has ended")

    def complete(self, prompt: str, payload: dict, schema: dict, name: str, *, on_request=None) -> dict:
        """One fresh request; drafting, review and link checks share transport policy."""
        self._admit()
        pool_configured = bool(self._pool_urls(self.llm))
        if not self.llm["base_url"] and not pool_configured:
            raise AnalysisError("LLM endpoint is not configured", retryable=True)
        key = os.environ.get(self.llm["api_key_env"], "")
        if not key:
            raise AnalysisError("LLM credential environment variable is missing", retryable=True)
        if self.client is None:
            self.client = HttpClient(
                self.http_settings,
                allowed_networks=self.llm["allowed_networks"],
                allow_http=self.llm["allow_http"],
                clock=self.clock,
            )
        try:
            content = strict_json(payload, sort_keys=False)
        except (ValueError, TypeError, RecursionError) as exc:
            raise AnalysisError("Model input is not valid UTF-8 JSON", code=self.stage + ".invalid_input") from exc
        options = generation_options(self.llm)
        request = {
            "model": self.llm["model"],
            "messages": [{"role": "system", "content": prompt}, {"role": "user", "content": content}],
            "temperature": options["temperature"],
            "max_tokens": options["max_tokens"],
            "response_format": {"type": "json_schema", "json_schema": {"name": name, "strict": True, "schema": schema}},
            **options,
            "stream": True,
        }
        max_bytes = int(self.http_settings.get("max_response_bytes", 4 * 1024 * 1024))
        stream_limit = max(max_bytes * SSE_WIRE_MULTIPLIER, MIN_SSE_WIRE_BYTES)
        req_headers = {"Authorization": "Bearer " + key, "Accept-Encoding": "identity"}
        fallbacks = [u for u in (self.llm.get("fallback_base_urls") or ()) if isinstance(u, str) and u]
        pool_urls = self._pool_urls(self.llm)
        if pool_urls:
            fallbacks_only = [u for u in dict.fromkeys(fallbacks) if u not in pool_urls]
            total_attempts = len(pool_urls) + len(fallbacks_only)
        else:
            fallbacks_only = []
            legacy_endpoints = iter([self.llm["base_url"], *fallbacks])
            total_attempts = 1 + len(fallbacks)
        tried: set[str] = set()
        failure = None
        for _ in range(total_attempts):
            self._admit(failure)
            if on_request is not None:
                try:
                    on_request(1)  # Reserve durably before any endpoint attempt.
                except AnalysisError as req_exc:
                    if (
                        failure is not None
                        and getattr(on_request, "is_worker_pool", False)
                        and req_exc.code == "review.request_limit"
                    ):
                        raise failure from None
                    raise
            try:
                self._admit(failure)
            except (CompletionDeferred, AnalysisError):
                if on_request is not None:
                    on_request(-1)
                raise
            base_url, claim_gen = (
                self._pool_claim_next(pool_urls, fallbacks_only, tried, self.clock())
                if pool_urls
                else (next(legacy_endpoints), None)
            )
            tried.add(base_url)
            self.calls += 1
            healthy: bool | None = None
            try:
                if isinstance(self.client, _HTTP_CLIENT_CLASS):
                    response = self.client.request(
                        "POST",
                        base_url + "/chat/completions",
                        headers=req_headers,
                        json_body=request,
                        stream_reader=lambda chunks: parse_sse_completion(chunks, max_content_bytes=max_bytes),
                        stream_limit=stream_limit,
                    )
                else:
                    response = self.client.request(
                        "POST",
                        base_url + "/chat/completions",
                        headers=req_headers,
                        json_body=request,
                    )
                    if is_event_stream(response.headers):
                        response = Response(
                            response.status,
                            parse_sse_completion((response.body,), max_content_bytes=max_bytes),
                            response.headers,
                            response.url,
                        )
                healthy = True
                break
            except FetchError as exc:
                if not isinstance(exc, DeadlineReached):
                    healthy = False
                # An endpoint or credential problem is not this item's fault.
                current_failure = AnalysisError(
                    "LLM request failed" + (f" (HTTP {exc.status})" if exc.status else ""),
                    retryable=True,
                )
                if isinstance(exc, DeadlineReached) and not exc.request_started:
                    # Only refusal before dispatch proves the reservation unused.
                    self.calls -= 1
                    if on_request is not None:
                        on_request(-1)
                if isinstance(on_request, RequestObserver):
                    on_request.transport_failed()
                if isinstance(exc, DeadlineReached):
                    raise failure or current_failure from None
                failure = current_failure
            finally:
                if pool_urls:
                    self._pool_release(
                        pool_urls,
                        base_url,
                        healthy=healthy,
                        now=self.clock() if healthy is False else 0.0,
                        claim_gen=claim_gen,
                    )
        else:
            raise failure
        if isinstance(on_request, RequestObserver):
            on_request.response_received()
        try:
            choice = response.json()["choices"][0]
            finished, content = choice["finish_reason"], choice["message"]["content"]
        except (FetchError, KeyError, IndexError, TypeError):
            raise AnalysisError("LLM returned an unexpected response", retryable=True) from None
        if finished != "stop":
            raise AnalysisError("Model completion was truncated or refused", code=self.stage + ".truncated")
        if not isinstance(content, str):
            raise AnalysisError("Model returned no textual completion", retryable=True)
        return json_object(content, self.stage + ".invalid_json")
