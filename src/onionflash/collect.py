"""Bounded feed/GitLab collectors; fallback URLs must describe the same stream."""

from __future__ import annotations

import calendar
from collections.abc import Iterable
import copy
import json
import re
from datetime import datetime, timedelta
from html import unescape
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit
from xml.parsers import expat

import feedparser

from .transport import FetchError, HttpClient
from .util import (
    LIST_ARCHIVE_HOST, UTC, _url_host, after, canonical_json, canonical_url, effective_authority, format_utc,
    github_release_repo_and_tag, is_prerelease_version, is_valid_domain, is_valid_gitlab_user,
    parse_utc, plain_text, safe_canonical_url, timestamp,
)


MAX_FEED_ELEMENTS, MAX_FEED_DEPTH, MAX_FEED_BASE_CHARS = 50000, 128, 8_000_000
# "scheme://..." or "//...": resolving it replaces the inherited base instead of extending it.
ABSOLUTE_BASE = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*:)?//")
# HyperKitty's RSS <author> writes the archived From address with @ as U+FF20,
# optionally followed by the display name in parentheses; only that address counts.
HYPERKITTY_AUTHOR = re.compile(r"[^@\s()＠]+＠[^@\s()＠]+(?: \(.*\))?\Z", re.DOTALL)
_SENDER_LOCAL_RE = re.compile(r"[a-z0-9._+-]+")
DISCOURSE_NAMESPACE = "http://www.discourse.org/"
_DISCOURSE_FOOTER = re.compile(
    r"<p>\s*<small>\s*[0-9]+ posts? - [0-9]+ participants?\s*</small>\s*</p>\s*"
    r"<p>\s*<a\s+href\s*=\s*(?P<quote>[\"'])(?P<url>[^\"'<>\r\n]{1,4096})(?P=quote)\s*>"
    r"Read full topic</a>\s*</p>\s*\Z", re.I,
)


def _without_discourse_footer(value: str, entry_url: str) -> str:
    """Remove only Discourse's complete generated trailer for this exact topic."""
    match = _DISCOURSE_FOOTER.search(value)
    if match is not None:
        try:
            if canonical_url(unescape(match["url"])) == canonical_url(entry_url):
                return value[:match.start()].rstrip()
        except ValueError:
            pass
    return value


def _hyperkitty_address(author: object) -> str | None:
    if not isinstance(author, str) or not HYPERKITTY_AUTHOR.match(author):
        return None
    return author.partition(" (")[0].replace("＠", "@")


def _sender_authority(author: object, trusted_domains: Iterable[str] = ()) -> str | None:
    address = _hyperkitty_address(author)
    local, _, domain = address.lower().partition("@") if address and address.isascii() else ("", "", "")
    if not _SENDER_LOCAL_RE.fullmatch(local) or not is_valid_domain(domain):
        return None
    if domain == "torproject.org":
        return "project-sender"
    if domain.endswith(".torproject.org"):
        return None
    for raw in trusted_domains:
        if isinstance(raw, str) and (td := raw.strip().lower()) and td != "torproject.org":
            if domain == td or domain.endswith("." + td):
                return "trusted-operator"
    return None


class CollectionError(Exception):
    """Source collection failure, carrying any partial items or resume watermark."""

    def __init__(
        self,
        message: str,
        items: list[dict] | None = None,
        watermark: str | None = None,
        catching_up: bool = False,
    ):
        super().__init__(message)
        self.items = items or []
        self.watermark = watermark
        self.catching_up = catching_up


def _entry_time(entry: dict, name: str, fallback: str) -> str:
    parsed = dict.get(entry, name + "_parsed")
    if parsed:
        try:
            return format_utc(datetime.fromtimestamp(calendar.timegm(parsed), UTC))
        except (ValueError, OverflowError, TypeError):
            pass
    return fallback


def make_item(
    source: dict,
    url: str,
    title: str,
    content: str,
    published: str,
    updated: str,
    labels: list | None = None,
    upstream_state: str = "",
    *,
    title_html: bool = True,
    observed: str | None = None,
    author: str = "",
    dirauth_users: Iterable[str] | None = None,
    tor_core_users: Iterable[str] | None = None,
) -> dict:
    """Normalize one collected record and clamp future timestamps to observation time."""
    if observed:
        # A future date (a typo or a scheduled event) must not pin a story to the
        # top or block later corrections. format_utc strings sort chronologically.
        published, updated = min(published, observed), min(updated, observed)
    item = {
        "source_id": source["id"],
        "url": canonical_url(url),
        "title": plain_text(title, 500, html=title_html),
        "content": content,
        "published_at": published,
        "updated_at": max(updated, published),
        "kind": source["kind"],
        "product": source["product"],
        "authority": source["authority"],
        "labels": [plain_text(str(x), 100, html=False) for x in (labels if isinstance(labels, list) else [])[:30]],
        "upstream_state": upstream_state if upstream_state in {"opened", "closed", "merged"} else "",
    }
    clean_author = plain_text(author, 100, html=False)
    if is_valid_gitlab_user(clean_author):
        item["author"] = clean_author
    item["authority"] = effective_authority(item, dirauth_users, tor_core_users)
    return item


def fetch_cached(client: HttpClient, url: str, state: dict, *, request_url: str | None = None):
    """GET with the cache validators saved for this exact canonical URL."""
    headers = {}
    if state.get("active_url") == url:
        if state.get("etag"):
            headers["If-None-Match"] = state["etag"]
        if state.get("last_modified"):
            headers["If-Modified-Since"] = state["last_modified"]
    return client.request("GET", request_url or url, headers=headers)


def cached_result(url: str, response, state: dict, items: Iterable[dict] = (), **extra) -> dict:
    """Build a collection result preserving validators on HTTP 304 or updating from headers."""
    hit = response.status == 304
    return {"items": [] if hit else list(items), "url": url,
            "etag": state.get("etag") if hit else response.headers.get("etag"),
            "last_modified": state.get("last_modified") if hit else response.headers.get("last-modified"), **extra}


def _scan_feed_xml(body: bytes) -> list[str | None]:
    """Reject DTDs/entities and unbounded xml:base growth via Expat, and extract raw RSS <author> values."""
    parser = expat.ParserCreate(namespace_separator="\n")
    stack: list[str] = []
    rss_authors: list[str | None] = []
    author_buf: list[str] = []
    state = {"elements": 0, "base_chars": 0, "longest": 0, "item_authors": 0, "plain_author": False}

    def reject_declaration(*_args):
        """Refuse DOCTYPE and XML entity declarations in untrusted feeds."""
        raise CollectionError("Feed contains disallowed XML declarations")

    def start_element(name, attributes):
        """Enforce XML element, nesting, and `xml:base` limits while tracking RSS `<author>`."""
        state["elements"] += 1
        stack.append(name)
        for key, value in attributes.items():
            if key.lower().rsplit("\n", 1)[-1].rpartition(":")[2] == "base":
                # +16 covers the scheme that urljoin adds to "//host" values.
                grown = len(value) + 16 if ABSOLUTE_BASE.match(value) else state["longest"] + len(value) + 1
                state["longest"] = max(state["longest"], grown)
        state["base_chars"] += state["longest"]
        if state["elements"] > MAX_FEED_ELEMENTS:
            raise CollectionError("Feed has too many XML elements")
        if len(stack) > MAX_FEED_DEPTH:
            raise CollectionError("Feed XML is nested too deeply")
        if state["base_chars"] > MAX_FEED_BASE_CHARS:
            raise CollectionError("Feed xml:base text exceeds the limit")
        if stack == ["rss", "channel", "item"]:
            state["item_authors"], state["plain_author"] = 0, True
            author_buf.clear()
        elif stack == ["rss", "channel", "item", "author"]:
            state["item_authors"] += 1
        elif stack[:4] == ["rss", "channel", "item", "author"]:
            state["plain_author"] = False

    def char_data(data):
        """Accumulate bounded character data for a single plain RSS `<author>` element."""
        if stack == ["rss", "channel", "item", "author"] and state["item_authors"] == 1 and sum(map(len, author_buf)) < 1000:
            author_buf.append(data[:1000])

    def end_element(_name):
        """Record each RSS `<item>`'s verified plain `<author>` text on element close."""
        if stack == ["rss", "channel", "item"]:
            text = "".join(author_buf).strip()
            rss_authors.append(text if state["item_authors"] == 1 and state["plain_author"] and len(text) < 1000 else None)
        stack.pop()

    parser.StartDoctypeDeclHandler = parser.EntityDeclHandler = parser.ExternalEntityRefHandler = reject_declaration
    parser.StartElementHandler = start_element
    parser.CharacterDataHandler = char_data
    parser.EndElementHandler = end_element
    try:
        parser.Parse(body, True)
    except expat.ExpatError as exc:
        raise CollectionError("Invalid RSS/Atom XML") from exc
    return rss_authors


_GITLAB_HOST = "gitlab.torproject.org"
_PGP_SIGNATURE_RE = re.compile(
    r"-----BEGIN PGP SIGNATURE-----.*?-----END PGP SIGNATURE-----",
    re.DOTALL,
)
_RELEASE_CLI_BOILERPLATE_RE = re.compile(r"^\s*created using the release-cli\.?\s*$", re.IGNORECASE)
_TRIVIAL_TAG_MSG_RE = re.compile(
    r"^(?:(?:bump|set|update)\s+(?:the\s+)?(?:version(?:\s+of\s+\S+)?\s+to|to)|"
    r"(?:release|tag|prepare|version))\s+(?P<target>\S+?)\.?$",
    re.IGNORECASE,
)
_TAG_VERSION_RE = re.compile(
    r"(?:^|(?<=[^0-9.]))(?P<version>\d+(?:\.\d+)+)(?P<pre>(?:[-.~]?(?:alpha|beta|pre|rc|dev)\S*)?)",
    re.IGNORECASE,
)
_MAX_TAG_COMPARE_CALLS = 5
_MAX_GITHUB_COMPARE_CALLS = 3
_MAX_TAG_COMPARE_COMMITS = 20
_MAX_TAG_ENRICHED_CHARS = 3500
_ADVISORY_MIN_CONTENT_CHARS = 1500
_MAX_ADVISORY_ENRICH_CHARS = 2000
_MAX_ADVISORY_FETCH_BYTES = 256 * 1024
_ADVISORY_FETCH_TIMEOUT_SECONDS = 5.0
_MAX_ADVISORY_ENRICH_CALLS = 5
_GITHUB_HOST = "github.com"
_GITHUB_RELEASES_ATOM_RE = re.compile(r"^/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/releases\.atom$", re.I)
_GITLAB_ADVISORY_PATH_RE = re.compile(
    r"^/tpo/(?:[A-Za-z0-9_.-]+/)+-/"
    r"(?:(?:tags|releases|work_items|issues)/\S+|(?:blob|raw)/[^?#]*changelog[^?#]*)$",
    re.I,
)
_HTML_HREF_RE = re.compile(r"""href\s*=\s*(?:"([^"<>]+)"|'([^'<>]+)')""", re.I)
_PLAIN_URL_RE = re.compile(r"https://[^\s<>()\[\]\"']+", re.I)
_ADVISORY_SIGNAL_LINE_RE = re.compile(
    r"(?:"
    r"\b(?:CVE-\d{4}-\d{4,7}|TROVE-\d{4}-\d{3,5}|MFSA\d{4}-\d+|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|RUSTSEC-\d{4}-\d{4,})\b"
    r"|\b(?:vulnerabilit\w*|security|fixed\s+in|upgrade\s+to|affected|severity|critical|high|moderate|"
    r"remote\s+code|use[- ]after[- ]free|overflow|bypass|crash|dos|denial[- ]of[- ]service|"
    r"leak|arbitrary|sandbox|privileg\w*|mitigat\w*)\b"
    r"|\b(?:tails|tor\s+browser|tor|firefox|thunderbird|linux|kernel|openssl|snowflake|webtunnel|lyrebird|arti|orbot)\s+v?\d+\.\d+"
    r"|^\s*(?:[-*•]|\d+\.)\s+\S+"
    r")",
    re.I,
)
_ADVISORY_BOILERPLATE_LINE_RE = re.compile(
    r"^(?:skip\s+to\s+(?:main\s+)?content|menu|home|download|donate|about|documentation|support|blog|news|contact|search|toggle\s+navigation)$",
    re.I,
)


def _has_dot_segment(path: str) -> bool:
    return any(seg in {".", ".."} for seg in unquote(path or "").split("/"))


def _gitlab_tags_project_path(url: str) -> str | None:
    """Extract the GitLab project path from a `https://gitlab.torproject.org/<project>/-/tags` feed URL."""
    parts = urlsplit(url)
    if (
        parts.scheme.lower() != "https"
        or (parts.hostname or "").lower() != _GITLAB_HOST
        or parts.port is not None
        or parts.username is not None
        or parts.password is not None
        or _has_dot_segment(parts.path)
    ):
        return None
    path = parts.path.rstrip("/")
    for suffix in ("/-/tags.atom", "/-/tags"):
        if path.endswith(suffix):
            project = path[: -len(suffix)].strip("/")
            return project or None
    return None


def _clean_tag_message(raw: object) -> str:
    """Strip inline PGP signature blocks from a tag annotation message."""
    if not isinstance(raw, str):
        return ""
    stripped = _PGP_SIGNATURE_RE.sub("", raw)
    return "\n".join(line.rstrip() for line in stripped.splitlines()).strip()


def _clean_release_description(tag_obj: dict) -> str:
    """Return substantive `release.description` text after stripping release-cli boilerplate."""
    rel = tag_obj.get("release")
    if not isinstance(rel, dict):
        return ""
    desc = rel.get("description")
    if not isinstance(desc, str):
        return ""
    kept = [ln.rstrip() for ln in desc.splitlines() if ln.strip() and not _RELEASE_CLI_BOILERPLATE_RE.match(ln)]
    return "\n".join(kept).strip()


def _norm_tag_token(text: str) -> str:
    collapsed = re.sub(r"[\s_-]+", "-", text.strip().lower()).strip("-")
    return re.sub(r"^v(?=[\d-])", "", collapsed)


def _bare_tag_names(tag_name: str, item_title: str) -> set[str]:
    names = {_norm_tag_token(tag_name), _norm_tag_token(item_title)}
    for raw in (tag_name, item_title):
        if ver_match := _TAG_VERSION_RE.search(raw.strip()):
            names.add(_norm_tag_token(f"{ver_match.group('version')}{ver_match.group('pre') or ''}"))
    names.discard("")
    return names


def _is_trivial_tag_line(line: str, bare_names: set[str]) -> bool:
    if _RELEASE_CLI_BOILERPLATE_RE.match(line) or _norm_tag_token(line) in bare_names:
        return True
    match = _TRIVIAL_TAG_MSG_RE.match(line)
    return bool(match and _norm_tag_token(match.group("target")) in bare_names)


def _strip_trivial_tag_lines(message: str, tag_name: str, item_title: str) -> str:
    if not message:
        return ""
    bare_names = _bare_tag_names(tag_name, item_title)
    return "\n".join(
        ln.rstrip()
        for ln in message.splitlines()
        if ln.strip() and not _is_trivial_tag_line(ln.strip(), bare_names)
    ).strip()


def _is_substantive_tag_message(message: str, tag_name: str, item_title: str) -> bool:
    """Return whether `message` carries notes beyond bare tag names or version-bump lines."""
    if not message:
        return False
    lines = [ln.strip() for ln in message.splitlines() if ln.strip()]
    if not lines:
        return False
    bare_names = _bare_tag_names(tag_name, item_title)
    return any(not _is_trivial_tag_line(ln, bare_names) for ln in lines)


def _parse_tag_version(name: str) -> tuple[str, tuple[int, ...], str] | None:
    stripped = name.strip()
    match = next((m for m in _TAG_VERSION_RE.finditer(stripped) if m.end() == len(stripped)), None)
    if match is None:
        return None
    try:
        nums = tuple(int(part) for part in match.group("version").split("."))
    except ValueError:
        return None
    return (stripped[: match.start()].lower(), nums, (match.group("pre") or "").lower())


def _pre_order_key(pre: str) -> tuple[tuple[int, object], ...]:
    """Return a comparable sort key for prerelease suffixes such as `-rc1` < `-rc2` < `-rc10`."""
    return tuple((0, int(tok)) if tok.isdigit() else (1, tok) for tok in re.findall(r"\d+|[a-z]+", pre.lower()))


def _preceding_tag_name(
    tags: list[dict], tag_idx: int, tag_name: str, *, allow_list_fallback: bool = True
) -> str | None:
    """Find the immediately preceding tag on the same release line from a tags list."""
    parsed = _parse_tag_version(tag_name)
    if parsed is not None:
        prefix, ver, pre = parsed
        is_pre = bool(pre)
        ver_key = (ver, 0 if is_pre else 1, _pre_order_key(pre))
        candidates: list[tuple[tuple[int, tuple[int, ...], int, tuple[tuple[int, object], ...], int], str]] = []
        for idx, entry in enumerate(tags):
            cand_name = entry.get("name")
            if idx == tag_idx or not isinstance(cand_name, str) or not cand_name or cand_name == tag_name:
                continue
            cand_parsed = _parse_tag_version(cand_name)
            if cand_parsed is None:
                continue
            c_prefix, c_ver, c_pre = cand_parsed
            c_is_pre = bool(c_pre)
            if not is_pre and c_is_pre:
                continue
            c_key = (c_ver, 0 if c_is_pre else 1, _pre_order_key(c_pre))
            if c_prefix != prefix or c_key >= ver_key:
                continue
            same_branch = 1 if (len(ver) >= 3 and len(c_ver) == len(ver) and c_ver[:-1] == ver[:-1]) else 0
            same_pre = 1 if (c_is_pre == is_pre) else 0
            candidates.append(((same_branch, c_ver, 0 if c_is_pre else 1, _pre_order_key(c_pre), same_pre), cand_name))
        if candidates:
            candidates.sort(key=lambda pair: pair[0], reverse=True)
            return candidates[0][1]
        return None
    if not allow_list_fallback:
        return None
    for nxt in tags[tag_idx + 1 :]:
        cand_name = nxt.get("name")
        if isinstance(cand_name, str) and cand_name and cand_name != tag_name:
            return cand_name
    return None


def _bound_enriched_content(header: str, body: str, limit: int) -> str:
    text = f"{header}\n{body}".strip()
    cap = min(max(limit, 200), _MAX_TAG_ENRICHED_CHARS) if limit > 0 else _MAX_TAG_ENRICHED_CHARS
    if len(text) <= cap:
        return text
    clipped = text[:cap].rsplit("\n", 1)[0].rstrip()
    if len(clipped) > len(header) + 1:
        return clipped
    fallback = text[:cap].rstrip()
    return fallback if len(fallback) > len(header) + 1 else ""


def _gitlab_item_tag_ref(item: dict, project_path: str) -> str | None:
    item_url = str(item.get("url") or "")
    url_parts = urlsplit(item_url)
    if (
        url_parts.scheme.lower() != "https"
        or (url_parts.hostname or "").lower() != _GITLAB_HOST
        or url_parts.port is not None
        or url_parts.username is not None
        or url_parts.password is not None
        or _has_dot_segment(url_parts.path)
    ):
        return None
    if "/-/tags/" in url_parts.path:
        item_project, raw_ref = url_parts.path.split("/-/tags/", 1)
        if item_project.strip("/") != project_path:
            return None
        ref = unquote(raw_ref.rstrip("/"))
        return ref or None
    norm_path = url_parts.path.strip("/")
    if norm_path != project_path and not norm_path.startswith(f"{project_path}/"):
        return None
    ref = str(item.get("title") or "").strip()
    return ref or None


def _mark_gitlab_enrichment_failed(items: list[dict], project_path: str) -> None:
    for item in items:
        if _gitlab_item_tag_ref(item, project_path):
            item["_tag_enrichment_failed"] = True


def _enrich_gitlab_tags_with_outcomes(
    client: HttpClient,
    feed_url: str,
    items: list[dict],
    settings: dict,
    *,
    allow_direct_tag_lookup: bool = False,
) -> dict[int, str]:
    """Fail-soft enrich GitLab tag items and return per-index outcomes (`enriched` | `checked_empty` | `retry`)."""
    project_path = _gitlab_tags_project_path(feed_url)
    if project_path is None or not items:
        return {}
    encoded_project = quote(project_path, safe="")
    tags_api = f"https://{_GITLAB_HOST}/api/v4/projects/{encoded_project}/repository/tags?per_page=15"
    try:
        tags_raw = client.request("GET", tags_api).json()
    except (FetchError, ValueError, TypeError, AttributeError):
        _mark_gitlab_enrichment_failed(items, project_path)
        return {}
    if not isinstance(tags_raw, list) or not tags_raw:
        _mark_gitlab_enrichment_failed(items, project_path)
        return {}
    tag_page_complete = len(tags_raw) < 15
    tags = [entry for entry in tags_raw if isinstance(entry, dict) and isinstance(entry.get("name"), str)]
    by_name: dict[str, tuple[int, dict]] = {}
    for idx, entry in enumerate(tags):
        by_name.setdefault(entry["name"], (idx, entry))
    api_calls = 0
    content_limit = int(settings.get("content_chars") or _MAX_TAG_ENRICHED_CHARS)
    outcomes: dict[int, str] = {}

    for idx, item in enumerate(items):
        tag_ref = _gitlab_item_tag_ref(item, project_path)
        if not tag_ref:
            continue
        matched = by_name.get(tag_ref)
        if matched is not None:
            tag_idx: int | None = matched[0]
            tag_obj = matched[1]
        else:
            if not allow_direct_tag_lookup or api_calls >= _MAX_TAG_COMPARE_CALLS:
                item["_tag_enrichment_failed"] = True
                continue
            direct_url = f"https://{_GITLAB_HOST}/api/v4/projects/{encoded_project}/repository/tags/{quote(tag_ref, safe='')}"
            api_calls += 1
            try:
                direct_raw = client.request("GET", direct_url).json()
            except (FetchError, ValueError, TypeError, AttributeError):
                outcomes[idx] = "retry"
                item["_tag_enrichment_failed"] = True
                continue
            if not isinstance(direct_raw, dict) or not isinstance(direct_raw.get("name"), str) or not direct_raw["name"]:
                outcomes[idx] = "retry"
                item["_tag_enrichment_failed"] = True
                continue
            tag_idx, tag_obj = None, direct_raw

        tag_name = tag_obj["name"]
        item_title = str(item.get("title") or "")
        rel_notes = _strip_trivial_tag_lines(_clean_release_description(tag_obj), tag_name, item_title)
        clean_msg = _strip_trivial_tag_lines(_clean_tag_message(tag_obj.get("message")), tag_name, item_title)

        parts = [
            p for p in (
                rel_notes if _is_substantive_tag_message(rel_notes, tag_name, item_title) else "",
                clean_msg if clean_msg != rel_notes and _is_substantive_tag_message(clean_msg, tag_name, item_title) else "",
            )
            if p
        ]
        if parts:
            header = f"Release notes for {tag_name}:"
            bounded = _bound_enriched_content(header, "\n\n".join(parts), content_limit)
            if bounded and _is_substantive_tag_message(bounded.removeprefix(header).strip(), tag_name, item_title):
                item["content"] = bounded
                item["tag_enriched"] = True
                item["tag_enrichment_kind"] = "release_notes"
                outcomes[idx] = "enriched"
                continue

        if api_calls >= _MAX_TAG_COMPARE_CALLS:
            item["_tag_enrichment_failed"] = True
            continue
        if tag_idx is not None:
            prev_name = _preceding_tag_name(tags, tag_idx, tag_name)
        else:
            prev_name = _preceding_tag_name([{"name": tag_name}, *tags], 0, tag_name, allow_list_fallback=False)
        if not prev_name:
            if tag_page_complete:
                outcomes[idx] = "checked_empty"
            else:
                if tag_idx is None:
                    outcomes[idx] = "retry"
                item["_tag_enrichment_failed"] = True
            continue
        compare_url = (
            f"https://{_GITLAB_HOST}/api/v4/projects/{encoded_project}/repository/compare"
            f"?from={quote(prev_name, safe='')}&to={quote(tag_name, safe='')}"
        )
        api_calls += 1
        try:
            cmp_data = client.request("GET", compare_url).json()
        except (FetchError, ValueError, TypeError, AttributeError):
            outcomes[idx] = "retry"
            item["_tag_enrichment_failed"] = True
            continue
        if not isinstance(cmp_data, dict):
            outcomes[idx] = "retry"
            item["_tag_enrichment_failed"] = True
            continue
        commits = cmp_data.get("commits")
        if not isinstance(commits, list):
            outcomes[idx] = "retry"
            item["_tag_enrichment_failed"] = True
            continue
        titles: list[str] = []
        seen_titles: set[str] = set()
        for commit in commits:
            if not isinstance(commit, dict) or not isinstance(commit.get("title"), str):
                continue
            title = " ".join(commit["title"].split())
            if not title or title in seen_titles:
                continue
            seen_titles.add(title)
            titles.append(title)
            if len(titles) >= _MAX_TAG_COMPARE_COMMITS:
                break
        if not titles:
            outcomes[idx] = "checked_empty"
            continue
        shortlog = "\n".join(f"- {title}" for title in titles)
        bounded = _bound_enriched_content(
            f"Release commits ({prev_name}..{tag_name}):", shortlog, content_limit,
        )
        if bounded:
            item["content"] = bounded
            item["tag_enriched"] = True
            item["tag_enrichment_kind"] = "compare"
            outcomes[idx] = "enriched"
    return outcomes


def _enrich_gitlab_tags(client: HttpClient, feed_url: str, items: list[dict], settings: dict) -> None:
    """Fail-soft enrich GitLab tag items with substantive notes or compare commit shortlogs."""
    _enrich_gitlab_tags_with_outcomes(client, feed_url, items, settings, allow_direct_tag_lookup=False)


_DEFAULT_ENRICH_GITLAB_TAGS = _enrich_gitlab_tags


def _github_releases_repo(url: str) -> str | None:
    """Extract `owner/repo` from a `https://github.com/<owner>/<repo>/releases.atom` feed URL."""
    parts = urlsplit(url)
    if parts.scheme.lower() != "https" or parts.port is not None or (parts.hostname or "").lower() != _GITHUB_HOST:
        return None
    match = _GITHUB_RELEASES_ATOM_RE.match(parts.path)
    if not match:
        return None
    owner, repo = match.groups()
    if owner in {".", ".."} or repo in {".", ".."}:
        return None
    return f"{owner}/{repo}"


def _is_trivial_github_content(content: str, tag_name: str, item_title: str) -> bool:
    stripped = content.strip()
    if not stripped or stripped.rstrip(".").casefold() == "no content":
        return True
    if _norm_tag_token(stripped) in _bare_tag_names(tag_name, item_title):
        return True
    return not _is_substantive_tag_message(stripped, tag_name, item_title)


def _github_preceding_tag_name(
    tags: list[dict], tag_idx: int, tag_name: str, *, allow_list_fallback: bool = True
) -> str | None:
    """Find the preceding release tag, stripping trailing `-tor-<ver>` build suffixes for version comparison."""
    norm_entries = [
        {**entry, "_raw_name": entry["name"], "name": re.sub(r"-tor-\d+(?:\.\d+)*$", "", entry["name"], flags=re.I)}
        for entry in tags
    ]
    probe_name = re.sub(r"-tor-\d+(?:\.\d+)*$", "", tag_name, flags=re.I)
    prev_probe = _preceding_tag_name(norm_entries, tag_idx, probe_name, allow_list_fallback=allow_list_fallback)
    if prev_probe is None:
        return None
    for entry in norm_entries:
        if entry["name"] == prev_probe and entry["_raw_name"] != tag_name:
            return entry["_raw_name"]
    return None


def _extract_github_commit_titles(cmp_data: object) -> list[str]:
    if not isinstance(cmp_data, dict):
        return []
    commits = cmp_data.get("commits")
    if not isinstance(commits, list):
        return []
    titles: list[str] = []
    seen: set[str] = set()
    for entry in commits:
        if not isinstance(entry, dict):
            continue
        raw_title = None
        commit_obj = entry.get("commit")
        if isinstance(commit_obj, dict) and isinstance(commit_obj.get("message"), str):
            raw_title = next((ln for ln in commit_obj["message"].splitlines() if ln.strip()), "")
        elif isinstance(entry.get("title"), str):
            raw_title = entry["title"]
        if not raw_title:
            continue
        title = " ".join(raw_title.split())
        if not title or title in seen:
            continue
        seen.add(title)
        titles.append(title)
        if len(titles) >= _MAX_TAG_COMPARE_COMMITS:
            break
    return titles


def _mark_github_enrichment_failed(items: list[dict], owner_repo: str) -> None:
    target = owner_repo.lower()
    for item in items:
        repo_and_tag = github_release_repo_and_tag(item.get("url"))
        if repo_and_tag is not None and repo_and_tag[0].lower() == target:
            item["_tag_enrichment_failed"] = True


def _enrich_github_releases(client: HttpClient, feed_url: str, items: list[dict], settings: dict) -> None:
    """Fail-soft enrich GitHub `releases.atom` entries with prerelease flags, release notes, or compare commits."""
    owner_repo = _github_releases_repo(feed_url)
    if owner_repo is None or not items:
        return
    releases_api = f"https://api.github.com/repos/{owner_repo}/releases?per_page=15"
    try:
        releases_raw = client.request("GET", releases_api).json()
    except (FetchError, ValueError, TypeError, AttributeError):
        _mark_github_enrichment_failed(items, owner_repo)
        return
    if not isinstance(releases_raw, list):
        _mark_github_enrichment_failed(items, owner_repo)
        return
    releases_page_complete = len(releases_raw) < 15
    releases = [entry for entry in releases_raw if isinstance(entry, dict) and isinstance(entry.get("tag_name"), str) and entry["tag_name"]]
    by_tag: dict[str, tuple[int, dict]] = {}
    tag_entries: list[dict] = []
    for entry in releases:
        tname = entry["tag_name"]
        if tname not in by_tag:
            by_tag[tname] = (len(tag_entries), entry)
            tag_entries.append({"name": tname})
    api_calls = 0
    content_limit = int(settings.get("content_chars") or _MAX_TAG_ENRICHED_CHARS)

    for item in items:
        repo_and_tag = github_release_repo_and_tag(item.get("url"))
        if repo_and_tag is None or repo_and_tag[0].lower() != owner_repo.lower():
            continue
        tag_name = repo_and_tag[1]
        item_title = str(item.get("title") or "")
        matched = by_tag.get(tag_name)
        if matched is not None:
            tag_idx, rel = matched
            item["prerelease"] = bool(rel.get("prerelease")) or is_prerelease_version(tag_name)
        elif releases_page_complete:
            tag_idx, rel = None, None
            item["github_bare_tag"] = True
        else:
            tag_idx, rel = None, None
            if api_calls < _MAX_GITHUB_COMPARE_CALLS:
                tag_rel_api = f"https://api.github.com/repos/{owner_repo}/releases/tags/{quote(tag_name, safe='')}"
                api_calls += 1
                try:
                    rel_raw = client.request("GET", tag_rel_api).json()
                except FetchError as exc:
                    if exc.status == 404:
                        item["github_bare_tag"] = True
                    else:
                        item["_tag_enrichment_failed"] = True
                except (ValueError, TypeError, AttributeError):
                    item["_tag_enrichment_failed"] = True
                else:
                    if isinstance(rel_raw, dict):
                        rel = rel_raw
                        item["prerelease"] = bool(rel.get("prerelease")) or is_prerelease_version(tag_name)
                    else:
                        item["_tag_enrichment_failed"] = True
            else:
                item["_tag_enrichment_failed"] = True

        if not _is_trivial_github_content(str(item.get("content") or ""), tag_name, item_title):
            continue

        if rel is not None and isinstance(rel.get("body"), str):
            raw_body = plain_text(rel["body"], content_limit, html=False)
            rel_notes = _strip_trivial_tag_lines(raw_body, tag_name, item_title)
            if (
                rel_notes
                and rel_notes.rstrip(".").casefold() != "no content"
                and _is_substantive_tag_message(rel_notes, tag_name, item_title)
            ):
                header = f"Release notes for {tag_name}:"
                bounded = _bound_enriched_content(header, rel_notes, content_limit)
                if bounded and _is_substantive_tag_message(bounded.removeprefix(header).strip(), tag_name, item_title):
                    item["content"] = bounded
                    item["tag_enriched"] = True
                    item["tag_enrichment_kind"] = "release_notes"
                    continue

        if api_calls >= _MAX_GITHUB_COMPARE_CALLS:
            item["_tag_enrichment_failed"] = True
            continue
        if tag_idx is not None:
            prev_name = _github_preceding_tag_name(tag_entries, tag_idx, tag_name)
        else:
            prev_name = _github_preceding_tag_name(
                [{"name": tag_name}, *tag_entries], 0, tag_name, allow_list_fallback=False,
            )
        if not prev_name:
            if not releases_page_complete and rel is None:
                item["_tag_enrichment_failed"] = True
            continue
        compare_url = (
            f"https://api.github.com/repos/{owner_repo}/compare/"
            f"{quote(prev_name, safe='')}...{quote(tag_name, safe='')}"
        )
        api_calls += 1
        try:
            cmp_data = client.request("GET", compare_url).json()
        except (FetchError, ValueError, TypeError, AttributeError):
            item["_tag_enrichment_failed"] = True
            continue
        titles = _extract_github_commit_titles(cmp_data)
        if not titles:
            continue
        shortlog = "\n".join(f"- {title}" for title in titles)
        bounded = _bound_enriched_content(
            f"Release commits ({prev_name}..{tag_name}):", shortlog, content_limit,
        )
        if bounded:
            item["content"] = bounded
            item["tag_enriched"] = True
            item["tag_enrichment_kind"] = "compare"


def enrich_stored_gitlab_tags_with_retries(
    client: HttpClient, feed_url: str, items: list[dict], settings: dict
) -> tuple[list[dict], list[str], list[str]]:
    """Run GitLab tag enrichment on stored literal tags and return `(upgraded, checked_ids, failed_ids)`."""
    if not items or _gitlab_tags_project_path(feed_url) is None:
        return [], [], []
    work_items = copy.deepcopy(items)
    if _enrich_gitlab_tags is not _DEFAULT_ENRICH_GITLAB_TAGS:
        _enrich_gitlab_tags(client, feed_url, work_items, settings)
        upgraded = [it for it in work_items if it.get("tag_enriched") is True]
        return upgraded, [], []
    outcomes = _enrich_gitlab_tags_with_outcomes(
        client, feed_url, work_items, settings, allow_direct_tag_lookup=True
    )
    upgraded = [work_items[idx] for idx, status in outcomes.items() if status == "enriched"]
    checked_ids = [
        work_items[idx]["id"]
        for idx, status in outcomes.items()
        if status == "checked_empty" and isinstance(work_items[idx].get("id"), str) and work_items[idx]["id"]
    ]
    failed_ids = [
        work_items[idx]["id"]
        for idx, status in outcomes.items()
        if status == "retry" and isinstance(work_items[idx].get("id"), str) and work_items[idx]["id"]
    ]
    return upgraded, checked_ids, failed_ids



def _allowlisted_advisory_url(raw_url: object) -> str | None:
    """Validate and return canonical HTTPS URL when it targets an allowlisted official changelog/advisory path."""
    canon = safe_canonical_url(raw_url)
    if not canon:
        return None
    try:
        parts = urlsplit(canon)
    except ValueError:
        return None
    if parts.port is not None or parts.username is not None or parts.password is not None:
        return None
    host = (parts.hostname or "").lower()
    path = parts.path or "/"
    if _has_dot_segment(path):
        return None
    if host in {"tails.net", "www.tails.net"} and path not in {"", "/"}:
        return canon
    if host == "blog.torproject.org" and path not in {"", "/"}:
        return canon
    if host == "gitlab.torproject.org" and _GITLAB_ADVISORY_PATH_RE.match(path):
        return canon
    if host == "www.mozilla.org" and "/security/advisories/" in path.lower():
        return canon
    return None


def _strip_quoted_mail_urls(text: str, *, html: bool = False) -> str:
    """Remove `<blockquote>` blocks and `>`-quoted email lines before extracting advisory links."""
    if not html:
        return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith((">", "&gt;")))
    cleaned = re.sub(r"(?is)<blockquote\b[^>]*>.*?</blockquote>", " ", text)
    cleaned = re.sub(r"(?i)(?=<(?:p|div|br)\b)", "\n", cleaned)
    return "\n".join(
        ln for ln in cleaned.splitlines()
        if not re.sub(r"^(?:\s*<[^>]+>\s*)*", "", ln).lstrip().startswith((">", "&gt;"))
    )


def _candidate_advisory_url(item: dict, raw_content: str = "", entry_links: Iterable[object] = ()) -> str | None:
    """Return the first allowlisted official advisory/changelog URL for `item`, preferring `item['url']`."""
    if direct := _allowlisted_advisory_url(item.get("url")):
        return direct
    is_list_post = _url_host(item.get("url")) == LIST_ARCHIVE_HOST
    raw_scan = _strip_quoted_mail_urls(raw_content, html=True) if (is_list_post and isinstance(raw_content, str)) else raw_content
    item_scan = (
        _strip_quoted_mail_urls(item["content"], html=False)
        if (is_list_post and isinstance(item.get("content"), str))
        else item.get("content")
    )
    candidates: list[str] = []
    for link_obj in entry_links or ():
        if isinstance(link_obj, dict) and isinstance(link_obj.get("href"), str):
            candidates.append(link_obj["href"])
    if isinstance(raw_scan, str) and raw_scan:
        for m in _HTML_HREF_RE.finditer(raw_scan):
            candidates.append(unescape(m.group(1) or m.group(2) or ""))
        for m in _PLAIN_URL_RE.finditer(raw_scan):
            candidates.append(m.group(0).rstrip(".,;:!?)>]"))
    if isinstance(item_scan, str) and item_scan:
        for m in _PLAIN_URL_RE.finditer(item_scan):
            candidates.append(m.group(0).rstrip(".,;:!?)>]"))
    for raw in candidates:
        if resolved := _allowlisted_advisory_url(raw):
            return resolved
    return None


def _extract_advisory_bullets(body_bytes: bytes, *, content_type: str = "", limit: int = _MAX_ADVISORY_ENRICH_CHARS) -> str:
    """Extract bounded vulnerability/CVE/version/component bullets from fetched advisory or changelog content."""
    if not isinstance(body_bytes, (bytes, bytearray)) or not body_bytes:
        return ""
    raw_text = bytes(body_bytes[:_MAX_ADVISORY_FETCH_BYTES]).decode("utf-8", errors="replace")
    looks_html = "html" in content_type.lower() or bool(re.search(r"<(?:html|body|p|li|div|h[1-6])\b", raw_text[:4096], re.I))
    cleaned = plain_text(raw_text, 16000, html=looks_html)
    if not cleaned:
        return ""
    bullets: list[str] = []
    seen_lines: set[str] = set()
    for raw_line in cleaned.splitlines():
        line = " ".join(raw_line.split()).strip()
        if len(line) < 10 or _ADVISORY_BOILERPLATE_LINE_RE.match(line):
            continue
        if not _ADVISORY_SIGNAL_LINE_RE.search(line):
            continue
        bullet = line if line.startswith(("- ", "* ", "• ")) else f"- {line}"
        key = bullet.casefold()
        if key in seen_lines:
            continue
        seen_lines.add(key)
        bullets.append(bullet)
    if not bullets:
        return ""
    cap = min(max(limit, 1), _MAX_ADVISORY_ENRICH_CHARS)
    out_lines: list[str] = []
    total = 0
    for bullet in bullets:
        added = len(bullet) + (1 if out_lines else 0)
        if total + added > cap:
            if not out_lines:
                out_lines.append(bullet[:cap].rstrip())
            break
        out_lines.append(bullet)
        total += added
    return "\n".join(out_lines).strip()


def _fetch_advisory_page(client: HttpClient, target_url: str):
    """Perform a single bounded, non-redirecting GET with a strict per-item deadline."""
    has_deadline = hasattr(client, "deadline") and hasattr(client, "clock") and callable(client.clock)
    orig_settings = client.settings if isinstance(getattr(client, "settings", None), dict) else None
    if orig_settings is not None:
        max_resp = int(orig_settings.get("max_response_bytes") or _MAX_ADVISORY_FETCH_BYTES)
        client.settings = {
            **orig_settings,
            "max_redirects": 0,
            "retry_attempts": 1,
            "max_response_bytes": min(max_resp, _MAX_ADVISORY_FETCH_BYTES),
        }
    if has_deadline:
        orig_deadline = client.deadline
        orig_dl_reached = getattr(client, "deadline_reached", False)
        per_item_deadline = client.clock() + _ADVISORY_FETCH_TIMEOUT_SECONDS
        client.deadline = min(orig_deadline, per_item_deadline) if orig_deadline is not None else per_item_deadline
    try:
        return client.request("GET", target_url)
    finally:
        if orig_settings is not None:
            client.settings = orig_settings
        if has_deadline:
            client.deadline = orig_deadline
            if orig_deadline is None or client.clock() < orig_deadline:
                client.deadline_reached = orig_dl_reached


def _enrich_thin_advisory_links(
    client: HttpClient,
    items: list[dict],
    item_metas: list[tuple[str, list]],
    settings: dict,
) -> None:
    """Fail-soft enrich thin `feed` items from allowlisted official changelog/advisory URLs."""
    if not items:
        return
    content_limit = int(settings.get("content_chars") or _MAX_ADVISORY_ENRICH_CHARS)
    bullet_limit = min(content_limit, _MAX_ADVISORY_ENRICH_CHARS)
    fetches = 0
    for idx, item in enumerate(items):
        if (
            item.get("kind") != "feed"
            or item.get("tag_enriched") is True
            or item.get("advisory_enriched") is True
            or len(str(item.get("content") or "")) >= _ADVISORY_MIN_CONTENT_CHARS
        ):
            continue
        raw_content, entry_links = item_metas[idx] if idx < len(item_metas) else ("", [])
        target_url = _candidate_advisory_url(item, raw_content, entry_links)
        if not target_url:
            continue
        if fetches >= _MAX_ADVISORY_ENRICH_CALLS:
            item["_advisory_enrichment_failed"] = True
            continue
        fetches += 1
        try:
            resp = _fetch_advisory_page(client, target_url)
            if getattr(resp, "status", 200) >= 400:
                item["_advisory_enrichment_failed"] = True
                continue
            final_url = getattr(resp, "url", None)
            if final_url and _allowlisted_advisory_url(final_url) is None:
                item["_advisory_enrichment_failed"] = True
                continue
            headers = getattr(resp, "headers", None) or {}
            ctype = next((str(v) for k, v in headers.items() if str(k).lower() == "content-type"), "")
            bullets = _extract_advisory_bullets(getattr(resp, "body", b""), content_type=ctype, limit=bullet_limit)
        except Exception:
            item["_advisory_enrichment_failed"] = True
            continue
        if not bullets:
            continue
        existing = str(item.get("content") or "").strip()
        merged = f"{existing}\n\n{bullets}" if existing else bullets
        item["content"] = merged[: max(content_limit, len(existing))]
        item["advisory_enriched"] = True


def _effective_lookback_days(source: dict, settings: dict) -> int:
    """Return per-source `lookback_days` override when positive, else collection default."""
    return int(source.get("lookback_days") or settings.get("lookback_days", 14))


def _feed(
    client: HttpClient,
    source: dict,
    url: str,
    state: dict,
    settings: dict,
    started: str,
    *,
    request_url: str | None = None,
) -> dict:
    response = fetch_cached(client, url, state, request_url=request_url)
    if response.status == 304:
        return cached_result(url, response, state, upstream_entries=0, cutoff_filtered=0)
    rss_authors = _scan_feed_xml(response.body)
    feed = feedparser.parse(response.body, sanitize_html=False, resolve_relative_uris=False)
    if not feed.get("version") or feed.get("bozo"):
        raise CollectionError("Invalid RSS/Atom document")
    discourse_feed = feed.version == "rss20" and DISCOURSE_NAMESPACE in feed.get("namespaces", {}).values()
    archive_senders = (
        source["authority"] != "official"
        and urlsplit(response.url).hostname == LIST_ARCHIVE_HOST
        and feed.version == "rss20"
        and len(rss_authors) == len(feed.entries) > 0
        and all(
            raw is not None
            and entry.get("author") == raw
            and isinstance(entry.get("authors"), list)
            and len(entry["authors"]) == 1
            and _hyperkitty_address(raw) is not None
            for raw, entry in zip(rss_authors, feed.entries)
        )
    )
    cutoff = after(-_effective_lookback_days(source, settings) * 86400, started)
    staged: list[tuple[dict, tuple[str, str] | None, tuple[str, list]]] = []
    fallback_contents: dict[tuple[str, str], tuple[str, str] | None] = {}
    skipped = 0
    cutoff_filtered = 0
    upstream_entries = len(feed.entries)
    for index, entry in enumerate(feed.entries):
        published = _entry_time(entry, "published", _entry_time(entry, "updated", ""))
        if not published:
            if source.get("alert_format"):
                skipped += 1
                continue
            published = started
        updated = _entry_time(entry, "updated", published)
        if updated < cutoff:
            cutoff_filtered += 1
            continue
        alternate_href = next(
            (
                canon
                for link_obj in (entry.get("links") or ())
                if isinstance(link_obj, dict)
                and link_obj.get("rel", "alternate") == "alternate"
                and str(link_obj.get("type") if "type" in link_obj else "text/html").partition(";")[0].strip().lower()
                in {"text/html", "application/xhtml+xml", "html", "xhtml"}
                and (canon := safe_canonical_url(link_obj.get("href")))
            ),
            None,
        )
        has_alternate = alternate_href is not None
        try:
            entry_url = alternate_href if has_alternate else canonical_url(entry.get("link", ""))
        except ValueError:
            continue
        content_parts = entry.get("content") or []
        raw_content = content_parts[0].get("value", "") if content_parts else entry.get("summary", "")
        content = raw_content
        if discourse_feed and isinstance(content, str):
            content = _without_discourse_footer(content, entry_url)
        text = plain_text(
            content,
            settings["content_chars"],
            mark_blockquotes=urlsplit(entry_url).hostname == LIST_ARCHIVE_HOST,
        )
        # Only an explicit text/plain title keeps its angle brackets; HTML/XHTML titles are stripped.
        title_html = (entry.get("title_detail") or {}).get("type", "text/html") != "text/plain"
        # Some curated feeds put their complete description in an Atom title.
        title = entry.get("title", "")
        if isinstance(title, str) and len(title) > 500:
            full_title = plain_text(title, settings["content_chars"], html=title_html)
            if len(full_title) > 500:
                text = (text + "\n" + full_title)[: settings["content_chars"]]
        # feedparser already uses an Atom entry's id as its link when no alternate
        # link exists; an RSS guid that is not a permalink is never a citation.
        try:
            item = make_item(
                source, alternate_href if has_alternate else entry.get("link", ""), title, text, published, updated,
                title_html=title_html, observed=started,
            )
        except ValueError:
            continue
        if not item["title"]:
            continue
        if archive_senders and (
            sender_auth := _sender_authority(rss_authors[index], settings.get("trusted_operator_domains", ()))
        ) is not None:
            item["authority"] = sender_auth
            item["sender_domain"] = _hyperkitty_address(rss_authors[index]).lower().partition("@")[2]
        item_meta = (raw_content if isinstance(raw_content, str) else "", list(entry.get("links") or ()))
        # Some Atom archives omit alternate links and reuse an ID for distinct
        # events. Do not silently choose one event when that fallback is ambiguous.
        fallback_key = None
        if feed.version.startswith("atom") and not has_alternate and entry.get("id"):
            fallback_key = (item["url"], item["updated_at"])
            content = (item["title"], item["content"])
            if fallback_contents.setdefault(fallback_key, content) != content:
                fallback_contents[fallback_key] = None
        staged.append((item, fallback_key, item_meta))
    kept = [(item, meta) for item, key, meta in staged if key is None or fallback_contents[key] is not None]
    skipped += len(staged) - len(kept)
    # An archive feed is bounded by its newest entries, whatever order it lists them in.
    kept = sorted(kept, key=lambda pair: pair[0]["updated_at"], reverse=True)[: source["max_items"]]
    items = [item for item, _ in kept]
    item_metas = [meta for _, meta in kept]
    if source.get("kind") == "tag" and items:
        _enrich_gitlab_tags(client, url, items, settings)
    elif items and _github_releases_repo(url) is not None:
        _enrich_github_releases(client, url, items, settings)
    elif items and source.get("kind", "feed") == "feed" and not source.get("alert_format"):
        _enrich_thin_advisory_links(client, items, item_metas, settings)
    return cached_result(
        url,
        response,
        state,
        items,
        skipped=skipped,
        upstream_entries=upstream_entries,
        cutoff_filtered=cutoff_filtered,
    )


def _gitlab(
    client: HttpClient,
    source: dict,
    url: str,
    state: dict,
    settings: dict,
    started: str,
    *,
    request_url: str | None = None,
) -> dict:
    """Seek through updated_at in ascending order from one inclusive watermark.

    The watermark is the next updated_after: after a complete scan, the poll start
    minus the visibility overlap; while catching up, the last row seen. Each
    request is page 1 of a fresh query, so edits that move rows cannot shift an
    offset; only a full page that shares a single timestamp is stepped by page,
    and a run spent entirely inside one timestamp skips the rest of it.
    updated_before excludes rows dated after the poll started.
    """
    page_size = min(settings["page_size"], source["max_items"])
    parsed = urlsplit(request_url or url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    params.update({
        "scope": "all",
        "state": "merged" if source["kind"] == "gitlab_mr" else "all",
        "order_by": "updated_at",
        "sort": "asc",
        "updated_after": state.get("watermark") or after(-_effective_lookback_days(source, settings) * 86400, started),
        "updated_before": started,
        "per_page": str(page_size),
        "page": "1",
    })
    items, start = [], params["updated_after"]
    upstream_entries = 0
    cutoff_filtered = 0
    upper = parse_utc(started)
    for _ in range(min(source["max_pages"], max(1, source["max_items"] // page_size))):
        request_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(params), ""))
        # A failed request keeps the rows already read, and a later run resumes where it began.
        resume = params["updated_after"] if params["updated_after"] != start else None
        try:
            records = client.request("GET", request_url).json()
        except FetchError as exc:  # including a deadline cutoff or invalid JSON
            raise CollectionError(str(exc), items, resume) from exc
        if not isinstance(records, list) or any(not isinstance(r, dict) for r in records) or len(records) > page_size:
            raise CollectionError("GitLab returned an unexpected response", items, resume)
        upstream_entries += len(records)
        page_error = None
        stamps: list[datetime] = []
        valid_records: list[dict] = []
        if records:
            try:
                floor = parse_utc(params["updated_after"])
            except (TypeError, ValueError):
                raise CollectionError("GitLab returned an invalid timestamp", items, resume) from None
            for record in records:
                try:
                    stamp = parse_utc(record.get("updated_at"))
                except (TypeError, ValueError):
                    page_error = "GitLab returned an invalid timestamp"
                    continue
                stamps.append(stamp)
                if floor <= stamp <= upper:
                    valid_records.append(record)
            if page_error is None:
                if stamps[0] < floor or any(b < a for a, b in zip(stamps, stamps[1:])):
                    page_error = "GitLab returned out-of-order timestamps"
                elif stamps[-1] > upper:
                    page_error = "GitLab returned an out-of-range timestamp"
        for record in valid_records:
            if source["kind"] == "gitlab_mr" and record.get("state") != "merged":
                continue
            try:
                published = timestamp(
                    record.get("merged_at") if source["kind"] == "gitlab_mr" else record.get("created_at"),
                    started,
                )
                raw_author = record.get("author")
                username = (
                    raw_author.get("username", "")
                    if isinstance(raw_author, dict) and isinstance(raw_author.get("username"), str)
                    else ""
                )
                item = make_item(
                    source,
                    record["web_url"],
                    record.get("title", ""),
                    plain_text(record.get("description", ""), settings["content_chars"]),
                    published,
                    timestamp(record.get("updated_at"), published),
                    record.get("labels"),
                    record.get("state", ""),
                    title_html=False,
                    observed=started,
                    author=username,
                    dirauth_users=settings.get("dirauth_gitlab_users"),
                    tor_core_users=settings.get("tor_core_gitlab_users"),
                )
            except (KeyError, ValueError, TypeError):
                continue
            # Closing is a dated development of an issue; an invalid date is left out, never the item.
            closed = timestamp(record.get("closed_at"), "") if source["kind"] == "gitlab_issue" and item["upstream_state"] == "closed" else ""
            if closed:
                item["closed_at"] = min(closed, started)
            if item["title"]:
                items.append(item)
        if page_error is not None:
            raise CollectionError(page_error, items, resume)
        if len(records) < page_size:
            return {
                "items": items,
                "url": url,
                "watermark": after(-settings["overlap_seconds"], started),
                "upstream_entries": upstream_entries,
                "cutoff_filtered": cutoff_filtered,
            }
        moved = stamps[-1] > floor
        # A full page that shares one timestamp is a tie group: step through it by page.
        params.update({"updated_after": records[-1]["updated_at"], "page": "1"} if moved else {"page": str(int(params["page"]) + 1)})
    if params["page"] != "1" and params["updated_after"] == start:
        # The whole budget stayed inside one timestamp, so the next run would restart
        # this tie at page 1 forever: skip the rest of it (GitLab dates carry milliseconds).
        resume = (parse_utc(start) + timedelta(milliseconds=1)).isoformat(timespec="milliseconds")
        raise CollectionError("GitLab scan skipped part of a large same-timestamp group", items,
                              resume.replace("+00:00", "Z"), catching_up=True)
    raise CollectionError("GitLab scan catching up", items, params["updated_after"], catching_up=True)


_HACKERONE_TEAM_RE = re.compile(r"[a-z0-9_-]{1,64}")
_HACKERONE_REPORT_URL_RE = re.compile(r"https://hackerone\.com/reports/\d+")
_HACKERONE_PAGE_SIZE = 25
_HACKERONE_QUERY = """query HacktivitySearchQuery($queryString: String!, $from: Int, $size: Int, $sort: SortInput) {
  search(
    index: CompleteHacktivityReportIndex
    query_string: $queryString
    from: $from
    size: $size
    sort: $sort
  ) {
    total_count
    nodes {
      ... on HacktivityDocument {
        id
        severity_rating
        cve_ids
        latest_disclosable_activity_at
        disclosed
        report {
          id
          title
          url
          disclosed_at
          substate
          report_generated_content {
            hacktivity_summary
          }
        }
      }
    }
  }
}"""


def _valid_hackerone_report_url(raw_url: object) -> str | None:
    """Validate and canonicalize a `https://hackerone.com/reports/<digits>` URL."""
    if not isinstance(raw_url, str) or not raw_url:
        return None
    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return None
    if parsed.query or parsed.fragment:
        return None
    canon = safe_canonical_url(raw_url.rstrip("/"))
    if not canon or not _HACKERONE_REPORT_URL_RE.fullmatch(canon):
        return None
    return canon


def _hackerone_resume_state(raw_wm: object, team: str) -> tuple[str, str, int] | None:
    """Parse an in-progress HackerOne scan cursor `(cutoff, head_watermark, offset)` when team matches."""
    if not isinstance(raw_wm, str) or not raw_wm.startswith("{"):
        return None
    try:
        parsed = json.loads(raw_wm)
    except ValueError:
        return None
    if not isinstance(parsed, dict) or parsed.get("team") != team:
        return None
    cutoff = timestamp(parsed.get("cutoff"), "")
    head_wm = timestamp(parsed.get("head_watermark"), "")
    offset = parsed.get("offset")
    if not cutoff or not head_wm or type(offset) is not int or offset < 0:
        return None
    return cutoff, head_wm, offset


def _encode_hackerone_cursor(team: str, cutoff: str, head_watermark: str, offset: int) -> str:
    return canonical_json({"team": team, "cutoff": cutoff, "head_watermark": head_watermark, "offset": offset})


def _hackerone(
    client: HttpClient,
    source: dict,
    url: str,
    state: dict,
    settings: dict,
    started: str,
    *,
    request_url: str | None = None,
) -> dict:
    """Collect disclosed HackerOne hacktivity reports via unauthenticated GraphQL search."""
    team = source.get("hackerone_team")
    if not isinstance(team, str) or not _HACKERONE_TEAM_RE.fullmatch(team):
        raise CollectionError("Invalid hackerone_team")
    lookback_days = _effective_lookback_days(source, settings)
    overlap_seconds = int(settings.get("overlap_seconds", 900))
    content_chars = int(settings.get("content_chars", 20000))
    max_pages = max(1, int(source.get("max_pages") or settings.get("max_pages", 5)))
    max_items = max(1, int(source.get("max_items") or settings.get("max_items_per_source", 250)))
    lookback_cutoff = after(-lookback_days * 86400, started)
    raw_wm = state.get("watermark")
    resumed = _hackerone_resume_state(raw_wm, team)
    if resumed is not None:
        cutoff, head_watermark, start_offset = resumed
    else:
        wm_stamp = timestamp(raw_wm, "") if isinstance(raw_wm, str) and raw_wm else ""
        cutoff = max(lookback_cutoff, wm_stamp) if wm_stamp else lookback_cutoff
        head_watermark = after(-overlap_seconds, started)
        start_offset = 0
    target_url = request_url or url
    items: list[dict] = []
    item_source = (
        {**source, "authority": "hackerone"}
        if source.get("authority") in {None, "", "community", "development"}
        else source
    )
    offset = start_offset
    upstream_entries = 0
    cutoff_filtered = 0

    for _page_idx in range(max_pages):
        resume_on_error = _encode_hackerone_cursor(team, cutoff, head_watermark, offset) if offset > start_offset else None
        payload = {
            "operationName": "HacktivitySearchQuery",
            "variables": {
                "queryString": f'team_handle:"{team}" AND disclosed:true',
                "size": _HACKERONE_PAGE_SIZE,
                "from": offset,
                "sort": {"field": "latest_disclosable_activity_at", "direction": "DESC"},
            },
            "query": _HACKERONE_QUERY,
        }
        try:
            body = client.request(
                "POST",
                target_url,
                headers={"accept": "application/json"},
                json_body=payload,
            ).json()
        except FetchError as exc:
            raise CollectionError(str(exc), items, resume_on_error) from exc
        if not isinstance(body, dict):
            raise CollectionError("HackerOne returned an unexpected response", items, resume_on_error)
        if body.get("errors"):
            raise CollectionError("HackerOne GraphQL returned errors", items, resume_on_error)
        data = body.get("data")
        search = data.get("search") if isinstance(data, dict) else None
        if not isinstance(search, dict) or not isinstance(search.get("nodes"), list):
            raise CollectionError("HackerOne returned an unexpected response", items, resume_on_error)
        nodes = search["nodes"]
        total_count = search.get("total_count")
        upstream_entries += len(nodes)
        reached_cutoff = False
        consumed = 0
        for idx, node in enumerate(nodes):
            consumed = idx + 1
            if not isinstance(node, dict):
                continue
            if "disclosed" in node and node.get("disclosed") is not True:
                continue
            report = node.get("report")
            if not isinstance(report, dict):
                continue
            report_url = _valid_hackerone_report_url(report.get("url"))
            if report_url is None:
                continue
            disclosed_ts = timestamp(report.get("disclosed_at"), "")
            activity_ts = timestamp(node.get("latest_disclosable_activity_at"), "")
            if not disclosed_ts and not activity_ts:
                continue
            published = disclosed_ts or activity_ts
            updated = activity_ts or disclosed_ts
            if activity_ts and min(activity_ts, started) < cutoff:
                reached_cutoff = True
            if min(max(updated, published), started) < cutoff:
                cutoff_filtered += 1
                continue
            severity = plain_text(node.get("severity_rating"), 64, html=False).lower() or "unspecified"
            substate = plain_text(report.get("substate"), 64, html=False).lower() or "disclosed"
            raw_cves = node.get("cve_ids")
            cves = [
                cleaned
                for raw_cve in (raw_cves if isinstance(raw_cves, list) else ())
                if isinstance(raw_cve, str) and (cleaned := plain_text(raw_cve, 64, html=False).upper())
            ]
            rgc = report.get("report_generated_content")
            raw_summary = rgc.get("hacktivity_summary") if isinstance(rgc, dict) else ""
            summary_text = plain_text(raw_summary, content_chars, html=False)
            lines = [
                f"Disclosed HackerOne report ({team}): {report_url}",
                f"Severity: {severity}",
                f"State: {substate}",
            ]
            if cves:
                lines.append(f"CVE: {', '.join(cves)}")
            if summary_text:
                lines.append(f"Summary: {summary_text}")
            content = plain_text("\n".join(lines), content_chars, html=False)
            labels = ["hackerone"]
            if severity in {"low", "medium", "high", "critical"}:
                labels.append(f"severity::{severity}")
            try:
                item = make_item(
                    item_source,
                    report_url,
                    report.get("title", ""),
                    content,
                    published,
                    updated,
                    labels=labels,
                    title_html=False,
                    observed=started,
                )
            except (ValueError, TypeError):
                continue
            if item["title"]:
                items.append(item)
                if len(items) >= max_items:
                    break
        offset += consumed
        exhausted = (
            (reached_cutoff and consumed == len(nodes))
            or (consumed == len(nodes) and len(nodes) < _HACKERONE_PAGE_SIZE)
            or (type(total_count) is int and offset >= total_count)
        )
        if exhausted:
            return {
                "items": items,
                "url": url,
                "watermark": head_watermark,
                "upstream_entries": upstream_entries,
                "cutoff_filtered": cutoff_filtered,
            }
        if len(items) >= max_items:
            break
    resume_cursor = _encode_hackerone_cursor(team, cutoff, head_watermark, offset)
    raise CollectionError("HackerOne scan catching up", items, resume_cursor, catching_up=True)


def collect_source(
    client: HttpClient, source: dict, state: dict, settings: dict, started: str
) -> dict:
    """Collect items from a source URL or its fallbacks within configured bounds."""
    last_error = ""
    partial: list[dict] = []
    watermark = None
    catching_up = False
    request_urls = source.get("_request_urls") or {}
    for url in [source["url"], *source["fallback_urls"]]:
        request_url = request_urls.get(url, url)
        try:
            if source["kind"] in {"feed", "tag"}:
                result = _feed(client, source, url, state, settings, started, request_url=request_url)
            elif source["kind"] == "metrics_timeline":
                from .timeline import collect_timeline
                result = collect_timeline(client, source, url, state, settings, started, request_url=request_url)
            elif source["kind"] == "hackerone":
                result = _hackerone(client, source, url, state, settings, started, request_url=request_url)
            else:
                result = _gitlab(client, source, url, state, settings, started, request_url=request_url)
            result.setdefault("upstream_entries", 0)
            result.setdefault("cutoff_filtered", 0)
            return result
        except CollectionError as exc:
            last_error = str(exc)
            partial.extend(exc.items)
            if exc.watermark:
                watermark = exc.watermark
            catching_up = exc.catching_up
            if exc.catching_up or getattr(client, "deadline_reached", False):
                # Another mirror cannot make this bounded scan finish faster.
                break
        except FetchError as exc:
            # Transport error strings are sanitized; do not expose request headers/body.
            last_error = str(exc)
            if getattr(client, "deadline_reached", False):
                break
    raise CollectionError(last_error, partial, watermark, catching_up=catching_up)
