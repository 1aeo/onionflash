"""Core pure utilities shared across deterministic, rendering, and storage modules."""

from __future__ import annotations

import hashlib
import importlib
import inspect
import ipaddress
import json
import math
import re
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from typing import NamedTuple
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from .schema import PRODUCTS, SHA256_RE, SOFTWARE

UTC = timezone.utc


@contextmanager
def immediate_transaction(db, busy_message: str = "Database transaction already active"):
    """Run a block inside a `BEGIN IMMEDIATE` write transaction."""
    if db.in_transaction:
        raise ValueError(busy_message)
    db.execute("BEGIN IMMEDIATE")
    with db:
        yield


def now_iso() -> str:
    """Return the current UTC timestamp formatted as a second-precision `Z` string."""
    return format_utc(datetime.now(UTC))


def parse_utc(value: str) -> datetime:
    """Read an aware ISO timestamp and normalize its timezone to UTC."""
    try:
        if not isinstance(value, str):
            raise ValueError
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if moment.tzinfo is None:
            raise ValueError
        return moment.astimezone(UTC)
    except (ValueError, TypeError, OverflowError):
        raise ValueError("Missing or invalid timezone-aware timestamp") from None


def format_utc(moment: datetime) -> str:
    """Format an aware datetime as a second-precision UTC ISO-8601 `Z` string."""
    if moment.tzinfo is None:
        raise ValueError("Missing or invalid timezone-aware timestamp")
    return moment.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def after(seconds: float, start: str | None = None) -> str:
    """Return the UTC timestamp `seconds` after `start`, or after now when omitted."""
    return format_utc(parse_utc(start or now_iso()) + timedelta(seconds=seconds))


def backoff_seconds(attempt: int, base: float, cap: float) -> float:
    """Persisted cooldown for a one-based attempt count; no sleeping here."""
    return min(cap, base * 2 ** min(max(attempt - 1, 0), 20))


def backoff_until(attempt: int, base: float, cap: float, start: str | None = None) -> str:
    """Return the UTC cooldown timestamp for one-based `attempt` after `start`."""
    return after(backoff_seconds(attempt, base, cap), start)


def timestamp(value: str | None, fallback: str | None = None) -> str:
    """Normalize a supplied aware timestamp, without inventing changing dates."""
    try:
        return format_utc(parse_utc(value))
    except ValueError:
        if fallback is not None:
            return fallback
        raise


MAX_SAVED_DEPTH = 64  # the app's own records nest a few levels; deeper is damage the CLI could not print
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _reject_constant(_: str):
    raise ValueError("Non-finite JSON constant")


def saved_object(value, *, allow_surrogates: bool = False):
    """Read a saved JSON object as strict UTF-8 bytes, or return None on corruption."""
    try:
        value = json.loads(str(value, "utf-8"), parse_constant=_reject_constant)
    except (TypeError, ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) and _within(value, MAX_SAVED_DEPTH, allow_surrogates) else None


def _within(value, depth: int, allow_surrogates: bool = False) -> bool:
    if isinstance(value, dict):
        return depth > 0 and all(
            (allow_surrogates or not _SURROGATE_RE.search(k)) and _within(v, depth - 1, allow_surrogates)
            for k, v in value.items()
        )
    if isinstance(value, list):
        return depth > 0 and all(_within(v, depth - 1, allow_surrogates) for v in value)
    if isinstance(value, float):
        return math.isfinite(value)
    return allow_surrogates or not (isinstance(value, str) and _SURROGATE_RE.search(value))


def canonical_json(value: object, *, sort_keys: bool = True) -> str:
    """Serialize `value` to deterministic UTF-8 JSON without NaN or Inf constants."""
    return json.dumps(value, ensure_ascii=False, sort_keys=sort_keys, separators=(",", ":"), allow_nan=False)


def strict_json(value: object, *, sort_keys: bool = True) -> str:
    """Serialize `value` to UTF-8 JSON without NaN, Infinity, or lone surrogates."""
    text = json.dumps(value, ensure_ascii=False, sort_keys=sort_keys, allow_nan=False)
    text.encode("utf-8")
    return text


def digest(value: object) -> str:
    """Return the hex SHA-256 digest of `canonical_json(value)`."""
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


_INVALID_TEXT_CHAR_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\ud800-\udfff\ufffe\uffff]")
_CONTROL_STRIP_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffe\uffff]")
_MULTI_BLANK_RE = re.compile(r"\n{3,}")
_HORIZ_SPACE_RE = re.compile(r"[ \t]+")
_PARTIAL_TAG_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9_-]*")
_HIDDEN_TAG_PREFIX_RE = re.compile(r"</?(?:script|style|noscript|template)\b", re.I)
_HIDDEN_TAGS = frozenset({"script", "style", "noscript", "template"})
_BLOCK_TAGS = frozenset({"p", "div", "li", "pre", "blockquote"})
_BAD_URL_CHAR_RE = re.compile(r"[\x00-\x20\x7f\\\ufffe\uffff]")
_NUMERIC_HOST_PART_RE = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)")
_SINGLE_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ADVISORY_ID_RE = re.compile(r"\b(?:TROVE|CVE)-\d{4}-\d+\b", re.I)


def is_sha256(value: object) -> bool:
    """Return whether `value` is a lowercase 64-character hex SHA-256 string."""
    return isinstance(value, str) and bool(SHA256_RE.fullmatch(value))


def sig_params(target: object) -> Mapping[str, inspect.Parameter]:
    """Return callable signature parameters, or `{}` when introspection is unavailable."""
    try:
        return inspect.signature(target).parameters
    except (TypeError, ValueError):
        return {}


def supports_kwarg(fn: object, name: str) -> bool:
    """Return whether `fn` accepts keyword argument `name` explicitly or via `**kwargs`."""
    params = sig_params(fn)
    return name in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def filter_kwargs(fn: object, kwargs: dict) -> dict:
    """Filter `kwargs` to parameters accepted by `fn`, preserving all when `**kwargs` exists."""
    params = sig_params(fn)
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return dict(kwargs)
    return {k: v for k, v in kwargs.items() if k in params}


def header_ci(headers: Mapping[str, str] | None, name: str) -> str | None:
    """Return a header value matching `name` case-insensitively, or None."""
    if not headers:
        return None
    target = name.lower()
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == target:
            return str(value)
    return None


def advisory_ids(text: object) -> set[str]:
    """Extract uppercase `TROVE-YYYY-NNNN` and `CVE-YYYY-NNNN` identifiers from text."""
    return {m.upper() for m in ADVISORY_ID_RE.findall(text)} if isinstance(text, str) else set()


def has_invalid_text_chars(value: str) -> bool:
    """Reject ASCII control characters (other than tab/newline), DEL, surrogates, and XML noncharacters."""
    return bool(_INVALID_TEXT_CHAR_RE.search(value))


DOMAIN_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
LIST_ARCHIVE_HOST = "lists.torproject.org"
_GITLAB_USER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")


def _valid_domain_label(label: str) -> bool:
    if not label.startswith("xn--"):
        return True
    import idna

    try:
        return idna.encode(idna.decode(label)).decode("ascii") == label
    except UnicodeError:
        return False


def is_valid_domain(value: object) -> bool:
    """Return whether `value` is a valid lowercase ASCII DNS domain name."""
    return (
        isinstance(value, str)
        and len(value) <= 253
        and bool(DOMAIN_RE.fullmatch(value))
        and not value.rsplit(".", 1)[-1].isdigit()
        and all(_valid_domain_label(lbl) for lbl in value.split("."))
    )


def is_valid_gitlab_user(value: object) -> bool:
    """Return whether `value` is a syntactically valid GitLab username."""
    return isinstance(value, str) and ".." not in value and not value.endswith(".") and bool(_GITLAB_USER_RE.fullmatch(value))


def valid_note_list(notes: object, fields: tuple[str, ...], *, allow_none: bool = True) -> bool:
    """Return whether `notes` is a list of dicts carrying string values for `fields`."""
    return (allow_none and notes is None) or (
        isinstance(notes, list)
        and all(
            isinstance(n, dict)
            and all(isinstance(n.get(f), str) for f in fields)
            and ("edited_at" not in n or isinstance(n["edited_at"], str))
            for n in notes
        )
    )


_TYPOGRAPHY = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u2013": "-", "\u2014": "-"})


def normalize_evidence(text: str) -> str:
    """Use identical quote matching for validation and deterministic citations."""
    return " ".join(text.translate(_TYPOGRAPHY).split()).casefold()


def stem_content_token(token: str) -> str:
    """Apply a light English suffix stemmer to normalized alphabetic tokens while preserving short acronyms."""
    if len(token) <= 3 or not token.isalpha():
        return token
    if len(token) > 5 and token.endswith("ies"):
        return token[:-3] + "y"
    if len(token) > 5 and token.endswith("ation"):
        return token[:-5]
    if len(token) > 4 and token.endswith("ing"):
        base = token[:-3]
        if len(base) >= 3 and base[-1] == base[-2]:
            base = base[:-1]
        return base
    if len(token) > 4 and token.endswith("ed"):
        base = token[:-2]
        if len(base) >= 3 and base[-1] == base[-2]:
            base = base[:-1]
        return base
    if len(token) > 4 and token.endswith("es") and not token.endswith(("ses", "xes", "zes")):
        return token[:-2]
    if len(token) > 3 and token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


_CLAUSE_SEPS = (".", "!", "?", ";", "\n")


def _is_clause_sep(text: str, pos: int, clause_seps: tuple[str, ...]) -> bool:
    ch = text[pos]
    if ch not in clause_seps:
        return False
    if ch == "." and 0 < pos < len(text) - 1 and text[pos - 1].isdigit() and text[pos + 1].isdigit():
        return False
    return True


def _rfind_clause_sep(text: str, end: int, clause_seps: tuple[str, ...]) -> int:
    for pos in range(end - 1, -1, -1):
        if _is_clause_sep(text, pos, clause_seps):
            return pos + 1
    return 0


def _find_clause_sep(text: str, start: int, clause_seps: tuple[str, ...]) -> int:
    for pos in range(start, len(text)):
        if _is_clause_sep(text, pos, clause_seps):
            return pos
    return len(text)


def has_unnegated_match(
    text: str,
    target_re: re.Pattern[str],
    *,
    neg_prefix_re: re.Pattern[str],
    window_chars: int = 55,
    clause_seps: tuple[str, ...] = _CLAUSE_SEPS,
    match_disqualifier_re: re.Pattern[str] | None = None,
    right_disqualifier_re: re.Pattern[str] | None = None,
    right_chars: int = 64,
    sentence_reject_re: re.Pattern[str] | None = None,
    reject_question: bool = False,
) -> bool:
    """Return True if `target_re` matches in `text` without clause-local negation or future framing."""
    if not isinstance(text, str) or not text:
        return False
    for match in target_re.finditer(text):
        if match_disqualifier_re is not None and match_disqualifier_re.search(match.group(0)):
            continue
        start = match.start()
        end = match.end()
        clause_start = _rfind_clause_sep(text, start, clause_seps)
        window = text[max(clause_start, start - window_chars) : start]
        if neg_prefix_re.search(window):
            continue
        clause_end = _find_clause_sep(text, end, clause_seps)
        if right_disqualifier_re is not None:
            tail = text[end : min(clause_end, end + right_chars)]
            if right_disqualifier_re.search(tail):
                continue
        if reject_question and text[clause_end : clause_end + 1] == "?":
            continue
        if sentence_reject_re is not None:
            if sentence_reject_re.search(text[clause_start:clause_end]):
                continue
        return True
    return False


_AT_HANDLE_TOKEN_RE = re.compile(
    r"((?<!`)(?P<bt>`+)(?!`)[^\n]*?(?<!`)(?P=bt)(?!`))"
    r"|(https?://(?:[^\s<>\"'()]+|\([^\s<>\"'()]*\))+)"
    r"|(?<![A-Za-z0-9._%+/-])@((?=[A-Za-z0-9_.-]*[A-Za-z0-9])[A-Za-z0-9][A-Za-z0-9_.-]*)(?![A-Za-z0-9_.-]*@)"
)


def strip_at_handles(text: object) -> str:
    """Strip leading `@` from raw usernames in prose while preserving emails, URLs, and backticks."""
    if not isinstance(text, str) or not text:
        return "" if text is None else str(text)
    if "@" not in text:
        return text

    def _replace(match: re.Match[str]) -> str:
        code, url, handle = match.group(1), match.group(3), match.group(4)
        if code is not None:
            return code
        if url is not None:
            return url
        return handle

    return _AT_HANDLE_TOKEN_RE.sub(_replace, text)


class _TextParser(HTMLParser):
    def __init__(self, limit: int, *, mark_blockquotes: bool = False) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden = 0
        self.mark_blockquotes = mark_blockquotes
        self.quote_depth = 0
        self.line_start = True
        self.quote_remaining = limit

    def _append(self, text: str) -> None:
        if not self.mark_blockquotes:
            self.parts.append(text)
            return
        if self.quote_remaining <= 0:
            return
        for part in text.replace("\r\n", "\n").replace("\r", "\n").splitlines(keepends=True):
            if self.line_start and self.quote_depth and part.strip("\n"):
                count = min(self.quote_depth, self.quote_remaining)
                self.parts.append(">" * count)
                self.quote_remaining -= count
                if not self.quote_remaining:
                    return
                self.parts.append(" ")
            self.parts.append(part)
            self.line_start = part.endswith(("\n", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"))

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in _HIDDEN_TAGS:
            self.hidden += 1
        elif self.mark_blockquotes and self.hidden:
            return
        elif tag == "blockquote" and self.mark_blockquotes:
            self._append("\n")
            self.quote_depth += 1
        elif tag in _BLOCK_TAGS or tag in {"br", "h1", "h2", "h3"}:
            self._append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in _HIDDEN_TAGS:
            self.hidden = max(0, self.hidden - 1)
        elif self.mark_blockquotes and self.hidden:
            return
        elif tag == "blockquote" and self.mark_blockquotes:
            self._append("\n")
            self.quote_depth = max(0, self.quote_depth - 1)
        elif tag in _BLOCK_TAGS:
            self._append("\n")

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            self._append(data)


def plain_text(value: object, limit: int, *, html: bool = True, mark_blockquotes: bool = False) -> str:
    """Normalize untrusted text; with html=True, also strip markup."""
    if not isinstance(value, str):
        return ""
    truncated_raw = len(value) > limit * 4
    text = value[: limit * 4]
    if html:
        parser = _TextParser(limit, mark_blockquotes=mark_blockquotes)
        parser.feed(text)
        pending, hidden = parser.rawdata, parser.hidden
        literal_tail = ""
        if pending.startswith("<"):
            if not truncated_raw and (
                pending in {"<", "</"}
                or (_PARTIAL_TAG_RE.fullmatch(pending) and not _HIDDEN_TAG_PREFIX_RE.match(pending))
            ):
                literal_tail = pending
            parser.rawdata = ""
        parser.close()
        if not hidden and literal_tail:
            parser.handle_data(literal_tail)
        text = "".join(parser.parts)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _CONTROL_STRIP_RE.sub("", _SURROGATE_RE.sub("\ufffd", text))
    return _HORIZ_SPACE_RE.sub(" ", _MULTI_BLANK_RE.sub("\n\n", text)).strip()[:limit]


class _UrlError(ValueError):
    """Structured internal URL validation error mapped to caller-specific exception messages."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class _ValidatedUrl(NamedTuple):
    parsed: object
    httpx_url: object
    raw_host: str
    clean_host: str
    port: int | None


def validate_url_parts(
    value: object,
    *,
    allow_http: bool = False,
    max_len: int | None = None,
    allow_local: bool = False,
    address_policy=None,
    check_ip_special: bool = False,
    include_path_query: bool = False,
) -> _ValidatedUrl:
    """Validate URL syntax, IDNA host, and IP/domain policy, returning normalized components."""
    if not isinstance(value, str) or (max_len is not None and len(value) > max_len) or _BAD_URL_CHAR_RE.search(value):
        raise _UrlError("syntax")
    try:
        value.encode("utf-8")
        parsed = urlsplit(value)
        port = parsed.port
    except (UnicodeError, ValueError):
        raise _UrlError("syntax") from None
    raw_split_host = parsed.hostname or ""
    allowed_schemes = {"http", "https"} if allow_http else {"https"}
    if (
        parsed.scheme not in allowed_schemes
        or not raw_split_host
        or "%" in raw_split_host
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise _UrlError("scheme")
    if port is not None and not 1 <= port <= 65535:
        raise _UrlError("port")
    import httpx

    probe = (
        urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
        if include_path_query
        else urlunsplit((parsed.scheme, parsed.netloc, "/", "", ""))
    )
    try:
        httpx_url = httpx.URL(probe)
        raw_host = httpx_url.raw_host.decode("ascii").lower()
    except (httpx.InvalidURL, UnicodeError, ValueError):
        raise _UrlError("syntax") from None
    if not raw_host or "%" in raw_host or raw_host.endswith(".."):
        raise _UrlError("syntax")
    clean_host = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if not clean_host:
        raise _UrlError("syntax")
    try:
        address = ipaddress.ip_address(clean_host)
    except ValueError:
        if not allow_local and (
            clean_host == "localhost" or clean_host.endswith((".localhost", ".local", ".internal"))
        ):
            raise _UrlError("local") from None
        if all(_NUMERIC_HOST_PART_RE.fullmatch(part) for part in clean_host.split(".")):
            raise _UrlError("numeric") from None
        if "." not in clean_host:
            if not allow_local:
                raise _UrlError("local") from None
            if not _SINGLE_LABEL_RE.fullmatch(clean_host):
                raise _UrlError("syntax") from None
        elif not is_valid_domain(clean_host):
            raise _UrlError("syntax") from None
    else:
        if clean_host != raw_host:
            raise _UrlError("ip_dot") from None
        if check_ip_special and (
            address.is_unspecified
            or address.is_multicast
            or (isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None)
        ):
            raise _UrlError("private") from None
        if address_policy is not None:
            if not address_policy.permits(address):
                raise _UrlError("private") from None
        elif not allow_local:
            from . import transport

            if not transport.PUBLIC_ADDRESS_POLICY.permits(address):
                raise _UrlError("private") from None
    return _ValidatedUrl(parsed, httpx_url, raw_host, clean_host, port)


_CANONICAL_URL_ERRORS = {
    "syntax": "Invalid source URL",
    "ip_dot": "Invalid source URL",
    "scheme": "Source URLs must be public HTTPS URLs without credentials",
    "port": "Invalid URL port",
    "local": "Local source URL is not allowed",
    "numeric": "Ambiguous numeric source host is not allowed",
    "private": "Private source URL is not allowed",
}


def canonical_url(value: str) -> str:
    """Validate public citation syntax, and unify known GitLab issue aliases."""
    try:
        validated = validate_url_parts(value, allow_http=False, max_len=4096, allow_local=False)
    except _UrlError as exc:
        raise ValueError(_CANONICAL_URL_ERRORS[exc.code]) from None
    parsed, _, _, host, port = validated
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != 443:
        authority += f":{port}"
    path = parsed.path or "/"
    if host == "gitlab.torproject.org":
        path = re.sub(r"/-/issues/(\d+)/?\Z", r"/-/work_items/\1", path, flags=re.I)
    query = urlencode([(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if not k.lower().startswith("utm_")])
    canonical = urlunsplit(("https", authority, path, query, parsed.fragment))
    if len(canonical) > 4096:
        raise ValueError("Invalid source URL")
    return canonical


def safe_canonical_url(url: object) -> str:
    """Return canonical_url(url) for a valid public HTTPS URL string, or empty string otherwise."""
    try:
        return canonical_url(url) if url else ""
    except ValueError:
        return ""


def gitlab_url_variants(url: object) -> set[str]:
    """Return canonical URL plus its GitLab /issues/ <-> /work_items/ alias when applicable."""
    canon = safe_canonical_url(url)
    if not canon:
        return set()
    if "/-/work_items/" in canon:
        return {canon, canon.replace("/-/work_items/", "/-/issues/")}
    if "/-/issues/" in canon:
        return {canon, canon.replace("/-/issues/", "/-/work_items/")}
    return {canon}


def item_identity(item: dict) -> str:
    """Keep repository entries stable while their immutable citation changes."""
    return "timeline:" + item["source_entry_id"] if item.get("kind") == "metrics_timeline" else item["url"]


def _url_host(url: object) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".") if isinstance(url, str) and url else ""
    except ValueError:
        return ""


def folded_labels(item: dict) -> set[str]:
    """Return stripped case-folded string labels from `item`, or an empty set."""
    labels = item.get("labels") if isinstance(item, dict) else None
    return {s.strip().casefold() for s in labels if isinstance(s, str)} if isinstance(labels, (list, tuple, set, frozenset)) else set()


# Shared software/repository identity & release-version helpers (used by both render and deterministic modules).
GITLAB_PROJECT_PATH = r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+"
GITLAB_SOFTWARE_PROJECTS = {
    "tpo/core/tor": "tor",
    "tpo/core/arti": "arti",
    "tpo/applications/tor-browser": "tor-browser",
    "tpo/anti-censorship/pluggable-transports/snowflake": "snowflake",
    "tpo/anti-censorship/pluggable-transports/webtunnel": "webtunnel",
    "tpo/anti-censorship/pluggable-transports/lyrebird": "lyrebird",
    "tpo/core/torspec": "torspec",
    "tpo/tails/tails": "tails",
    "tpo/core/oniux": "oniux",
}
_GITLAB_TORPROJECT_URL = re.compile(
    r"^https://gitlab\.torproject\.org/([^?#]+?)/-/(?:issues|work_items|merge_requests|tags|blob|releases|commit)/\S+",
    re.I,
)
_GITLAB_PROJECT_FULL = re.compile(GITLAB_PROJECT_PATH)
_BLOG_RELEASE_PREFIXES = (
    ("/new-release-tor-browser-", "tor-browser"),
    ("/new-release-tails-", "tails"),
    ("/new-release-arti-", "arti"),
    ("/new-release-tor-", "tor"),
)


def gitlab_project_path(url: object) -> str | None:
    """Extract the lowercase project path from a Tor Project GitLab URL."""
    if not isinstance(url, str):
        return None
    match = _GITLAB_TORPROJECT_URL.match(url.strip())
    if not match:
        return None
    project = match.group(1)
    if not _GITLAB_PROJECT_FULL.fullmatch(project) or any(part in {".", ".."} for part in project.split("/")):
        return None
    return project.lower()


def gitlab_repo_name(url: object) -> str | None:
    """Return the lowercase repository leaf name from a Tor Project GitLab URL."""
    path = gitlab_project_path(url)
    return path.rsplit("/", 1)[-1] if path else None


def _https_url_parts(url: object) -> tuple[str, str] | None:
    if not isinstance(url, str) or not (raw := url.strip()):
        return None
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() != "https" or port is not None:
        return None
    return parsed.netloc.lower(), parsed.path


def _has_dot_segment(path: str) -> bool:
    return any(seg in {".", ".."} for seg in unquote(path).split("/"))


def software_from_url(url: object) -> str | None:
    """Map an upstream Tor Project GitLab, blog release, Tails, or Orbot URL to a software slug."""
    path = gitlab_project_path(url)
    if path is not None:
        return GITLAB_SOFTWARE_PROJECTS.get(path)
    parts = _https_url_parts(url)
    if parts is None:
        return None
    netloc, raw_path = parts
    if netloc in {"tails.net", "www.tails.net"}:
        return "tails"
    if netloc in {"github.com", "www.github.com"}:
        if _has_dot_segment(raw_path):
            return None
        gh_path = raw_path.lower()
        if gh_path.startswith((
            "/guardianproject/orbot-android/",
            "/guardianproject/orbot-apple/",
            "/guardianproject/orbot/",
        )) or gh_path in {"/guardianproject/orbot-android", "/guardianproject/orbot-apple", "/guardianproject/orbot"}:
            return "orbot"
        return None
    if netloc != "blog.torproject.org":
        return None
    blog_path = raw_path.lower()
    for prefix, software in _BLOG_RELEASE_PREFIXES:
        if blog_path.startswith(prefix):
            return software
    return None


_PT_FAMILY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("snowflake", re.compile(r"\bsnowflake\b", re.I)),
    ("webtunnel", re.compile(r"\bwebtunnel\b", re.I)),
    ("lyrebird", re.compile(r"\blyrebird\b", re.I)),
    ("obfs4", re.compile(r"\bobfs4(?:proxy)?\b", re.I)),
    ("conjure", re.compile(r"\bconjure\b", re.I)),
)
_PT_REPO_PATH_RE = re.compile(r"anti-censorship/pluggable-transports(?:/([a-z0-9_.-]+))?", re.I)
_PT_GENERIC_RE = re.compile(r"\bpluggable[- ]transports?\b", re.I)


def _match_pt_family(text: str) -> str | None:
    for family, pattern in _PT_FAMILY_PATTERNS:
        if pattern.search(text):
            return family
    return None


def item_pt_family(item: dict) -> str | None:
    """Return the normalized pluggable-transport family for `item`, or None."""
    if not isinstance(item, dict):
        return None
    url = str(item.get("url") or "")
    if repo_match := _PT_REPO_PATH_RE.search(url):
        if repo_match.group(1):
            norm_repo = "obfs4" if repo_match.group(1).lower() == "obfs4proxy" else repo_match.group(1).lower()
            if norm_repo in {"snowflake", "webtunnel", "lyrebird", "obfs4", "conjure"}:
                return norm_repo
    meta_text = " ".join(
        str(v)
        for v in (
            *(item["labels"] if isinstance(item.get("labels"), list) else ()),
            *(item["tags"] if isinstance(item.get("tags"), list) else ()),
            item.get("title") or "",
        )
        if isinstance(v, str) and v
    )
    if family := _match_pt_family(meta_text):
        return family
    body = next((item[k] for k in ("unquoted_content", "source_content", "content") if isinstance(item.get(k), str)), "")
    if not body and isinstance(item.get("passages"), list):
        body = "\n".join(
            str(p.get("text") or "")
            for p in item["passages"]
            if isinstance(p, dict) and isinstance(p.get("text"), str)
        )
    if body and _url_host(url) == LIST_ARCHIVE_HOST:
        body = "\n".join(ln for ln in body.splitlines() if not ln.lstrip().startswith(">"))
    if family := _match_pt_family(body):
        return family
    if _PT_REPO_PATH_RE.search(url) or _PT_GENERIC_RE.search(meta_text):
        return "pluggable-transports"
    return None


_SOFTWARE_TITLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("tor-browser", re.compile(r"\btor[- ]browser\b", re.I)),
    ("snowflake", re.compile(r"\bsnowflake\b", re.I)),
    ("webtunnel", re.compile(r"\bwebtunnel\b", re.I)),
    ("lyrebird", re.compile(r"\blyrebird\b", re.I)),
    ("torspec", re.compile(r"\btorspec\b|\btor[- ]spec(?:ification)?\b", re.I)),
    ("tails", re.compile(r"\bTails\b|\btails(?=\s+v?\d+\.\d+|\s+(?:release|os|iso|img|usb)\b)")),
    ("oniux", re.compile(r"\boniux\b", re.I)),
    ("orbot", re.compile(r"\borbot\b", re.I)),
    ("arti", re.compile(r"\barti\b", re.I)),
    ("tor", re.compile(r"\b(?:c[- ]?tor|tor(?!\s*[- ]?\s*(?:browser|project|network|metrics|spec(?:ification)?)\b))\b", re.I)),
)


_SOFTWARE_SET = frozenset(SOFTWARE)
_PRODUCT_SET = frozenset(PRODUCTS)


def infer_story_products(
    products: Iterable[object],
    sources: Iterable[object] = (),
    title: str = "",
    summary: str = "",
    *,
    drop_network_fallback: bool = True,
) -> list[str]:
    """Normalize `products`, infer concrete software slugs from sources/title, and optionally drop `network`."""
    found: list[str] = []
    has_software = False

    def _add(slug: object) -> None:
        nonlocal has_software
        if isinstance(slug, str) and slug in _PRODUCT_SET and slug not in found:
            found.append(slug)
            if slug in _SOFTWARE_SET:
                has_software = True

    for product in products or ():
        _add(product)
    for entry in sources or ():
        if isinstance(entry, str):
            _add(software_from_url(entry))
            continue
        if not isinstance(entry, dict):
            continue
        _add(software_from_url(entry.get("url")))
        if isinstance(src_prod := entry.get("product"), str) and src_prod in _SOFTWARE_SET:
            _add(src_prod)
        if (pt_family := item_pt_family(entry)) in _SOFTWARE_SET:
            _add(pt_family)
    if not has_software and isinstance(title, str) and title:
        for slug, pattern in _SOFTWARE_TITLE_PATTERNS:
            if pattern.search(title):
                _add(slug)
    if not has_software and isinstance(summary, str) and summary:
        for slug, pattern in _SOFTWARE_TITLE_PATTERNS:
            if slug != "tor" and pattern.search(summary):
                _add(slug)
    if drop_network_fallback and has_software:
        return [p for p in found if p != "network"]
    return found


_GITHUB_RELEASE_TAG_RE = re.compile(r"^/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/releases/tag/(.+)$", re.I)
_PRERELEASE_VER_QUAL_RE = re.compile(
    r"(?<![a-z0-9])v?\d+(?:\.\d+)+[-._~ ]?(?:alpha|beta|rc|pre|dev)(?:[-._~]?\d+)?(?![a-z])",
    re.I,
)
_PRERELEASE_LETTER_QUAL_RE = re.compile(
    r"(?<![a-z0-9])v?\d+(?:\.\d+)+[-._~]?(?:a|b)\d+(?![a-z])",
    re.I,
)
_PRERELEASE_TOKEN_RE = re.compile(
    r"(?<![a-z0-9])(?:alpha|beta|rc)(?:[-._~]?\d+)?(?![a-z])"
    r"|\b(?:pre[- ]?releases?|release[- ]?candidates?)\b"
    r"|^(?:v?\d+[-._~])?(?:pre|dev)(?:[-._~]?\d+)?$",
    re.I,
)
_PRERELEASE_TITLE_PHRASE_RE = re.compile(
    r"(?<![a-z0-9])(?:alpha|beta|rc)[-._~ ]?\d+(?![a-z])"
    r"|\b(?:pre[- ]?releases?|release[- ]?candidates?)\b",
    re.I,
)
_GITHUB_BASE_VERSION_RE = re.compile(r"(?<![^\W_]|\.)v?(\d+(?:\.\d+)+)", re.I)


def github_release_repo_and_tag(url: object) -> tuple[str, str] | None:
    """Extract `(owner/repo, tag)` from a `https://github.com/<owner>/<repo>/releases/tag/<tag>` URL."""
    parts = _https_url_parts(url)
    if parts is None:
        return None
    netloc, path = parts
    if netloc not in {"github.com", "www.github.com"} or _has_dot_segment(path):
        return None
    match = _GITHUB_RELEASE_TAG_RE.match(path)
    if not match:
        return None
    owner, repo, raw_tag = match.groups()
    tag = unquote(raw_tag.rstrip("/"))
    if not tag or owner in {".", ".."} or repo in {".", ".."}:
        return None
    return f"{owner}/{repo}", tag


def _matches_prerelease(text: object, extra_re: re.Pattern[str]) -> bool:
    if not isinstance(text, str) or not (stripped := text.strip()):
        return False
    return bool(
        _PRERELEASE_VER_QUAL_RE.search(stripped)
        or _PRERELEASE_LETTER_QUAL_RE.search(stripped)
        or extra_re.search(stripped)
    )


def is_prerelease_version(text: object) -> bool:
    """Return whether `text` carries a pre-release version qualifier (`alpha`, `beta`, `rc`, `pre`, `dev`)."""
    return _matches_prerelease(text, _PRERELEASE_TOKEN_RE)


def is_github_prerelease_item(item: object) -> bool:
    """Return whether `item` is a GitHub release/tag feed entry representing a pre-release."""
    if not isinstance(item, dict) or (repo_and_tag := github_release_repo_and_tag(item.get("url"))) is None:
        return False
    title = item.get("title") if isinstance(item.get("title"), str) else ""
    return item.get("prerelease") is True or is_prerelease_version(repo_and_tag[1]) or _matches_prerelease(title, _PRERELEASE_TITLE_PHRASE_RE)


def is_unenriched_github_bare_tag(item: object) -> bool:
    """Return whether `item` is an unenriched bare git tag entry from a GitHub `releases.atom` feed."""
    return (
        isinstance(item, dict)
        and github_release_repo_and_tag(item.get("url")) is not None
        and item.get("github_bare_tag") is True
        and item.get("tag_enriched") is not True
    )


def is_literal_tag_stub_story(story: object) -> bool:
    """Return whether `story` is a deterministic literal tag notice stub awaiting full enrichment."""
    if not isinstance(story, dict) or story.get("state") != "tagged":
        return False
    title = str(story.get("title") or "")
    summary = str(story.get("summary") or "")
    return " tag observed: " in title or "This notice records the upstream tag entry linked below." in summary


def parse_point_version(raw: object, product: str = "") -> tuple[int, ...] | None:
    """Parse dotted numeric version text into a comparable integer tuple (canonicalizing 3-part C-Tor)."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().lstrip("vV")
    if not cleaned:
        return None
    raw_parts = cleaned.split(".")
    if len(raw_parts) < 3 or any(not (p.isascii() and p.isdigit()) for p in raw_parts):
        return None
    try:
        parts = [int(p) for p in raw_parts]
    except ValueError:
        return None
    if product == "tor" and len(parts) == 3 and parts[0] in (3, 4):
        parts = [0, *parts]
    return tuple(parts)


# Lazy backwards-compatible re-exports so the 5-file rendering bundle (render, publication,
# editorial, schema, util) never imports deterministic submodules during template hashing.
_DETERMINISTIC_SOURCE_EXPORTS = frozenset({
    "CVE_RE", "DEFAULT_TOR_CORE_USERS", "DIRAUTH_GITLAB_USERS", "DIRAUTH_NICKNAME_RE",
    "DIRAUTH_NICKNAMES", "PROPOSAL_RE", "TROVE_RE", "_DIRAUTH_LABELS", "_GITLAB_OWN",
    "_GITLAB_URL_REF", "_PRODUCT_NAMES", "_RELEASE_MENTION", "_VERSION", "cve_ids",
    "dirauth_user_set", "effective_authority", "gitlab_refs", "has_dirauth_signal",
    "is_dirauth_category_story", "is_dirauth_item", "is_hackerone_item",
    "is_official_psa_announcement", "is_official_release_announcement", "is_tor_core_item",
    "is_torproject_new_thread", "is_trove_item", "item_cluster", "mandatory_news_rule",
    "proposal_ids", "release_mentions", "should_confirm_merged_mr",
    "should_confirm_official_feed", "story_cluster", "tails_advisory_target_version",
    "thread_subject", "tor_core_user_set", "trove_ids",
    "_source_body_text", "_source_full_text", "source_body_text", "source_full_text",
})
_DETERMINISTIC_TRIAGE_EXPORTS = frozenset({
    "DUP_SECURITY_GUARD_RE", "REQUEUE_SKIPPED_COOLDOWN_SECONDS", "SKIPPED_COOLDOWN_CODES",
    "TAG_ENRICHMENT_KINDS", "_SHORT_GITLAB_PROJECTS", "cooldown_baseline", "duplicate_issue_refs",
    "duplicate_target_refs", "has_material_requeue_escalation", "is_housekeeping_item",
    "is_protected_duplicate_issue", "is_pt_high_impact", "is_within_skipped_cooldown",
    "tag_enrichment_kind",
})


def __getattr__(name: str):
    if name in _DETERMINISTIC_SOURCE_EXPORTS:
        mod = importlib.import_module(".deterministic.sources", __package__)
        return getattr(mod, name)
    if name in _DETERMINISTIC_TRIAGE_EXPORTS:
        mod = importlib.import_module(".deterministic.triage", __package__)
        return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
