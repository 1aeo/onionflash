"""Shared model completion client, error contract and schema/text validators."""

from __future__ import annotations

import codecs
import json
import os
import re
import threading
import time
import unicodedata
from collections.abc import Iterable

from .config import completion_budget_seconds
from .schema import CATEGORIES, CONFIDENCES, PRIORITIES, STATES
from .transport import DeadlineReached, FetchError, HttpClient, Response, is_event_stream

_HTTP_CLIENT_CLASS = HttpClient
from .util import (  # noqa: E402
    CVE_RE, DEFAULT_TOR_CORE_USERS, DIRAUTH_GITLAB_USERS, LIST_ARCHIVE_HOST, TROVE_RE,
    _url_host, folded_labels, has_invalid_text_chars, is_dirauth_category_story,
    is_github_prerelease_item, is_official_psa_announcement, is_official_release_announcement,
    is_trove_item, is_unenriched_github_bare_tag, normalize_evidence, should_confirm_merged_mr,
    should_confirm_official_feed, strict_json,
)

_ACRONYM_ALLOWLIST = frozenset({
    "TOR", "ARTI", "TCP", "UDP", "TLS", "SSL", "DNS", "HTTP", "HTTPS", "SOCKS", "SOCKS4",
    "SOCKS5", "CPU", "RAM", "POW", "DOS", "DDOS", "HSDIR", "HSDIRS", "IPV4", "IPV6", "OR",
    "ORPORT", "DIRPORT", "DIRAUTH", "AROI", "RFC", "IETF", "CVE", "TROVE", "API", "CLI",
    "GUI", "VPN", "NAT", "ASN", "BGP", "BSD", "GNU", "SSH", "GPG", "PGP", "RSA", "SHA",
    "AES", "KDF", "KEM", "CIRC", "SYN", "ACK", "RST", "FIN", "SNI", "ALPN", "QUIC",
    "JSON", "TOML", "YAML", "HTML", "XML", "RSS", "REST", "SQL", "URL", "URI", "UUID",
    "GID", "OID", "MAC", "HMAC", "AEAD", "NTOR", "CONFLUX", "VANGUARDS", "EXIT", "GUARD",
    "PF", "NAT64", "ICMP", "OS", "IO", "CI", "MR", "PR", "ID", "IP", "AS", "UTC", "GMT",
    "EOF", "OOM", "PID", "UID", "FD", "FIFO", "LRU", "TTL", "MTU", "MSS", "RTT", "BPS",
    "KB", "MB", "GB", "TB", "KIB", "MIB", "GIB",
})
_UPPER_WORD = r"(?:[A-Z][A-Z0-9]*'[A-Z]+|[A-Z]{2,}[0-9]*)"
_UPPER_WORD_RE = re.compile(rf"(?<![A-Za-z0-9_]){_UPPER_WORD}(?![A-Za-z0-9_])")
_SHOUT_RUN_RE = re.compile(
    rf"(?<![A-Za-z0-9_]){_UPPER_WORD}"
    rf"(?:[\s&/+|-]+(?:[A-Z](?![A-Za-z0-9_])[\s&/+|-]+)*{_UPPER_WORD}){{2,}}(?![A-Za-z0-9_])"
)
_MALFORMED_TOR_VERSION_RE = re.compile(
    r"(?:"
    r"(?:tor\s+(?:v|version\s+|release\s+|stable\s+|alpha\s+)?|(?:post|pre|since|after|before|to|from|running|on)[- ])"
    r"v?0\.[34]\.[1-9][0-9]\b(?!\.\d)"
    r"|"
    r"(?<![\w.])v?0\.[34]\.[1-9][0-9](?!\.\d)\s+(?:upgrade|upgrades|release|releases|relay|relays|branch|build|daemon)\b"
    r")",
    re.IGNORECASE,
)
_SIC_PREFIX_RE = re.compile(
    r"\b(?:written(?:\s+literally)?\s+as|spelled\s+as|quoted\s+as|misspelled(?:\s+as)?|"
    r"(?:version\s+)?typo(?:\s+(?:for|of|in)|\s*[:,])?)\s+[\"'“‘`]?(?:(?:c[-\s]?)?tor\s+v?)?$",
    re.IGNORECASE,
)
_SIC_SUFFIX_RE = re.compile(
    r"^\s*[\"'”’`]?(?:\s+(?:release|upgrade|version))?\s*"
    r"(?:\[\s*sic\s*\]|\(\s*sic\s*\)|,\s*sic\b|typo\b|\([^()\n]{0,35}\b(?:sic|typo)\b[^()\n]{0,35}\))",
    re.IGNORECASE,
)


class AnalysisError(Exception):
    """Non-publishing writer or review error with retryability and decision code."""

    code = "writer.invalid_output"  # logged as failed.<code> when it is the item's third failure

    def __init__(self, message: str, retryable: bool = False, *, code: str | None = None):
        super().__init__(message)
        self.retryable = retryable
        if code is not None:
            self.code = code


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


def has_shouting_caps(text: str) -> bool:
    """Return whether text contains a 3+ word ALL-CAPS run beyond technical acronyms."""
    for match in _SHOUT_RUN_RE.finditer(text):
        words = _UPPER_WORD_RE.findall(match.group(0))
        if len(words) >= 3 and sum(1 for word in words if word not in _ACRONYM_ALLOWLIST) >= 2:
            return True
    return False


def has_malformed_tor_version(text: str, products: list[str] | tuple[str, ...] = ()) -> bool:
    """Return whether text cites a nonexistent three-part C-Tor version such as 0.4.17."""
    if products and "tor" not in products and "network" not in products:
        return False
    return any(
        not (_SIC_PREFIX_RE.search(text[max(0, m.start() - 48) : m.start()])
             or _SIC_SUFFIX_RE.search(text[m.end() : m.end() + 80]))
        for m in _MALFORMED_TOR_VERSION_RE.finditer(text)
    )


def validate_text(value: object, maximum: int, *, empty: bool = False,
                  error: type[Exception] = AnalysisError, message: str = "Invalid model text") -> str:
    """Strip and bound model text while rejecting control or noncharacter code points."""
    if not isinstance(value, str) or len(value) > maximum or has_invalid_text_chars(value):
        raise error(message)
    stripped = value.strip()
    if not stripped and not empty:
        raise error(message)
    return stripped


def validate_schema_field(value: object, rule: dict, *, empty: bool = False,
                          error: type[Exception] = AnalysisError, message: str = "Invalid model field"):
    """Validate and normalize one string, boolean, enum, or string-array schema property."""
    kind = rule.get("type")
    if kind == "string":
        if "enum" in rule:
            if not isinstance(value, str) or value not in rule["enum"]:
                raise error(message)
            return value
        return validate_text(value, rule["maxLength"], empty=empty, error=error, message=message)
    if kind == "array":
        member = rule["items"]
        if (
            not isinstance(value, list)
            or len(value) > rule["maxItems"]
            or any(
                not isinstance(v, str)
                or (v not in member["enum"] if "enum" in member else len(v) > member["maxLength"] or has_invalid_text_chars(v))
                for v in value
            )
        ):
            raise error(message)
        return list(dict.fromkeys(value)) if "enum" in member else value
    if kind == "boolean":
        if type(value) is not bool or ("enum" in rule and value not in rule["enum"]):
            raise error(message)
        return value
    raise ValueError(f"Unsupported schema rule type: {kind!r}")


def is_complete_sentence(text: str) -> bool:
    """Return whether stripped text contains alphanumeric content and terminal punctuation."""
    stripped = text.strip()
    return bool(stripped) and stripped[-1] in '.!?"\')”’' and any(c.isalnum() for c in stripped)


def tag_name(item: dict) -> str:
    """Extract and bound a non-empty tag title for deterministic tag notices."""
    name = item["title"].strip()
    if not name or len(name) > 500:
        raise AnalysisError("Invalid tag name", code="app.invalid_tag_name")
    return name


def strip_unreleased_tag(story: dict) -> None:
    """Remove a redundant release tag when a draft is neither a release nor tagged/released."""
    if (story.get("category") != "release" and story.get("state") not in {"released", "tagged"}
            and "release" in (story.get("tags") or ())):
        story["tags"] = [tag for tag in story["tags"] if tag != "release"]


def unquoted_text(text: str) -> str:
    """Drop >-quoted reply lines so own-item updates use only unquoted prose."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(">"))


_MAIL_QUOTE_INTRO_RE = re.compile(
    r"^(?:on\s+.+\bwrote\s*:|am\s+.+\bschrieb\b.*:|le\s+.+\ba\s+écrit\s*:|[- ]*original message[- ]*)$",
    re.IGNORECASE,
)
_ORIGINAL_MSG_RE = re.compile(r"^[- ]*original message[- ]*$", re.IGNORECASE)
_DATED_QUOTE_INTRO_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}\b.+\b(?:wrote\s*:|schrieb\b.*:|a\s+écrit\s*:)$",
    re.IGNORECASE,
)
_FROM_HEADER_RE = re.compile(r"^from:\s+.+$", re.IGNORECASE)
_FORWARDED_HEADER_RE = re.compile(r"^(?:sent|date|to|cc|bcc|reply-to|subject):\s+.+$", re.IGNORECASE)
_QUOTE_ATTRIBUTION_END_RE = re.compile(r"\b(?:wrote\s*:|schrieb\b.*:|a\s+écrit\s*:)$", re.IGNORECASE)
_QUOTE_WEEKDAY_PREFIX_RE = re.compile(
    r"^(?:on|am|le)\s+(?:mon(?:day)?|tue(?:sday)?|wed(?:nesday)?|thu(?:rsday)?|fri(?:day)?|"
    r"sat(?:urday)?|sun(?:day)?|montag|dienstag|mittwoch|donnerstag|freitag|samstag|sonntag|"
    r"lundi|mardi|mercredi|jeudi|vendredi|samedi|dimanche),?$",
    re.IGNORECASE,
)
_NON_BOUNDARY_SUFFIX_RE = re.compile(
    r"(?:"
    r"\b\d{1,2}:\d{2}(?::\d{2})?:$"
    r"|(?:^|[\s.(])[A-Za-z]\.$"
    r"|\b(?:janv?|feb|févr|fevr|mar|märz?|apr|avr|may|mai|jun|juin|jul|juil|aug|août|aout|"
    r"sept?|oct|okt|nov|dec|déc|dez|mon|tue|tues|wed|thu|thur|thurs|fri|sat|sun|"
    r"lun|mar|mer|jeu|ven|sam|dim|mr|mrs|ms|dr|prof|st|jr|sr)\.$"
    r")",
    re.IGNORECASE,
)


def _is_standalone_quote_header(line: str) -> bool:
    norm = unicodedata.normalize("NFC", line)
    return bool(
        _MAIL_QUOTE_INTRO_RE.match(norm)
        or _FROM_HEADER_RE.match(norm)
        or _DATED_QUOTE_INTRO_RE.match(norm)
    )


def _is_span_boundary(line: str) -> bool:
    return bool(line) and line[-1] in ".!?:" and not _NON_BOUNDARY_SUFFIX_RE.search(line)


def _dropped_dated_attribution(norm_lines: list[str], drop: list[bool], quoted: list[bool], start: int) -> bool:
    if not re.match(r"^\d{4}-\d{2}-\d{2}\b", norm_lines[start]):
        return False
    end = start
    while end < len(norm_lines) and drop[end] and not quoted[end] and norm_lines[end]:
        end += 1
    return end > start and bool(_QUOTE_ATTRIBUTION_END_RE.search(norm_lines[end - 1]))


def _forwarded_header_block_end(
    norm_lines: list[str],
    drop: list[bool],
    quoted: list[bool],
    nonblank,
    start: int,
    *,
    has_original_marker: bool,
) -> int | None:
    end = start + 1
    while end < len(norm_lines) and norm_lines[end] and _FORWARDED_HEADER_RE.match(norm_lines[end]):
        end += 1
    if end <= start + 1:
        return None
    after = nonblank(end)
    if after < len(norm_lines) and (quoted[after] or (has_original_marker and drop[after])):
        return end
    return None


def unquoted_mail_text(text: str) -> str:
    """Strip >-quoted reply lines and quote-attribution headers preceding them."""
    lines = text.splitlines()
    norm_lines = [unicodedata.normalize("NFC", line).strip() for line in lines]
    quoted = [line.lstrip().startswith(">") for line in lines]
    drop = list(quoted)
    nonblank = lambda start: next((i for i in range(start, len(lines)) if norm_lines[i]), len(lines))
    prev_nonblank = lambda before: next((i for i in range(before - 1, -1, -1) if norm_lines[i]), -1)
    for index in range(len(lines) - 1, -1, -1):
        if drop[index] or not (stripped := norm_lines[index]):
            continue
        probe = nonblank(index + 1)
        if _FROM_HEADER_RE.match(stripped):
            prev = prev_nonblank(index)
            has_orig = prev >= 0 and bool(_ORIGINAL_MSG_RE.match(norm_lines[prev]))
            if block_end := _forwarded_header_block_end(
                norm_lines, drop, quoted, nonblank, index, has_original_marker=has_orig
            ):
                for k in range(index, block_end):
                    drop[k] = True
                continue
            if probe < len(lines) and (quoted[probe] or (has_orig and drop[probe])):
                drop[index] = True
                continue
        if (
            ((probe == len(lines) or drop[probe]) and _MAIL_QUOTE_INTRO_RE.match(stripped))
            or (probe < len(lines) and quoted[probe] and _DATED_QUOTE_INTRO_RE.match(stripped))
            or (
                probe < len(lines)
                and drop[probe]
                and not quoted[probe]
                and _QUOTE_WEEKDAY_PREFIX_RE.match(stripped)
                and _dropped_dated_attribution(norm_lines, drop, quoted, probe)
            )
        ):
            drop[index] = True
            continue
        if _is_span_boundary(stripped):
            continue
        for span_len in (2, 3):
            end = index + span_len
            if end > len(lines):
                continue
            cont = norm_lines[index + 1 : end]
            if any(
                not cont[offset]
                or drop[index + 1 + offset]
                or _is_standalone_quote_header(cont[offset])
                or (offset < span_len - 2 and _is_span_boundary(cont[offset]))
                for offset in range(span_len - 1)
            ):
                continue
            after_span = nonblank(end)
            joined = " ".join([stripped, *cont])
            if (
                (after_span == len(lines) or drop[after_span]) and _MAIL_QUOTE_INTRO_RE.match(joined)
            ) or (after_span < len(lines) and quoted[after_span] and _DATED_QUOTE_INTRO_RE.match(joined)):
                for k in range(index, end):
                    drop[k] = True
                break
    kept = "\n".join(line for line, remove in zip(lines, drop) if not remove)
    return re.sub(r"\n{3,}", "\n\n", kept).strip()


def is_quoted_list_post(url: object, text: str) -> bool:
    """Return whether `text` is a `lists.torproject.org` post containing `>`-quoted lines."""
    return _url_host(url) == LIST_ARCHIVE_HOST and any(ln.lstrip().startswith(">") for ln in text.splitlines())


_TRAILING_VERSION_FRAGMENT_RE = re.compile(
    r"(?:(?<![A-Za-z0-9.])0\.\d+(?:\.\d+)?\.|\bv?\d+\.\d+(?:\.\d+)*\.[A-Za-z]|[<>]=?\s*(?:v?\d+(?:\.\d+)*\.[xX]\.?|v?\d+\.|\.?))$"
)
_TRAILING_INCOMPLETE_WORD_RE = re.compile(
    r"(?:\b(?i:and|or|but|for|with|to|of|from|that|which|because|since|while|when|if|the)\b|\b(?:a|an)\b)\s*[.!]?$"
)
_CONCRETE_QUALIFIER_AHEAD = (
    r"(?!(?:\s+(?:by|when|against|from|because|after|during|where|under)\b"
    r"|\s+of\s+(?!the\s+(?:tor\s+)?network\b)\w+))"
)
_GENERIC_FILLER_RE = re.compile(
    r"(?:"
    r"\b(?:helps?\s+)?protect(?:s|ing)?\s+users?['’]?\s+privacy\b" + _CONCRETE_QUALIFIER_AHEAD
    + r"|\b(?:helps?\s+)?improv(?:e|es|ing)\s+(?:overall\s+)?(?:security|privacy|reliability)(?:\s*(?:,|and|or|/)\s*(?:security|privacy|reliability|stability))*" + _CONCRETE_QUALIFIER_AHEAD
    + r"|\b(?:helps?\s+)?enhanc(?:e|es|ing)\s+(?:overall\s+)?(?:security|privacy|reliability)(?:\s*(?:,|and|or|/)\s*(?:security|privacy|reliability|stability))*" + _CONCRETE_QUALIFIER_AHEAD
    + r"|\bmaintain\s+privacy\s+and\s+security\b" + _CONCRETE_QUALIFIER_AHEAD
    + r"|\bmaintain\s+network\s+stability\s+and\s+prevent\s+widespread\s+service\s+disruption\b"
    r"|\bupdated\s+security\s+components\s+and\s+bug\s+fixes\b"
    r"|\bscope\s+and\s+consequences\s+remain\s+subject\s+to\b"
    r")",
    re.IGNORECASE,
)
_UNMATCHED_IMPACT_DELIMITERS = (("(", ")"), ("[", "]"), ("“", "”"))
_META_LINK_CTA_RE = re.compile(
    r"(?:"
    r"\bclick\s+here\b"
    r"|\blink(?:s)?\s+below\b"
    r"|\blinked\s+(?:below|above)\b"
    r"|\bfollow\s+(?:the|this)\s+link\b"
    r"|\bvisit\s+(?:the|this)\s+link\b"
    r"|\b(?:see|check|read|refer\s+to|view|open)\s+(?:the\s+)?linked?\b"
    r"|\b(?:complete|fill\s+out|take|participate\s+in)\s+(?:the\s+)?survey\s+(?:via|using|at|through)\s+(?:the|this)\s+link\b"
    r"|\b(?:respond|reply|submit)\s+(?:via|using|at|through)\s+(?:the|this)\s+link\b"
    r"|\b(?:via|using|through)\s+(?:the|this)\s+link\b"
    r"|\b(?:directs?|points?|invites?|encourages?)\s+(?:readers?|users?|operators?)\s+to\s+"
    r"(?:(?:read|visit|see|check|view|follow|click|explore)\b"
    r"|download\s+(?:(?:the|this)\s+)?(?:[a-z0-9-]+\s+){0,4}"
    r"(?:pdf|report|survey(?:\s+report)?|document|paper|whitepaper|findings|results?|summary|attachment|slides|ebook|brochure|link)\b)"
    r"|\bread\s+the\s+(?:complete|full)\s+(?:[^.!?\n]{0,40}\s+)?survey\s+report\b"
    r"|\bfor\s+(?:the\s+)?(?:complete|full)\s+findings\s*,\s*methodology\s*,?\s*and\s+recommendations\b"
    r")",
    re.IGNORECASE,
)
_CONCRETE_IMPACT_RE = re.compile(
    r"\b(?:"
    r"crash\w*|panic\w*|leak\w*|bypass\w*|compromis\w*|dos|ddos|denial[- ]of[- ]service|"
    r"outage\w*|unreachable|corrupt\w*|truncat\w*|exhaust\w*|deanonymiz\w*|vulnerabilit\w*|"
    r"exploit\w*|stall\w*|fail(?:s|ed|ing|ure)?|cannot\s+connect|unable\s+to|evict\w*|"
    r"degrad\w*|overload\w*|hang\w*|deadlock\w*|memory\s+exhaust\w*|"
    r"upgrade\s+to\s+v?\d+\.\d+|"
    r"(?:download|install|upgrad(?:e|ing)|updat(?:e|ing))\s+(?:the\s+)?(?:(?:new|latest|updated)\s+)?"
    r"(?:tor(?:\s+browser)?|arti|tails|orbot|snowflake|webtunnel|lyrebird|oniux)"
    r"(?!\s+(?:[a-z0-9-]+\s+){0,2}(?:survey|report|results?|pdf|findings|paper|document|post|summary|methodology|slides|whitepaper|ebook|brochure|attachment)\b)"
    r")\b",
    re.IGNORECASE,
)


def is_incomplete_or_filler_impact(text: str) -> str | None:
    """Detect incomplete sentence fragments or generic/meta-CTA boilerplate filler in `why_it_matters`."""
    if not isinstance(text, str):
        return None
    stripped = text.strip()
    if not stripped:
        return None
    if stripped.endswith("?") or stripped.endswith("..") or stripped.endswith("…"):
        return "incomplete_impact"
    if not is_complete_sentence(stripped):
        return "incomplete_impact"
    if any(stripped.count(left) != stripped.count(right) for left, right in _UNMATCHED_IMPACT_DELIMITERS):
        return "incomplete_impact"
    if stripped.count('"') % 2 != 0 or stripped.count("`") % 2 != 0:
        return "incomplete_impact"
    if _TRAILING_VERSION_FRAGMENT_RE.search(stripped) or _TRAILING_INCOMPLETE_WORD_RE.search(stripped):
        return "incomplete_impact"
    if _GENERIC_FILLER_RE.search(stripped):
        return "filler_impact"
    if _META_LINK_CTA_RE.search(stripped) and not _CONCRETE_IMPACT_RE.search(stripped):
        return "filler_impact"
    return None


_URL_OR_COMMIT_SHA_RE = re.compile(
    r"(https?://(?:[^\s<>\"'()]+|\([^\s<>\"'()]*\))+)|(?<![0-9A-Za-z_$-])([0-9a-f]{40})(?![0-9A-Za-z_-])"
)
_NON_COMMIT_HEX_PREFIX_RE = re.compile(
    r"(?:\b(?:fingerprints?|v3ident|relay(?:\s+id(?:entity)?)?|identity(?:\s+key)?|signing(?:\s+key)?|"
    r"rsa|ed25519|digests?|sha-?256|sha-?1)(?:\s*(?:is|are|=|:))?[\s`\"'(\[]*"
    r"(?:[0-9a-f]{40}(?:\s*(?:,|and|or|/)\s*|[`\"')\]\s]+))*|(?<![a-z])[a-z0-9_.-]+=\s*[`\"'(\[]?)$",
    re.IGNORECASE,
)
_COMMIT_SHA_ALLOWED_PREFIX_RE = re.compile(
    r"(?:^|[\s(`\[@,]|\b(?:commit|revision|rev|at)\s*(?:[:=#]|\s+)?)$",
    re.IGNORECASE,
)
_TRACKER_PRODUCT_RE = (
    r"(?:c[- ]?tor|tor(?:[- ]browser|[- ]project|[- ]spec(?:ification)?|-[a-z0-9-]+)?|"
    r"arti(?:-[a-z0-9-]+)?|tails|snowflake|webtunnel|lyrebird|orbot|oniux|torspec|"
    r"obfs4(?:proxy)?|meek|conjure|ooni(?:probe)?|onionoo|stem|nyx|shadow|upstream|gitlab|github)"
)
_TRACKER_OPENER_RE = re.compile(
    r"^(?:"
    r"(?:an?\s+)?(?:opened\s+|open\s+|closed\s+|resolved\s+|merged\s+|new\s+)?"
    rf"(?:{_TRACKER_PRODUCT_RE}\s+)?"
    r"(?:gitlab\s+|github\s+)?(?:issue|ticket|merge\s+request|mr|pull\s+request|pr)(?:\s+#?\d+)?\s+"
    r"(?:reports?|says?|states?|notes?|describes?|requests?|proposes?|flags?|warns?|highlights?|"
    r"details?|discusses?|asks?|suggests?|raises?|identifies?|opens?|tracks?|alleges?|claims?|announces?|"
    r"investigates?|addresses?|outlines?|explains?|summarizes?|covers?|documents?|targets?|focuses?|"
    r"by\b|from\b|author(?:ed\s+by)?\b)"
    rf"|(?:an?\s+)?(?:open|opened|closed|resolved)\s+(?:{_TRACKER_PRODUCT_RE}\s+)?(?:gitlab\s+|github\s+)?(?:issue|ticket|merge\s+request|mr|pull\s+request|pr)\b"
    rf"|(?:(?:a|the)\s+)?merged\s+{_TRACKER_PRODUCT_RE}\s+(?:gitlab\s+|github\s+)?(?:change|commit|patch)\b"
    rf"|(?:(?:a|the)\s+)?merged\s+(?:{_TRACKER_PRODUCT_RE}\s+)?(?:gitlab\s+|github\s+)?(?:merge\s+request|mr|pull\s+request|pr)\b"
    rf"|(?:{_TRACKER_PRODUCT_RE})\s+merged\s+(?:a\s+|an\s+|the\s+)?(?:gitlab\s+|github\s+)?(?:change|commit|patch|merge\s+request|mr|pull\s+request|pr)\b"
    rf"|(?:(?:an?|the)\s+)?(?:(?:open|opened|closed|resolved|merged|new)\s+)?(?:{_TRACKER_PRODUCT_RE}\s+)?(?:gitlab|github)\s+(?:issue|ticket|merge\s+request|mr|pull\s+request|pr)\b"
    rf"|(?:(?:an?\s+)?(?:open|opened|closed|resolved|merged|new)\s+)?(?:{_TRACKER_PRODUCT_RE}\s+)?"
    r"(?:gitlab\s+|github\s+)?(?:issue|ticket|merge\s+request|mr|pull\s+request|pr)"
    r"(?:\s+#?\d+)?(?:\s+(?:opened|open|closed|resolved|merged))?\s*:"
    rf"|(?:(?:the|an?)\s+)?(?:{_TRACKER_PRODUCT_RE}\s+)?feed\s+item\s+"
    r"(?:lists?|shows?|records?|notes?|reports?|announces?|mentions?|links?|describes?|:)"
    r")",
    re.IGNORECASE,
)
_TRACKER_SUMMARY_OPENER_RE = re.compile(
    r"^(?:"
    r"(?:(?:a|an|the|this)\s+)?(?:(?:open|opened|closed|resolved|merged|new)\s+)?"
    rf"(?:{_TRACKER_PRODUCT_RE}\s+)?(?:gitlab\s+|github\s+)?"
    r"(?:issue|ticket|merge\s+request|mr|pull\s+request|pr)(?:\s+#?\d+)?\s+"
    r"(?:(?:opened|closed|resolved|merged|filed|submitted|created)\s+)?"
    r"(?:by|from|dated|reports?|says?|states?|notes?|describes?|requests?|proposes?|flags?|warns?|highlights?|"
    r"details?|discusses?|asks?|suggests?|raises?|identifies?|opens?|tracks?|alleges?|claims?|announces?|"
    r"investigates?|addresses?|outlines?|explains?|summarizes?|covers?|documents?)\b"
    rf"|(?:(?:a|an|the|this)\s+)?(?:(?:open|opened|closed|resolved|merged|new)\s+)?(?:{_TRACKER_PRODUCT_RE}\s+)?"
    r"(?:gitlab\s+|github\s+)?(?:merge\s+request|mr|pull\s+request|pr|ticket)(?:\s+#?\d+)?\s+"
    r"(?:in|on|for|about|regarding|concerning)\b"
    rf"|(?:a|an|the|this)\s+(?:open|opened|closed|resolved)\s+(?:(?:[a-z0-9_.-]+(?:\s+[a-z0-9_.-]+)?)\s+)?"
    r"(?:gitlab\s+|github\s+)?(?:issue|ticket|merge\s+request|mr|pull\s+request|pr)\b"
    rf"|(?:a|an|the|this)\s+merged\s+{_TRACKER_PRODUCT_RE}\s+(?:gitlab\s+|github\s+)?(?:change|commit|patch)\b"
    rf"|(?:a|an|the|this)\s+merged\s+(?:{_TRACKER_PRODUCT_RE}\s+)?(?:gitlab\s+|github\s+)?(?:merge\s+request|mr|pull\s+request|pr)\b"
    rf"|(?:(?:a|an|the|this)\s+)?(?:(?:open|opened|closed|resolved|merged|new)\s+)?(?:(?:[a-z0-9_.-]+(?:\s+[a-z0-9_.-]+)?)\s+)?(?:gitlab|github)\s+(?:issue|ticket|merge\s+request|mr|pull\s+request|pr)\b"
    rf"|(?:(?:a|an|the|this)\s+)?(?:{_TRACKER_PRODUCT_RE}\s+)?feed\s+item\s+"
    r"(?:lists?|shows?|records?|notes?|reports?|announces?|mentions?|links?|describes?)\b"
    r"|(?:the|this)\s+(?:upstream\s+|linked\s+)?post\s+"
    r"(?:says?|states?|notes?|reports?|asks?|describes?|requests?|outlines?|explains?|summarizes?)\b"
    r")",
    re.IGNORECASE,
)


def shorten_commit_hashes(text: str) -> str:
    """Shorten standalone 40-hex lowercase git commit SHAs to 8 chars without altering URLs or relay fingerprints."""
    if not isinstance(text, str) or not text:
        return text

    def _replace(match: re.Match[str]) -> str:
        url, sha = match.group(1), match.group(2)
        if url is not None:
            return url
        prefix = text[max(0, match.start() - 240) : match.start()]
        if _NON_COMMIT_HEX_PREFIX_RE.search(prefix) or not _COMMIT_SHA_ALLOWED_PREFIX_RE.search(prefix):
            return sha
        return sha[:8]

    return _URL_OR_COMMIT_SHA_RE.sub(_replace, text)


def has_tracker_opener(title: str) -> bool:
    """Return whether `title` opens with boilerplate tracker-log phrasing instead of the event."""
    if not isinstance(title, str):
        return False
    stripped = title.strip()
    return bool(stripped) and bool(_TRACKER_OPENER_RE.match(stripped))


def has_tracker_summary_opener(summary: str) -> bool:
    """Return whether `summary` opens with boilerplate tracker or feed-item phrasing."""
    if not isinstance(summary, str):
        return False
    stripped = summary.strip()
    return bool(stripped) and (
        bool(_TRACKER_SUMMARY_OPENER_RE.match(stripped)) or bool(_TRACKER_OPENER_RE.match(stripped))
    )


_META_IMPACT_OPENER_RE = re.compile(
    r"^the\s+"
    r"(?:"
    r"(?P<rn>release\s+notes)\s+(?P<rn_verb>say|state|note|explain|ensure)"
    r"|(?P<noun>announcement|release|advisory|post|thread|proposal|issue|report|patch|"
    r"merged\s+fix|merged\s+change|merge\s+request)\s+"
    r"(?P<verb>says|states|notes|explains|ensures)"
    r")"
    r"(?:\s+that)?\s+(?P<rest>.+)$",
    re.IGNORECASE | re.DOTALL,
)
_REPORTED_IMPACT_HEDGE_RE = re.compile(
    r"\b(?:may|might|could|can(?!['’]t\b)|reported(?:ly)?|plausibly|possibly|potentially|suspected|alleged(?:ly)?|if|when|unless)\b",
    re.IGNORECASE,
)
_MAIN_CLAUSE_SPLIT_RE = re.compile(
    r"[.!?](?:\s+|$)|;\s*|,\s+(?:although|though|while|whereas|even\s+though|however|but|yet|and)\b"
    r"|(?:\s+|,\s+)(?:although|though|whereas|even\s+though|because|since)\b",
    re.IGNORECASE,
)
_REL_CLAUSE_HEDGE_RE = re.compile(
    r"\b(?:that|which|who)\s+(?:(?:also|often|sometimes|only|still|already|even)\s+)?"
    r"(?:may|might|could|can(?!['’]t\b)|reported(?:ly)?|plausibly|possibly|potentially)\b"
    r"|\b(?:where|whose)\s+(?:[\w'-]+\s+){1,2}"
    r"(?:may|might|could|can(?!['’]t\b)|reported(?:ly)?|plausibly|possibly|potentially)\b",
    re.IGNORECASE,
)
_GENERIC_TROVE_RE = re.compile(r"\b(?:TROVE|Trove)\b(?!-\d)")
_GENERIC_CVE_RE = re.compile(r"\b(?:CVE|Cve)\b(?!-\d)")
_QUOTED_SPAN_RE = re.compile(
    r"`+[^`\n]*?`+"
    r'|"[^"\n]*"'
    r"|“[^”\n]*”"
    r"|(?:^|(?<=[\s(\[]))'[^'\n]*'(?=$|[\s.,;:!?)\]])"
    r"|‘[^’\n]*’"
)
_DEICTIC_RELATIVE_TIME_RE = re.compile(
    r"(?:"
    r"\b(?:yesterday|tomorrow)(?:'s|’s)?\b"
    r"|\btoday(?:'s|’s)\b"
    r"|\bthis\s+(?:week|month)(?:'s|’s)?\b"
    r"|\b(?P<rel_wk>last|next)\s+week(?:'s|’s)?\b"
    r")",
    re.IGNORECASE,
)
_THE_PREFIX_RE = re.compile(r"\bthe\s+$", re.IGNORECASE)
_OF_SUFFIX_RE = re.compile(r"^\s+of\b", re.IGNORECASE)


def has_meta_impact_opener(text: str) -> bool:
    """Return whether `text` opens with a meta wrapper such as 'The announcement says...'."""
    if not isinstance(text, str):
        return False
    return bool(_META_IMPACT_OPENER_RE.match(text.strip()))


def strip_meta_impact_opener(text: str, *, confidence: str = "confirmed") -> str:
    """Deterministically unwrap meta-framed `why_it_matters` openers when confidence/hedging allow."""
    if not isinstance(text, str):
        return text
    stripped = text.strip()
    match = _META_IMPACT_OPENER_RE.match(stripped)
    if match is None:
        return text
    rest = match.group("rest").strip()
    if not rest:
        return text
    if confidence != "confirmed":
        main_clause = _MAIN_CLAUSE_SPLIT_RE.split(rest, maxsplit=1)[0]
        main_predicate_scope = _REL_CLAUSE_HEDGE_RE.sub(" ", main_clause)
        if not _REPORTED_IMPACT_HEDGE_RE.search(main_predicate_scope):
            return text
    candidate = capitalize_title_lead(rest)
    if not is_complete_sentence(candidate):
        return text
    return candidate


def has_unbound_advisory_id(title: str, source_texts: Iterable[str]) -> bool:
    """Return whether `title` still uses bare `TROVE`/`CVE` while `source_texts` supplies a unique canonical ID."""
    if not isinstance(title, str) or not title.strip():
        return False
    texts = [t for t in source_texts if isinstance(t, str) and t]
    if not texts:
        return False
    joined = "\n".join(texts)
    troves = list(dict.fromkeys(m.upper() for m in TROVE_RE.findall(joined)))
    cves = list(dict.fromkeys(m.upper() for m in CVE_RE.findall(joined)))
    return (
        (len(troves) == 1 and not TROVE_RE.search(title) and bool(_GENERIC_TROVE_RE.search(title)))
        or (len(cves) == 1 and not CVE_RE.search(title) and bool(_GENERIC_CVE_RE.search(title)))
    )


def bind_advisory_id_in_title(title: str, source_texts: Iterable[str], *, max_len: int = 110) -> str:
    """Bind a unique canonical `TROVE-YYYY-NNN` or `CVE-YYYY-NNNN` ID into a generic `TROVE`/`CVE` headline."""
    if not isinstance(title, str) or not title.strip():
        return title
    texts = [t for t in source_texts if isinstance(t, str) and t]
    if not texts:
        return title
    joined = "\n".join(texts)
    troves = list(dict.fromkeys(m.upper() for m in TROVE_RE.findall(joined)))
    cves = list(dict.fromkeys(m.upper() for m in CVE_RE.findall(joined)))
    out = title
    if len(troves) == 1 and not TROVE_RE.search(out) and _GENERIC_TROVE_RE.search(out):
        candidate = _GENERIC_TROVE_RE.sub(troves[0], out, count=1)
        if len(candidate) <= max_len:
            out = candidate
    if len(cves) == 1 and not CVE_RE.search(out) and _GENERIC_CVE_RE.search(out):
        candidate = _GENERIC_CVE_RE.sub(cves[0], out, count=1)
        if len(candidate) <= max_len:
            out = candidate
    return out


def has_deictic_relative_time(text: str) -> bool:
    """Return whether `text` contains unanchored deictic relative-time phrasing outside quotes."""
    if not isinstance(text, str) or not text.strip():
        return False
    unquoted = _QUOTED_SPAN_RE.sub(" ", text)
    for match in _DEICTIC_RELATIVE_TIME_RE.finditer(unquoted):
        if match.group("rel_wk") is not None:
            before = unquoted[max(0, match.start() - 8) : match.start()]
            after = unquoted[match.end() : match.end() + 8]
            if _THE_PREFIX_RE.search(before) and _OF_SUFFIX_RE.match(after):
                continue
        return True
    return False


_CODE_FILE_EXTENSIONS = frozenset({
    "c", "h", "cc", "cpp", "rs", "py", "go", "js", "ts", "inc", "toml", "yaml", "yml",
    "json", "xml", "html", "md", "txt", "sh", "lock", "conf", "cfg", "log", "so",
    "dylib", "dll", "exe",
})
_NON_HANDLE_HEAD_WORDS = frozenset({
    "tor", "arti", "snowflake", "orbot", "tails", "webtunnel", "lyrebird", "obfs4", "obfs4proxy",
    "meek", "conjure", "shadow", "stem", "nyx", "oniux", "ooni", "ooniprobe", "onionoo",
    "torspec", "openssl", "libressl", "boringssl", "wolfssl", "mbedtls", "gnutls", "rustls",
    "nss", "firefox", "gecko", "chromium", "webkit", "noscript", "nginx", "apache", "haproxy",
    "unbound", "caddy", "envoy", "linux", "openbsd", "windows", "android", "macos", "freebsd",
    "netbsd", "darwin", "debian", "ubuntu", "fedora", "alpine", "ios", "gitlab", "github",
    "hackerone", "merged", "opened", "open", "closed", "resolved", "reported", "suspected",
    "disclosed", "confirmed", "proposed", "planned", "updated", "fixed", "patched", "removed",
    "reverted", "issue", "proposal", "directory", "bridge", "bridges", "consensus", "relay",
    "relays", "guard", "guards", "exit", "exits", "client", "clients", "server", "servers",
    "broker", "authority", "authorities", "dirauth", "dirauths", "bwauth", "operator",
    "operators", "maintainer", "maintainers", "developer", "developers", "researcher",
    "researchers", "reporter", "reporters", "contributor", "contributors", "user", "users",
    "sender", "senders", "author", "authors", "upstream", "official", "community", "project",
    "team", "torproject", "security", "network", "protocol", "feature", "release", "releases",
    "tag", "tags", "advisory", "report", "notice", "announcement", "thread", "reply", "survey",
    "census", "patch", "commit", "change", "changes", "update", "updates", "bug", "defect",
    "flaw", "crash", "panic", "hang", "stall", "leak", "bypass", "outage", "overload", "dos",
    "ddos", "rce", "xss", "tls", "ssl", "dns", "http", "https", "socks", "socks4", "socks5",
    "webrtc", "conflux", "vanguards", "pow", "ipv4", "ipv6", "nat64", "tcp", "udp", "quic",
    "ssh", "gpg", "pgp", "rfc", "ietf", "psa", "cve", "trove", "fallback", "descriptor",
    "descriptors", "circuit", "circuits", "channel", "channels", "cell", "cells", "handshake",
    "bootstrap", "socket", "sockets", "daemon", "daemons", "parser", "parsers", "build",
    "builds", "test", "tests", "unit", "chutney", "ci", "rust", "cargo", "go", "golang",
    "python", "node", "nodejs", "zstd", "zlib", "brotli", "sqlite", "libevent", "jemalloc",
    "glibc", "musl", "llvm", "clang", "gcc", "systemd", "docker", "sandbox", "firewall",
    "kernel", "compiler", "browser", "mobile", "desktop", "onion", "hidden", "service",
    "services", "hsdir", "hsdirs", "metrics", "health", "watchdog", "certificate",
    "certificates", "key", "keys", "vote", "votes", "voting", "port", "ports", "orport",
    "dirport", "address", "addresses", "migration", "protover", "memory", "buffer", "bounds",
    "pointer", "null", "unauthenticated", "authenticated", "remote", "local", "custom",
    "single", "multi", "non", "new", "old", "legacy", "initial", "final", "early", "late",
    "follow", "post", "pre", "draft", "refreshed", "consolidated", "base", "live", "ongoing",
    "active", "mitigation", "workaround", "malformed", "broken", "invalid", "missing", "stale",
    "empty", "large", "small", "high", "critical", "low", "normal", "routine", "emergency",
    "plausible", "an", "a", "the", "this", "that", "these", "those", "one", "two", "three",
    "four", "five", "six", "seven", "eight", "nine", "ten", "some", "many", "several", "all",
    "most", "more", "other", "another", "both", "few", "no", "maatuska", "bastet", "sekhmet",
    "serge", "dannenberg", "dizum", "faravahar", "gabelmoo", "longclaw", "moria1", "tor26",
    "mozilla", "whonix", "qubes", "nixos", "fdroid",
})
_KNOWN_TOR_HANDLES = (
    frozenset(u.lower() for u in (*DEFAULT_TOR_CORE_USERS, *DIRAUTH_GITLAB_USERS))
    - _NON_HANDLE_HEAD_WORDS
)
_AT_HANDLE_HEAD_RE = re.compile(r"^@[A-Za-z0-9][A-Za-z0-9_.-]*\b")
_DOMAIN_HANDLE_HEAD_RE = re.compile(
    r"^(?P<domain>[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+)"
    r"(?:'s|’s)?(?=\s|:|,|$)"
)
_HANDLE_HEAD_TOKEN_RE = re.compile(r"^(?P<head>[A-Za-z][A-Za-z0-9_.-]*)(?P<poss>'s|’s)?(?P<colon>:)?(?=\s|$)")
_TECHNICAL_ID_PREFIX_RE = re.compile(r"^(?:TROVE|CVE|GHSA|RUSTSEC)-\d", re.IGNORECASE)
_TECHNICAL_CRATE_HEAD_RE = re.compile(
    r"^(?:(?:tor|arti|snowflake|webtunnel|lyrebird|orbot|tails|oniux)-[a-z0-9-]+|[a-z]+-[a-z]+-[a-z0-9-]+)$",
    re.IGNORECASE,
)
_HANDLE_FOLLOW_VERB_RE = re.compile(
    r"^(?:"
    r"reports?|reported|says?|said|flags?|flagged|proposes?|proposed|requests?|requested|"
    r"asks?|asked|merges?|merged|opens?|opened|closes?|closed|files?|filed|submits?|submitted|"
    r"notes?|noted|warns?|warned|suggests?|suggested|fixes?|fixed|adds?|added|removes?|removed|"
    r"updates?|updated|patches?|patched|investigates?|investigated|clarifies?|clarified|"
    r"highlights?|highlighted|discusses?|discussed|identifies?|identified|raises?|raised|"
    r"reverts?|reverted|replies|replied|reply|offers?|offered|shares?|shared|posts?|posted|"
    r"publishes?|published|observes?|observed|finds?|found|confirms?|confirmed|"
    r"disputes?|disputed|writes?|wrote|wants?|plans?|planned|tests?|tested|"
    r"argues?|argued|alleges?|alleged|claims?|claimed|describes?|described|details?|detailed|"
    r"explains?|explained|introduces?|introduced|implements?|implemented|addresses?|addressed|"
    r"resolves?|resolved|demonstrates?|demonstrated|examines?|examined|replaces?|replaced|"
    r"drops?|dropped|refactors?|refactored|simplifies?|simplified|measures?|measured|"
    r"detects?|detected|documents?|documented|states?|stated|mentions?|mentioned|"
    r"cites?|cited|points?|pointed|calls?|called|shows?|showed|traces?|traced"
    r")\b",
    re.IGNORECASE,
)
_LOWERCASE_LEAD_IDENTIFIERS = frozenset({
    "oniux", "tor-dirauth", "tor-netdoc", "tor-hsservice", "tor-rtcompat", "arti-relay",
    "obfs4", "obfs4proxy", "lyrebird",
})
_NON_CRATE_HYPHEN_PRODUCTS = frozenset({"tor-browser", "tor-project", "tor-spec", "tor-specification"})
_CRATE_LEAD_RE = re.compile(r"^(?:tor|arti)-[a-z0-9-]+$")
_AT_HANDLE_TOKEN_RE = re.compile(
    r"((?P<bt>`+)[^\n]*?(?<!`)(?P=bt)(?!`))"
    r"|(https?://(?:[^\s<>\"'()]+|\([^\s<>\"'()]*\))+)"
    r"|(?<![A-Za-z0-9._%+-])@([A-Za-z0-9][A-Za-z0-9_.-]*)(?![A-Za-z0-9_.-]*@)"
)


def strip_title_backticks(title: str) -> str:
    """Remove inline Markdown backticks from headlines while preserving spacing."""
    if not isinstance(title, str) or "`" not in title:
        return title
    cleaned = re.sub(r"`+([^`\n]*?)`+", lambda m: m.group(1).strip(), title).replace("`", "")
    return re.sub(r" {2,}", " ", cleaned).strip()


def capitalize_title_lead(title: str) -> str:
    """Capitalize accidental lowercase headline leads while preserving lowercase crate/tool names."""
    if not isinstance(title, str) or not title:
        return title
    lead_len = len(title) - len(title.lstrip())
    lead_ws = title[:lead_len]
    rest = title[lead_len:]
    if not rest or not rest[0].islower():
        return title
    if re.match(r"^https?://", rest, re.IGNORECASE):
        return title
    tok_match = re.match(r"^([A-Za-z0-9_.-]+)", rest)
    if tok_match is not None:
        token = tok_match.group(1)
        if (
            token in _LOWERCASE_LEAD_IDENTIFIERS
            or (token not in _NON_CRATE_HYPHEN_PRODUCTS and _CRATE_LEAD_RE.match(token))
            or "_" in token
            or any(ch.isupper() for ch in token[1:])
            or re.match(r"^v\d", token)
            or ("." in token and token.rsplit(".", 1)[-1].lower() in _CODE_FILE_EXTENSIONS)
        ):
            return title
    return lead_ws + rest[0].upper() + rest[1:]


def strip_at_handles(text: str) -> str:
    """Strip leading `@` from raw usernames in prose while preserving emails, URLs, and backticks."""
    if not isinstance(text, str) or "@" not in text:
        return text

    def _replace(match: re.Match[str]) -> str:
        code, url, handle = match.group(1), match.group(3), match.group(4)
        if code is not None:
            return code
        if url is not None:
            return url
        return handle

    return _AT_HANDLE_TOKEN_RE.sub(_replace, text)


def has_handle_led_title(title: str) -> bool:
    """Return whether `title` opens with a contributor handle or domain handle instead of the software/event."""
    if not isinstance(title, str):
        return False
    stripped = strip_title_backticks(title).strip()
    if not stripped:
        return False
    if _AT_HANDLE_HEAD_RE.match(stripped):
        return True
    if dom_match := _DOMAIN_HANDLE_HEAD_RE.match(stripped):
        domain = dom_match.group("domain").lower()
        tld = domain.rsplit(".", 1)[-1]
        if tld in _CODE_FILE_EXTENSIONS:
            return False
        if not tld.isdigit() and re.fullmatch(r"[a-z]{2,6}", tld):
            return True
    tok_match = _HANDLE_HEAD_TOKEN_RE.match(stripped)
    if tok_match is None:
        return False
    head = tok_match.group("head")
    low = head.lower()
    poss = tok_match.group("poss")
    if (
        ("_" in head and not poss)
        or ("." in head and head.rsplit(".", 1)[-1].lower() in _CODE_FILE_EXTENSIONS)
        or "::" in head
        or "/" in head
        or _TECHNICAL_ID_PREFIX_RE.match(head)
        or re.match(r"^v\d+\.\d+", head, re.IGNORECASE)
        or (low not in _KNOWN_TOR_HANDLES and _TECHNICAL_CRATE_HEAD_RE.match(head))
        or low in _NON_HANDLE_HEAD_WORDS
    ):
        return False
    rest = stripped[tok_match.end() :].lstrip()
    if poss:
        return True
    if tok_match.group("colon"):
        return low in _KNOWN_TOR_HANDLES or head[0].islower() or any(c.isdigit() for c in head)
    if _HANDLE_FOLLOW_VERB_RE.match(rest):
        return True
    return low in _KNOWN_TOR_HANDLES


_REDUNDANT_IMPACT_STOPWORDS = frozenset({
    "a", "an", "the", "this", "that", "these", "those", "is", "are", "was", "were", "be",
    "been", "being", "have", "has", "had", "do", "does", "did", "will", "would", "could",
    "should", "may", "might", "must", "can", "of", "in", "on", "at", "to", "for", "from",
    "by", "with", "into", "onto", "upon", "as", "and", "or", "but", "if", "when", "while",
    "where", "which", "who", "whom", "whose", "than", "then", "so", "such", "also", "only",
    "not", "no", "nor", "it", "its", "they", "them", "their", "he", "she", "his", "her",
    "we", "our", "you", "your",
})
_REDUNDANT_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*")


def _impact_overlap_tokens(text: str) -> set[str]:
    norm = normalize_evidence(text)
    return {
        tok
        for tok in _REDUNDANT_TOKEN_RE.findall(norm)
        if tok not in _REDUNDANT_IMPACT_STOPWORDS and (len(tok) >= 2 or tok.isdigit())
    }


def is_redundant_impact(summary: str, why_it_matters: str) -> bool:
    """Return whether `why_it_matters` is a near-verbatim or >=0.80 content-token restatement of `summary`."""
    if not isinstance(summary, str) or not isinstance(why_it_matters, str):
        return False
    sum_clean = summary.strip()
    wim_clean = why_it_matters.strip()
    if not sum_clean or not wim_clean:
        return False
    sum_norm = normalize_evidence(sum_clean)
    wim_norm = normalize_evidence(wim_clean)
    if wim_norm in sum_norm:
        return True
    wim_core = wim_norm.rstrip(".!?").strip()
    if len(wim_core) >= 15 and re.search(
        r"(?:^|[\s\"'(])" + re.escape(wim_core) + r"(?:$|[\s.,;!?)}\"'\]])",
        sum_norm,
    ):
        return True
    wim_tokens = _impact_overlap_tokens(wim_clean)
    if len(wim_tokens) < 6:
        return False
    sum_tokens = _impact_overlap_tokens(sum_clean)
    return (len(wim_tokens & sum_tokens) / len(wim_tokens)) >= 0.80


_SPECIFIC_VERSION_OR_ID_RE = re.compile(
    r"\bv?\d+\.\d+(?:\.\d+)*(?:[-+.]?(?:alpha|beta|rc|pre|dev|esr)[0-9a-z.-]*)?\b"
    r"|\b(?:CVE|TROVE|GHSA|RUSTSEC)-\d{4}-\d+\b",
    re.IGNORECASE,
)
_SPECIFIC_CONSEQUENCE_RE = re.compile(
    r"\b(?:"
    r"crash\w*|panic\w*|leak\w*|bypass\w*|compromis\w*|dos|ddos|denial[- ]of[- ]service|"
    r"outage\w*|unreachable|corrupt\w*|truncat\w*|exhaust\w*|deanonymiz\w*|vulnerabilit\w*|"
    r"exploit\w*|stall\w*|fail(?:s|ed|ing|ure)?|cannot\s+connect|unable\s+to|evict\w*|"
    r"degrad\w*|overload\w*|hang\w*|deadlock\w*|memory\s+exhaust\w*|"
    r"no\s+longer\s+work\w*|stop\w*\s+working|cease\w*\s+working|break\w*|incompatib\w*|"
    r"reject\w*|block\w*|expos\w*|risk\w*\s+(?:of|exposing|losing|breaking)|unless"
    r")\b",
    re.IGNORECASE,
)
_GENERIC_UPGRADE_EXHORTATION_RE = re.compile(
    r"^(?:(?:the|this)\s+(?:announcement|post|notice|advisory|release(?:\s+notes)?|report|project|tor\s+project|maintainers?|developers?)\s+"
    r"(?:asks?|urges?|advises?|encourages?|recommends?|instructs?|reminds?|prompts?|tells?)\s+(?:that\s+)?)?"
    r"(?:(?:all|affected)\s+)?(?:(?:relay|bridge|directory\s+authority|dirauth|onion[- ]service|exit|guard|"
    r"tor(?:\s+browser)?|arti|tails|orbot|snowflake|webtunnel|lyrebird)\s+)*"
    r"(?:operators?|users?|maintainers?|admins?|administrators?|clients?|readers?|everyone)"
    r"(?:\s+(?:are|were|is)\s+(?:being\s+|strongly\s+|urgently\s+|explicitly\s+)?"
    r"(?:asked|advised|encouraged|urged|recommended|instructed|reminded|expected|told)\s+to"
    r"|\s+(?:should|must|need\s+to|ought\s+to)|\s+to)"
    r"\s+(?:urgently\s+|immediately\s+|promptly\s+|quickly\s+)?"
    r"(?:upgrade|update|patch|apply\s+(?:the\s+|this\s+)?(?:update|patch|release)|"
    r"install\s+(?:the\s+|this\s+)?(?:update|new\s+release|latest\s+(?:version|release)))"
    r"(?:\s+(?:their|the|all|your)?\s*(?:relays?|bridges?|clients?|nodes?|software|installations?|deployments?|browsers?|systems?|packages?|"
    r"tor(?:\s+browser)?|arti|tails|orbot|snowflake|webtunnel|lyrebird))?"
    r"(?:\s+to\s+(?:the\s+)?(?:new|latest|newest|updated|patched|fixed|current)\s+(?:version|release|software|build))?"
    r"(?:\s+(?:as\s+soon\s+as\s+possible|at\s+the\s+earliest\s+opportunity|when\s+possible|right\s+away|without\s+delay|immediately|promptly|soon|now|asap))?"
    r"(?:\s+to\s+(?:stay\s+(?:safe|secure|protected)|maintain\s+(?:security|privacy|stability|reliability)|"
    r"improve\s+(?:security|privacy|stability|reliability)|"
    r"get\s+(?:the\s+)?(?:latest\s+)?(?:bug\s+|security\s+)?fixes?|"
    r"receive\s+(?:the\s+)?(?:latest\s+)?(?:security\s+)?(?:fixes?|updates?)))?"
    r"\s*[.!]?$",
    re.IGNORECASE,
)


def is_generic_impact_boilerplate(summary: str, why_it_matters: str) -> bool:
    """Return whether `why_it_matters` is a standalone generic upgrade/update exhortation lacking specifics."""
    if not isinstance(why_it_matters, str):
        return False
    wim = why_it_matters.strip()
    if not wim:
        return False
    if _SPECIFIC_VERSION_OR_ID_RE.search(wim) or _SPECIFIC_CONSEQUENCE_RE.search(wim):
        return False
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", wim) if s.strip()]
    if len(sentences) != 1:
        return False
    return bool(_GENERIC_UPGRADE_EXHORTATION_RE.match(sentences[0]))


_ANDROID_RE = re.compile(r"\bandroid\b", re.IGNORECASE)
_ANDROID_NEGATED_RE = re.compile(
    r"\b(?:not|except|excluding|other\s+than|rather\s+than|instead\s+of)\s+(?:on\s+|for\s+)?android\b",
    re.IGNORECASE,
)
_DESKTOP_PLATFORM_RE = re.compile(r"\b(?:desktop|windows|macos|linux)\b", re.IGNORECASE)
_DESKTOP_PLATFORM_NEGATED_RE = re.compile(
    r"\b(?:not|except|excluding|other\s+than|rather\s+than|instead\s+of)\s+(?:on\s+|for\s+)?(?:desktop|windows|macos|linux)\b",
    re.IGNORECASE,
)
_FIREFOX_ESR_RE = re.compile(
    r"\bfirefox(?:\s+to)?(?:\s+v?\d+(?:\.\d+)*(?:esr)?)?\s+esr\b"
    r"|\bfirefox\s+(?:to\s+)?v?\d+(?:\.\d+)*esr\b"
    r"|\b\d+(?:\.\d+)+esr\b",
    re.IGNORECASE,
)
_FIREFOX_ANY_RE = re.compile(r"\bfirefox\b|\b\d+(?:\.\d+)+esr\b", re.IGNORECASE)
_FIREFOX_NEGATED_RE = re.compile(
    r"\b(?:not|unlike|rather\s+than|instead\s+of)\s+(?:desktop\s+)?(?:firefox\b|\d+(?:\.\d+)+esr\b)",
    re.IGNORECASE,
)
_ANDROID_ONLY_COMPONENT_RE = re.compile(
    r"\b(?:geckoview|jetpack\s+compose|material\s+design(?:\s+3)?)\b",
    re.IGNORECASE,
)
_PLATFORM_CLAUSE_SPLIT_RE = re.compile(
    r";\s*|,?\s+(?:while|whereas|but)\b"
    r"|,?\s+and\s+(?=(?:(?:(?:for|on|in)\s+)?(?:android|desktop|mobile|windows|macos|linux)\s+)?"
    r"(?:updates?|brings?|adds?|ships?|uses?|switches?|migrates?|adopts?|replaces?|drops?|includes?|receives?|gets?|moves?|bases?)\b)",
    re.IGNORECASE,
)
_AND_SPLIT_RE = re.compile(r",?\s+and\s+", re.IGNORECASE)


def _split_platform_clauses(text: str) -> list[str]:
    clauses: list[str] = []
    for sent in re.split(r"(?<=[.!?])\s+|\n+", text):
        sent = sent.strip()
        if not sent:
            continue
        for raw_clause in _PLATFORM_CLAUSE_SPLIT_RE.split(sent):
            clause = raw_clause.strip()
            if not clause:
                continue
            parts = _AND_SPLIT_RE.split(clause)
            if len(parts) > 1:
                rebuilt = [parts[0]]
                for part in parts[1:]:
                    if (
                        _DESKTOP_PLATFORM_RE.search(rebuilt[-1])
                        and _ANDROID_ONLY_COMPONENT_RE.search(part)
                        and _ANDROID_RE.search(part)
                    ):
                        rebuilt.append(part)
                    else:
                        rebuilt[-1] = rebuilt[-1] + " and " + part
                clauses.extend(p.strip() for p in rebuilt if p.strip())
            else:
                clauses.append(clause)
    return clauses


def _has_unnegated_match(clause: str, pos_re: re.Pattern[str], neg_re: re.Pattern[str]) -> bool:
    neg_spans = [(m.start(), m.end()) for m in neg_re.finditer(clause)]
    for match in pos_re.finditer(clause):
        if not any(start <= match.start() and match.end() <= end for start, end in neg_spans):
            return True
    return False


def has_platform_component_conflation(text: str, packet_or_item: dict) -> bool:
    """Detect attributing desktop Firefox ESR to Android (or Android UI components to desktop) when source separates them."""
    if not isinstance(text, str) or not text.strip() or not isinstance(packet_or_item, dict):
        return False
    src = _unquoted_source_text(packet_or_item)
    if not src or not _ANDROID_RE.search(src) or not _FIREFOX_ESR_RE.search(src):
        return False
    src_has_android_comp = bool(_ANDROID_ONLY_COMPONENT_RE.search(src))
    if not src_has_android_comp and not _DESKTOP_PLATFORM_RE.search(src):
        return False
    if any(
        _has_unnegated_match(c, _FIREFOX_ESR_RE, _FIREFOX_NEGATED_RE)
        and _has_unnegated_match(c, _ANDROID_RE, _ANDROID_NEGATED_RE)
        for c in _split_platform_clauses(src)
    ):
        return False
    ff_re = _FIREFOX_ANY_RE if src_has_android_comp else _FIREFOX_ESR_RE
    for clause in _split_platform_clauses(text):
        has_android = _has_unnegated_match(clause, _ANDROID_RE, _ANDROID_NEGATED_RE)
        if has_android and _has_unnegated_match(clause, ff_re, _FIREFOX_NEGATED_RE):
            return True
        if (
            src_has_android_comp
            and not has_android
            and _ANDROID_ONLY_COMPONENT_RE.search(clause)
            and _has_unnegated_match(clause, _DESKTOP_PLATFORM_RE, _DESKTOP_PLATFORM_NEGATED_RE)
        ):
            return True
    return False


_TEST_ONLY_FAILURE_RE = re.compile(
    r"(?:"
    r"\btest[- ]only\b"
    r"|(?:^|[\s(/`])(?:\.text|unit|tls|chutney|ci|integration|build|self)[- ]tests?\s+"
    r"(?:crash\w*|fail\w*|sigsegv|segfault\w*|panic\w*|assert\w*|abort\w*|hang\w*|timeout\w*|error\w*|bug\w*|issue\w*)"
    r"|\btest\s+suites?\s+"
    r"(?:crash\w*|fail\w*|sigsegv|segfault\w*|panic\w*|assert\w*|abort\w*|hang\w*|timeout\w*|error\w*|bug\w*|issue\w*)"
    r"|(?:crash\w*|fail\w*|sigsegv|segfault\w*|panic\w*|assert\w*|abort\w*|hang\w*|timeout\w*|reproduc\w*)\s+"
    r"(?:only\s+)?(?:in|during|on|under|with|when\s+running)\s+(?:an?\s+)?(?:[a-z0-9_.-]+\s+){0,3}"
    r"(?:unit\s+tests?|tls\s+tests?|chutney\s+tests?|test\s+suites?|ci\s+tests?|build\s+tests?)"
    r"|\b(?:openbsd|linux|macos|windows|freebsd)\s+(?:build|unit|tls|chutney|ci)\s+test\s+"
    r"(?:crash\w*|fail\w*|sigsegv|segfault\w*|panic\w*|error\w*)"
    r")",
    re.IGNORECASE,
)
_NON_DEFAULT_EXPERIMENTAL_RE = re.compile(
    r"\b(?:"
    r"non[- ]default|not\s+(?:the\s+)?default|disabled\s+by\s+default|off\s+by\s+default|"
    r"opt[- ]in|__is_experimental|"
    r"experimental\s+(?:feature|flag|option|setting|component|mode|support)|"
    r"only\s+(?:when|if)\s+(?:explicitly\s+)?enabled"
    r")\b",
    re.IGNORECASE,
)
_EXPERIMENTAL_RESTRICTION_RE = re.compile(
    r"\b(?:"
    r"only\s+(?:when|if|with|under|in)\b[^.!?\n]{0,40}\b(?:non[- ]default|not\s+(?:the\s+)?default|opt[- ]in|__is_experimental|experimental)"
    r"|(?:only\s+non[- ]default|non[- ]default\s+only)"
    r"|(?:requires?|needs?|depends\s+on)\s+(?:the\s+|an?\s+)?(?:non[- ]default|opt[- ]in|__is_experimental|experimental\s+(?:feature|flag|option|setting|component|mode|support))"
    r"|when\s+(?:the\s+)?(?:non[- ]default|opt[- ]in|__is_experimental|experimental\s+(?:feature|flag|option|setting|component|mode|support))\s+(?:is\s+)?enabled"
    r"|(?:disabled|off)\s+by\s+default"
    r")\b",
    re.IGNORECASE,
)
_SEVERE_GLOBAL_IMPACT_RE = re.compile(
    r"\b(?:"
    r"actively\s+exploited|active\s+attacks?|in\s+the\s+wild|"
    r"network[- ]wide\s+outage|directory[- ]authority\s+key\s+compromise"
    r")\b",
    re.IGNORECASE,
)
_DEFAULT_BUILDS_AFFECTED_RE = re.compile(
    r"(?<!non-)(?<!non )\bdefault\s+(?:builds?|configs?|configurations?|settings?)\s+(?:are\s+|remain\s+)?affected\b"
    r"|\baffect(?:s|ed|ing)?\s+default\s+(?:builds?|configs?|configurations?|settings?)\b",
    re.IGNORECASE,
)
_NEGATED_DEFAULT_IMPACT_PREFIX_RE = re.compile(
    r"(?:(?:\b(?:no|not|without|never|neither|nor|none|zero|non)\b|\b\w+n't)\s*|non-\s*)$",
    re.IGNORECASE,
)
_REPRODUCED_PROD_CRASH_RE = re.compile(
    r"\breproduc(?:e|es|ed|ing)\s+(?:the\s+)?(?:production|live)\s+(?:crash|bug|failure|dos|issue)\b",
    re.IGNORECASE,
)
_PRODUCTION_DEPLOYMENT_IMPACT_RE = re.compile(
    r"\b(?:"
    r"production\s+(?:deployments?|relays?|bridges?|authorities?|servers?|clients?|traffic|network)|"
    r"deployed\s+(?:relays?|bridges?|infrastructure|authorities?|tor\b)|"
    r"(?:all\s+)?released\s+(?:tor(?:\s+browser)?|arti|snowflake|webtunnel|lyrebird|orbot|tails)\b"
    r"[^.!?\n]{0,60}\b(?:crash\w*|panic\w*|dos|ddos|outage\w*|rce|vulnerabilit\w*|exploit\w*|unreachab\w*)|"
    r"reproduc(?:e|es|ed|ing)\s+(?:the\s+)?(?:production|live|relay|client|startup|reported)\s+"
    r"(?:crash|bug|failure|dos|issue)"
    r")\b",
    re.IGNORECASE,
)
_RUNTIME_RELAYS_OR_CLIENTS_CRASH_RE = re.compile(
    r"\b(?:relays?|bridges?|authorities|dirauths?|clients?|servers?|browsers?)\s+"
    r"(?:crash\w*|panic\w*|hang\w*|stall\w*|oom|fail\w*\s+(?:on|at)\s+startup)\b"
    r"|(?<!not\s)(?<!non-)\bwith\s+default\s+(?:settings?|configs?|configurations?)\b",
    re.IGNORECASE,
)
_TEST_MENTION_RE = re.compile(
    r"(?:^|[\s(/`])(?:\.text|unit|tls|chutney|ci|integration|build|self)[- ]tests?\b|\btest\s+suites?\b|\btest[- ]only\b",
    re.IGNORECASE,
)
_SECURITY_RELEASE_SIGNAL_RE = re.compile(
    r"\b(?:"
    r"security\s+(?:release|update|fix(?:es)?|advisor(?:y|ies)|patch(?:es)?|issues?|vulnerabilit\w*)|"
    r"(?:TROVE|CVE)-\d{4}-\d+|vulnerabilit\w*"
    r")\b",
    re.IGNORECASE,
)
_NEGATED_SECURITY_PREFIX_RE = re.compile(
    r"(?:"
    r"non-\s*$"
    r"|(?:\b(?:no|not(?:\s+an?)?|without|zero|none|lacks?|neither|nor|never)|(?:\b\w+n't))"
    r"(?:\s+(?:includ(?:e|es|ing)|contain(?:s|ing)?|address(?:es|ing)?|fix(?:es|ing)?|hav(?:e|ing)|has|ship(?:s|ping)?|bring(?:s|ing)?|introduc(?:e|es|ing)|resolv(?:e|es|ing)|patch(?:es|ing)?))?"
    r"(?:\s+(?:any|known|new|reported|outstanding|other|additional)){0,3}\s*$"
    r"|\b(?:no|not|without|neither|never)\b[^.!?\n;,]{0,40}\b(?:or|nor)\s+$"
    r")",
    re.IGNORECASE,
)


def _has_positive_security_release_signal(text: str) -> bool:
    """Return whether `text` contains an un-negated security release, vulnerability, or advisory cue."""
    for match in _SECURITY_RELEASE_SIGNAL_RE.finditer(text):
        window = text[max(0, match.start() - 60) : match.start()]
        clause_prefix = re.split(r"[.!?\n;,]|\bbut\b", window, flags=re.IGNORECASE)[-1]
        if not _NEGATED_SECURITY_PREFIX_RE.search(clause_prefix):
            return True
    return False


def _has_positive_default_builds_affected(sentence: str) -> bool:
    """Return whether `sentence` affirmatively states default builds/configs are affected."""
    for match in _DEFAULT_BUILDS_AFFECTED_RE.finditer(sentence):
        clause_prefix = re.split(r"[;,]|\bbut\b", sentence[: match.start()], flags=re.IGNORECASE)[-1]
        if not _NEGATED_DEFAULT_IMPACT_PREFIX_RE.search(clause_prefix):
            return True
    return False


def _has_default_production_impact(text: str) -> bool:
    """Return whether `text` states production/default-setting impact not scoped to tests or non-default experimental mode."""
    if _SEVERE_GLOBAL_IMPACT_RE.search(text):
        return True
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", text):
        sent = sentence.strip()
        if not sent:
            continue
        if (
            _has_positive_default_builds_affected(sent)
            and not _TEST_MENTION_RE.search(sent)
            and not _EXPERIMENTAL_RESTRICTION_RE.search(sent)
        ):
            return True
        if _NON_DEFAULT_EXPERIMENTAL_RE.search(sent):
            continue
        if _REPRODUCED_PROD_CRASH_RE.search(sent):
            return True
        if _TEST_MENTION_RE.search(sent):
            continue
        if _PRODUCTION_DEPLOYMENT_IMPACT_RE.search(sent) or _RUNTIME_RELAYS_OR_CLIENTS_CRASH_RE.search(sent):
            return True
    return False
_TROVE_HIGH_OR_UNAUTH_RE = re.compile(
    r"(?:"
    r"\b(?:severity|rated|impact|risk)\s*(?::|is|of|=)?\s*(?:high|critical)\b"
    r"|\b(?:high|critical)[- ]severity\b"
    r"|\bunauthenticated\b[^.!?\n]{0,80}?\b(?:crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code|exploit\w*)\b"
    r"|\b(?:crash\w*|dos|denial[- ]of[- ]service|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code)\b[^.!?\n]{0,80}?\bunauthenticated\b"
    r"|\b(?:rce|remote\s+code\s+execution|arbitrary\s+code\s+execution)\b"
    r")",
    re.IGNORECASE,
)
_NEGATED_TROVE_PREFIX_RE = re.compile(
    r"(?:"
    r"non-\s*$"
    r"|(?:\b(?:no|not(?:\s+an?)?|without|zero|none|lacks?|neither|nor|never|cannot|can't)\b|\b\w+n't)"
    r"(?:\s+(?:allow(?:s|ed|ing)?|enabl(?:e|es|ed|ing)|caus(?:e|es|ed|ing)|induc(?:e|es|ed|ing)|trigger(?:s|ed|ing)?|lead\s+to|result\s+in|execut(?:e|es|ed|ing)|yield(?:s|ing)?|permit(?:s|ted|ting)?|possib\w+|known|confirmed|observed|vulnerable\s+to))?"
    r"(?:\s+(?:an?|the|any|known|practical|direct|remote|further|other|additional)){0,3}\s*$"
    r"|\b(?:no|not|without|neither|never|cannot|can't|\w+n't)\b[^.!?\n;,]{0,50}\b(?:or|nor)\s+"
    r"(?:allow(?:s|ing)?|enabl(?:e|es|ing)|caus(?:e|es|ing)|induc(?:e|es|ing)|trigger(?:s|ing)?|execut(?:e|es|ing)|(?:an?|the)\s+)?$"
    r")",
    re.IGNORECASE,
)
_DENIAL_MODIFIERS_RE = (
    r"(?:(?:(?!only\b|just\b|merely\b|simply\b|solely\b|exclusively\b|purely\b)"
    r"(?:\w+ly|yet|even|still|quite|considered)\s+){0,3})"
)
_NEGATED_TROVE_INNER_RE = re.compile(
    r"(?:"
    r"\bwithout\s+(?:allowing|enabling|causing|inducing|triggering|leading\s+to|resulting\s+in|executing|"
    r"(?:any\s+)?(?:crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code|exploit\w*))"
    r"|\b(?:cannot|can't|unable\s+to|never|impossible)\b[^.!?\n;,]{0,30}"
    r"\b(?:allow(?:s|ed|ing)?|enabl(?:e|es|ed|ing)|caus(?:e|es|ed|ing)|induc(?:e|es|ed|ing)|trigger(?:s|ed|ing)?|execut(?:e|es|ed|ing)|crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|exploit\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code)"
    r"|\b(?:not|no|\w+n't)\b\s+(?:allow(?:s|ed|ing)?|enabl(?:e|es|ed|ing)|caus(?:e|es|ed|ing)|induc(?:e|es|ed|ing)|trigger(?:s|ed|ing)?|execut(?:e|es|ed|ing)|"
    + _DENIAL_MODIFIERS_RE
    + r"possible|"
    r"(?:an?\s+)?(?:crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code|exploit\w*))"
    r"|\b(?:neither|nor)\b[^.!?\n;,]{0,30}\b(?:crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code|exploit\w*)"
    r")",
    re.IGNORECASE,
)
_NEGATED_TROVE_CLAUSE_RE = re.compile(
    r"(?:"
    r"\b(?:cannot|can't|unable\s+to|never|do(?:es)?\s+not|did\s+not|will\s+not|won't|"
    r"would\s+not|wouldn't|could\s+not|couldn't|may\s+not|might\s+not|"
    r"(?:is|are|was|were)\s+not|\w+n't)\s+"
    r"(?!only\b|just\b|merely\b|simply\b|solely\b|exclusively\b|purely\b)"
    + _DENIAL_MODIFIERS_RE
    + r"(?:be\s+)?(?:used\s+to\s+|exploited\s+to\s+)?"
    r"(?:allow(?:s|ed|ing)?|enabl(?:e|es|ed|ing)|caus(?:e|es|ed|ing)|induc(?:e|es|ed|ing)|trigger(?:s|ed|ing)?|execut(?:e|es|ed|ing)|lead(?:\s+to)?|result(?:\s+in)?|"
    r"(?:an?\s+|the\s+|any\s+)?(?:crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|exploit\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code))"
    r")"
    r"(?:(?![.!?\n;]|,\s*(?:but|yet|however|though|instead|while)\b|\b(?:but|yet|however|though|instead|while)\b).)*",
    re.IGNORECASE,
)
_IMPACT_CUE_RE = re.compile(
    r"\b(?:high|critical|crash\w*|dos|denial[- ]of[- ]service|panic\w*|assert\w*|sigsegv|segfault\w*|rce|remote\s+code(?:\s+execution)?|arbitrary\s+code|exploit\w*)\b",
    re.IGNORECASE,
)
_RIGHT_NEGATION_RE = re.compile(
    r"^\s*(?:(?:is|are|was|were)\s+(?:(?:still|currently|presently)\s+)?(?:(?:not|never|no\s+longer)\s+"
    + _DENIAL_MODIFIERS_RE
    + r"(?:possible|feasible|reachable|exploitable|triggered|caused|induced|reproducible)\b|impossible\b)"
    r"|(?:cannot|can't)\s+"
    + _DENIAL_MODIFIERS_RE
    + r"be\s+(?:triggered|exploited|caused|induced|reproduced|executed)\b)",
    re.IGNORECASE,
)
_CONTRAST_AUTH_ACTOR_RE = re.compile(
    r"(?:[,;]|\b(?:but|yet|however|though|whereas|while|instead)\b)\s*"
    r"(?:only\s+|an?\s+|the\s+|other\s+)?\b(?:authenticated|privileged|authorized|logged[- ]in|registered|admin(?:istrator)?)\s+"
    r"(?:users?|attackers?|clients?|peers?|accounts?|admins?|administrators?|operators?|senders?|callers?|members?|parties|actors?)\s+"
    r"(?:can|could|may|might|must|are\s+able\s+to|crash\w*|trigger\w*|caus\w*|execut\w*|exploit\w*)\b",
    re.IGNORECASE,
)


def _has_positive_trove_high_signal(text: str) -> bool:
    """Return whether `text` contains an un-negated high/critical severity, unauthenticated DoS/crash, or RCE cue."""
    # Neutralize negated attack/impact sub-clauses up to a contrasting conjunction so earlier
    # negated predicates (e.g. "cannot induce packet reordering, but can crash") do not poison later impacts.
    scoped_text = _NEGATED_TROVE_CLAUSE_RE.sub(" ", text)
    for match in _TROVE_HIGH_OR_UNAUTH_RE.finditer(scoped_text):
        clauses = re.split(
            r"[.!?\n;]|\b(?:but|however|though|whereas|while|even\s+for)\b|,(?!\s*(?:like|and|or)\b)",
            match.group(0),
            flags=re.IGNORECASE,
        )
        impact_clauses = [c for c in clauses if _IMPACT_CUE_RE.search(c)]
        if any(_NEGATED_TROVE_INNER_RE.search(c) for c in impact_clauses):
            continue
        trailing = re.split(
            r"[.!?\n;,]|\b(?:but|however|though|whereas|while)\b",
            scoped_text[match.end() : match.end() + 64],
            flags=re.IGNORECASE,
        )[0]
        if _RIGHT_NEGATION_RE.match(trailing):
            continue
        if _CONTRAST_AUTH_ACTOR_RE.search(match.group(0)):
            continue
        window = scoped_text[max(0, match.start() - 60) : match.start()]
        clause_prefix = re.split(r"[.!?\n;,]|\bbut\b", window, flags=re.IGNORECASE)[-1]
        if not _NEGATED_TROVE_PREFIX_RE.search(clause_prefix):
            return True
    return False
_OFFICIAL_PSA_CUE_RE = re.compile(
    r"\[psa\]|\bpsa\b|\bemergency\b|\bsecurity\s+(?:psa|notice|advisory|alert|bulletin|warning)\b",
    re.IGNORECASE,
)
_PSA_SEVERE_CITE_RE = re.compile(
    r"\bCVE-\d{4}-\d{4,7}\b|\b(?:rce|remote\s+code\s+execution|arbitrary\s+code\s+execution)\b|\bcritical\s+(?:xss|cross[- ]site\s+scripting)\b",
    re.IGNORECASE,
)


def normalize_priority(draft: dict, source: dict) -> str:
    """Calibrate `draft["priority"]` against test-only/experimental caps and security/advisory floors."""
    raw = draft.get("priority") if isinstance(draft, dict) else None
    priority = raw if raw in PRIORITIES else "normal"
    sources = (
        [s for s in source["sources"] if isinstance(s, dict)]
        if isinstance(source, dict) and isinstance(source.get("sources"), list)
        else ([source] if isinstance(source, dict) else [])
    )
    draft_text = "\n".join(
        str(draft.get(k) or "")
        for k in ("title", "summary", "why_it_matters")
        if isinstance(draft, dict) and draft.get(k)
    )
    draft_body_text = "\n".join(
        str(draft.get(k) or "")
        for k in ("summary", "why_it_matters")
        if isinstance(draft, dict) and draft.get(k)
    )
    source_text = _unquoted_source_text(source) if isinstance(source, dict) else ""
    combined = f"{draft_text}\n{source_text}".strip()

    has_default_prod_impact = _has_default_production_impact(source_text or draft_body_text)
    is_official_sec_release = any(
        (is_official_release_announcement(src) or src.get("mandatory_news_rule") == "release_announcement")
        and src.get("authority") == "official"
        and _has_positive_security_release_signal(f"{_source_item_unquoted_text(src)}\n{draft_text}")
        for src in sources
    )
    is_qualifying_trove = any(
        (is_trove_item(src) or (src.get("mandatory_news_rule") == "trove" and src.get("authority") != "community"))
        and (
            bool(folded_labels(src) & {"severity::high", "severity::critical", "high", "critical"})
            or _has_positive_trove_high_signal(f"{_source_item_unquoted_text(src)}\n{draft_text}")
        )
        for src in sources
    )
    is_official_sec_psa = any(
        src.get("kind") != "tag"
        and (
            src.get("authority") == "official"
            or (src.get("authority") == "project-sender" and _url_host(src.get("url")) == LIST_ARCHIVE_HOST)
        )
        and _OFFICIAL_PSA_CUE_RE.search(_source_item_unquoted_text(src))
        and _PSA_SEVERE_CITE_RE.search(f"{_source_item_unquoted_text(src)}\n{draft_text}")
        for src in sources
    )

    is_test_only = bool(_TEST_ONLY_FAILURE_RE.search(combined)) and not has_default_prod_impact and not (
        is_official_sec_release or is_qualifying_trove or is_official_sec_psa
    )
    is_non_default_exp = bool(_NON_DEFAULT_EXPERIMENTAL_RE.search(combined)) and not has_default_prod_impact and not (
        is_official_sec_release or is_qualifying_trove or is_official_sec_psa
    )

    if is_test_only or is_non_default_exp:
        if priority in {"critical", "high"}:
            priority = "normal"
    elif is_official_sec_release or is_qualifying_trove or is_official_sec_psa:
        if priority in {"normal", "low"}:
            priority = "high"

    if isinstance(draft, dict) and "priority" in draft:
        draft["priority"] = priority
    return priority


def _source_item_unquoted_text(source: dict) -> str:
    url = str(source.get("url") or "")
    parts = [source["title"]] if isinstance(source.get("title"), str) and source["title"] else []
    if isinstance(source.get("unquoted_content"), str) and source["unquoted_content"] and (
        not url or is_quoted_list_post(url, str(source.get("content") or ""))
    ):
        body_key = "unquoted_content"
    else:
        body_key = next((k for k in ("source_content", "content", "unquoted_content") if isinstance(source.get(k), str)), None)
    body = source[body_key] if body_key is not None else ""
    passages = source.get("passages") if isinstance(source.get("passages"), list) else ()
    if not body and passages:
        p_texts = []
        for p in passages:
            txt = p if isinstance(p, str) else (p.get("text") if isinstance(p, dict) else "")
            if isinstance(txt, str) and txt:
                p_texts.append(txt)
        body = "\n".join(p_texts)
    if body:
        parts.append(unquoted_mail_text(body) if is_quoted_list_post(url, body) else body)
    if body_key == "unquoted_content" and passages:
        for p in passages:
            if isinstance(p, dict) and p.get("author") and isinstance(p.get("text"), str) and p["text"]:
                parts.append(p["text"])
    for note in (source.get("public_comments") if isinstance(source.get("public_comments"), list) else ()):
        if isinstance(note, dict) and isinstance(note.get("body"), str) and note["body"]:
            parts.append(note["body"])
    return "\n".join(parts)


def _unquoted_source_text(packet_or_item: dict) -> str:
    if not isinstance(packet_or_item, dict):
        return ""
    if isinstance(packet_or_item.get("sources"), list):
        return "\n".join(
            _source_item_unquoted_text(src)
            for src in packet_or_item["sources"]
            if isinstance(src, dict)
        )
    return _source_item_unquoted_text(packet_or_item)


_INTENDED_CONFIG_RE = re.compile(r"\bintended\s+(?:configuration|config|settings?|policy)\b", re.IGNORECASE)
_SRC_CONFIG_RE = re.compile(r"\b(?:intended\s+(?:configuration|config|settings?|policy)|configured\s+\w+|torrc)\b", re.IGNORECASE)
_LEXICAL_ADVICE_CHECKS = (
    (re.compile(r"\badvis(?:e|ed|es|ing)\b|\badvice\b", re.IGNORECASE), re.compile(r"\badvis(?:e|ed|es|ing)\b|\badvice\b", re.IGNORECASE)),
    (re.compile(r"\binstruct(?:ed|s|ing)\b", re.IGNORECASE), re.compile(r"\binstruct(?:ed|s|ing)\b", re.IGNORECASE)),
    (re.compile(r"\brecommend(?:ed|s|ing)\b", re.IGNORECASE), re.compile(r"\brecommend(?:ed|s|ing|ation)\b", re.IGNORECASE)),
)
_DIRECTIVE_TARGET_RE = re.compile(
    r"\b(?:"
    r"(?:users?|operators?|maintainers?|admins?|developers?|relays?|clients?)\s+"
    r"(?:(?:on|for|under|with|using|running)\s+(?:[a-z0-9._-]+\s+){1,5})?"
    r"(?:(?:are|were|is)\s+)?(?:(?:being|strongly|explicitly)\s+)?"
    r"(?:asked|required|told|advised|instructed|encouraged|recommended)\s+to"
    r"|(?:announcement|post|report|issue|notice|maintainers?|developers?)\s+"
    r"(?:asks?|ask|encourages?|recommends?|advises?|instructs?|requires?)\s+"
    r"(?:[\w-]+\s+){0,5}?(?:to\s+)?(?:upgrad\w*|updat\w*|switch\w*|install\w*|configur\w*|edit\w*|replac\w*|enabl\w*|disabl\w*|remov\w*|treat\w*|handl\w*|apply|us(?:e|ing))"
    r"|(?:users?|operators?|maintainers?|admins?|developers?|relays?|clients?)\s+"
    r"(?:(?:on|for|under|with|using|running)\s+(?:[a-z0-9._-]+\s+){1,5})?"
    r"(?:should|must|need\s+to)\s+(?:(?:\w+\s+){0,2})?"
    r"(?:upgrade|update|switch|install|configure|edit|replace|enable|disable|remove|handle|treat|apply)"
    r"|requir(?:es?|ing)\s+(?:[\w-]+\s+){0,3}(?:users?|operators?|relays?)\s+"
    r"(?:(?:on|for|under|with|using|running)\s+(?:[a-z0-9._-]+\s+){1,5})?to\s+\w+"
    r")\b",
    re.IGNORECASE,
)
_SRC_DIRECTIVE_CUE_RE = re.compile(
    r"(?:"
    r"(?:^|[.!?\n]\s*)(?:please\s+)?(?:upgrade|update|switch|install|configure|edit|replace|enable|disable|remove|treat|handle|apply)(?:\s+(?:to|your|the|now|as|immediately|away|over|it|them|this|that)\b)"
    r"|\b(?:"
    r"asks?|asked|asking"
    r"|please\s+(?:upgrade|update|switch|install|configure|edit|replace|enable|disable|remove|treat|handle|apply)"
    r"|encourag(?:e|es|ed|ing)"
    r"|recommend(?:s|ed|ing|ation)?"
    r"|advis(?:e|es|ed|ing)|advice"
    r"|instruct(?:s|ed|ing)"
    r"|requir(?:e|es|ed|ing)\s+(?:[\w-]+\s+){0,3}(?:users?|operators?|relays?|them|you|all)\s+to"
    r"|must\s+(?!-\s*fix)(?:upgrade|update|switch|install|configure|edit|replace|enable|disable|remove|treat|handle|apply)"
    r"|should\s+(?!be\s+(?:affected|able\s+to)\b)(?:upgrade|update|switch|install|configure|edit|replace|enable|disable|remove|treat|handle|apply)"
    r")\b"
    r")",
    re.IGNORECASE,
)
_ACTION_IN_TEXT_RE = re.compile(
    r"\b(?:to|should|must|encourages?|recommends?)\s+(?:\w+\s+){0,2}?"
    r"(upgrade|upgrading|update|updating|switch|switching|install|installing|configure|configuring|"
    r"edit|editing|replace|replacing|enable|enabling|disable|disabling|remove|removing|treat|treating|handle|handling|apply|applying)\b",
    re.IGNORECASE,
)
_SRC_ACTION_WORDS_RE = re.compile(
    r"\b(upgrade|upgrading|update|updating|switch|switching|install|installing|configure|configuring|"
    r"edit|editing|replace|replacing|enable|enabling|disable|disabling|remove|removing|treat|treating|handle|handling|apply|applying)\b",
    re.IGNORECASE,
)


_DIRECTIVE_CUE_PREFIX = (
    r"(?:please|ask(?:s|ed|ing)?|encourag\w*|recommend\w*|advis\w*|instruct\w*|"
    r"should(?:\s+also)?(?!\s+be\s+(?:affected|able\s+to)\b)|must(?!-\s*fix))"
)
_EXPLICIT_IMPERATIVE_CUE_PREFIX = (
    r"(?:please|ask(?:s|ed|ing)?|encourag\w*|instruct\w*|"
    r"should(?:\s+also)?(?!\s+be\s+(?:affected|able\s+to)\b)|must(?!-\s*fix))"
)
_CLAUSE_STOP_RE = re.compile(
    r"[.!?;,\n]|\s+(?:to\s+(?:prevent|avoid|receive|maintain|ensure|protect|mitigate|keep)|because|since|so\s+that|which|that|if|when|while|after|before)\b|—|--",
    re.IGNORECASE,
)
_DIRECTIVE_OBJ_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._-]*")
_DIRECTIVE_OBJ_STOPWORDS = frozenset({
    "a", "an", "the", "this", "that", "these", "those", "it", "them", "their", "your", "our", "its",
    "to", "for", "of", "in", "on", "at", "by", "with", "from", "as", "into", "over", "away", "up", "out",
    "and", "or", "all", "any", "new", "latest", "newest", "current", "existing", "immediately", "now", "soon",
    "asap", "explicitly", "properly", "carefully", "users", "user", "operators", "operator", "maintainers",
    "maintainer", "admins", "admin", "developers", "developer", "relays", "relay", "clients", "client",
    "bridges", "bridge", "authorities", "authority", "possible", "affected", "tor", "arti", "report",
    "reports", "issue", "issues", "story", "notice", "release", "releases", "version", "versions", "channel",
    "default", "defaults", "mode", "setting", "settings", "option", "options", "flag", "flags", "output",
})
_SCOPE_QUALIFIER_ALIASES = {
    "windows": "windows", "win32": "windows", "win64": "windows",
    "macos": "macos", "osx": "macos", "darwin": "macos",
    "linux": "linux", "android": "android", "ios": "ios",
    "bsd": "bsd", "freebsd": "freebsd", "openbsd": "openbsd", "netbsd": "netbsd",
    "debian": "debian", "ubuntu": "ubuntu", "fedora": "fedora", "rhel": "rhel", "centos": "centos", "alpine": "alpine",
    "tails": "tails", "whonix": "whonix",
    "arm64": "arm64", "aarch64": "arm64", "x86_64": "x86_64", "amd64": "x86_64", "32-bit": "32-bit", "64-bit": "64-bit",
    "exit": "exit", "exits": "exit", "guard": "guard", "guards": "guard",
    "bridge": "bridge", "bridges": "bridge", "relay": "relay", "relays": "relay",
    "snowflake": "snowflake", "webtunnel": "webtunnel", "obfs4": "obfs4", "obfs4proxy": "obfs4",
    "lyrebird": "lyrebird", "conjure": "conjure",
    "dirauth": "dirauth", "dirauths": "dirauth", "authority": "dirauth", "authorities": "dirauth",
    "onion": "onion", "fallback": "fallback", "fallbacks": "fallback",
    "docker": "container", "container": "container", "containers": "container",
    "sandbox": "sandbox", "ipv6": "ipv6", "ipv4": "ipv4",
    "experimental": "experimental", "opt-in": "opt-in", "nightly": "nightly", "alpha": "alpha", "beta": "beta",
}
_SCOPE_PHRASE_PATTERNS = (
    (re.compile(r"\bos\s+x\b", re.IGNORECASE), "macos"),
    (re.compile(r"\bdirectory\s+authorit(?:y|ies)\b", re.IGNORECASE), "dirauth"),
    (re.compile(r"\b(?:hidden|onion)\s+services?\b", re.IGNORECASE), "onion"),
)
_HARD_CLAUSE_STOP_RE = re.compile(r"\.(?!\d)|[!?;:\n]|—|--")
_INDEP_CLAUSE_SPLIT_RE = re.compile(r",\s+(?:and|but|while|whereas|however|meanwhile)\b", re.IGNORECASE)
_GOVERNING_INTRO_RE = re.compile(
    r"^\s*(?:if|when|for|on|under|in|with|using|running|unless|where|only)\b",
    re.IGNORECASE,
)
_TAIL_SCOPE_COND_RE = re.compile(
    r"\b(?:on|for|under|with|using|running|if|when)\s+((?:[^.!?;,\n]|\.(?=\d)){1,60})",
    re.IGNORECASE,
)


def _extract_scope_qualifiers(text: str) -> set[str]:
    """Extract canonical audience, platform, and deployment scope qualifiers from `text`."""
    qualifiers = {canon for pattern, canon in _SCOPE_PHRASE_PATTERNS if pattern.search(text)}
    for raw in _DIRECTIVE_OBJ_TOKEN_RE.findall(text.lower()):
        cleaned = raw.strip("._-")
        if canon := _SCOPE_QUALIFIER_ALIASES.get(cleaned):
            qualifiers.add(canon)
    return qualifiers


def _directive_scope_qualifiers(text: str, start: int, action_end: int) -> set[str]:
    """Return canonical qualifiers from the matched directive clause and governing conditions only."""
    left_matches = list(_HARD_CLAUSE_STOP_RE.finditer(text, 0, start))
    hard_left = left_matches[-1].end() if left_matches else 0
    right_match = _HARD_CLAUSE_STOP_RE.search(text, action_end)
    hard_right = right_match.start() if right_match else len(text)
    prefix = _INDEP_CLAUSE_SPLIT_RE.split(text[hard_left:action_end])[-1]
    parts = prefix.split(",")
    qualifiers = _extract_scope_qualifiers(parts[-1])
    for leading in parts[:-1]:
        if _GOVERNING_INTRO_RE.match(leading):
            qualifiers.update(_extract_scope_qualifiers(leading))
    tail = _INDEP_CLAUSE_SPLIT_RE.split(text[action_end:hard_right], 1)[0]
    for prep_match in _TAIL_SCOPE_COND_RE.finditer(tail):
        qualifiers.update(_extract_scope_qualifiers(prep_match.group(1)))
    return qualifiers


def _action_stem(action: str) -> str:
    if action.startswith("upgrad"):
        return "upgrad"
    if action.startswith("updat"):
        return "updat"
    if action.startswith("appl"):
        return "appl"
    return action[:5]


def _normalize_obj_token(token: str) -> str:
    if len(token) > 4 and token.endswith("ing"):
        base = token[:-3]
        if len(base) >= 3 and base[-1] == base[-2]:
            base = base[:-1]
        return base
    if len(token) > 4 and token.endswith("ation"):
        return token[:-5]
    if len(token) > 4 and token.endswith("ed"):
        return token[:-2]
    if len(token) > 3 and token.endswith("s"):
        return token[:-1]
    return token


def _directive_obj_tokens(fragment: str) -> list[str]:
    clause = _CLAUSE_STOP_RE.split(fragment, 1)[0]
    tokens: list[str] = []
    for raw in _DIRECTIVE_OBJ_TOKEN_RE.findall(clause.lower()):
        cleaned = raw.strip("._-")
        if not cleaned or cleaned in _DIRECTIVE_OBJ_STOPWORDS:
            continue
        if cleaned not in tokens:
            tokens.append(cleaned)
    return tokens


def _obj_tokens_match(draft_tok: str, src_tok: str) -> bool:
    if draft_tok == src_tok:
        return True
    norm_d, norm_s = _normalize_obj_token(draft_tok), _normalize_obj_token(src_tok)
    if norm_d == norm_s:
        return True
    if min(len(norm_d), len(norm_s)) >= 4 and (norm_d.startswith(norm_s) or norm_s.startswith(norm_d)):
        return True
    return False


def _has_near_imperative_cue(
    src: str,
    stem: str,
    cue_prefix: str,
    obj_tokens: tuple[str, ...] | list[str] = (),
    draft_quals: frozenset[str] | set[str] = frozenset(),
) -> bool:
    cue_near = re.compile(
        r"(?:\b" + cue_prefix + r"\b[^.!?\n]{0,60}\b" + stem + r"[a-z]*\b(?!\s+checks?\b)"
        r"|(?:^|[.!?\n]\s*)(?:please\s+)?" + stem + r"[a-z]*\b(?=\s+(?:to|your|the|now|as|immediately|away|over|it|them|this|that)\b))"
        r"(?P<tail>[^.!?\n]{0,120})",
        re.IGNORECASE,
    )
    matches = list(cue_near.finditer(src))
    if not matches:
        return False
    for match in matches:
        matched = match.group(0)
        lead = len(matched) - len(matched.lstrip(".!?").lstrip())
        src_quals = _directive_scope_qualifiers(src, match.start() + lead, match.start("tail"))
        if src_quals and not src_quals.issubset(draft_quals):
            continue
        if not obj_tokens:
            return True
        src_tokens = _directive_obj_tokens(match.group("tail"))
        if all(any(_obj_tokens_match(d_tok, s_tok) for s_tok in src_tokens) for d_tok in obj_tokens):
            return True
    return False


def _directive_actions_supported(
    text: str,
    src: str,
    *,
    require_all_near: bool = False,
    cue_prefix: str = _DIRECTIVE_CUE_PREFIX,
) -> bool:
    if not _SRC_DIRECTIVE_CUE_RE.search(src):
        return False
    src_actions = [word.lower() for word in _SRC_ACTION_WORDS_RE.findall(src)]
    matched_action = False
    for action_match in _ACTION_IN_TEXT_RE.finditer(text):
        matched_action = True
        action = action_match.group(1).lower()
        stem = _action_stem(action)
        if not any(word.startswith(stem) for word in src_actions):
            return False
        obj_tokens = _directive_obj_tokens(text[action_match.end() :])
        draft_quals = _directive_scope_qualifiers(text, action_match.start(), action_match.end())
        if not _has_near_imperative_cue(src, stem, cue_prefix, obj_tokens=obj_tokens, draft_quals=draft_quals):
            return False
    return matched_action or not require_all_near


def has_unattributed_advice(text: str, packet_or_item: dict) -> bool:
    """Return whether `text` invents operator/user directives or configuration claims absent from unquoted source text."""
    if not isinstance(text, str) or not text.strip():
        return False
    src = _unquoted_source_text(packet_or_item)
    if _INTENDED_CONFIG_RE.search(text) and not _SRC_CONFIG_RE.search(src):
        return True
    has_directive = bool(_DIRECTIVE_TARGET_RE.search(text))
    if has_directive and not _directive_actions_supported(text, src):
        return True
    if any(claim_re.search(text) and not src_re.search(src) for claim_re, src_re in _LEXICAL_ADVICE_CHECKS):
        if not (
            has_directive
            and _directive_actions_supported(
                text,
                src,
                require_all_near=True,
                cue_prefix=_EXPLICIT_IMPERATIVE_CUE_PREFIX,
            )
        ):
            return True
    return False


_DONE_EXCUSED_PREFIX_RE = re.compile(
    r"\b(?:should|must|will|would|could|may|might|to|be|not|never|yet|no|without|asks?|"
    r"requests?|proposes?|wants?|plans?|needs?)\s+(?:(?:yet|been|be|being|to|kept|left)\s+)*$"
)
_DONE_UNPROVEN_PREFIX_RE = re.compile(
    r"\b(?:not|never|cannot|should|must|will|would|could|may|might|to|no)\b(?:\s+\w+){0,3}\s*$"
)
_DONE_CLAUSE_BOUNDARY_RE = re.compile(
    r"(?:\.(?=\s|$)|[!?;\n]|\b(?:while|whereas|because|since|although|though|when|where|if|unless|that|and|but|or)\b)"
)
_EXT_DEP_CORE_NAMES = (
    r"openssl|libressl|boringssl|wolfssl|mbedtls|gnutls|nss|rustls|"
    r"zlib|zstd|brotli|sqlite|libevent|jemalloc|glibc|musl|"
    r"firefox|gecko|chromium|webkit|noscript|"
    r"rustc|cargo|rust\s+v?\d+(?:\.\d+|\.x)*\+?|"
    r"golang|go\s+v?\d+(?:\.\d+|\.x)*\+?|"
    r"python|nodejs|node\.js|llvm|clang|gcc|systemd|"
    r"linux|debian|ubuntu|fedora|alpine|rhel|centos|freebsd|openbsd|netbsd|macos|os\s+x|darwin|windows|android|ios|"
    r"(?:(?:the|an?|this|upstream)\s+)?(?:(?:underlying|host|target|upstream)\s+)?"
    r"(?:library|libraries|dependency|dependencies|kernel|compiler|runtime|operating\s+system|libc)"
)
_EXT_DAEMON_NAMES = r"nginx|apache|haproxy|unbound|caddy|envoy"
_DEP_VERSION_TAIL = (
    r"(?:\s+v?\d+(?:\.\d+|\.x)*[a-z0-9.+-]*)?"
    r"(?:\s*\([^()\n]{1,40}\))?"
    r"(?:,?\s+(?:which|that))?"
    r"(?:\s+(?:also|now|already|always|effectively|silently|typically|generally|by\s+default))*"
)
_EXT_DEP_CORE_SUBJECT_RE = re.compile(rf"\b(?:{_EXT_DEP_CORE_NAMES})\b{_DEP_VERSION_TAIL}\s+$")
_EXT_DAEMON_SUBJECT_RE = re.compile(rf"\b(?:{_EXT_DAEMON_NAMES})\b{_DEP_VERSION_TAIL}\s+$")
_DEFAULT_BEHAVIOR_CUE_RE = re.compile(
    r"\b(?:by\s+default|at\s+compile[- ]time|at\s+build[- ]time|in\s+default\s+(?:builds?|config(?:uration)?)|"
    r"in\s+its\s+default\s+(?:config(?:uration)?|build)|out\s+of\s+the\s+box|default\s+builds?)\b"
)
_EXT_ANY_DEP_IN_CLAUSE_RE = re.compile(rf"\b(?:{_EXT_DEP_CORE_NAMES}|{_EXT_DAEMON_NAMES})\b")
_TOR_ACTOR_SUBJECT_RE = re.compile(
    r"\b(?:tor(?:\s+browser)?|arti|snowflake|webtunnel|lyrebird|tails|orbot|oniux|"
    r"developers?|maintainers?|operators?)(?:\s+(?:has|have|had))?(?:\s+(?:already|now|also))?\s+$"
)

_DONE_SENTENCE_SPLIT_RE = re.compile(r"(?:\.(?=\s|$)|[!?]|;)")
_REQUEST_OR_NEG_PREFIX_RE = re.compile(
    r"\b(?:asks?|asked|requests?|requested|proposes?|proposed|suggests?|suggested|recommends?|recommended|"
    r"wants?|wanted|plans?|planned|needs?|needed|tries?|tried|attempts?|attempted|"
    r"instead\s+of|avoid(?:s|ed)?|prevent(?:s|ed)?|refus(?:e|es|ed)|fail(?:s|ed)?\s+to|without)\b(?:\s+\w+){0,3}\s*$"
)
_WHAT_DID_WAS_RE = re.compile(r"\bwhat\s+(?:i|we|they|he|she|@?[a-z0-9_-]+)\s+did\s+was\b")
_DID_COMPLETED_RE = re.compile(
    r"\b(?:i|we|they|he|she|@?[a-z0-9_-]+)\s+did\s+(?!not\b|never\b)"
    r"(?:(?:in\s+fact|indeed|already|actually)\s+)?$"
)
_DID_COMPOUND_RE = re.compile(
    r"\b(?:i|we|they|he|she|@?[a-z0-9_-]+)\s+did\s+(?!not\b|never\b)"
    r"(?:(?:in\s+fact|indeed|already|actually)\s+)?[a-z]+\b[^.!?;\n]{0,180}\band\s+$"
)
_AFTER_DID_BLOCKED_RE = re.compile(
    r"^\s*(?:not|never)\b|"
    r"\b(?:asks?|asked|requests?|requested|proposes?|proposed|suggests?|suggested|recommends?|recommended|"
    r"wants?|wanted|plans?|planned|needs?|needed|tries?|tried|attempts?|attempted|"
    r"whether|if|how|why|can|could|should|would|will|may|might|must)\b"
)
_APPLIED_GERUND_RE = re.compile(
    r"(?:"
    r"\b(?P<verb>applied|implemented|mitigated|resolved|fixed|completed|finished|performed|executed)\b[^.!?;]{0,60}\b(?:of|by)\s+$"
    r"|\b(?P<verb2>completed|finished)\s+$"
    r")"
)
_BASE_ING_FORMS = {
    "remove": "removing",
    "fix": "fixing",
    "patch": "patching",
    "resolve": "resolving",
    "deploy": "deploying",
    "disable": "disabling",
    "revoke": "revoking",
    "rotate": "rotating",
    "ship": "shipping",
    "merge": "merging",
}
STRICT_DONE_EQUIV_FORMS = {
    "removed": ("removed", "removes"),
    "removes": ("removes", "removed"),
    "resolved": ("resolved", "resolves"),
    "resolves": ("resolves", "resolved"),
    "deployed": ("deployed", "deploys"),
    "deploys": ("deploys", "deployed"),
    "disabled": ("disabled", "disables"),
    "disables": ("disables", "disabled"),
    "revoked": ("revoked", "revokes"),
    "revokes": ("revokes", "revoked"),
    "rotated": ("rotated", "rotates"),
    "rotates": ("rotates", "rotated"),
    "shipped": ("shipped",),
    "ships": ("ships", "shipped"),
    "merged": ("merged", "merges"),
    "merges": ("merges", "merged"),
}


def is_excused_done_verb(text: str, start: int, end: int, word: str) -> bool:
    """Return whether normalized `text[start:end]` (`word`) is modal/negated or descriptive dependency behavior."""
    if _DONE_EXCUSED_PREFIX_RE.search(text[max(0, start - 90) : start]):
        return True
    left_win = text[max(0, start - 120) : start]
    clause_before = _DONE_CLAUSE_BOUNDARY_RE.split(left_win)[-1]
    right_win = text[end : min(len(text), end + 120)]
    clause_after = _DONE_CLAUSE_BOUNDARY_RE.split(right_win, 1)[0]
    if word in {"disables", "removes", "ships"}:
        if _EXT_DEP_CORE_SUBJECT_RE.search(clause_before):
            return True
        if _EXT_DAEMON_SUBJECT_RE.search(clause_before) and _DEFAULT_BEHAVIOR_CUE_RE.search(
            clause_before + word + clause_after
        ):
            return True
    if word in {"disabled", "removed", "shipped"} and not _TOR_ACTOR_SUBJECT_RE.search(clause_before):
        clause_full = clause_before + word + clause_after
        if _DEFAULT_BEHAVIOR_CUE_RE.search(clause_full) and _EXT_ANY_DEP_IN_CLAUSE_RE.search(clause_full):
            return True
    return False


def _sentence_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    sent_start = 0
    for sep in _DONE_SENTENCE_SPLIT_RE.finditer(text, 0, start):
        sent_start = sep.end()
    next_sep = _DONE_SENTENCE_SPLIT_RE.search(text, end)
    sent_end = next_sep.start() if next_sep else len(text)
    return sent_start, sent_end


def _is_factual_sentence(text: str, sent_start: int, sent_end: int, start: int, end: int | None = None) -> bool:
    if sent_end < len(text) and text[sent_end : sent_end + 1] == "?":
        return False
    sent_before = text[sent_start:start].lstrip()
    if sent_before.startswith(("if ", "whether ", "unless ")):
        return False
    clause_before = sent_before.rsplit(",", 1)[-1].lstrip()
    if re.search(r"(?<!-)\b(?:if|whether|unless)\s+", clause_before) is not None:
        return False
    sent_after = text[start if end is None else end : sent_end]
    clause_after = re.split(r",\s*(?:and|but|so|yet|while|whereas)\b", sent_after, maxsplit=1)[0]
    return re.search(r"(?<!-)\b(?:if|whether|unless)(?!-)\b", clause_after) is None


def is_action_stated_in_source(source_plain: str, word: str, *, base_forms: dict[str, str]) -> bool:
    """Return whether `word` is stated in normalized `source_plain` without negation, modal, or request framing."""
    for form in STRICT_DONE_EQUIV_FORMS.get(word, (word,)):
        for match in re.finditer(rf"\b{form}\b(?!-)", source_plain):
            prev45 = source_plain[max(0, match.start() - 45) : match.start()]
            if _DONE_UNPROVEN_PREFIX_RE.search(prev45) or _REQUEST_OR_NEG_PREFIX_RE.search(prev45):
                continue
            sent_start, sent_end = _sentence_bounds(source_plain, match.start(), match.end())
            if not _is_factual_sentence(source_plain, sent_start, sent_end, match.start(), match.end()):
                continue
            return True
    base = base_forms.get(word)
    if base is None:
        return False
    for match in re.finditer(rf"\b{base}\b(?!-)", source_plain):
        prev45 = source_plain[max(0, match.start() - 45) : match.start()]
        if _DONE_UNPROVEN_PREFIX_RE.search(prev45) or _REQUEST_OR_NEG_PREFIX_RE.search(prev45):
            continue
        sent_start, sent_end = _sentence_bounds(source_plain, match.start(), match.end())
        if not _is_factual_sentence(source_plain, sent_start, sent_end, match.start(), match.end()):
            continue
        sent_before = source_plain[sent_start : match.start()]
        was_matches = list(_WHAT_DID_WAS_RE.finditer(sent_before))
        if was_matches:
            after_was = sent_before[was_matches[-1].end() :]
            if not _AFTER_DID_BLOCKED_RE.search(after_was):
                return True
        if _DID_COMPLETED_RE.search(sent_before):
            return True
        if _DID_COMPOUND_RE.search(sent_before) and not _AFTER_DID_BLOCKED_RE.search(sent_before):
            return True
    if (ing := _BASE_ING_FORMS.get(base)) is not None:
        for match in re.finditer(rf"\b{ing}\b(?!-)", source_plain):
            sent_start, sent_end = _sentence_bounds(source_plain, match.start(), match.end())
            if not _is_factual_sentence(source_plain, sent_start, sent_end, match.start(), match.end()):
                continue
            sent_before = source_plain[sent_start : match.start()]
            clause = sent_before[-90:]
            if (ger_match := _APPLIED_GERUND_RE.search(clause)) is not None:
                v_offset = ger_match.start("verb") if ger_match.group("verb") is not None else ger_match.start("verb2")
                v_pos = max(0, len(sent_before) - len(clause)) + v_offset + sent_start
                v_prev = source_plain[max(0, v_pos - 45) : v_pos]
                if not _DONE_UNPROVEN_PREFIX_RE.search(v_prev) and not _REQUEST_OR_NEG_PREFIX_RE.search(v_prev):
                    return True
    return False


def label_limits(sources: list[dict]) -> dict:
    """The confidence, state and category labels a story told by these sources may carry: confirmed
    needs an official source that is not a tag, or a merged merge request; tagged needs a tag
    source; a story told only by merge requests is merged and not a release; issues or merge
    requests alone may not carry state released; and non-release verified TROVE advisories must
    stay categorized as security (official security releases may carry security or release)."""
    confirmable = any(
        (
            source.get("authority") == "official"
            and source.get("kind") != "tag"
            and not is_github_prerelease_item(source)
            and not is_unenriched_github_bare_tag(source)
        )
        or (is_official_psa_announcement(source) and should_confirm_official_feed(source))
        or (source.get("kind") == "gitlab_mr" and source.get("upstream_state") == "merged")
        for source in sources
    )
    has_gh_prerelease_or_bare = any(
        is_github_prerelease_item(source) or is_unenriched_github_bare_tag(source)
        for source in sources
    )
    has_release_capable = any(
        source.get("kind") not in {"gitlab_issue", "gitlab_mr", "hackerone"}
        and not is_github_prerelease_item(source)
        and not is_unenriched_github_bare_tag(source)
        for source in sources
    )
    tagged = any(source.get("kind") == "tag" for source in sources) or has_gh_prerelease_or_bare
    merges = bool(sources) and all(source.get("kind") == "gitlab_mr" for source in sources)
    non_release_only = bool(sources) and not has_release_capable
    trove = any(is_trove_item(source) or source.get("mandatory_news_rule") == "trove" for source in sources)
    official_release = any(
        is_official_release_announcement(source)
        or (source.get("authority") == "official" and source.get("kind") == "tag")
        for source in sources
    )
    allowed_tags = [value for value in CATEGORIES if not merges or value != "release"]
    if merges:
        allowed_states = ["merged"]
    else:
        allowed_states = [
            value for value in STATES
            if (tagged or value != "tagged") and (not non_release_only or value != "released")
        ]
    if trove:
        allowed_categories = ["security", "release"] if (official_release and not merges) else ["security"]
    else:
        allowed_categories = allowed_tags
    return {
        "confidence": [value for value in CONFIDENCES if confirmable or value != "confirmed"],
        "state": allowed_states,
        "category": allowed_categories,
        "tags": allowed_tags,
    }


def widen_release_state_for_update(limits: dict, prior: dict | None) -> dict:
    """Preserve `'released'` in update state `limits` only when `prior` already has `state == 'released'`."""
    if not isinstance(limits, dict) or not isinstance(prior, dict):
        return limits
    if prior.get("state") == "released":
        allowed = set(limits.get("state") or ())
        allowed.add("released")
        limits["state"] = [value for value in STATES if value in allowed]
    return limits


def apply_label_limits(properties: dict, limits: dict, *, nullable: bool = False) -> None:
    """Restrict schema enum choices in place to the labels allowed by source limits."""
    def rule(field: str) -> dict:
        """Select the target property schema dictionary for nullable or required fields."""
        return properties[field]["anyOf"][0] if nullable else properties[field]

    for key, allowed in limits.items():
        if key != "tags" and key in properties:
            rule(key)["enum"] = list(allowed)
    if "tags" in properties and ("tags" in limits or "category" in limits):
        tags_allowed = limits.get("tags") or limits["category"]
        rule("tags")["items"]["enum"] = list(tags_allowed)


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
                on_request(1)  # Reserve durably before any endpoint attempt.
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
