"""Canonical source text extraction, quote stripping, identifier parsing, authority & clustering."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from urllib.parse import unquote, urlsplit

from ..util import (
    LIST_ARCHIVE_HOST,
    _url_host,
    digest,
    folded_labels,
    gitlab_project_path,
    is_github_prerelease_item,
    is_prerelease_version,
    is_unenriched_github_bare_tag,
    item_identity,
    safe_canonical_url,
    software_from_url,
)

# ---------------------------------------------------------------------------
# Mailing-list reply unquoting
# ---------------------------------------------------------------------------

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
    return bool(_MAIL_QUOTE_INTRO_RE.match(norm) or _FROM_HEADER_RE.match(norm) or _DATED_QUOTE_INTRO_RE.match(norm))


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
    after_hdr = nonblank(end)
    if after_hdr < len(norm_lines) and (quoted[after_hdr] or (has_original_marker and drop[after_hdr])):
        return end
    return None


def unquoted_text(text: str) -> str:
    """Drop `>`-quoted reply lines so own-item updates use only unquoted prose."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(">"))


def unquoted_mail_text(text: str) -> str:
    """Strip `>`-quoted reply lines and quote-attribution headers preceding them."""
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


# ---------------------------------------------------------------------------
# Unified source, packet, and comment text extractors
# ---------------------------------------------------------------------------

def source_body_text(source: dict, *, unquoted: bool = False, authored_passages: bool = True) -> str:
    """Return body text from either a raw collector item or a packet source dict."""
    if not isinstance(source, dict):
        return ""
    url = str(source.get("url") or "")
    passages = source.get("passages") if isinstance(source.get("passages"), list) else ()
    raw_content = str(source.get("source_content") if isinstance(source.get("source_content"), str) else (source.get("content") or ""))
    if unquoted and isinstance(source.get("unquoted_content"), str) and source["unquoted_content"] and (
        not url or is_quoted_list_post(url, raw_content)
    ):
        return source["unquoted_content"]
    body = next((source[k] for k in ("source_content", "content", "unquoted_content") if isinstance(source.get(k), str)), "")
    if not body and passages:
        p_texts = []
        for p in passages:
            if isinstance(p, str) and p:
                p_texts.append(p)
            elif isinstance(p, dict) and not p.get("metadata") and isinstance(p.get("text"), str) and p["text"]:
                if authored_passages or "author" not in p:
                    p_texts.append(p["text"])
        body = "\n".join(p_texts)
    if unquoted and body and is_quoted_list_post(url, body):
        return unquoted_mail_text(body)
    return body


def source_comment_texts(source: dict) -> list[str]:
    """Return comment strings from raw `public_comments` and/or packet authored `passages`."""
    if not isinstance(source, dict):
        return []
    out: list[str] = []
    for note in (source.get("public_comments") if isinstance(source.get("public_comments"), list) else ()):
        if isinstance(note, dict) and isinstance(note.get("body"), str) and note["body"]:
            out.append(note["body"])
    if isinstance(source.get("passages"), list):
        for p in source["passages"]:
            if isinstance(p, dict) and "author" in p and isinstance(p.get("text"), str) and p["text"]:
                if p["text"] not in out:
                    out.append(p["text"])
    return out


def source_item_text(
    source: dict,
    *,
    unquoted: bool = False,
    include_comments: bool = True,
    authored_passages: bool = True,
) -> str:
    """Return canonical joined text (`title`, body, and optionally comments) for one source/item dict."""
    if not isinstance(source, dict):
        return ""
    parts: list[str] = []
    if isinstance(source.get("title"), str) and source["title"]:
        parts.append(source["title"])
    body = source_body_text(
        source,
        unquoted=unquoted,
        authored_passages=(False if include_comments else authored_passages),
    )
    if body:
        parts.append(body)
    if include_comments:
        parts.extend(source_comment_texts(source))
    return "\n".join(parts)


def source_full_text(
    packet_or_item: dict,
    *,
    unquoted: bool = False,
    include_comments: bool = True,
) -> str:
    """Extract unified text from either a single source/item dict or a `{'sources': [...]}` packet."""
    if not isinstance(packet_or_item, dict):
        return ""
    if isinstance(packet_or_item.get("sources"), list):
        return "\n".join(
            text
            for src in packet_or_item["sources"]
            if isinstance(src, dict)
            and (text := source_item_text(src, unquoted=unquoted, include_comments=include_comments))
        )
    return source_item_text(packet_or_item, unquoted=unquoted, include_comments=include_comments)


def source_impact_text(packet_or_item: dict) -> str:
    """Return unquoted text eligible for `why_it_matters` grounding (excluding email reply subjects)."""
    if not isinstance(packet_or_item, dict):
        return ""
    sources = packet_or_item.get("sources") if isinstance(packet_or_item.get("sources"), list) else (packet_or_item,)
    parts: list[str] = []
    for src in sources:
        if not isinstance(src, dict):
            continue
        passages = [p for p in (src.get("passages") or ()) if isinstance(p, dict)]
        passage_texts = [p["text"] for p in passages if isinstance(p.get("text"), str)]
        raw_body = source_body_text(src, unquoted=False) or "\n".join(passage_texts)
        if isinstance(src.get("unquoted_content"), str) and src["unquoted_content"]:
            parts.append(src["unquoted_content"])
            parts.extend(p["text"] for p in passages if "author" in p and isinstance(p.get("text"), str))
        elif is_quoted_list_post(src.get("url"), raw_body):
            parts.append(unquoted_mail_text(raw_body))
            parts.extend(p["text"] for p in passages if "author" in p and isinstance(p.get("text"), str))
        else:
            if isinstance(src.get("title"), str) and src["title"]:
                parts.append(src["title"])
            body = source_body_text(src, unquoted=False, authored_passages=False)
            if body:
                parts.append(body)
            parts.extend(source_comment_texts(src))
    return "\n".join(p for p in parts if p)


# Backwards-compatible aliases used internally during migration.
_source_body_text = source_body_text
_source_full_text = source_item_text


# ---------------------------------------------------------------------------
# Operators, authorities & mandatory-news classification
# ---------------------------------------------------------------------------

DIRAUTH_GITLAB_USERS = (
    "andreas",    # dannenberg
    "arma",       # moria1
    "gman999",    # Serge (bridge authority)
    "linus",      # maatuska
    "micah",      # longclaw
    "sebastian",  # gabelmoo
    "sina",       # faravahar
    "stefani",    # bastet / sekhmet
    "usura",      # dizum
    "weasel",     # tor26
)
DIRAUTH_NICKNAMES = (
    "maatuska", "bastet", "moria1", "dannenberg", "dizum",
    "faravahar", "gabelmoo", "longclaw", "sekhmet", "tor26", "serge",
)
DIRAUTH_NICKNAME_RE = re.compile(r"\b(?:" + "|".join(DIRAUTH_NICKNAMES) + r")\b", re.I)
_DIRAUTH_LABELS = frozenset({"directory authority (dirauth)", "dirauth"})
DEFAULT_TOR_CORE_USERS: tuple[str, ...] = (
    "acute", "agix", "agrabeli", "ahf", "alsmith", "anadahz", "anarcat", "andreas", "anonym",
    "antonela", "arlolra", "arma", "arthuredelstein", "arturo", "asn", "atagar", "bdavila",
    "biella", "boklm", "bokonon", "boyska", "brizental", "christian", "clairehurst", "cohosh",
    "cve", "dan_b", "dennis_jackson", "dgoulet", "diana", "dianamtor", "diziet", "djackson",
    "donuts", "drwhax", "egypcio", "elshrek", "emmapeel", "esraa", "eta", "flexlibris", "gaba",
    "gabi", "gazebook", "geko", "ggus", "gk", "gman999", "groente", "groentor", "gunner",
    "haxxpop", "hc", "hellais", "hiro", "iang", "iangoldberg", "inf0", "intrigeri", "irl",
    "isabela", "jacobo", "jnewsome", "juga", "julius", "jvoisin", "karsten", "kat", "kat5",
    "kevun", "kushal", "lavamind", "lelutin", "linus", "ma1", "mattlav", "meejah", "meskio",
    "micah", "micahflee", "morgan", "morganava", "mtigas", "n8fr8", "nadya", "nah", "narrira",
    "nickm", "nicob", "nvjacobo", "ohmygodel", "opara", "pastly", "pavel", "phw", "pierov",
    "pulls", "q", "qbi", "ramy", "rgdd", "rhatto", "robgjansen", "sajolida", "sanketh",
    "sarah", "sarthikg", "sebastian", "sengler", "shelikhoo", "sjmurdoch", "stefani",
    "syverson", "teor", "theenbyperor", "thorin", "tjr", "trinity-1686a", "weasel",
    "wesleyac", "wseltzer", "wshackleton", "yawningangel", "zen-fu",
)
TROVE_RE = re.compile(r"\bTROVE-\d{4}-\d{3,5}\b", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
PROPOSAL_RE = re.compile(r"\b(?:proposal\s+#?|prop\s*#|\bprop\s+)([1-9]\d{2,3})\b(?!\.\d)", re.I)
_HACKERONE_REPORT_RE = re.compile(
    r"https?://(?:www\.)?hackerone\.com/reports/\d+\b|\breported\s+via\s+\[?hackerone\b",
    re.IGNORECASE,
)
_RELEASE_ANNOUNCE_TITLE_RE = re.compile(
    r"\b(?:new release|security release|tor (?:stable|alpha|release)\b|\[release\])",
    re.I,
)
_LIST_ARCHIVE_THREAD_PATH_RE = re.compile(
    r"^/(?:mailman3/hyperkitty/list/[^/]+/(?:message|thread)/[^/]+"
    r"|archives/list/[^/]+/(?:message|thread)/[^/]+"
    r"|pipermail/[^/]+/[^/]+/[^/]+"
    r"|m/[^/]+/?\Z)",
    re.I,
)
_SUBJECT_NOISE_RE = re.compile(r"^(?:\[[^\]]+\]|fwd?\s*:|\(fwd\))\s*", re.I)
_SUBJECT_REPLY_RE = re.compile(r"^(?:re|aw|sv)(?:\[\d+\])?\s*[:.]\s*", re.I)


def dirauth_user_set(users: Iterable[str] | None = None) -> set[str]:
    """Normalize configured or default directory-authority GitLab usernames to lowercase."""
    return {u.strip().lower() for u in (DIRAUTH_GITLAB_USERS if users is None else users) if isinstance(u, str) and u.strip()}


def tor_core_user_set(users: Iterable[str] | None = None) -> set[str]:
    """Normalize configured or default Tor Project GitLab usernames to lowercase."""
    return {u.strip().lower() for u in (DEFAULT_TOR_CORE_USERS if users is None else users) if isinstance(u, str) and u.strip()}


def _has_gitlab_user_activity(item: dict, users: set[str]) -> bool:
    if not users:
        return False
    if isinstance(author := item.get("author"), str) and author.strip().lower() in users:
        return True
    return any(
        isinstance(notes := item.get(field), list)
        and any(isinstance(n, dict) and isinstance(n.get("author"), str) and n["author"].strip().lower() in users for n in notes)
        for field in ("public_comments", "dirauth_notes")
    )


def trove_ids(item: dict) -> list[str]:
    """Extract deduplicated uppercase `TROVE-YYYY-NNN` identifiers from title and non-comment body."""
    if not isinstance(item, dict):
        return []
    # Security invariant: never trust public_comments or authored comment passages for TROVE elevation.
    text = source_item_text(item, include_comments=False, authored_passages=False)
    return list(dict.fromkeys(m.upper() for m in TROVE_RE.findall(text)))


def cve_ids(item: dict) -> list[str]:
    """Extract deduplicated uppercase `CVE-YYYY-NNNN` identifiers from title, body/passages, and comments."""
    if not isinstance(item, dict):
        return []
    return list(dict.fromkeys(m.upper() for m in CVE_RE.findall(source_item_text(item, include_comments=True))))


def proposal_ids(item: dict) -> list[str]:
    """Extract deduplicated Tor proposal numbers (`Proposal NNN` / `Prop#NNN`) from title, body, and comments."""
    if not isinstance(item, dict):
        return []
    title = item["title"] if isinstance(item.get("title"), str) else ""
    body = source_body_text(item, authored_passages=False)
    comments = source_comment_texts(item)
    return list(dict.fromkeys(PROPOSAL_RE.findall("\n".join((title, body, *comments)))))


def is_hackerone_item(item: dict) -> bool:
    """Return whether `item` is an authoritative HackerOne disclosure or GitLab report."""
    if not isinstance(item, dict):
        return False
    if item.get("authority") == "hackerone":
        return True
    if item.get("authority") == "community":
        return False
    if item.get("kind") == "hackerone":
        return True
    host = _url_host(item.get("url"))
    if host == "hackerone.com" or host.endswith(".hackerone.com"):
        return True
    if item.get("kind") not in {"gitlab_issue", "gitlab_mr"}:
        return False
    if any(f == "hackerone" or f.startswith("hackerone::") for f in folded_labels(item)):
        return True
    return bool(_HACKERONE_REPORT_RE.search(source_item_text(item, include_comments=False)))


def is_trove_item(item: dict) -> bool:
    """Return whether `item` is a verified official, project, or Tor GitLab TROVE advisory."""
    return (
        isinstance(item, dict)
        and bool(trove_ids(item))
        and (
            item.get("authority") in {"official", "project-sender", "hackerone", "dirauth-operator", "tor-core"}
            or (
                item.get("authority") != "community"
                and item.get("kind") in {"gitlab_issue", "gitlab_mr"}
                and _url_host(item.get("url")) == "gitlab.torproject.org"
            )
        )
    )


def is_dirauth_item(item: dict, dirauth_users: Iterable[str] | None = None) -> bool:
    """Return whether `item` is a Tor GitLab ticket or MR from or with a directory-authority operator."""
    if not isinstance(item, dict):
        return False
    if item.get("authority") == "dirauth-operator":
        return True
    if item.get("authority") == "community" or item.get("kind") not in {"gitlab_issue", "gitlab_mr"} or _url_host(item.get("url")) != "gitlab.torproject.org":
        return False
    if folded_labels(item) & _DIRAUTH_LABELS:
        return True
    return _has_gitlab_user_activity(item, dirauth_user_set(dirauth_users))


def is_tor_core_item(item: dict, tor_core_users: Iterable[str] | None = None) -> bool:
    """Return whether `item` is a Tor GitLab ticket or MR from or with a Tor core contributor."""
    if not isinstance(item, dict):
        return False
    if item.get("authority") == "tor-core":
        return True
    if item.get("authority") == "community" or item.get("kind") not in {"gitlab_issue", "gitlab_mr"} or _url_host(item.get("url")) != "gitlab.torproject.org":
        return False
    return _has_gitlab_user_activity(item, tor_core_user_set(tor_core_users))


def effective_authority(
    item: dict,
    dirauth_users: Iterable[str] | None = None,
    tor_core_users: Iterable[str] | None = None,
) -> str | None:
    """Return `item`'s authority after promoting HackerOne, dirauth-operator, or tor-core development items."""
    if item.get("authority") != "development":
        return item.get("authority")
    if is_hackerone_item(item):
        return "hackerone"
    if is_dirauth_item(item, dirauth_users):
        return "dirauth-operator"
    if is_tor_core_item(item, tor_core_users):
        return "tor-core"
    return "development"


def _strip_subject_prefixes(title: object) -> tuple[str, bool]:
    text = re.sub(r"\s+", " ", str(title or "")).strip()
    is_reply = False
    while text:
        if match := _SUBJECT_NOISE_RE.match(text):
            text = text[match.end() :]
        elif match := _SUBJECT_REPLY_RE.match(text):
            is_reply = True
            text = text[match.end() :]
        else:
            break
    return text.strip().lower(), is_reply


def thread_subject(item: dict) -> tuple[str | None, bool]:
    """Normalized subject for HyperKitty list items (>= 3 words) and whether it is a reply."""
    if "/hyperkitty/list/" not in str(item.get("url") or ""):
        return None, False
    cleaned, is_reply = _strip_subject_prefixes(item.get("title"))
    return (cleaned if len(cleaned.split()) >= 3 else None), is_reply


def is_official_release_announcement(item: dict) -> bool:
    """Return whether `item` is an official Tor Project release announcement feed entry."""
    if not isinstance(item, dict) or item.get("authority") != "official" or item.get("kind") != "feed":
        return False
    title = str(item.get("title") or "")
    _, is_reply = _strip_subject_prefixes(title)
    if is_reply:
        return False
    if _RELEASE_ANNOUNCE_TITLE_RE.search(title):
        return True
    probe = {
        "title": title,
        "content": source_body_text(item),
        "kind": item["kind"],
        "url": str(item.get("url") or ""),
        **({"product": item["product"]} if item.get("product") else {}),
    }
    return item_cluster(probe).startswith("release:")


_PSA_TAG_RE = re.compile(r"\[PSA\]", re.I)


def is_official_psa_announcement(item: dict) -> bool:
    """Return whether `item` is a verified @torproject.org non-reply `[PSA]` mailing-list announcement."""
    if (
        not isinstance(item, dict)
        or item.get("kind") != "feed"
        or item.get("authority") != "project-sender"
        or str(item.get("sender_domain") or "").strip().lower() != "torproject.org"
    ):
        return False
    title = str(item.get("title") or "")
    _, is_reply = _strip_subject_prefixes(title)
    return bool(_PSA_TAG_RE.search(title) and not is_reply)


_METRICS_ALERTS_LIST_PATH = "/mailman3/hyperkitty/list/metrics-alerts@lists.torproject.org"
_METRICS_ALERTS_URL_MARKER = f"{LIST_ARCHIVE_HOST}{_METRICS_ALERTS_LIST_PATH}"
_METRICS_ALERTS_TITLE_PREFIX_RE = re.compile(
    r"^(?:(?:re|aw|sv|fwd?)(?:\[\d+\])?\s*[:.]\s*|\(fwd\)\s*)*\[metrics-alerts\]",
    re.I,
)


def is_metrics_alerts_item(item: dict) -> bool:
    """Return whether `item` comes from `metrics-alerts@lists.torproject.org` or has a `[metrics-alerts]` title prefix."""
    if not isinstance(item, dict):
        return False
    raw_url = str(item.get("url") or "").strip()
    if raw_url:
        try:
            parsed = urlsplit(raw_url)
        except ValueError:
            parsed = None
        if parsed is not None and parsed.scheme:
            host = (parsed.hostname or "").lower().rstrip(".")
            path = unquote(parsed.path or "").lower()
            if host == LIST_ARCHIVE_HOST and (path == _METRICS_ALERTS_LIST_PATH or path.startswith(f"{_METRICS_ALERTS_LIST_PATH}/")):
                return True
        else:
            norm_raw = unquote(raw_url).lower()
            if norm_raw == _METRICS_ALERTS_URL_MARKER or norm_raw.startswith(f"{_METRICS_ALERTS_URL_MARKER}/"):
                return True
    title = item.get("title") if isinstance(item.get("title"), str) else ""
    return bool(_METRICS_ALERTS_TITLE_PREFIX_RE.match(title.lstrip()))


def is_tpa_team_item(item: dict) -> bool:
    """Return whether `item` originates from the Tor Project Sysadmin (`tpo/tpa/team`) GitLab project."""
    if not isinstance(item, dict):
        return False
    raw_url = str(item.get("url") or "").strip()
    if not raw_url:
        return False
    if gitlab_project_path(raw_url) == "tpo/tpa/team":
        return True
    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return False
    if parsed.scheme:
        host = (parsed.hostname or "").lower().rstrip(".")
        path = (parsed.path or "").lower()
        return host == "gitlab.torproject.org" and path.startswith("/tpo/tpa/team/")
    return raw_url.lower().startswith("gitlab.torproject.org/tpo/tpa/team/")


def is_torproject_new_thread(item: dict) -> bool:
    """Return whether `item` opens a new mailing-list thread from an official or @torproject.org sender."""
    if not isinstance(item, dict) or _url_host(item.get("url")) != LIST_ARCHIVE_HOST:
        return False
    try:
        path = urlsplit(str(item["url"])).path or ""
    except ValueError:
        return False
    if not _LIST_ARCHIVE_THREAD_PATH_RE.match(path):
        return False
    if item.get("authority") not in {"project-sender", "official"}:
        return False
    cleaned, is_reply = _strip_subject_prefixes(item.get("title"))
    return bool(cleaned) and not is_reply


def mandatory_news_rule(item: dict) -> str | None:
    """Return the mandatory news-value rule satisfied by `item`, or None."""
    if is_trove_item(item):
        return "trove"
    if is_official_release_announcement(item):
        return "release_announcement"
    if is_torproject_new_thread(item):
        return "torproject_new_thread"
    return None


def should_confirm_merged_mr(sources: Iterable[dict] | None) -> bool:
    """Return whether `sources` consists solely of non-community merged GitLab merge requests."""
    items = list(sources) if sources is not None else []
    return bool(items) and all(
        isinstance(s, dict)
        and s.get("kind") == "gitlab_mr"
        and s.get("upstream_state") == "merged"
        and s.get("authority") != "community"
        for s in items
    )


_OFFICIAL_FEED_TITLE_HEDGE_RE = re.compile(
    r"\b(?:suspected|unconfirmed|alleged(?:ly)?|plausibl[ey]|reportedly|rumou?r(?:ed|s)?|unverified)\b",
    re.I,
)
_OFFICIAL_FEED_HEDGE_RE = re.compile(
    r"\b(?:unconfirmed|not\s+confirmed|cannot\s+confirm|could\s+not\s+confirm|"
    r"alleged(?:ly)?|rumou?r(?:ed|s)?|unverified|"
    r"(?:may|might|could)\s+(?:have\s+been|be)\s+(?:compromised|attacked|intruded|breached|down|offline|affected|exposed|exploited|vulnerable|tampered)|"
    r"(?:appears?|seems?)\s+to\s+(?:have\s+been\s+|be\s+)?(?:compromised|attacked|breached)|"
    r"suspected\s+(?:compromise|attack|intrusion|breach|incident)|"
    r"plausibl[ey]\s+(?:compromised|attacked|breached)|"
    r"reportedly\s+(?:compromised|attacked|breached|down|offline))\b",
    re.I,
)


def should_confirm_official_feed(source: dict) -> bool:
    """Return whether `source` is an official (or Tor Project `[PSA]`) non-tag, non-prerelease, non-reply, non-hedged feed."""
    if not isinstance(source, dict) or source.get("kind") != "feed":
        return False
    if not (source.get("authority") == "official" or is_official_psa_announcement(source)):
        return False
    if is_github_prerelease_item(source):
        return False
    if safe_canonical_url(source.get("url")) and source.get("github_bare_tag") is True and source.get("tag_enriched") is not True:
        return False
    from ..util import github_release_repo_and_tag

    if github_release_repo_and_tag(source.get("url")) is not None and source.get("tag_enriched") is not True:
        body = source_body_text(source).strip()
        if not body or body.rstrip(".").casefold() == "no content":
            return False
    title = str(source.get("title") or "")
    _, is_reply = _strip_subject_prefixes(title)
    if is_reply or _OFFICIAL_FEED_TITLE_HEDGE_RE.search(title):
        return False
    return not _OFFICIAL_FEED_HEDGE_RE.search(source_item_text(source))


# ---------------------------------------------------------------------------
# Directory authority signal & story classification
# ---------------------------------------------------------------------------

_DIRAUTH_SIGNAL_RE = re.compile(
    r"\b(?:dirauth|directory[- ]authorit\w*|bridge[- ]authorit\w*|bwauth|"
    r"bandwidth[- ]authorit\w*|dirvote|v3ident|consensus|vot(?:e|es|ing)|"
    r"auth_dirs\.inc|fallback_dirs\.inc)\b",
    re.I,
)
_DIRAUTH_SECURITY_OR_DOS_RE = re.compile(
    r"\b(?:vulnerabilit\w*|exploit\w*|compromis\w*|hack(?:ed|ing)?|breach\w*|tamper\w*|deanonymiz\w*|"
    r"ddos|dos|denial[- ]of[- ]service|flood(?:ing|ed|s)?|attack(?:ed|ing|s|ers?)?|"
    r"overflow|use[- ]after[- ]free|out[- ]of[- ]bounds|null[- ]?(?:pointer|ptr)[- ]?deref\w*|"
    r"rce|remote\s+code|malicious|evasion|bypass\w*)\b",
    re.I,
)
_DIRAUTH_OPERATIONAL_TOPIC_RE = re.compile(
    r"\b(?:dirauth|directory\s+authorit\w*|bridge\s+authorit\w*|dirvote|consensus|vot(?:e|es|ing)|"
    r"bwauth|bandwidth\s+authorit\w*|v3ident|signing\s+key|identity\s+key|authority\s+key|"
    r"authority\s+list|dirauth\s+list|default\s+authorit\w*|auth_dirs\.inc|fallback_dirs\.inc|"
    r"orport|dirport|port\s+change|ipv[46]|dual[- ]stack|subnet|"
    r"migrat(?:e|ion|ing)|ip\s+(?:change|address|migrat\w*)|address\s+change|outage|offline|"
    r"unreachable|overload\w*|hardware|descriptor\s+upload|shared[- ]random|srv|guard\s+flags?|"
    r"missing\s+from\s+(?:the\s+)?consensus)\b",
    re.I,
)
_DIRAUTH_TITLE_OP_RE = re.compile(
    r"\b(?:address|ipv[46]|dual[- ]stack|subnet|migrat\w*|ip\b|keys?|v3ident|cert(?:ificate)?|"
    r"orport|dirport|ports?|rotat\w*|retir\w*|remov\w*|add(?:s|ed|ing)?|updat\w*|chang\w*|"
    r"regenerat\w*|refresh\w*|list|vot(?:e|es|ing)|consensus|dirvote|bwauth|"
    r"overload\w*|outage|offline|unreachable|degrad\w*|timeout\w*|upload\w*|guard\s+flags?|"
    r"srv|shared[- ]random|stale|missing|replac\w*|hardware|operational)\b",
    re.I,
)
_DIRAUTH_PORT_AUTH_RE = re.compile(
    rf"(?:"
    rf"(?:dirauth|directory\s+authorit\w*|bridge\s+authorit\w*|{'|'.join(DIRAUTH_NICKNAMES)})"
    rf"[^.!?\n,;]{{0,50}}\b(?:orport|dirport)\b"
    rf"|\b(?:orport|dirport)\b[^.!?\n,;]{{0,50}}"
    rf"\b(?:dirauth|directory\s+authorit\w*|bridge\s+authorit\w*|{'|'.join(DIRAUTH_NICKNAMES)})\b"
    rf")",
    re.I,
)
_DIRAUTH_LIST_FILE_RE = re.compile(r"\b(?:auth_dirs\.inc|fallback_dirs\.inc)\b", re.I)
_DIRAUTH_CHORE_RE = re.compile(r"\b(?:spelling\s+typo|comment\s+typo|minor\s+formatting|formatting\s+note)\b", re.I)


def has_dirauth_signal(source: dict) -> bool:
    """Return whether `source` explicitly carries a directory-authority label, host nickname, or voting/consensus term."""
    if not isinstance(source, dict):
        return False
    if folded_labels(source) & (_DIRAUTH_LABELS | {"directory authority"}):
        return True
    text = source_item_text(source)
    return bool(DIRAUTH_NICKNAME_RE.search(text) or _DIRAUTH_SIGNAL_RE.search(text))


def is_dirauth_operational_relevant(item: dict) -> bool:
    """Return whether a directory-authority GitLab item is operationally relevant (not a minor chore)."""
    if not isinstance(item, dict):
        return False
    labels = folded_labels(item)
    if labels & (_DIRAUTH_LABELS | {"directory authority"}):
        return True
    text = source_item_text(item)
    return bool(_DIRAUTH_OPERATIONAL_TOPIC_RE.search(text) and not _DIRAUTH_CHORE_RE.search(text))


def is_dirauth_category_story(sources: Iterable[dict] | None) -> bool:
    """Return whether `sources` describes non-security, non-release directory-authority operations."""
    items = list(sources) if sources is not None else []
    if not items or not all(isinstance(s, dict) for s in items):
        return False
    texts = [source_item_text(s) for s in items]
    for s, text in zip(items, texts):
        labels = folded_labels(s)
        probe = {**s, "content": text} if "content" not in s and "source_content" not in s else s
        if (
            s.get("kind") == "tag"
            or s.get("mandatory_news_rule") in {"trove", "release_announcement"}
            or is_trove_item(probe)
            or bool(trove_ids(s))
            or bool(CVE_RE.search(text))
            or is_hackerone_item(probe)
            or is_official_release_announcement(probe)
            or (
                s.get("kind") == "feed"
                and item_cluster({
                    "title": str(s.get("title") or ""),
                    "content": text,
                    "kind": "feed",
                    "url": str(s.get("url") or ""),
                    **({"product": s["product"]} if s.get("product") else {}),
                }).startswith("release:")
            )
            or "security" in labels
            or "dos" in labels
            or "ddos" in labels
            or any(lbl.startswith("severity::") for lbl in labels)
            or bool(_DIRAUTH_SECURITY_OR_DOS_RE.search(text))
        ):
            return False
    for s, text in zip(items, texts):
        labels = folded_labels(s)
        if labels & (_DIRAUTH_LABELS | {"directory authority"}):
            return True
        if _DIRAUTH_CHORE_RE.search(text):
            continue
        if s.get("authority") == "dirauth-operator" and has_dirauth_signal(s) and _DIRAUTH_OPERATIONAL_TOPIC_RE.search(text):
            return True
        title = str(s.get("title") or "")
        if DIRAUTH_NICKNAME_RE.search(title) or re.search(r"\b(?:dirauth|directory\s+authorit\w*|bridge\s+authorit\w*)\b", title, re.I):
            if _DIRAUTH_TITLE_OP_RE.search(title):
                return True
        is_tpo_core_gitlab = (
            s.get("kind") in {"gitlab_issue", "gitlab_mr", None}
            and (gitlab_project_path(s.get("url")) or "").startswith("tpo/core/")
        )
        if s.get("authority") != "community" or is_tpo_core_gitlab:
            if _DIRAUTH_LIST_FILE_RE.search(text) and (_DIRAUTH_TITLE_OP_RE.search(text) or DIRAUTH_NICKNAME_RE.search(text)):
                return True
            if _DIRAUTH_PORT_AUTH_RE.search(text) and not re.search(r"\b(?:my|our)\s+relays?\b", title, re.I):
                return True
    return False


# ---------------------------------------------------------------------------
# GitLab refs, release versions & clustering
# ---------------------------------------------------------------------------

GITLAB_PROJECT_PATH = r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+"
_PRODUCT_NAMES = {
    "tor-browser": r"tor[- ]browser",
    "snowflake": "snowflake",
    "webtunnel": "webtunnel",
    "lyrebird": "lyrebird",
    "oniux": "oniux",
    "orbot": "orbot",
    "arti": "arti",
    "tor": "tor",
}
_VERSION = re.compile(r"\d+\.\d+(?:\.\d+){0,2}(?:[-.]?(?:alpha|beta|rc|a)\.?\d*)?")
_RELEASE_QUALIFIERS = r"(?:(?:new|stable|alpha|beta|security|bugfix|releases?|version)\s+)*"
_RELEASE_AFTER = re.compile(r"\s+(?:is\s+)?(?:now\s+)?available\b")
_RELEASE_EOL = re.compile(r"\b(?:end[- ]of[- ]life|eol|out of support|no longer supported)\b")
_TAILS_RELEASE_TITLE = re.compile(
    rf"^\s*(?:new\s+release\s*:\s*)?tails[- ]{_RELEASE_QUALIFIERS}v?(\d+\.\d+(?:\.\d+)?)"
    r"(?=$|\s+(?:(?:is\s+)?(?:(?:now\s+)?available|out)\b|released\b)(?:[!.]+|\s|$)|[!.]+$)",
    re.I,
)
_GITLAB_OWN = re.compile(rf"^(https://[^/?#]+)/({GITLAB_PROJECT_PATH})/-/(?:issues|work_items|merge_requests|tags|blob)/\S+", re.I)
_GITLAB_URL_REF = re.compile(rf"^(https://[^/?#]+)/({GITLAB_PROJECT_PATH})/-/(issues|work_items|merge_requests)/(\d+)(?:/|$)", re.I)
_GITLAB_SHORT_REF = re.compile(rf"^(?:({GITLAB_PROJECT_PATH}))?([#!])(\d+)$")
_REF_TOKEN = rf"(?:https://[^\s<>()\[\]\"']+|(?<![\w/#!.-]){GITLAB_PROJECT_PATH}[#!]\d+\b|(?<![\w/#!])[#!]\d+\b)"
_CLOSING_SPAN = re.compile(
    rf"\b(?:clos(?:e|es|ed|ing)|fix(?:|es|ed|ing)|resolv(?:e|es|ed|ing))\s*:?\s+({_REF_TOKEN}(?:\s*(?:,|and)\s*{_REF_TOKEN})*)",
    re.I,
)
_ANY_REF = re.compile(_REF_TOKEN, re.I)
_RELEASE_MENTION = re.compile(
    rf"\b({'|'.join(_PRODUCT_NAMES.values())})[- ]{_RELEASE_QUALIFIERS}v?(\d+\.\d+(?:[\w.-]*\w)?)(?!(?:\w|\.\w))",
    re.I,
)
_GITHUB_BASE_VERSION_RE = re.compile(r"(?<![^\W_]|\.)v?(\d+(?:\.\d+)+)", re.I)

_TAILS_ADVISORY_TITLE_RE = re.compile(
    r"\b(?:known\s+security\s+vulnerabilit|numerous\s+security\s+holes?|security\s+(?:vulnerabilit|advisor|holes?))",
    re.I,
)
_TAILS_VULN_VER_RE = re.compile(
    r"\b(?:vulnerabilit\w*|holes?|affect(?:s|ed|ing)?|present)\s+in\s+(?:tails\s+)?v?(\d+\.\d+(?:\.\d+)?)\b"
    r"|_in_v?(\d+\.\d+(?:\.\d+)?)(?=/|\b)",
    re.I,
)
_TAILS_FIXED_EXPLICIT_PATTERNS = (
    re.compile(r"\b(?:fixed|resolved|addressed|patched|corrected)\s+in\s+tails\s+v?(\d+\.\d+(?:\.\d+)?)\b", re.I),
    re.compile(r"\bupgrade\s+to\s+tails\s+v?(\d+\.\d+(?:\.\d+)?)\b", re.I),
    re.compile(r"\btails\s+v?(\d+\.\d+(?:\.\d+)?)\s+(?:fixes|resolves|addresses|patches)\b", re.I),
    re.compile(r"\b(?:before|prior\s+to|<)\s+tails\s+v?(\d+\.\d+(?:\.\d+)?)\b", re.I),
)
_TAILS_FIXED_GENERIC_PATTERNS = (
    re.compile(r"\b(?:fixed|resolved|addressed|patched|corrected)\s+in\s+v?(\d+\.\d+(?:\.\d+)?)\b", re.I),
    re.compile(r"\bupgrade\s+to\s+v?(\d+\.\d+(?:\.\d+)?)\b", re.I),
)
_TAILS_MENTION_VER_RE = re.compile(r"\btails\s+v?(\d+\.\d+(?:\.\d+)?)\b", re.I)
_TAILS_CLAUSE_SPLIT_RE = re.compile(r"[\n;!?]+|\.(?:\s+|$)")
_TAILS_FIX_CUE_RE = re.compile(
    r"\b(?:fix(?:e[ds]|ing)?|resolv(?:e[ds]|ing)|address(?:e[ds]|ing)|patch(?:e[ds]|ing)|"
    r"correct(?:e[ds]|ing)|upgrad(?:e[ds]?|ing)\s+to\s+tails)\b",
    re.I,
)
_TAILS_DOC_ONLY_RE = re.compile(r"\b(?:documentation|manual|user\s+guide|faq|release\s+notes\s+link)\b", re.I)
_TAILS_OTHER_PRODUCT_RE = re.compile(
    rf"\b(?:{'|'.join(_PRODUCT_NAMES.values())}|firefox|thunderbird|linux|kernel|openssl|chromium)\b",
    re.I,
)
_TAILS_ANY_PRODUCT_RE = re.compile(
    rf"\b(tails|{'|'.join(_PRODUCT_NAMES.values())}|firefox|thunderbird|linux|kernel|openssl|chromium)\b",
    re.I,
)
_TAILS_RELATIVE_SUBCLAUSE_RE = re.compile(
    r"^\s*(?:(?:all|most|some|several|many|both)\s+of\s+)?(?:which|that|these|they)\b",
    re.I,
)
_TAILS_FIX_OBJ = (
    r"(?:(?!no\b|not\b|never\b|without\b|neither\b|none\b|zero\b|"
    r"and\b|or\b|that\b|which\b|for\b|to\b|in\b|on\b|with\b|from\b|if\b)[a-z-]+\s+){0,3}"
    r"fix(?:es)?\b"
)
_TAILS_NEGATED_FIX_RE = re.compile(
    rf"\b(?:not\s+(?:yet\s+)?(?:fixed|resolved|addressed|patched|corrected)|"
    rf"(?:do|does|did|will|would|could|should|can|has|have|is|are|was|were)\s+not\s+(?:yet\s+)?"
    rf"(?:fix\w*|resolv\w*|address\w*|patch\w*|correct\w*|(?:include|contain|ship|have|provide)\s+{_TAILS_FIX_OBJ})|"
    rf"(?:don't|doesn't|didn't|won't|wouldn't|couldn't|shouldn't|can't|cannot|hasn't|haven't|isn't|aren't|wasn't|weren't)\s+(?:yet\s+)?"
    rf"(?:fix\w*|resolv\w*|address\w*|patch\w*|correct\w*|(?:include|contain|ship|have|provide)\s+{_TAILS_FIX_OBJ})|"
    rf"fails?\s+to\s+(?:fix\w*|resolv\w*|address\w*|patch\w*|correct\w*)|"
    rf"failed\s+to\s+(?:fix\w*|resolv\w*|address\w*|patch\w*|correct\w*)|"
    rf"(?:no|lacks?|without)\s+{_TAILS_FIX_OBJ}|never\s+(?:fixed|resolved|addressed|patched|corrected)|"
    rf"unpatched|unaffected|"
    rf"unrelated\s+to\s+(?:(?:this|the|these|that|those|such|a|an)\s+)?(?:(?:unpatched|known|reported|above|security|tor)\s+){{0,2}}"
    rf"(?:vulnerabilit\w*|issues?|bugs?|flaws?|advisor\w*|cve(?:-\d+-\d+)?|it|this|that))\b",
    re.I,
)
_TAILS_SUBCLAUSE_SPLIT_RE = re.compile(r"[,()]+|\b(?:but|however|while|whereas)\b", re.I)
_TAILS_NEW_FIX_STMT_RE = re.compile(
    r"\band\s+(?:(?:are|were|is|was)\s+)?(?:fixed|resolved|addressed|patched|corrected|upgrad(?:e[ds]?|ing))\b",
    re.I,
)
_TAILS_POST_BOUNDARY_RE = re.compile(r"\band\b|\b\d+\.\d+(?:\.\d+)?\b", re.I)
_TAILS_AFFIRMATIVE_TAIL_RE = re.compile(
    rf"^\s*(?:now\s+|finally\s+|also\s+|fully\s+)?(?:(?:fixes|resolves|addresses|patches|corrects)\b|"
    rf"(?:includes?|contains?|ships?|provides?)\s+{_TAILS_FIX_OBJ})",
    re.I,
)
_TAILS_OTHER_VER_NEG_RE = re.compile(
    r"\b(?:(?:not\s+(?:yet\s+)?|never\s+)(?:fixed|resolved|addressed|patched|corrected)|unpatched|unaffected)\s+"
    r"in\s+(?:tails\s+)?v?(\d+\.\d+(?:\.\d+)?)\b",
    re.I,
)


_TAILS_SPECULATIVE_FIX_RE = re.compile(
    r"\b(?:may|might|could|would|should|expected\s+to|planned\s+to|will)\s+"
    r"(?:also\s+|still\s+|soon\s+|eventually\s+|likely\s+)?"
    r"(?:be\s+)?(?:fix|resolv|address|patch|correct|upgrad)\w*\b",
    re.I,
)


def _tails_match_statement(subclause: str, match: re.Match[str]) -> str:
    boundaries = [0, *(m.end() for m in re.finditer(r"\band\b", subclause, re.I)), len(subclause)]
    for idx in range(len(boundaries) - 1):
        if boundaries[idx] <= match.start() < boundaries[idx + 1]:
            end = boundaries[idx + 1]
            if idx + 1 < len(boundaries) - 1:
                end = max(boundaries[idx], end - 3)
            return subclause[boundaries[idx] : end]
    return subclause


def _is_speculative_tails_match(subclause: str, match: re.Match[str]) -> bool:
    return bool(_TAILS_SPECULATIVE_FIX_RE.search(_tails_match_statement(subclause, match)))


def _is_negated_tails_match(subclause: str, match: re.Match[str]) -> bool:
    segment = subclause[: match.end()]
    last_end = 0
    for prev in _TAILS_NEW_FIX_STMT_RE.finditer(segment):
        if prev.start() <= match.start():
            last_end = prev.start() + 3
    if _TAILS_NEGATED_FIX_RE.search(segment[last_end:]):
        return True
    raw_after = subclause[match.end() :]
    if match.end() > match.end(1) or _TAILS_AFFIRMATIVE_TAIL_RE.match(raw_after):
        raw_after = _TAILS_OTHER_VER_NEG_RE.sub(
            lambda m: " " if m.group(1) != match.group(1) else m.group(0),
            raw_after,
        )
    if any(m_self.group(1) == match.group(1) for m_self in _TAILS_OTHER_VER_NEG_RE.finditer(raw_after)):
        return True
    ver_pat = re.compile(rf"\btails\s+v?{re.escape(match.group(1))}(?!\.\d)\b", re.I)
    if any(
        ver_pat.search(part) and _TAILS_NEGATED_FIX_RE.search(part)
        for part in re.split(r"\band\b", raw_after, flags=re.I)
    ):
        return True
    tail = _TAILS_POST_BOUNDARY_RE.split(raw_after, maxsplit=1)[0]
    return bool(_TAILS_NEGATED_FIX_RE.search(tail))


def _last_mentioned_product(text: str) -> str | None:
    last_prod: str | None = None
    for m in _TAILS_ANY_PRODUCT_RE.finditer(text):
        last_prod = m.group(1).lower()
    return last_prod


def _valid_tails_target_ver(sub: str, m: re.Match[str], vuln_versions: set[str]) -> str | None:
    ver = m.group(1)
    tail_tok = sub[m.start(1) :].split(None, 1)[0].rstrip(".,;:)]}")
    if (
        ver not in vuln_versions
        and _VERSION.fullmatch(ver)
        and not is_prerelease_version(ver)
        and not is_prerelease_version(tail_tok)
        and not _is_speculative_tails_match(sub, m)
        and not _is_negated_tails_match(sub, m)
    ):
        return ver
    return None


def tails_advisory_target_version(item: dict) -> str | None:
    """Extract the fixed-in Tails release version from a `tails-security` advisory, or `None`."""
    if not isinstance(item, dict) or item.get("kind") not in {"feed", None}:
        return None
    title = item["title"] if isinstance(item.get("title"), str) else ""
    url = str(item.get("url") or "")
    is_tails = (
        item.get("product") == "tails"
        or software_from_url(url) == "tails"
        or item.get("source_id") == "tails-security"
    )
    if not is_tails or _TAILS_RELEASE_TITLE.match(title):
        return None
    try:
        url_path = urlsplit(url).path.lower() if url else ""
    except ValueError:
        url_path = ""
    if "/security/" not in url_path and item.get("source_id") != "tails-security" and not _TAILS_ADVISORY_TITLE_RE.search(title):
        return None
    body = source_body_text(item)
    combined = f"{title}\n{body}"
    clauses = [c.strip() for c in _TAILS_CLAUSE_SPLIT_RE.split(combined) if c.strip()]
    vuln_versions = {
        v
        for m in _TAILS_VULN_VER_RE.finditer(f"{url_path}\n{combined}")
        if (v := m.group(1) or m.group(2))
    }
    for clause in clauses:
        for sub in _TAILS_SUBCLAUSE_SPLIT_RE.split(clause):
            for pat in _TAILS_FIXED_EXPLICIT_PATTERNS:
                for m in pat.finditer(sub):
                    if (ver := _valid_tails_target_ver(sub, m, vuln_versions)) is not None:
                        return ver
    for clause in clauses:
        prev_sub = ""
        for raw_sub in _TAILS_SUBCLAUSE_SPLIT_RE.split(clause):
            sub = raw_sub.strip()
            if not sub:
                continue
            has_tails = bool(re.search(r"\btails\b", sub, re.I))
            rel_to_tails = (
                bool(_TAILS_RELATIVE_SUBCLAUSE_RE.match(sub))
                and _last_mentioned_product(prev_sub) == "tails"
                and not _TAILS_OTHER_PRODUCT_RE.search(sub)
            )
            prev_sub = sub
            if not (has_tails or rel_to_tails):
                continue
            for pat in _TAILS_FIXED_GENERIC_PATTERNS:
                for m in pat.finditer(sub):
                    if (ver := _valid_tails_target_ver(sub, m, vuln_versions)) is not None:
                        prefix = sub[max(0, m.start() - 40) : m.start()].lower()
                        if not _TAILS_OTHER_PRODUCT_RE.search(prefix):
                            return ver
    for clause in clauses:
        for sub in _TAILS_SUBCLAUSE_SPLIT_RE.split(clause):
            if not _TAILS_FIX_CUE_RE.search(sub) or _TAILS_DOC_ONLY_RE.search(sub):
                continue
            for m in _TAILS_MENTION_VER_RE.finditer(sub):
                if (ver := _valid_tails_target_ver(sub, m, vuln_versions)) is not None:
                    return ver
    return None


_TOR_BROWSER_TAG_RE = re.compile(
    r"^(?P<prefix>tor-browser|tbb|base-browser|mullvad-browser|mb)-"
    r"(?:(?P<ff_version>\d+\.\d+(?:\.\d+)?(?:esr|a\d+|b\d+)?)-)?"
    r"(?P<version>\d+\.\d+(?:\.\d+)?(?:[-.]?(?:alpha|beta|rc|a)\.?\d*)?)"
    r"(?:-(?P<rel>\d+))?"
    r"(?:-build(?P<build>\d+))?$",
    re.I,
)
_TB_ALPHA_FF_RE = re.compile(r"(?:a|b)\d+$", re.I)
_BUILD_TAG_SUFFIX_RE = re.compile(r"-build\d+$", re.I)
_NON_TOR_BROWSER_FAMILY_PREFIX_RE = re.compile(r"^(?:base-browser|mullvad-browser|mb)-", re.I)


def matches_tag_filters(tag_name: str, source: dict) -> bool:
    """Return whether `tag_name` satisfies optional `tag_include` and `tag_exclude` regex filters."""
    if not isinstance(tag_name, str):
        return False
    if not isinstance(source, dict):
        return True
    include = source.get("tag_include")
    if isinstance(include, (list, tuple)) and include:
        if not any(
            re.search(pat, tag_name)
            for pat in include
            if isinstance(pat, (str, re.Pattern)) and pat != ""
        ):
            return False
    exclude = source.get("tag_exclude")
    if isinstance(exclude, (list, tuple)) and exclude:
        if any(
            re.search(pat, tag_name)
            for pat in exclude
            if isinstance(pat, (str, re.Pattern)) and pat != ""
        ):
            return False
    return True


def parse_tor_browser_tag(tag_name: str) -> dict | None:
    """Parse Tor/Base/Mullvad Browser GitLab tag names into normalized version and release metadata."""
    if not isinstance(tag_name, str):
        return None
    stripped = tag_name.strip()
    if not stripped:
        return None
    match = _TOR_BROWSER_TAG_RE.fullmatch(stripped)
    if match is None:
        return None
    prefix = match.group("prefix").lower()
    family = {
        "tor-browser": "tor-browser",
        "tbb": "tor-browser",
        "base-browser": "base-browser",
        "mullvad-browser": "mullvad-browser",
        "mb": "mullvad-browser",
    }[prefix]
    ff_version = match.group("ff_version").lower() if match.group("ff_version") else None
    version = match.group("version").lower()
    rel = match.group("rel")
    build = match.group("build")
    ff_prerelease = bool(ff_version and _TB_ALPHA_FF_RE.search(ff_version) and not is_prerelease_version(version))
    is_release = family == "tor-browser" and build is None and not ff_prerelease
    return {
        "tag": stripped,
        "prefix": prefix,
        "family": family,
        "firefox_version": ff_version,
        "version": version,
        "release_revision": int(rel) if rel is not None else None,
        "build": int(build) if build is not None else None,
        "is_build_candidate": build is not None,
        "is_prerelease": bool(is_prerelease_version(version) or (ff_version and _TB_ALPHA_FF_RE.search(ff_version))),
        "is_release": is_release,
    }


def is_tor_browser_release_tag(tag_name: str) -> bool:
    """Return whether `tag_name` is a promoted Tor Browser release tag (not base/mullvad/-buildN)."""
    parsed = parse_tor_browser_tag(tag_name)
    return bool(parsed and parsed["is_release"])


def item_cluster(item: dict) -> str:
    """Index canonical identities, identical bodies and release-version hints."""
    title = item["title"].lower()
    product = item.get("product", "network")
    if item.get("kind") == "tag":
        tb_tag = parse_tor_browser_tag(title)
        if tb_tag is not None:
            if tb_tag["is_release"] and _VERSION.fullmatch(tb_tag["version"]):
                return f"release:tor-browser:{tb_tag['version']}"
            return "url:" + digest(item_identity(item))
        if _BUILD_TAG_SUFFIX_RE.search(title) or _NON_TOR_BROWSER_FAMILY_PREFIX_RE.match(title):
            return "url:" + digest(item_identity(item))
    match = re.search(r"(?<![\w.])v?(\d+\.\d+(?:[\w.-]*\w)?)", title)
    cand_product = product
    if product == "network" and match is not None:
        for name, pat in _PRODUCT_NAMES.items():
            if re.search(r"\b" + pat + r"[- ]" + _RELEASE_QUALIFIERS + r"$", title[: match.start()]):
                cand_product = name
                break
    if (
        cand_product in _PRODUCT_NAMES
        and match is not None
        and _VERSION.fullmatch(match.group(1))
        and (
            item.get("kind") == "tag"
            or re.search(r"\breleas(?:e|es|ed|ing)\b", title)
            or _RELEASE_AFTER.match(title[match.end() :])
        )
        and (
            re.search(r"\b" + _PRODUCT_NAMES[cand_product] + r"[- ]" + _RELEASE_QUALIFIERS + "$", title[: match.start()])
            or (
                item.get("kind") == "feed"
                and item.get("product") in _PRODUCT_NAMES
                and re.fullmatch(_RELEASE_QUALIFIERS, title[: match.start()])
            )
        )
        and (re.search(r"\breleased\b", title) or not re.search(r"\b(?:delayed|postponed)\b", title))
        and not _RELEASE_EOL.search(title)
    ):
        return f"release:{cand_product}:{match.group(1)}"
    if (
        (
            product == "tails"
            or software_from_url(item.get("url")) == "tails"
            or item.get("source_id") == "tails-security"
            or (
                product == "network"
                and item.get("kind") in {"feed", "tag"}
                and not any(re.search(rf"\b{pat}\b", title) for pat in _PRODUCT_NAMES.values())
            )
        )
        and (re.search(r"\breleased\b", title) or not re.search(r"\b(?:delayed|postponed)\b", title))
        and not _RELEASE_EOL.search(title)
    ):
        tails_match = _TAILS_RELEASE_TITLE.match(title)
        if tails_match and _VERSION.fullmatch(tails_match.group(1)):
            return f"release:tails:{tails_match.group(1)}"
        if item.get("kind") == "tag" and product == "tails":
            tag_match = re.fullmatch(r"\s*(?:tails[- ]*)?v?(\d+\.\d+(?:\.\d+)?)\s*", title)
            if tag_match and _VERSION.fullmatch(tag_match.group(1)):
                return f"release:tails:{tag_match.group(1)}"
        if fixed_ver := tails_advisory_target_version(item):
            return f"release:tails:{fixed_ver}"
    body = re.sub(r"\s+", " ", item["content"]).strip().lower()
    if len(body) >= 180 and item.get("kind") in {"gitlab_issue", "gitlab_mr"}:
        clean_title = re.sub(r"^(?:dirauth|authority|security|tor|arti):\s*", "", re.sub(r"\s+", " ", title).strip())
        return "body:" + digest([clean_title, body])
    return "url:" + digest(item_identity(item))


def story_cluster(item: dict) -> str:
    """Give prose feeds their own identity while consolidating GitHub pre-release series."""
    from ..util import github_release_repo_and_tag

    if is_github_prerelease_item(item):
        repo_and_tag = github_release_repo_and_tag(item.get("url"))
        if repo_and_tag is not None:
            owner_repo, tag = repo_and_tag
            title = item.get("title") if isinstance(item.get("title"), str) else ""
            ver_match = _GITHUB_BASE_VERSION_RE.search(tag) or _GITHUB_BASE_VERSION_RE.search(title)
            if ver_match:
                return f"prerelease:github:{owner_repo.lower()}:{ver_match.group(1)}"
    return "url:" + digest(item_identity(item)) if item.get("kind") in {"feed", "hackerone"} else item_cluster(item)


def gitlab_refs(item: dict) -> tuple[list[str], list[str]]:
    """Extract canonical closing and mentioned GitLab issue and merge-request URLs."""
    own_url = str(item.get("url") or "")
    own_match = _GITLAB_OWN.match(own_url)
    origin = own_match.group(1).lower() if own_match else "https://gitlab.torproject.org"
    own_project = (
        own_match.group(2)
        if own_match and not any(p in {".", ".."} for p in own_match.group(2).split("/"))
        else None
    )

    def normalize_ref(token: str) -> str | None:
        if token.lower().startswith("https://"):
            match = _GITLAB_URL_REF.match(token.rstrip(".,;:!?)>]").split("#", 1)[0].split("?", 1)[0])
            if not match:
                return None
            ref_origin, project, kind_seg, number = match.groups()
            ref_origin, kind_seg = ref_origin.lower(), kind_seg.lower()
            if ref_origin not in {"https://gitlab.torproject.org", origin}:
                return None
            seg = "work_items" if kind_seg in {"issues", "work_items"} else "merge_requests"
        else:
            short = _GITLAB_SHORT_REF.match(token)
            project = (short.group(1) or own_project or "") if short else ""
            if not project:
                return None
            ref_origin, seg, number = origin, ("work_items" if short.group(2) == "#" else "merge_requests"), short.group(3)
        if any(p in {".", ".."} for p in project.split("/")):
            return None
        raw = f"{ref_origin}/{project.lower()}/-/{seg}/{number}"
        return safe_canonical_url(raw) or None

    own_canonical = normalize_ref(own_url) if own_url.lower().startswith("https://") else None
    header_text = source_item_text(item, include_comments=False, authored_passages=False)
    full_text = source_item_text(item, include_comments=True)
    closing = list(dict.fromkeys(
        resolved
        for span in _CLOSING_SPAN.finditer(header_text)
        for ref_match in _ANY_REF.finditer(span.group(1))
        if (resolved := normalize_ref(ref_match.group(0))) and resolved != own_canonical
    ))
    mentioned = list(dict.fromkeys(
        resolved
        for ref_match in _ANY_REF.finditer(full_text)
        if (resolved := normalize_ref(ref_match.group(0))) and resolved != own_canonical and resolved not in closing
    ))
    return closing, mentioned


def release_mentions(item: dict) -> list[str]:
    """Extract `release:<product>:<version>` keys explicitly named with their product."""
    found = []
    for match in _RELEASE_MENTION.finditer(source_item_text(item, include_comments=True)):
        raw_prod, version = match.group(1).lower(), match.group(2).lower()
        if _VERSION.fullmatch(version):
            product = "tor-browser" if raw_prod in {"tor-browser", "tor browser"} else raw_prod
            found.append(f"release:{product}:{version}")
    return list(dict.fromkeys(found))
