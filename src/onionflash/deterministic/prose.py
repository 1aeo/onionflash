"""Unified post-LLM deterministic prose validation, cleanup, and impact hygiene."""

from __future__ import annotations

from collections.abc import Iterable
import re

from .sources import (
    DEFAULT_TOR_CORE_USERS,
    DIRAUTH_GITLAB_USERS,
    CVE_RE,
    TROVE_RE,
    source_full_text,
)
from ..util import (
    has_invalid_text_chars,
    normalize_evidence,
    stem_content_token,
    strip_at_handles,
)


class AnalysisError(Exception):
    """Non-publishing writer or review error with retryability and decision code."""

    code = "writer.invalid_output"  # logged as failed.<code> when it is the item's third failure

    def __init__(self, message: str, retryable: bool = False, *, code: str | None = None):
        super().__init__(message)
        self.retryable = retryable
        if code is not None:
            self.code = code


# ---------------------------------------------------------------------------
# Basic text, sentence, caps, version, and SHA validation/cleanup
# ---------------------------------------------------------------------------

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
_URL_OR_COMMIT_SHA_RE = re.compile(
    r"(https?://(?:[^\s<>\"'()]+|\([^\s<>\"'()]*\))+)|(?<![0-9A-Za-z_$-])([0-9a-f]{40})(?![0-9A-Za-z_-])"
)
_NON_COMMIT_HEX_PREFIX_RE = re.compile(
    r"(?:\b(?:fingerprints?|v3ident|relay(?:\s+id(?:entity)?)?|identity(?:\s+key)?|signing(?:\s+key)?|"
    r"rsa|ed25519|digests?|sha-?256|sha-?1)(?:\s*(?:is|are|=|:))?[\s`\"'(\[]*"
    r"(?:[0-9a-f]{40}(?:\s*(?:,|and|or|/)\s*|[`\"')\]\s]+))*|(?<![a-z])[a-z0-9_.-]+=\s*[`\"'(\[]?)$",
    re.IGNORECASE,
)
_COMMIT_SHA_ALLOWED_PREFIX_RE = re.compile(r"(?:^|[\s(`\[@,]|\b(?:commit|revision|rev|at)\s*(?:[:=#]|\s+)?)$", re.IGNORECASE)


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
        not (
            _SIC_PREFIX_RE.search(text[max(0, m.start() - 48) : m.start()])
            or _SIC_SUFFIX_RE.search(text[m.end() : m.end() + 80])
        )
        for m in _MALFORMED_TOR_VERSION_RE.finditer(text)
    )


def validate_text(
    value: object,
    maximum: int,
    *,
    empty: bool = False,
    error: type[Exception] = AnalysisError,
    message: str = "Invalid model text",
) -> str:
    """Strip and bound model text while rejecting control or noncharacter code points."""
    if not isinstance(value, str) or len(value) > maximum or has_invalid_text_chars(value):
        raise error(message)
    stripped = value.strip()
    if not stripped and not empty:
        raise error(message)
    return stripped


def validate_schema_field(
    value: object,
    rule: dict,
    *,
    empty: bool = False,
    error: type[Exception] = AnalysisError,
    message: str = "Invalid model field",
):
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


def strip_title_backticks(title: str) -> str:
    """Remove inline Markdown backticks from headlines while preserving spacing."""
    if not isinstance(title, str) or "`" not in title:
        return title
    cleaned = re.sub(r"`+([^`\n]*?)`+", lambda m: m.group(1).strip(), title).replace("`", "")
    return re.sub(r" {2,}", " ", cleaned).strip()


# ---------------------------------------------------------------------------
# Opener, handle, advisory-ID, relative-time, filler & redundancy guards
# ---------------------------------------------------------------------------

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
_META_IMPACT_OPENER_RE = re.compile(
    r"^the\s+"
    r"(?:"
    r"(?P<rn>release\s+notes)\s+(?P<rn_verb>say|state|note|explain|ensure)"
    r"|(?P<noun>announcement|release|advisory|post|thread|proposal|issue|report|patch|"
    r"merged\s+fix|merged\s+change|merge\s+request)\s+"
    r"(?P<verb>says|states|notes|explains|ensures)"
    r")"
    r"(?P<that>\s+that)?\s+(?P<rest>.+)$",
    re.IGNORECASE | re.DOTALL,
)
_META_WH_LEAD_RE = re.compile(r"^(?:how|why|what|whether|where|when|who|whom|whose)\b", re.IGNORECASE)
_META_NP_CLAUSE_HINT_RE = re.compile(
    r"\b(?:is|are|was|were|be|been|has|have|had|do|does|did|can|cannot|can['’]t|could|couldn['’]t|"
    r"may|might|must|will|won['’]t|would|wouldn['’]t|should|shouldn['’]t|shall|"
    r"rejects?|crash(?:es|ed)?|fails?|stalls?|isolates?|blocks?|prevents?|allows?|exposes?|leaks?|"
    r"breaks?|triggers?|affects?|impacts?|requires?|needs?|remains?|stays?|stops?|drops?|leads?|"
    r"makes?|keeps?|avoids?|reduces?|improves?|introduces?|uses?|runs?|works?|connects?|enforces?)\b",
    re.IGNORECASE,
)
_REPORTED_IMPACT_HEDGE_RE = re.compile(
    r"\b(?:may|might|could|reportedly|plausibly|possibly|potentially|suspected|alleged(?:ly)?|if|when|unless)\b",
    re.IGNORECASE,
)
_MAIN_CLAUSE_SPLIT_RE = re.compile(
    r"[.!?](?:\s+|$)|;\s*|,\s+(?:although|though|while|whereas|even\s+though|however|but|yet|and)\b"
    r"|(?:\s+|,\s+)(?:although|though|whereas|even\s+though|because|since)\b",
    re.IGNORECASE,
)
_REL_CLAUSE_HEDGE_RE = re.compile(
    r"\b(?:that|which|who)\s+(?:(?:also|often|sometimes|only|still|already|even)\s+)?"
    r"(?:may|might|could|can(?!['’]t\b|\s+not\b)|reportedly|plausibly|possibly|potentially)\b"
    r"|\b(?:where|whose)\s+(?:[\w'-]+\s+){1,2}"
    r"(?:may|might|could|can(?!['’]t\b|\s+not\b)|reportedly|plausibly|possibly|potentially)\b",
    re.IGNORECASE,
)
_GENERIC_TROVE_RE = re.compile(r"\b(?:TROVE|Trove)\b(?!-\d)")
_GENERIC_CVE_RE = re.compile(r"\b(?:CVE|Cve)\b(?!-\d)")
_QUOTED_SPAN_RE = re.compile(
    r"(?<!`)(?P<bt>`+)(?!`)[^\n]*?(?<!`)(?P=bt)(?!`)"
    r'|"[^"\n]*"'
    r"|“[^”\n]*”"
    r"|(?:^|(?<=[\s(\[]))'(?:[^'\n]|(?<=\w)'(?=\w))*'(?=$|[\s.,;:!?)\]])"
    r"|(?:^|(?<=[\s(\[]))‘(?:[^’\n]|(?<=\w)’(?=\w))*’(?=$|[\s.,;:!?)\]])"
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
    "mozilla", "whonix", "qubes", "nixos", "fdroid", "f-droid", "bridgedb", "geckoview",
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
    r"^(?:reports?|reported|says?|said|flags?|flagged|proposes?|proposed|requests?|requested|"
    r"asks?|asked|merges?|merged|opens?|opened|closes?|closed|files?|filed|submits?|submitted|"
    r"notes?|noted|warns?|warned|suggests?|suggested|fixes?|fixed|adds?|added|removes?|removed|"
    r"updates?|updated|patches?|patched|investigates?|investigated|clarifies?|clarified|"
    r"highlights?|highlighted|discusses?|discussed|identifies?|identified|raises?|raised|"
    r"reverts?|reverted|replies|replied|reply|offers?|offered|shares?|shared|posts?|posted|"
    r"publishes?|published|observes?|observed|finds?|found|confirms?|confirmed|disputes?|disputed|"
    r"writes?|wrote|wants?|plans?|planned|tests?|tested|argues?|argued|alleges?|alleged|"
    r"claims?|claimed|describes?|described|details?|detailed|explains?|explained|introduces?|introduced|"
    r"implements?|implemented|addresses?|addressed|resolves?|resolved|demonstrates?|demonstrated|"
    r"examines?|examined|replaces?|replaced|drops?|dropped|refactors?|refactored|simplifies?|simplified|"
    r"measures?|measured|detects?|detected|documents?|documented|states?|stated|mentions?|mentioned|"
    r"cites?|cited|points?|pointed|calls?|called|shows?|showed|traces?|traced)\b",
    re.IGNORECASE,
)
_LOWERCASE_LEAD_IDENTIFIERS = frozenset({
    "oniux", "tor-dirauth", "tor-netdoc", "tor-hsservice", "tor-rtcompat", "arti-relay",
    "obfs4", "obfs4proxy", "lyrebird",
})
_NON_CRATE_HYPHEN_PRODUCTS = frozenset({"tor-browser", "tor-project", "tor-spec", "tor-specification"})
_CRATE_LEAD_RE = re.compile(r"^(?:tor|arti)-[a-z0-9-]+$")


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
    return bool(stripped) and (bool(_TRACKER_SUMMARY_OPENER_RE.match(stripped)) or bool(_TRACKER_OPENER_RE.match(stripped)))


def _match_meta_impact_opener(text: str) -> re.Match[str] | None:
    stripped = text.strip()
    match = _META_IMPACT_OPENER_RE.match(stripped)
    if match is None:
        return None
    rest = match.group("rest").strip()
    if not rest or _META_WH_LEAD_RE.match(rest):
        return None
    if not match.group("that") and not _META_NP_CLAUSE_HINT_RE.search(rest):
        return None
    return match


def has_meta_impact_opener(text: str) -> bool:
    """Return whether `text` opens with a meta wrapper such as 'The announcement says...'."""
    return isinstance(text, str) and _match_meta_impact_opener(text) is not None


def capitalize_title_lead(title: str) -> str:
    """Capitalize accidental lowercase headline leads while preserving lowercase crate/tool names."""
    if not isinstance(title, str) or not title:
        return title
    lead_len = len(title) - len(title.lstrip())
    lead_ws = title[:lead_len]
    rest = title[lead_len:]
    if not rest or not rest[0].islower() or re.match(r"^https?://", rest, re.IGNORECASE):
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


def strip_meta_impact_opener(text: str, *, confidence: str = "confirmed") -> str:
    """Deterministically unwrap meta-framed `why_it_matters` openers when confidence/hedging allow."""
    if not isinstance(text, str):
        return text
    match = _match_meta_impact_opener(text)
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
    return candidate if is_complete_sentence(candidate) else text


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
            after_txt = unquoted[match.end() : match.end() + 8]
            if _THE_PREFIX_RE.search(before) and _OF_SUFFIX_RE.match(after_txt):
                continue
        return True
    return False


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
        if domain == "torproject.org" or domain.endswith(".torproject.org") or domain == "tor.app":
            return False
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


# ---------------------------------------------------------------------------
# Impact redundancy, filler, platform conflation, advice & hedge detection
# ---------------------------------------------------------------------------

_REDUNDANT_IMPACT_STOPWORDS = frozenset({
    "a", "an", "the", "this", "that", "these", "those", "is", "are", "was", "were", "be",
    "been", "being", "have", "has", "had", "do", "does", "did", "will", "would", "could",
    "should", "may", "might", "must", "can", "of", "in", "on", "at", "to", "for", "from",
    "by", "with", "into", "onto", "upon", "as", "and", "or", "but", "if", "when", "while",
    "where", "which", "who", "whom", "whose", "than", "then", "so", "such", "also", "only",
    "not", "no", "nor", "it", "its", "they", "them", "their", "he", "she", "his", "her",
    "we", "our", "you", "your",
    # Framing wrapper words that do not carry new operational consequences when restating summary
    "impact", "mean", "means", "make", "makes", "made", "allow", "allows", "allowed",
    "enable", "enables", "enabled", "ensure", "ensures", "ensured", "say", "says", "said",
    "note", "notes", "noted", "state", "states", "stated", "explain", "explains", "explained",
    "report", "reports", "reported", "announcement", "advisory", "issue", "patch", "fix", "fixes",
})
_REDUNDANT_TOKEN_RE = re.compile(
    r"(?:cve|trove|ghsa|rustsec)-\d{4}-[0-9a-z]+"
    r"|v?\d+\.\d+(?:\.\d+)*(?:-[0-9a-z.]+)?"
    r"|[a-z0-9]+"
)


def _impact_overlap_tokens(text: str) -> set[str]:
    norm = normalize_evidence(text)
    out: set[str] = set()
    for raw in _REDUNDANT_TOKEN_RE.findall(norm):
        if raw in _REDUNDANT_IMPACT_STOPWORDS:
            continue
        tok = stem_content_token(raw)
        if tok in _REDUNDANT_IMPACT_STOPWORDS:
            continue
        if len(tok) >= 2 or tok.isdigit():
            out.add(tok)
    return out


_IMPACT_MODIFIER_RE = re.compile(
    r"\b(?:only|unless|except|not|no|never|without|neither|nor|may|might|could|would|should|must|can|cannot)\b|n['’]t",
    re.I,
)


def _impact_condition_tokens(text: str) -> set[str]:
    return {
        ("not" if m.group(0).lower() in {"n't", "n’t"} else m.group(0).lower())
        for m in _IMPACT_MODIFIER_RE.finditer(text)
    }


def is_redundant_impact(summary: str, why_it_matters: str) -> bool:
    """Return whether `why_it_matters` is a near-verbatim or stemmed overlap restatement of `summary`."""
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
    if _impact_condition_tokens(wim_clean) != _impact_condition_tokens(sum_clean):
        return False
    wim_tokens = _impact_overlap_tokens(wim_clean)
    if len(wim_tokens) < 5:
        return False
    sum_tokens = _impact_overlap_tokens(sum_clean)
    return (len(wim_tokens & sum_tokens) / len(wim_tokens)) >= 0.80


_TRAILING_VERSION_FRAGMENT_RE = re.compile(
    r"(?:(?<![A-Za-z0-9.])0\.(?:\d+|[234]\.\d+)\.|\bv?\d+\.\d+(?:\.\d+)*\.[A-Za-z]|[<>]=?\s*(?:v?\d+(?:\.\d+)*\.[xX]\.?|v?\d+\.|\.?))$"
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
    + r"|\bupdated\s+security\s+components\s+and\s+bug\s+fixes\b"
    + r"|\bscope\s+and\s+consequences\s+remain\s+subject\s+to\b"
    + r")",
    re.IGNORECASE,
)
_UNMATCHED_IMPACT_DELIMITERS = (("(", ")"), ("[", "]"), ("“", "”"))
_META_LINK_CTA_RE = re.compile(
    r"(?:"
    r"\bclick\s+here\b|\blink(?:s)?\s+below\b|\blinked\s+(?:below|above)\b|\bfollow\s+(?:the|this)\s+link\b|\bvisit\s+(?:the|this)\s+link\b"
    r"|\b(?:see|check|read|refer\s+to|view|open)\s+(?:the\s+)?linked?\b"
    r"|\b(?:complete|fill\s+out|take|participate\s+in)\s+(?:the\s+)?survey\s+(?:via|using|at|through)\s+(?:the|this)\s+link\b"
    r"|\b(?:respond|reply|submit)\s+(?:via|using|at|through)\s+(?:the|this)\s+link\b|\b(?:via|using|through)\s+(?:the|this)\s+link\b"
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
    r"\b(?:crash\w*|panic\w*|leak\w*|bypass\w*|compromis\w*|dos|ddos|denial[- ]of[- ]service|"
    r"outage\w*|unreachable|corrupt\w*|truncat\w*|exhaust\w*|deanonymiz\w*|vulnerabilit\w*|"
    r"exploit\w*|stall\w*|fail(?:s|ed|ing|ure)?|cannot\s+connect|unable\s+to|evict\w*|"
    r"degrad\w*|overload\w*|hang\w*|deadlock\w*|memory\s+exhaust\w*|upgrade\s+to\s+v?\d+\.\d+|"
    r"(?:download|install|upgrad(?:e|ing)|updat(?:e|ing))\s+(?:the\s+)?(?:(?:new|latest|updated)\s+)?"
    r"(?:tor(?:\s+browser)?|arti|tails|orbot|snowflake|webtunnel|lyrebird|oniux)"
    r"(?!\s+(?:[a-z0-9-]+\s+){0,2}(?:survey|report|results?|pdf|findings|paper|document|post|summary|methodology|slides|whitepaper|ebook|brochure|attachment)\b))\b",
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


_SPECIFIC_VERSION_OR_ID_RE = re.compile(
    r"\bv?\d+\.\d+(?:\.\d+)*(?:[-+.]?(?:alpha|beta|rc|pre|dev|esr)[0-9a-z.-]*)?\b"
    r"|\b(?:CVE|TROVE|GHSA|RUSTSEC)-\d{4}-\d+\b",
    re.IGNORECASE,
)
_SPECIFIC_CONSEQUENCE_RE = re.compile(
    r"\b(?:crash\w*|panic\w*|leak\w*|bypass\w*|compromis\w*|dos|ddos|denial[- ]of[- ]service|"
    r"outage\w*|unreachable|corrupt\w*|truncat\w*|exhaust\w*|deanonymiz\w*|vulnerabilit\w*|"
    r"exploit\w*|stall\w*|fail(?:s|ed|ing|ure)?|cannot\s+connect|unable\s+to|evict\w*|"
    r"degrad\w*|overload\w*|hang\w*|deadlock\w*|memory\s+exhaust\w*|"
    r"no\s+longer\s+work\w*|stop\w*\s+working|cease\w*\s+working|break\w*|incompatib\w*|"
    r"reject\w*|block\w*|expos\w*|risk\w*\s+(?:of|exposing|losing|breaking)|unless)\b",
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
    del summary
    if not isinstance(why_it_matters, str):
        return False
    wim = why_it_matters.strip()
    if not wim or _SPECIFIC_VERSION_OR_ID_RE.search(wim) or _SPECIFIC_CONSEQUENCE_RE.search(wim):
        return False
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", wim) if s.strip()]
    return len(sentences) == 1 and bool(_GENERIC_UPGRADE_EXHORTATION_RE.match(sentences[0]))


_ANDROID_RE = re.compile(r"\bandroid\b", re.IGNORECASE)
_ANDROID_NEGATED_RE = re.compile(r"\b(?:not|except|excluding|other\s+than|rather\s+than|instead\s+of)\s+(?:on\s+|for\s+)?android\b", re.IGNORECASE)
_DESKTOP_PLATFORM_RE = re.compile(r"\b(?:desktop|windows|macos|linux)\b", re.IGNORECASE)
_DESKTOP_PLATFORM_NEGATED_RE = re.compile(
    r"\b(?:not|except|excluding|other\s+than|rather\s+than|instead\s+of)\s+(?:on\s+|for\s+)?(?:desktop|windows|macos|linux)\b",
    re.IGNORECASE,
)
_FIREFOX_ESR_RE = re.compile(
    r"\bfirefox(?:\s+to)?(?:\s+v?\d+(?:\.\d+)*(?:esr)?)?\s+esr\b|\bfirefox\s+(?:to\s+)?v?\d+(?:\.\d+)*esr\b|\b\d+(?:\.\d+)+esr\b",
    re.IGNORECASE,
)
_FIREFOX_ANY_RE = re.compile(r"\bfirefox\b|\b\d+(?:\.\d+)+esr\b", re.IGNORECASE)
_FIREFOX_NEGATED_RE = re.compile(r"\b(?:not|unlike|rather\s+than|instead\s+of)\s+(?:desktop\s+)?(?:firefox\b|\d+(?:\.\d+)+esr\b)", re.IGNORECASE)
_ANDROID_ONLY_COMPONENT_RE = re.compile(r"\b(?:geckoview|jetpack\s+compose|material\s+design(?:\s+3)?)\b", re.IGNORECASE)
_PLATFORM_CLAUSE_SPLIT_RE = re.compile(
    r";\s*|,?\s+(?:while|whereas|but)\b"
    r"|,?\s+and\s+(?=(?:(?:(?:for|on|in)\s+)?(?:android|desktop|mobile|windows|macos|linux)\s+)?"
    r"(?:updates?|brings?|adds?|ships?|uses?|switches?|migrates?|adopts?|replaces?|drops?|includes?|receives?|gets?|moves?|bases?)\b)",
    re.IGNORECASE,
)
_PLATFORM_CLAUSE_PRED_RE = re.compile(
    r"\b(?:updates?|brings?|adds?|ships?|uses?|switches?|migrates?|adopts?|replaces?|drops?|includes?|receives?|gets?|moves?|bases?|runs?|targets?)\b",
    re.IGNORECASE,
)
_AND_SPLIT_RE = re.compile(r"(,?\s+(?:and|alongside)\s+)", re.IGNORECASE)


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
            tokens = _AND_SPLIT_RE.split(clause)
            if len(tokens) > 1:
                rebuilt = [tokens[0]]
                for idx in range(1, len(tokens), 2):
                    sep, part = tokens[idx], tokens[idx + 1]
                    if (
                        (
                            _DESKTOP_PLATFORM_RE.search(rebuilt[-1])
                            and _ANDROID_ONLY_COMPONENT_RE.search(part)
                            and _ANDROID_RE.search(part)
                        )
                        or (
                            _ANDROID_RE.search(rebuilt[-1])
                            and _ANDROID_ONLY_COMPONENT_RE.search(rebuilt[-1])
                            and _DESKTOP_PLATFORM_RE.search(part)
                            and _FIREFOX_ESR_RE.search(part)
                            and _PLATFORM_CLAUSE_PRED_RE.search(part)
                            and not _ANDROID_RE.search(part)
                        )
                    ):
                        rebuilt.append(part)
                    else:
                        rebuilt[-1] = rebuilt[-1] + sep + part
                clauses.extend(p.strip() for p in rebuilt if p.strip())
            else:
                clauses.append(clause)
    return clauses


def _has_unnegated_span_match(clause: str, pos_re: re.Pattern[str], neg_re: re.Pattern[str]) -> bool:
    neg_spans = [(m.start(), m.end()) for m in neg_re.finditer(clause)]
    return any(
        not any(start <= match.start() and match.end() <= end for start, end in neg_spans)
        for match in pos_re.finditer(clause)
    )


def has_platform_component_conflation(text: str, packet_or_item: dict) -> bool:
    """Detect attributing desktop Firefox ESR to Android (or Android UI components to desktop) when source separates them."""
    if not isinstance(text, str) or not text.strip() or not isinstance(packet_or_item, dict):
        return False
    src = source_full_text(packet_or_item, unquoted=True)
    if not src or not _ANDROID_RE.search(src) or not _FIREFOX_ESR_RE.search(src):
        return False
    src_has_android_comp = bool(_ANDROID_ONLY_COMPONENT_RE.search(src))
    if not src_has_android_comp and not _DESKTOP_PLATFORM_RE.search(src):
        return False
    if any(
        _has_unnegated_span_match(c, _FIREFOX_ESR_RE, _FIREFOX_NEGATED_RE)
        and _has_unnegated_span_match(c, _ANDROID_RE, _ANDROID_NEGATED_RE)
        for c in _split_platform_clauses(src)
    ):
        return False
    ff_re = _FIREFOX_ANY_RE if src_has_android_comp else _FIREFOX_ESR_RE
    for clause in _split_platform_clauses(text):
        has_android = _has_unnegated_span_match(clause, _ANDROID_RE, _ANDROID_NEGATED_RE)
        if has_android and _has_unnegated_span_match(clause, ff_re, _FIREFOX_NEGATED_RE):
            return True
        if (
            src_has_android_comp
            and not has_android
            and _ANDROID_ONLY_COMPONENT_RE.search(clause)
            and _has_unnegated_span_match(clause, _DESKTOP_PLATFORM_RE, _DESKTOP_PLATFORM_NEGATED_RE)
        ):
            return True
    return False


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
    r"|\b(?:asks?|asked|asking|please\s+(?:upgrade|update|switch|install|configure|edit|replace|enable|disable|remove|treat|handle|apply)"
    r"|encourag(?:e|es|ed|ing)|recommend(?:s|ed|ing|ation)?|advis(?:e|es|ed|ing)|advice|instruct(?:s|ed|ing)"
    r"|requir(?:e|es|ed|ing)\s+(?:[\w-]+\s+){0,3}(?:users?|operators?|relays?|them|you|all)\s+to"
    r"|must\s+(?!-\s*fix)(?:upgrade|update|switch|install|configure|edit|replace|enable|disable|remove|treat|handle|apply)"
    r"|should\s+(?!be\s+(?:affected|able\s+to)\b)(?:upgrade|update|switch|install|configure|edit|replace|enable|disable|remove|treat|handle|apply))\b"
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
    r"(?:\.(?=\s|$)|[!?;,\n])|\s+(?:to\s+(?:prevent|avoid|receive|maintain|ensure|protect|mitigate|keep)|because|since|so\s+that|which|that|if|when|while|after|before)\b|—|--",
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
_GOVERNING_INTRO_RE = re.compile(r"^\s*(?:if|when|for|on|under|in|with|using|running|unless|where|only)\b", re.IGNORECASE)
_TAIL_SCOPE_COND_RE = re.compile(r"\b(?:on|for|under|with|using|running|if|when)\s+((?:[^.!?;,\n]|\.(?=\d)){1,60})", re.IGNORECASE)


def _extract_scope_qualifiers(text: str) -> set[str]:
    qualifiers = {canon for pattern, canon in _SCOPE_PHRASE_PATTERNS if pattern.search(text)}
    for raw in _DIRECTIVE_OBJ_TOKEN_RE.findall(text.lower()):
        cleaned = raw.strip("._-")
        if canon := _SCOPE_QUALIFIER_ALIASES.get(cleaned):
            qualifiers.add(canon)
    return qualifiers


def _directive_scope_qualifiers(text: str, start: int, action_end: int) -> set[str]:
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


def _directive_obj_tokens(fragment: str) -> list[str]:
    clause = _CLAUSE_STOP_RE.split(fragment, 1)[0]
    tokens: list[str] = []
    for raw in _DIRECTIVE_OBJ_TOKEN_RE.findall(clause.lower()):
        cleaned = raw.strip("._-")
        if cleaned and cleaned not in _DIRECTIVE_OBJ_STOPWORDS and cleaned not in tokens:
            tokens.append(cleaned)
    return tokens


def _obj_tokens_match(draft_tok: str, src_tok: str) -> bool:
    if draft_tok == src_tok:
        return True
    norm_d, norm_s = stem_content_token(draft_tok), stem_content_token(src_tok)
    if norm_d == norm_s:
        return True
    return min(len(norm_d), len(norm_s)) >= 4 and (norm_d.startswith(norm_s) or norm_s.startswith(norm_d))


def _has_near_imperative_cue(
    src: str,
    stem: str,
    cue_prefix: str,
    obj_tokens: tuple[str, ...] | list[str] = (),
    draft_quals: frozenset[str] | set[str] = frozenset(),
) -> bool:
    _sent_char = r"(?:[^.!?\n]|\.(?=[\dA-Za-z_/-]))"
    cue_near = re.compile(
        r"(?:\b" + cue_prefix + r"\b" + _sent_char + r"{0,60}\b" + stem + r"[a-z]*\b(?!\s+checks?\b)"
        r"|(?:^|[.!?\n]\s*)(?:please\s+)?" + stem + r"[a-z]*\b(?=\s+(?:to|your|the|now|as|immediately|away|over|it|them|this|that)\b))"
        r"(?P<tail>" + _sent_char + r"{0,120})",
        re.IGNORECASE,
    )
    for match in cue_near.finditer(src):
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
        stem = _action_stem(action_match.group(1).lower())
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
    src = source_full_text(packet_or_item, unquoted=True)
    if _INTENDED_CONFIG_RE.search(text) and not _SRC_CONFIG_RE.search(src):
        return True
    has_directive = bool(_DIRECTIVE_TARGET_RE.search(text))
    if has_directive and not _directive_actions_supported(text, src):
        return True
    if any(claim_re.search(text) and not src_re.search(src) for claim_re, src_re in _LEXICAL_ADVICE_CHECKS):
        if not (
            has_directive
            and _directive_actions_supported(text, src, require_all_near=True, cue_prefix=_EXPLICIT_IMPERATIVE_CUE_PREFIX)
        ):
            return True
    return False


_PACKET_CONDITIONAL_FEATURE_RE = re.compile(
    r"\b(?:not\s+the\s+default|non-default|opt[- ]in|__is_experimental|experimental\s+(?:feature|flag|option|setting|support))\b",
    re.IGNORECASE,
)
_QUALIFIED_IMPACT_RE = re.compile(
    r"\b(?:non-default|not\s+(?:the\s+)?default|experimental|opt[- ]in|disabled\s+by\s+default|"
    r"enabled|configured|when|if|unless|may|might|could|potentially|possibly|plausibly|likely|reportedly|suspected|allegedly|"
    r"according\s+to|"
    r"(?:in|per|from)\s+(?:the|this|that|these|those|an?)\s+(?:reports?|issues?|posts?|comments?|announcements?|advisory|advisories|threads?|disclosures?)|"
    r"(?:(?:the|this|that|these|those|an?|some|several)\s+)?(?:reports?|reporters?|issues?|posts?|comments?|announcements?|advisory|advisories|authors?|maintainers?|researchers?|developers?|senders?)\s+"
    r"(?:(?:have|has|had)\s+)?"
    r"(?:say|says|said|state|states|stated|note|notes|noted|claim|claims|claimed|suggest|suggests|suggested|describe|describes|described|"
    r"warn|warns|warned|argue|argues|argued|allege|alleges|alleged|indicate|indicates|indicated|assert|asserts|asserted|report|reports|reported|highlight|highlights|highlighted|ask|asks|asked)|"
    r"says|said|states|stated|notes|noted|claims|claimed|suggests|suggested|describes|described|warns|warned|alleges|alleged)\b",
    re.IGNORECASE,
)
_DEFECT_PRECONDITION_RE = re.compile(
    r"\b(?:defect|bug|issue|flaw|bypass|attack|dos|crash|vulnerabilit\w*|problem|exploit|"
    r"requires?|only\s+(?:when|if|applies|affects|occurs|happens)|must\s+be\s+enabled|disabled\s+by\s+default|not\s+the\s+default|__is_experimental)\b",
    re.IGNORECASE,
)
_RELEASE_ADDITION_RE = re.compile(r"\bthis\s+release\s+also\s+adds\b", re.IGNORECASE)
_IMPACT_STOPWORDS = frozenset({
    "this", "that", "these", "those", "with", "from", "into", "onto", "over", "under",
    "when", "while", "where", "which", "about", "after", "before", "their", "there",
    "then", "than", "only", "also", "more", "most", "some", "such", "many", "each",
    "they", "them", "been", "being", "were", "have", "has", "had", "does", "done",
    "will", "would", "could", "should", "might", "must", "can", "cannot",
    "release", "support", "experimental", "feature", "option", "setting", "flag",
    "default", "non-default",
})


def _impact_content_tokens(text: str) -> set[str]:
    return {tok for tok in re.findall(r"[a-z0-9]{4,}", text.lower()) if tok not in _IMPACT_STOPWORDS}


def has_unhedged_conditional_impact(impact: str, packet: dict, candidate: dict) -> bool:
    """Return whether a reported story's `why_it_matters` omits preconditions, hedges, and attribution."""
    if not impact or not impact.strip() or candidate.get("confidence") != "reported":
        return False
    if _QUALIFIED_IMPACT_RE.search(impact) is not None:
        return False
    impact_ctx = source_full_text(packet, unquoted=True)
    sents = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", impact_ctx) if s.strip()]
    cond_sents = [s for s in sents if _PACKET_CONDITIONAL_FEATURE_RE.search(s)]
    if not cond_sents:
        return False
    imp_toks = _impact_content_tokens(impact)
    cond_toks = _impact_content_tokens(" ".join(cond_sents))
    if (imp_toks and imp_toks <= cond_toks) or len(imp_toks & cond_toks) >= 2:
        return True
    sources = packet.get("sources") or () if isinstance(packet, dict) else ()
    is_release = (
        candidate.get("category") == "release"
        or candidate.get("state") in {"tagged", "released"}
        or (bool(sources) and all(isinstance(s, dict) and s.get("kind") == "tag" for s in sources))
    )
    return not is_release and any(_DEFECT_PRECONDITION_RE.search(s) and not _RELEASE_ADDITION_RE.search(s) for s in cond_sents)


# ---------------------------------------------------------------------------
# Unified canonical story/update/repair/refresh prose normalization pipeline
# ---------------------------------------------------------------------------

def normalize_story_prose(
    fields: dict,
    *,
    source_texts: Iterable[str] = (),
    confidence: str = "reported",
    max_title_len: int = 110,
    summary_context: str | None = None,
    clear_redundant_impact: bool = False,
    capitalize_title: bool = True,
    strip_meta_impact: bool = True,
) -> dict:
    """Apply canonical deterministic normalization (`@handles`, SHAs, backticks, title case, advisory IDs, impact unwrapping)."""
    out = dict(fields)
    texts = tuple(t for t in source_texts if isinstance(t, str) and t)
    for key in ("title", "summary", "why_it_matters", "update"):
        val = out.get(key)
        if isinstance(val, str) and val:
            out[key] = strip_at_handles(shorten_commit_hashes(val))
    if isinstance(out.get("title"), str) and out["title"]:
        title_clean = strip_title_backticks(out["title"])
        if capitalize_title:
            title_clean = capitalize_title_lead(title_clean)
        out["title"] = bind_advisory_id_in_title(
            title_clean,
            texts,
            max_len=max_title_len,
        )
    if isinstance(out.get("why_it_matters"), str) and out["why_it_matters"]:
        wim = strip_meta_impact_opener(out["why_it_matters"], confidence=confidence) if strip_meta_impact else out["why_it_matters"]
        if clear_redundant_impact:
            eff_summary = str(out.get("summary") or summary_context or "")
            if is_redundant_impact(eff_summary, wim) or is_generic_impact_boilerplate(eff_summary, wim):
                wim = ""
        out["why_it_matters"] = wim
    return out
