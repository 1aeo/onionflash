"""Read the maintained Metrics Timeline data without executing upstream code."""

from __future__ import annotations

import base64
import re
from datetime import datetime
from urllib.parse import quote, unquote, urlsplit, urlunsplit

from .collect import CollectionError, cached_result, fetch_cached, make_item
from .util import UTC, after, digest, format_utc, plain_text, timestamp


_COLUMNS = ("start date", "end date", "places", "protocols", "description", "links", "?")
_ROW = re.compile(r"\|(?:(?:\\.|[^\\|])*\|){7}")
_CELL = re.compile(r"((?:\\.|[^\\|])*)\|")
_AUTOLINK_RE = re.compile(r"<(https?://[^>\s]+)>", re.I)
_MD_ESCAPE_RE = re.compile(r"\\([!-/:-@\[-`{-~])")
_DATE_RE = re.compile(r"~?\d{4}-\d{2}-\d{2}(?: \d{2}:\d{2}(?::\d{2})?)?")
_SEP_CELL_RE = re.compile(r":?-{3,}:?")
_FILE_PATH_RE = re.compile(r"(/api/v4/projects/[^/]+)/repository/files/([^/]+)")
_REVISION_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def _clean_cell(cell: str, limit: int) -> str:
    return plain_text(_AUTOLINK_RE.sub(r"\1", cell), limit)


def _cells(line: str) -> list[str]:
    """Split on unescaped pipes (honoring backslash parity), then undo Markdown escapes."""
    line = line.strip()
    if not _ROW.fullmatch(line):
        raise ValueError("Timeline rows must have seven pipe-terminated cells")
    return [_MD_ESCAPE_RE.sub(r"\1", cell).strip() for cell in _CELL.findall(line, 1)]


def _date(value: str) -> str:
    if not _DATE_RE.fullmatch(value):
        raise ValueError("Invalid timeline event date")
    # Unspecified timezones are read as UTC; the raw value stays in the item context.
    return format_utc(datetime.fromisoformat(value.removeprefix("~")).replace(tzinfo=UTC))


def _rows(text: str):
    lines = text.split("\n")  # GitLab numbers lines by LF only.
    headings = [index for index, line in enumerate(lines) if line.strip() == "## Timeline"]
    if len(headings) != 1:
        raise ValueError("Expected exactly one Timeline section")
    rows = ((line_no, line) for line_no, line in enumerate(lines[headings[0] + 1:], headings[0] + 2) if line.strip())
    if tuple(_cells(next(rows, (0, ""))[1])) != _COLUMNS:
        raise ValueError("Unexpected timeline columns")
    if any(not _SEP_CELL_RE.fullmatch(cell) for cell in _cells(next(rows, (0, ""))[1])):
        raise ValueError("Invalid timeline table separator")
    for line_number, line in rows:
        if line.lstrip().startswith("#"):
            break
        yield line_number, _cells(line)


def collect_timeline(
    client, source: dict, url: str, state: dict, settings: dict, started: str, *, request_url: str | None = None
) -> dict:
    """Collect a validated repository snapshot; only recent event dates qualify.

    A recent start or explicit end qualifies a row and dates its item. Neither an
    ongoing marker nor a repository commit/fetch timestamp makes a historical row new.
    """
    response = fetch_cached(client, url, state, request_url=request_url)
    if response.status == 304:
        return cached_result(url, response, state, upstream_entries=0, cutoff_filtered=0)
    try:
        api = urlsplit(request_url or url)
        match = _FILE_PATH_RE.fullmatch(api.path)
        record = response.json()
        if not match or not isinstance(record, dict) or record.get("encoding") != "base64":
            raise ValueError("Expected GitLab repository-file metadata with base64 content")
        project, path, revision = match[1], unquote(match[2]), record.get("last_commit_id")
        if record.get("file_path") != path or not _REVISION_RE.fullmatch(str(revision)):
            raise ValueError("Invalid timeline file path or revision")
        text = base64.b64decode(record["content"], validate=True).decode("utf-8")
        commit = client.request("GET", urlunsplit((api.scheme, api.netloc, project + "/repository/commits/" + revision, "", ""))).json()
        if not isinstance(commit, dict) or commit.get("id") != revision:
            raise ValueError("Timeline commit metadata does not match its file revision")
        # Revision time orders corrections; a skewed committer clock cannot postdate items.
        revision_time = min(timestamp(commit.get("committed_date")), started)
        repository = source["website_url"].rstrip("/")
        cutoff = after(-settings["lookback_days"] * 86400, started)
        limit = settings["content_chars"]
        identities = {}
        upstream_entries = 0
        cutoff_filtered = 0
        for line, row in _rows(text):
            upstream_entries += 1
            start, end, places, protocols, description, references, unknown = row
            published = _date(start)
            updated = _date(end) if end not in {"", "ongoing"} else published
            countries, transports = sorted(set(places.lower().split())), sorted(set(protocols.lower().split()))
            entry_id = digest([repository, path, published, countries, transports])
            fingerprint = digest([start, end, countries, transports, description, references, unknown])
            start_recent = cutoff <= published <= started
            recent = start_recent or cutoff <= updated <= started
            if recent and updated < published:
                raise ValueError("Invalid timeline event range")
            if not recent:
                cutoff_filtered += 1
            previous = identities.get(entry_id)
            if previous:
                previous["ambiguous"] |= fingerprint != previous["fingerprint"]
                previous["recent"] |= recent
                continue
            item = None
            if recent:
                clean_places, clean_protocols, clean_desc, clean_refs = (
                    _clean_cell(val, limit) for val in (places, protocols, description, references)
                )
                context = plain_text(
                    "Metrics Timeline entry. Event dates are not publication timestamps; "
                    "date-only values and unspecified timezones are normalized only for ordering. "
                    "Repository revision time is not event time. "
                    "An old ongoing marker is not proof that conditions continue today.\n"
                    f"Start date as supplied: {start}\nEnd date as supplied: {end or 'point event'}\n"
                    f"Places: {clean_places or 'not specified'}\nProtocols: {clean_protocols or 'not specified'}\n"
                    f"Unknown cause: {'Yes; preserve this uncertainty' if unknown else 'not marked unknown'}\n"
                    f"Description: {clean_desc}\nReferences: {clean_refs or 'none listed'}",
                    limit,
                    html=False,
                )
                citation = repository + "/-/blob/" + revision + "/" + quote(path, safe="/") + "?plain=1#L" + str(line)
                item = make_item(source, citation, _AUTOLINK_RE.sub(r"\1", description), context,
                                 published if start_recent else updated, revision_time)
                if not item["title"]:
                    raise ValueError("Timeline event has no readable description")
                item["source_entry_id"] = entry_id
            identities[entry_id] = {"fingerprint": fingerprint, "recent": recent, "ambiguous": False, "item": item}
    except (ValueError, TypeError, KeyError) as exc:
        raise CollectionError("Invalid Metrics Timeline snapshot: " + str(exc)) from None
    items = [entry["item"] for entry in identities.values() if entry["item"] and not entry["ambiguous"]]
    if any(entry["ambiguous"] and entry["recent"] for entry in identities.values()):
        raise CollectionError("Ambiguous recent timeline identities skipped", items, catching_up=True)
    return cached_result(
        url,
        response,
        state,
        items,
        upstream_entries=upstream_entries,
        cutoff_filtered=cutoff_filtered,
    )
