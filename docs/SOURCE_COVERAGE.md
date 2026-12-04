# Source coverage and remaining features

Reviewed November 9, 2026. Endpoints were checked against public upstream
responses; successful feeds were parsed as XML. Source classification describes
where a report came from, not whether its claims are independently established.

## Sources selected for this update

The original fourteen streams cover Tor/Arti tags, their public issues and merged
changes, Tor Blog, official announcements, relay operators, Network Health and
protocol changes. The additional configured streams are:

| Source | Configuration | Why it matters |
| --- | --- | --- |
| [Tor Browser Security-labeled public issues](https://gitlab.torproject.org/api/v4/projects/472/issues?labels=Security) | `tor-browser-security`, enabled | Earlier visibility into Browser security work; labels do not establish confirmed vulnerabilities or completed fixes. |
| [Tor Browser high-impact bug issues](https://gitlab.torproject.org/api/v4/projects/472/issues?labels=Apps::Product::TorBrowser,Apps::Impact::High,Apps::Type::Bug) | `tor-browser-high-impact-bugs`, enabled | Public Tor Browser bug reports triaged with `Apps::Product::TorBrowser`, `Apps::Impact::High`, and `Apps::Type::Bug` labels, complementing `tor-browser-security`. |
| [Anti-Censorship team issues](https://gitlab.torproject.org/api/v4/projects/549/issues) | `anti-censorship-team`, enabled | Human investigations of blocking and bridge/transport availability, including unlabeled reports. |
| [Snowflake tags](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/tags) | `snowflake-tags`, enabled | Official GitLab version tags for the Snowflake pluggable transport. |
| [Snowflake issues](https://gitlab.torproject.org/api/v4/projects/43/issues) | `snowflake-issues`, enabled | Public defect, proxy/broker, and anti-censorship deployment issues for Snowflake. |
| [Snowflake merged changes](https://gitlab.torproject.org/api/v4/projects/43/merge_requests) | `snowflake-merges`, enabled | Merged code and protocol updates for Snowflake. |
| [WebTunnel tags](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel/-/tags) | `webtunnel-tags`, enabled | Official GitLab version tags for the WebTunnel pluggable transport. |
| [WebTunnel issues](https://gitlab.torproject.org/api/v4/projects/1674/issues) | `webtunnel-issues`, enabled | Public defect and transport compatibility issues for WebTunnel. |
| [WebTunnel merged changes](https://gitlab.torproject.org/api/v4/projects/1674/merge_requests) | `webtunnel-merges`, enabled | Merged fixes and changes for WebTunnel. |
| [Lyrebird tags](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/-/tags) | `lyrebird-tags`, enabled | Official GitLab version tags for the Lyrebird pluggable transport. |
| [Lyrebird issues](https://gitlab.torproject.org/api/v4/projects/417/issues) | `lyrebird-issues`, enabled | Public defect and transport compatibility issues for Lyrebird. |
| [Lyrebird merged changes](https://gitlab.torproject.org/api/v4/projects/417/merge_requests) | `lyrebird-merges`, enabled | Merged fixes and transport changes for Lyrebird. |
| [Tails Official News and Releases](https://tails.net/news/index.en.html) | `tails-news`, enabled | Official Tails release announcements and project news feed. |
| [Tor Metrics Timeline repository](https://gitlab.torproject.org/tpo/network-health/metrics/timeline) | `tor-metrics-news`, enabled | Curated event rows from the maintained README; validated repository snapshots replace the stale Atom feed. |
| [Tor Project Development Mailing List](https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/) | `tor-dev`, enabled | An RFC on `tor-dev` (numbered Tor proposal, `[RFC]` subject, or IETF Internet-Draft or RFC posted for comment) is news from any sender; a formal `[Proposal]`, technical critique, protocol review, or empirical multi-relay measurement from a `project-sender` or `trusted-operator` address is news (keeping `confidence` `reported`); and other `community` messages need an RFC/numbered proposal or concrete adoption/merge. |
| [Tor Project Consensus Health Alerts](https://lists.torproject.org/mailman3/hyperkitty/list/tor-consensus-health@lists.torproject.org/) | `tor-consensus-health`, enabled (`alert_format = "consensus"`, `publish = false`) | Sustained consensus-health anomalies from DocTor rendered with fixed templates, never sent to the model writer queue. |
| [Tor Project Forum Release Announcements](https://forum.torproject.org/c/news/tor-release-announcement/28) | `tor-release-announcements`, enabled | Official announcement prose can add incident scope, response plans and relay-operator instructions beyond the release notes; novelty follows the [publication review](FINAL_REVIEW.md#selection-and-grounding). |

On `lists.torproject.org` archives whose RSS items carry HyperKitty's `local＠domain`
`<author>` element (validated via Expat as one plain `<author>` matching
`feedparser`'s single-entry `author`/`authors` list, including items where
`feedparser` splits a trailing `(user@domain)` into `authors[0]["email"]`), an
entry from an exact `torproject.org` address is classified `project-sender` and
an entry matching `[collection].trusted_operator_domains` (verified large AROI
relay-operator domains; subdomains included) is classified `trusted-operator`,
unless the stream is already `official`; display names, subjects and message bodies never
count, multi-author feeds stay `community`, neither classification establishes
`confirmed` confidence, and the address is not stored. New non-reply threads on
`lists.torproject.org` from `project-sender` or `official` senders satisfy the
`torproject_new_thread` mandatory-news rule, whereas `project-sender` replies
skip normally when `news_value` fails instead of escalating to
`held.verification.official_not_news`.

Sources may also declare `authority = "hackerone"`, and `development`-authority
GitLab issues and merge requests whose own URL, `HackerOne`/`HackerOne::*` label, title,
or description (excluding `public_comments` and `community` mailing-list posts) references
`hackerone.com/reports/<id>` or `Reported via HackerOne` are upgraded to `hackerone` during
collection and source-packet assembly. `hackerone` items receive a `+35` queue priority
boost ahead of ordinary issues, feeds, and tags, bypass the 14-day pre-model and
review-packet staleness filters when confidential reports are later disclosed, keep
`confidence` bounded below `confirmed` unless an official announcement or merged merge
request confirms a change, and are held for the operator rather than silently skipped if
review fails only `news_value`. On `gitlab.torproject.org`, `development`-authority
issues and merge requests opened by or carrying a verified `public_comments` note from a
directory-authority or bridge-authority operator in `[collection].dirauth_gitlab_users`, or labeled
`Directory Authority (dirauth)`, are upgraded to `dirauth-operator` (unless already
`hackerone`): only structured API `author` handles and labels on `gitlab.torproject.org`
match, never body or comment prose, and `dirauth-operator` items likewise receive a `+35`
queue priority boost, keep `confidence` bounded below `confirmed` without an official
announcement or merged merge request, and are held (`held.verification.official_not_news`)
when review fails only `news_value` if the item is recent and operationally related to
directory-authority or consensus matters (stale or unrelated non-operational tickets skip
normally). Remaining `development`-authority issues and merge requests on
`gitlab.torproject.org` opened by or carrying a verified `public_comments` note from a
Tor Project core contributor in `[collection].tor_core_gitlab_users` (merged with any
cached `[registry]` users) are promoted to `tor-core` (`+25` queue priority boost).
Authority promotion follows strict precedence
`hackerone > dirauth-operator > tor-core > development`. `tor-core` likewise keeps
`confidence` bounded below `confirmed` without an official announcement or merged merge
request, never grants unstated personal titles (such as calling an author a C Tor
developer without committed C-Tor code evidence), and undergoes normal `news_value`
filtering rather than holding as `official_not_news`. Across the queue, deterministic
priority boosts order verified `TROVE` advisories (`+40`, additive with authority
boosts), `hackerone` (`+35`), `dirauth-operator` (`+35`), `tor-core` (`+25` when not
`dirauth-operator`), and `trusted-operator` (`+15` when not a higher GitLab authority
tier), above the `TAG_PRIORITY = 5` tag floor. Browser release announcements were already present in Tor
Blog and tor-announce.
The Browser issue stream is deliberately filtered; it does not replace those
announcements or promise comprehensive vulnerability coverage.

### Deterministic identity registries

Set `[registry].enabled = true` to opt into daily upstream identity synchronization
(`enabled = false` by default so existing installations stay offline-deterministic).
When enabled, `onionflash run` refreshes three public registries at most once every
24 hours (`86400` seconds) within a 15-second step budget, caches validated lists in
SQLite `metadata`, and reports counts and sync timestamps under `registry` in
`onionflash status`:

- **Tor Project core contributors (`tor_core_users`)**: reads `content/about/people/*/contents.lr`
  (`role = core`) from `tpo/web/tpo` via GitLab's repository tree and anonymous GraphQL
  blobs (requiring at least 20 valid GitLab usernames), and merges with
  `[collection].tor_core_gitlab_users` (which defaults to the built-in
  `DEFAULT_TOR_CORE_USERS` baseline and caps effective entries at 500).
- **Verified AROI operator domains (`trusted_operator_domains`)**: reads the public
  AROI validator dataset (`https://aroivalidator.1aeo.com/latest.json`), strips leading
  `www.`, excludes `torproject.org` and subdomains, retains domains with `>= 100` valid
  relays, and merges with `[collection].trusted_operator_domains` (capped at 500).
- **Directory-authority nicknames (`auth_dirs_nicknames`)**: parses voting directory
  authority nicknames from Tor's `src/app/config/auth_dirs.inc` (requiring at least 5
  nicknames) for operator drift checks in `onionflash status`.

Every registry parser and cache reader fails closed: malformed, truncated, or
undersized payloads raise `RegistryError` without overwriting previously cached valid
lists, and transient errors leave cached identities intact while recording a bounded
`last_error` in `metadata`.

All source URLs, fallback URLs, intervals and enable flags are editable in TOML.
The REST issue-note API currently returns 401 anonymously. The optional public
GraphQL discussion adapter below reads verified public notes without authentication.

### Tor forum release announcements

The category RSS feed was checked on November 15, 2026. Each entry contains the
topic's opening announcement, publication date and topic permalink; replies are
not included, even when the topic has multiple posts. The existing RSS collector
keeps the announcement body, including operational context and future plans.
For Discourse RSS, it removes the generated trailing post/participant counter and
matching topic-navigation link before normalizing the body. Counts within the
announcement and real body edits remain source content. Previously stored items
may receive one ordinary revision when first collected without the trailer;
historical source snapshots and saved review bindings are not rewritten.
`official` describes this selected release-announcement stream, not the forum as
a whole, a display name, or community replies. The stream is separate from
`tor-announce` because announcements need not have identical text across channels.
Existing installations can add its source block from `config.example.toml` to
their configuration.

### Anonymous public GitLab discussion updates

Reviewed November 10, 2026 against the configured Tor, Arti, Network Health
Analysis, Network Health Team, Tor Browser, and Anti-Censorship Team projects
(and supporting `gitlab_project` configuration for Snowflake, WebTunnel, and Lyrebird
issue streams as well as Tor Browser high-impact bug queries).
Anonymous GraphQL requests succeeded for all six projects. The live issue-note
connection returns the newest notes with `last`; it does not support a `sort`
argument. [GitLab documents anonymous query access, null authorization responses,
and the `/api/graphql` endpoint](https://docs.gitlab.com/api/graphql/).

Set `[comments].enabled = true` to opt in. Issue and merge-request sources (`gitlab_issue` and
`gitlab_mr`) that declare their exact `gitlab_project` take part, each read through its own
origin's `/api/graphql`, and the adapter accepts no password, token, authorization header
or session cookie. A response must match the configured project and its public
visibility, issues must match and be non-confidential, merge requests must match their
canonical IID/URL (normalizing `opened`/`closed`/`merged` state without setting issue-only
`closed_at`), and only notes whose `internal` and `system` flags are both false are kept.
Raw responses and upstream error text are never saved or logged. To keep GraphQL polling
bounded on noisy repositories, `gitlab_mr` note enrichment only polls MRs that are either
cited by a live published story or are `pending`/`rejected`, non-housekeeping, and carry a
high-signal label (`security`, `blocker`, `dirauth`, `directory authority`, `trove`,
`bug`, etc.), a TROVE/CVE/security reference, or a configured `dirauth_gitlab_users` /
`tor_core_gitlab_users` author. Each check reads an item's newest notes backward
with bounded GraphQL cursor pagination (`before` / `pageInfo.startCursor`, up to
3 pages of 40 raw nodes when system notes fill the latest page); checks repeat after
30 minutes and share fixed per-run limits, so older notes beyond that bounded window
can still be missing. A failed or unverifiable check keeps the
last verified notes. Notes stay attributed, untrusted reports with their authors,
creation dates (and edit timestamps when edited) and exact URLs. A new, edited or
deleted note queues the item for analysis again, and only a newly cited note
moves the story's date, to the time the note was written (or edited, when an
update cites a changed note). Once comments are turned off, or a source loses its
`gitlab_project`, an item's next revision is analyzed without its notes.

### Tor Metrics timeline

The maintained [timeline repository](https://gitlab.torproject.org/tpo/network-health/metrics/timeline)
is the active source. On November 9, 2026 the former Atom feed's newest event was
March 9; the repository contained November updates. The Atom feed is no longer
configured, including as a fallback.

The `metrics_timeline` adapter reads the GitLab file JSON API for `README.md`.
It checks the base64 content, file path, repository revision and seven-column
table structure. It does not clone the repository, execute upstream scripts
or fetch the row's external references. The timeline data is CC0; the upstream
BSD-licensed helper scripts are not bundled or executed.

The November 10 repository check found 804 rows, including the October 28 Tor
0.4.9.15 event and November 4 Tor 0.4.9.16 event missing from the Atom feed.
The HTTP response-size limit bounds the table; retries and backoff also apply.
Conditional HTTP requests avoid parsing unchanged snapshots.

Rows qualify through the fixed 14-day event-date lookback:
a recent start or explicit end can qualify, and the date that qualified a row
dates its item. An old `ongoing` row or a recent repository commit cannot qualify
a row. Every row's dates must parse, but other fields of historical rows are read
as leniently as upstream's own parser, so one unusual old row cannot block the
snapshot. Raw dates, approximation markers, country/protocol
scope and the unknown-cause `X` marker remain in analysis context. The README
does not specify a timezone; UTC-normalized values are ordering keys, not claims
of precise event time. Retrospective changes outside this event window remain
outside ordinary collection.

Each citation points to the exact repository commit and table line. Private
entry identities use the repository/file, normalized start date and scope;
line movement, description edits, changed references and repository revisions
do not create a new identity. Because upstream has no event IDs, distinct rows
sharing that key are ambiguous: recent collisions are skipped with a warning,
while unambiguous rows continue. They are never silently merged.

Repository revision time orders corrections separately from event dates.
Unchanged row content is not reanalyzed when another row changes. Timeline
context can update its own story, but cannot replace a richer existing news
summary merely because the repository was edited later; corroborating source
citations follow the [publication review](FINAL_REVIEW.md) update and tag rules.

### Deterministic stream filters (`metrics-alerts` and `tpo/tpa/team`)

When enabled in a deployment configuration, two noisy operational streams are filtered
deterministically inside `evaluate_pre_draft_skip` (`skipped.gate.housekeeping`) before
any model call:

- **`metrics-alerts` (`lists.torproject.org/mailman3/hyperkitty/list/metrics-alerts@lists.torproject.org` / `[metrics-alerts]`):**
  `is_metrics_alerts_item` and `evaluate_metrics_alerts_skip` run ahead of
  `torproject_new_thread` promotion so `@torproject.org` automated senders do not bypass
  noise filtering. Cron mail (`Cron <...>`), `Collector Index Stale`,
  `consensus-ns`/`consensus-microdesc` missing-from-collector alerts, `JobDown`/`HostDown`/
  exporter/Prometheus/Alertmanager/Onionoo/Collector/Onionperf/ExoneraTor/MetricsWeb/
  DiskSpace/CertExpir/systemd infrastructure alerts, and routine `LOW`/`MEDIUM`/`INFO`
  automated alertmail churn (such as `Relays per Flag MEDIUM` or `Relays per country MEDIUM`)
  are skipped deterministically. Explicit `HIGH`/`CRITICAL`/`EMERGENCY`/`MAJOR` Tor network
  anomaly alerts (relays, bridges, guard/exit/HSDir, bandwidth, clients, country/AS,
  censorship, or onion-service drops/surges, excluding infra alerts) and human discussion
  threads about real Tor network anomalies pass through to normal review.
- **`tpo/tpa/team` (`gitlab.torproject.org/tpo/tpa/team/`):**
  `is_tpa_team_item` and `evaluate_tpa_team_skip` filter new candidate issues (`existing is None`,
  so follow-up updates on already-published TPA incident stories still flow normally).
  Items carrying `Security`, `Outage`, `Incident`, `Critical`, `Severity::high`,
  `Severity::critical`, `HackerOne`, `TROVE`, or `CVE` signals—or an `emergency` label that
  is neither a routine package rebuild (`package: New C-tor release ...`) nor an
  internal-only admin service (`Nextcloud`, `RT`, `LDAP`, `Weblate`, `Ganeti`,
  `Prometheus`)—pass through, as do concrete public-facing Tor service incidents
  (`gitlab`, `forum`, `torproject.org`, `onionoo`, `collector`, `metrics`, `bridges`,
  `snowflake`, `webtunnel`, `deb.torproject.org`, `dist.torproject.org`,
  `lists.torproject.org`, `tails.net`, `tb-manual`, `support.torproject.org`,
  `community.torproject.org`) paired with outage/degradation/compromise/incident signals
  without internal-only chore markers (`lifecycle`, `Kind::Documentation`,
  `Kind::Technical Debt`, `billing`, `ADR-`, `clamav`, `kernel`, `reboot`,
  `upgrade procedures`, `account retirement`, `matrix room`, `ticket shredding`,
  `retire <host>`). Remaining routine TPA administration issues skip deterministically.

## Important sources that need more handling first

| Source | Reason for keeping it outside automatic news publication for now |
| --- | --- |
| [TPA infrastructure issues](https://gitlab.torproject.org/tpo/tpa/team) | Optional stream; deterministic pre-draft filtering (`evaluate_tpa_team_skip`) gates routine administration (`skipped.gate.housekeeping`) while admitting public-service outages, security issues, and valid emergency incidents. |
| [Tor Browser tags](https://gitlab.torproject.org/tpo/applications/tor-browser/-/tags?format=atom) | Mixes `tor-browser`, `base-browser`, `mullvad-browser`/`mb`, `FIREFOX_*`, and `-buildN` candidate tags; configure `tag_include` / `tag_exclude` regexes on `kind = "tag"` sources (evaluated before staging/enrichment) before enabling, while `parse_tor_browser_tag` / `item_cluster` keeps non-promoted tags from impersonating `release:tor-browser:<version>`. |

## Remaining work

1. **Broader discussion coverage.** Older comments beyond the bounded 3-page
   newest-note window (and low-signal, non-cited merge requests) remain outside
   the anonymous GitLab comment adapter.
2. **Long-term measurement.** Dedicated per-revision timing records would support
   latency reporting. Keep source timestamps distinct from observation and
   publication time. Accuracy and preserved articles take priority over latency analytics.

Personal push/email alerts remain intentionally deferred. Storage-bucket isolation
is a deployment configuration choice; see the deployment repository's guide.

## Network-health alerts

A feed source with `alert_format = "consensus"` and a configured `website_url`
(at most one consensus alert source may be enabled) collects machine-formatted DocTor reports from `tor-consensus-health` into a
separate `network_reports` table. These entries never enter `items` or reach the
model writer queue; human replies and non-report summaries on the list are
skipped and logged once as `skipped.network.not_report`, and undated feed entries
are skipped during collection rather than stamped with the poll time.

Only three verbatim DocTor report lines are tracked, alongside whether checks ran
beyond `Unable to retrieve` transport errors:

- **Missing directory authority (`A`):** a known voting directory authority stays
  listed in `The following authorities are missing from the consensus:` for at
  least 48 hours, with no two checks-ran reports in a row omitting it and no gap
  over 26 hours before opening. Weekly `still listed` updates follow.
- **Missed hourly consensuses (`B`):** at least 6 distinct hours within 24 hours
  carry the `ERROR:` stale-consensus line (more than three directory authorities
  serving a consensus over an hour old). Updates follow every 6 further hours.
- **Missing current shared random value (`C`):** `Consensus is missing a current shared random value`
  appears in at least 6 consecutive hourly reports.

An incident closes only on positive evidence from a report in which checks ran
and the condition is absent (for `A`, after 24 hours without a listing). Closing
updates state `No longer listed`, never `resolved`, and set the public state to
`no-longer-listed`. A recurrence of the same rule and subject within 7 days of
closing reopens the existing story as a dated update instead of starting a
second story. Each story carries a fixed `About this alert` context note with
historical episode statistics from archived DocTor reports.

When a recent unlocked story already covers the same authority or consensus
event, a single cached yes/no check decides whether the DocTor updates attach to
that host story instead of opening a standalone alert. Attaching appends dated
updates and the alert note without changing the host story's headline, summary or
classification labels; locked or retracted stories are excluded as attachment
targets.

`publish` defaults to `false` (dry run): reports are stored, host checks are
cached, and `onionflash status` previews active incidents under `network_health`
without writing stories. When `publish = true` is enabled, incidents that had
already closed beforehand are skipped (`skipped.network.before_enable`) with no
backfill. Any legacy monitoring tables in an existing database are left
untouched.
