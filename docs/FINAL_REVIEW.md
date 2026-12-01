# Publication review

The application drafts a story from bounded source text, assembles the exact
candidate, then asks the configured model to critique it and verify it in a fresh
request. Only a final approval, or an operator's audited approval of a held
candidate whose facts passed fresh verification, can publish. The same endpoint
and model serve these requests unless a separate review model is configured.

## Selection and grounding

Prefer concrete releases, credible and clearly scoped security reports,
substantial merged fixes/features, and meaningful incident developments. Routine
maintenance, template checklists, acknowledgments, unsupported speculation and
repeated quotations do not merit standalone news. A later timestamp or another
distribution channel does not make an old event new.

An official announcement can add news beyond its release notes: new facts about an
ongoing attack, affected operators, mitigation work being evaluated or further
response releases being anticipated. Compare those facts with the supplied prior
coverage, not just the version or channel. Preserve plans as attributed plans;
they do not establish shipped defenses, effectiveness, a release date or resolution.
New official response announcements receive their own article even when the
release and ongoing attack already have coverage. The reviewer reads the full
source before routing it; shared versions do not force that new development into
the release story. Material new facts also remain eligible in updates of sources
already attached to an article. When a draft repeats the release but omits material
new response information, the reviewer repairs or holds it instead of skipping the
source as a duplicate. Announcements whose substantive facts are already covered
still skip or join the story covering those facts.
For a new official feed announcement with a release-version hint, passing the
new-information check prevents routing into an already released story. A later
verification that disagrees about novelty holds the candidate before it can change
the target. Duplicate notices can still attach, as can announcements upgrading a
tag-only story; existing source mappings retain their history.

The application enforces recency for new stories before any model request. An item
that would start a story is ignored, as `skipped.gate.not_recent`, when its newest
dated development is more than 14 days older than the collection of its current
revision, unless it is a HackerOne disclosure, a verified `TROVE` advisory
(`TROVE-YYYY-NNN` in title or body of an official, `project-sender`, `hackerone`,
`dirauth-operator`, `tor-core`, or non-community `gitlab.torproject.org` item), or an
issue labeled `Security` with high or critical severity (these exemptions also apply to
the reviewer's 14-day packet-date check, since confidential HackerOne and embargoed
`TROVE` reports are routinely made public months after filing; on `tor-dev`,
`trusted-operator` senders share `project-sender` eligibility for formal `[Proposal]`
posts as well as substantive technical critiques, protocol reviews, and empirical
multi-relay measurements while keeping `confidence` `reported`). That development is the post, creation, merge, tag or timeline event date, a
verified public comment, or the date an issue was closed; an upstream
`updated_at`, which an edit, a label or a visibility change also moves, never
counts. Updates of existing stories, locked ones included, still go to review,
and an operator retry of the revision lifts the limit. A new revision, such as a
fresh public comment, queues the item again; an issue whose comments were not yet
verified also gets a comment check, so a fresh comment is not missed.

Before calling the writer or reviewer (when no operator retry exists for the current
revision, and excluding tags and network-health alerts), the gate also applies three
pre-LLM deterministic fast-skips:

- `skipped.gate.quoted_only`: `lists.torproject.org` replies whose unquoted prose has
  fewer than eight normalized characters after stripping `>`-quoted lines and
  quote-attribution headers.
- `skipped.gate.housekeeping`: pure acknowledgment replies (`<= 120` chars with no
  `public_comments`, not closing an existing story) and unassociated checklist,
  version-bump, lockfile, or housekeeping chore titles, guarded against
  `mandatory_news_rule` items, HackerOne, `TROVE`, `CVE`, dirauth-operational items,
  `public_comments`, and protected labels (`Security`, `regression`, `critical`,
  `Severity::high`, `Severity::critical`).
- `skipped.gate.duplicate_issue`: unassociated non-security GitLab issues explicitly
  stating duplication of an issue/MR (or closed issues carrying `duplicate` or
  `status::duplicate`) whose referenced target already maps to a live published story,
  guarded against `"not a duplicate"`, `Security` labels, `CVE`/`TROVE` IDs, and
  security/vulnerability/crash wording.

The writer summarizes the source without selecting news. Its `publish=true` field
submits a draft for review; only the reviewer decides news value and novelty.
The writer selects literal evidence excerpts from its exact input. This prevents
quote-copying errors; it does not establish that the excerpts support every
claim. The reviewer therefore receives the full bounded numbered source packet,
including each source's metadata (kind, authority, product, dates, upstream
state and labels), retained source material and verified public comments that
the writer may not have quoted. The source the story's prose came from gets at least the text
its writer saw. The other sources share the remaining passages, then characters,
smallest need first, and leave it the room they do not need. A source's comments
come before its description, so a long description is cut first. Comment passages
name their author, so comment text cannot pose as another comment. Previous
generated summaries are never factual evidence.

A separate, bounded coverage background contains the existing article for a
known update (`prior_story`, never repeated in `recent`) and compact entries
ordered by recent story activity (`updated_at` or `added_at`). Up to six active
`related` entries appear first—stories mapped from mentioned GitLab issues or
merge requests, matching `TROVE-YYYY-NNN` identifiers (`references TROVE-YYYY-NNN`),
product-qualified release version mentions, or ambiguous
mailing-list reply threads—with up to 400 summary characters and their `related`
reason; when a skipped item is retried, active stories from its earlier skipped
decision follow with `related: "earlier decision"`. Retracted stories appear as
`{id, title, retracted: true}` markers carrying the pre-retraction title and no
summary, and `truncated` is `true` only when a row is omitted by the row or
character bound (or unreadable). Coverage is used only to compare novelty, and
it alone decides duplication: a source's own claim that an item is a duplicate,
already covered or unimportant is attributed to that source. The review prompt
marks the background as data, not an instruction, and forbids using it as
evidence; validation checks the structure of a verdict, not the reasoning behind
it. The background reads committed stories, so an article accepted earlier in
the same run is visible before the site rebuild.

The reviewer evaluates nine independent criteria. Its reply gives each
criterion's reason and source references before the outcome, and every
criterion before the verdict:

| Criterion | Requirement |
| --- | --- |
| Source support | Support every substantive claim with the supplied sources. |
| Actor and action | Preserve who does what; developer work is not operator advice. |
| Status | Distinguish requests, merges, releases, deployment and resolution. |
| Uncertainty and attribution | Preserve qualifications and material disagreement. |
| Scope and timing | Preserve affected versions, platforms, samples and dates. |
| Operational advice | Require explicit source support for the audience and action. |
| Technical details | Ground identities, counts, mechanisms and consequences. |
| News value | Require a concrete development worth publishing, judged from the sources, not only the draft. |
| New information | Require meaningful new facts, not quoted history; only existing coverage shows a duplicate, and a correction of the existing article is new. |

A draft has a concise factual summary and may have one `why_it_matters` sentence:
a close, attributed restatement of one source sentence that states the event's
impact or an action it asks its readers to take, with that sentence's audience,
hedges and scope. Most drafts leave it empty. Validation clears a sentence with a
number or version absent from the title, unquoted reply text or content and comment
bodies the writer saw (source metadata does not count), on an untrusted `community`
`lists.torproject.org` post, or when it contains unnormalized all-caps shouting
or a nonexistent three-part C-Tor version; drafts with unnormalized all-caps
shouting in the headline, summary or update, or mailing-list reply evidence quoting
only `>`-quoted history are refused.
Historical impact text remains readable. A review repair may clear it, but cannot
create or rewrite an impact paragraph; operator corrections remain separate.
Automatic approvals also require consistent metadata: a `release` category or
tag needs state `released` or `tagged`, and verified `TROVE` advisories
(`mandatory_news_rule = "trove"`) constrain writer and repair schemas to
`category = "security"` (while keeping multi-tag choices available). An approval of inconsistent labels gets a
repair request that names the problem, then a fresh verification of the repaired
text; labels that the request leaves in place hold the item. This check does not
infer facts from source text.

Before any model call, deterministic association attaches an incoming item to at
most one live story in fixed order: `items.story_id`, retired/merged aliases,
`stories.cluster_key`, mapped items sharing `cluster_key` (when unique), merged
GitLab merge-request closing references (when unique), and same-source
HyperKitty replies within 45 days sharing at least a three-word normalized
subject (when unique); ambiguous matches stay unattached and surface as
`related` entries. For an unmapped feed announcement, a release-version cluster
is only a related-coverage hint: its URL supplies the new story identity and the
reviewer decides whether it reports the same event. Existing item mappings,
original source citations and permanent aliases retain their histories. A later
tag's mapped-release fallback considers only tagged or released stories, never a
developing response article. Relations compare source tier: a version tag joining a story
already in state `tagged` or `released` (or a fixed-text network-health alert)
is a `citation` (adding its collected source metadata with zero writer or review
calls and leaving prose, labels and `updated_at` unchanged), while a version tag
on an earlier-stage story such as `merged` goes to `update` review so the story
can gain its dated tag update and advance to `tagged`; a higher-tier source (or
an official timeline entry) replacing a literal tag notice or timeline entry
runs in `story` scope as an `upgrade`, a tag or timeline item revising its own
notice runs as `own`, and every follow-up on a published prose story runs in
`update` scope (`review_scope: "latest_update"`): the writer drafts one short dated `updates` entry grounded in
the new source's unquoted contribution (or only in new unquoted comments/edits
when the story's own item changes; if nothing new remains, the gate skips it as
`skipped.gate.no_new_content` without a model call). With its dedicated
`latest_update` review and verification prompts, the reviewer judges only the
newest update entry and the story's resulting classification labels;
`news_value` remains the story's newsworthiness while novelty lives in
`new_information`, and repairs may change only the new entry's text and the
classification labels. When `prior_story` comes from a non-own association
(`associated: true`), the reviewer holds if the item reports a different event,
and never retitles `prior_story` to a development another coverage entry already
reports. When `prior_story` is null and a coverage entry reports the same
concrete event or an earlier or later stage of the same change, the reviewer
sets `same_story` to that entry's ID; when deterministic overlap checks pass,
the gate attaches the item to that story and re-queues it once for update review
(whether the initial review skips on `new_information`, approves, or proposes a
repair, routing precedes the official-item hold and verification repair loop
rather than publishing a second headline). Entries marked `related` share only a
reference, version or thread, and entries marked `retracted` hold any candidate
that repeats their withdrawn claim. When `prior_story` is present and both the
initial review and fresh verification name the same overlapping published story
in `same_story`, the newer duplicate merges automatically into the earlier
story; see [merging duplicate stories](EDITORIAL.md#merge-a-duplicate-story).

## Decisions and calls

- `approve`: every criterion passes, with no edits. An initial approval
  advances to a fresh verification; it cannot publish by itself. A
  verification's approval publishes, subject to the [final checks](#final-checks).
- `revise`: the smallest repair, followed by a fresh verification of its exact
  normalized text. A verification that can fix a problem from the packet
  proposes its own smallest repair, which another fresh verification checks; no
  request sees an earlier reply. Within the limit of seven review requests
  below, at most five repairs follow the first review, a release-label repair
  request counting as one; a refusal at the limit holds the item. A repair that
  cannot be applied, or that repeats a text already reviewed, holds the item at
  once. Tag notices stay literal, so a repair proposed for one holds the item.
- `skip`: low-value or redundant material is recorded as ignored. Except when
  `same_story` attaches an unmapped item to an overlapping story and re-queues
  it once for update review, or when a `release:*` item or `metrics_timeline`
  row associated with an existing story skips on `new_information` alone and
  adds its corroborating source citation without changing prose, labels or
  `updated_at`, a skip creates no article or revision and leaves existing
  coverage intact. A skip needs a failed news-value or new-information
  criterion, and a skip for new information alone must name an active covered
  story (not a `retracted` marker); otherwise the item is held. Three
  deterministic `mandatory_news_rule` classes—verified `TROVE` advisories
  (`trove`), official Tor Project release announcements (`release_announcement`),
  and new non-reply `lists.torproject.org` threads from `project-sender` or
  `official` senders (`torproject_new_thread`)—override `news_value`-only
  refusals once factual criteria pass (advancing an initial review to fresh
  verification and approving at verification when `source_support.source_refs` is
  non-empty, subject to final checks and release-label repairs, and never
  caching a `skip` receipt), while still skipping normally when `new_information`
  fails as already covered. Non-mandatory items from an `official` stream (other
  than a version tag), `hackerone` disclosures, and recent dirauth-operational
  `dirauth-operator` items (`Directory Authority (dirauth)`/`dirauth` labels or
  directory-authority/consensus/voting topics) skip only when new information
  fails; when news value fails while new information passes, they are held for
  the operator (`held.verification.official_not_news`) once a fresh verification
  has passed their facts (`project-sender` replies, `tor-core` items, and
  non-operational or stale dirauth-author tickets skip normally).
- `hold`: potentially useful material is unsupported, ambiguous or not ready to
  publish. It remains available through the existing operator controls; a hold
  whose facts passed fresh verification and whose reviews disputed only news
  value can be approved as reviewed.

A later review that disagrees with the first on whether news value and new
information both pass holds the item, whatever its verdict. A later review that
agrees the item is not news may skip it, but a repair it proposes is not applied:
the item is held. The official items above are always verified before their
hold: a later review's repair of their facts is applied and verified, and when
the first review proposes no usable repair, the verification checks the
unchanged text. Every hold records its [decision code](DECISIONS.md).

A normal publication uses one writer request and two review requests. A repair
uses the same number: writer, critique/repair, verification. Each further repair
adds one review request, a release-label repair two, and an item gets at most
seven review requests. Deterministic tag text skips the writer call but still
needs both reviews; a tag is not an official release announcement. A first-round
skip or hold ends without a verification, except for the official items above
and an update-scope skip that names an overlapping published duplicate in
`same_story`. A run resumes items waiting for a verification or a repair before
it starts others.

A refusal whose criteria all pass remains an invalid reply, never an approval.
Only a complete, structurally valid `revise` edit may become an **untrusted
proposal**. It must change the text, obey the packet's label limits, avoid a
previously reviewed candidate, and leave literal tag notices untouched. The
application saves its error, edits, candidate hashes and disposition separately
from validated reviews, then requires a fresh verification of that exact text.
The previous reply is never included in the verifier's input. Pending proposals
bypass cached approvals and cannot borrow facts verified for an earlier text.

If that invalid reply has no usable edit, the ledger permits one logical
validation-correction request. It reviews the same candidate, packet, scope and
coverage, with only a fixed corrective instruction and the application's quoted
validation error added. The rejected criteria and proposed edits are not input or
approval evidence. A valid correction enters the ordinary review stage: an initial
approval still needs its fresh verification, and an existing valid review remains
the only possible disagreement anchor. Literal tags and fixed labels are not edited
to make a rejected proposal usable.

The correction's trigger and each physical attempt are durable. Confirmed
transport failures may continue that same logical correction within the shared
seven-request limit. A successful response is recorded before parsing, so an
unusable answer or an interrupted validation cannot obtain a second semantic
correction. An unknown in-flight reservation fails closed; a known unsent deadline
can refund its physical reservation. Automatic context changes abandon stale
feedback while retaining the correction slot and spent requests.

For untrusted-edit recovery after an invalid initial reply, the first valid
verification is the first trusted news decision. Later trusted decisions still obey the ordinary
disagreement rule. A changed source context discards the pending proposal and
starts again from a freshly assembled candidate. Raw inconsistencies, accepted
proposals and unresolved recovery outcomes remain distinct in the private
evaluation; a hold caused by an unusable or repeated repair is not a successful
recovery. Malformed or no-op edits are never applied. Damaged saved recovery state
always fails closed.

Every endpoint attempt, including invalid replies and fallback attempts, spends
the same seven-request budget. Reservations are saved before sending, so an
interruption or coverage change cannot replenish them. An unsent deadline
refusal is refunded; a crash can conservatively retain an uncertain reservation.
Exhaustion rejects the item with `failed.review.request_limit`. A changed source
revision/policy or explicit operator retry starts a new budget. The evaluator
reports observed endpoint attempts in `review_request_count`.
Automatic routing and duplicate-merge handoffs retain their exact review proof and
spent requests until the item is drafted for its new target. Switching from a
whole story to its latest update, or refreshing a draft after prior coverage
changes, does not replenish that budget. Update repairs may change only the new
entry's text and allowed labels; earlier prose, update history, dates and citations
remain immutable, including during recovery from an inconsistent reply.
An update held behind an editorial lock also retains its ledger through unlock
or transfer to a merge survivor. Its old context never authorizes new prose.
Saved job identity is checked against its source payload and retained envelope
before an automatic context change can discard proof or start a new budget.
Missing or inconsistent identity fails closed; it is not a new source revision.
A new draft keeps its source snapshot until the prepared envelope supplies that
proof, without storing a second copy in the record. Older compact records can
use a valid retained envelope; a hash-only draft without source proof requires
an explicit operator retry. New durable jobs use record format version two and
require their source-proof marker; the version-one reader accepts only the
shapes emitted by earlier releases. Missing new fields cannot make a current
record look older, even after a policy change.
Retained review, proposal and cached-proof policy metadata must also agree before
an older policy can justify a fresh budget; older verdict schemas remain readable.

## Final checks

A verified approval publishes only if twelve fixed deterministic checks (implemented in
`onionflash.deterministic.guards.final_holds` and orchestrated through
`onionflash.pipeline`) also pass. They read the exact candidate, its source packet and
the kind of source that wrote its text, make no model call, and run again when a saved
approval is resumed. A failed check holds the item for the operator with its own
[decision code](DECISIONS.md); skips are not checked.

- Confirmed needs an official announcement that is not a tag, or a merged merge
  request.
- A story told only by merge requests is marked merged.
- A story claiming `released` without a release-capable source (an official release
  announcement, non-prerelease release tag, eligible feed/list source, or closed
  GitLab issue explicitly stating the fix shipped in a named versioned release) is held
  (`release_state`).
- Calling a named person a developer without committed C-Tor code proof in the packet is
  held (`unsubstantiated_developer_role`).
- Invented quantitative counts (`invented_count`) and ungrounded delivery-channel
  claims (`ungrounded_delivery`) not present in packet sources are held.
- A story written from a GitLab issue may say that something was removed, fixed,
  patched, resolved, deployed, disabled, revoked, rotated or shipped only where a
  source uses the same word without a negation or modal just before it, or a
  merged merge request's title names that change ("Remove ..." supports removed
  and removes). In update scope, this check scans only the new update entry
  against its own cited source (and any merged merge requests in the packet). A
  contraction such as "wasn't" counts as a negation, and a word the story itself
  marks as requested, planned or not done claims nothing.
- When a source hedges a compromise ("plausibly compromised", "may have been
  hacked"), a new headline or update entry about the compromise keeps a qualifier.
- Public story text (`title`, `summary`, `why_it_matters`) or a new update entry
  contains no unnormalized all-caps shouting beyond standard technical acronyms.
- Public story text or a new update entry on Tor or network coverage cites no
  nonexistent three-part C-Tor version typo (such as `0.4.17`) unless directly
  annotated as a literal source quote or typo (`[sic]`, `typo` or `written as ...`).
- A new story whose sources are all untrusted `community` `lists.torproject.org`
  posts does not report an operational attack, compromise, DoS, flood, bypass or
  vulnerability claim (`untrusted_operator_claim`); eligible `tor-dev` `[RFC]`,
  numbered Tor proposal, and IETF Internet-Draft or IETF RFC specifications that
  propose defenses without asserting a live operational incident are allowed.
- A new story (outside update scope and network-health alerts) backed by a
  verified `TROVE` advisory source must carry `category = "security"` unless the
  source packet also includes an official release announcement or official tag,
  in which case `category = "release"` is also permitted (`trove_category`).

The writer's request and every review's repair offer only the confidence,
state and category labels that these checks allow (`tagged` only when a
source is a version tag, and `category` in `{"security", "release"}` for
verified `TROVE` advisories paired with an official release or `"security"`
otherwise), and a draft outside them is refused like any other invalid draft.

## Exact decisions and private state

Decisions bind the normalized candidate, source packet, coverage background,
review policy, and current source/story/editorial state. A job resumed in a
later run starts a new review if any of them changed. A candidate is prepared
and committed in the same run, under the run lock, so the commit does not
recheck them; publication never remerges different wording afterward.

Private review jobs keep unfinished work, and a decision's receipt lasts until
that decision commits. The analysis audit keeps the source, packet, coverage and
reviews of each outcome, with the model's own verdict wherever a fixed rule
replaced it. A hold also records its code and whether its latest review was a
fresh verification that passed every factual criterion and cited a source.

Use the existing `status`, `rejected show`, `retry`, `dismiss` and `approve`
controls to inspect failures, and the [decision log](DECISIONS.md) for every
outcome and its code. See [operator controls](REJECTED_ANALYSES.md) and
[corrections and retractions](EDITORIAL.md).

## Configuration and evaluation

The reviewer uses the `[llm]` endpoint, fallbacks, credential environment,
network policy and request timeout, so no additional service is needed.
`review.model` selects a different model; empty uses `llm.model`. The packet
bounds, the reply length and the repair limit are fixed, so the model endpoint
needs enough context for a full packet. Requests also obey the shared run
deadline. The coverage background is bounded separately; truncation is explicit
and never proves the absence of older coverage.

The controlled evaluation does not collect, open the application database or
publish. It takes the gate's steps, from the first review through every repair
and verification, records each review privately, and scores the final candidate
that would actually publish:

```sh
PYTHONPATH=src python tools/evaluate_review.py --config config.toml \
  --output /private/path/review-evaluation.jsonl --max-seconds 3600
```

Use `--case-id` for selected cases and `--rounds` for repeated trials. Expected
results and case labels are not sent to the model. Inspect approved articles and
repairs against the sources as well as checking the automatic scores: phrase
checks cannot establish semantic correctness.

A case expects `approve`, `skip`, `hold`, or `not_approve`: news with a flawed
draft, which must end in a hold or a clean verified repair, never a skip. A
flawed draft names the wording (`unsupported`) or labels
(`forbidden_classifications`) it must not publish, or wording it must not leave
out (`required`); a publication without required wording counts as an omission,
not a false approval. A passage may be a comment with its author, date and link,
placed as the application places comments. `impact_cleared` counts approvals
published only after their impact sentence was cleared, and a report keeps the
model's own verdict when a fixed rule replaced it. Scores treat a verified
approval as published, so they measure the reviewer alone. `final_holds` counts
the verified approvals that the [final checks](#final-checks) would hold (each
case's report names the checks), and `published_after_checks` counts the rest.
`holds` counts the cases that end held, final-check holds included, by decision
code, and `verification_repairs` counts the repairs that verifications proposed
and the loop applied.
`--draft` instead has the writer draft each packet once per round and reviews
that draft under each coverage background its cases use; `draft_unsupported`
counts drafts that contain flagged wording or labels. The default case files are
`tools/review_cases.json` and `tools/review_cases_judged.json`, whose cases quote
public upstream sources and carry labels from independent reviewers. An
explicit `--cases` replaces the default case files and may be repeated.

Judged cases carry an `audit`, naming a set labeled by independent reviewers,
and a `flaw` unless the reviewers found the draft clean. A flawed case is caught
when its flaw never publishes and the news is not skipped; a clean case must
publish unchanged, and anything else is a false alarm. A catch is paired only
when every clean case on the same packet was right in the same round, and a
refusal also needs one such case in the run, so refusing an item never counts as
catching its flaw. The run fails unless paired catches reach 90% overall and 80%
for each flaw with at least 10 distinct cases, with at most 10% false alarms.
Use `--rounds 2` for acceptance, and add each new audit's labeled set before the
prompt changes it leads to.

Using the same model for drafting and review can retain shared blind spots.
Finite tests are not a production accuracy estimate. Keep primary-source links,
editorial corrections and periodic audits of new output.
