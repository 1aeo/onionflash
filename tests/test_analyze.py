"""Draft schema/evidence, writer cache identity, reasoning profile, and update input checks."""

import copy
import json
import threading

import httpx
import pytest

from helpers import (
    DATE, LATER, NON_RELEASE_CATEGORIES, NON_TAG_STATES, ApprovingReviewer, FakeClient, FakeLLM,
    Reviewer, Writer, analysis, completion, decision_rows, finish_reviewed, item, list_rss,
    make_note, patch_cli_pipeline, pending, public_dns, response, run_gate, seed_story, source,
    update_analysis, verdict, wire_analyzer, write_toml,
)
from onionflash import analyze, candidate, cli, collect, decisions, rejection, source_packet
from onionflash.analyze import (
    MAX_EVIDENCE_CHOICES, MIN_EVIDENCE_CHARS, SCHEMA, UPDATE_PROMPT, UPDATE_SCHEMA,
    AnalysisError, Analyzer, _writer_schema, cache_key, tag_update, validate_analysis,
)
from onionflash.comments import INPUT_CHARS, analysis_context
from onionflash.config import DEFAULTS, load_config
from onionflash.doctor import LinkChecker
from onionflash.transport import HttpClient
from onionflash.llm import (
    has_malformed_tor_version, has_shouting_caps, json_object, unquoted_mail_text, validate_schema_field,
)
from onionflash.review import Reviewer as RealReviewer
from onionflash.schema import CATEGORIES, CONFIDENCES, STATES
from onionflash.store import Store, item_hash
from onionflash.transport import DeadlineReached, FetchError, HttpClient, Response
from onionflash.util import digest, plain_text

NUMBERED = item(
    title="Tor 0.4.8.20 and 0.4.9.16 are released",
    content="Upgrade to 0.4.9.16 now. Tor Browser 15.0a3 is affected. 3 authorities voted. Release 2026-11-09. " + "7" * 5000,
)
REASONING_PROMPT = "Summarize only supplied evidence."
REASONING_PAYLOAD = {"source": "The report states a bounded effect."}
REASONING_SCHEMA = {"type": "object"}


def _prior_story(**overrides):
    base = {
        "id": "a" * 24,
        "title": "Distinct prior headline",
        "summary": "Distinct prior summary that must never enter evidence choices.",
        "why_it_matters": "Distinct prior consequence.",
        "category": "network",
        "priority": "normal",
        "confidence": "reported",
        "state": "released",
        "products": ["tor"],
        "tags": ["network"],
        "published_at": DATE,
        "updated_at": DATE,
        "added_at": DATE,
        "sources": [{"url": "https://source.example/project/-/merge_requests/1", "title": "Source"}],
        "updates": [{"at": DATE, "text": "Earlier update."}],
    }
    return {**base, **overrides}


def _cache_source(**overrides):
    defaults = {
        "title": "A concrete source report",
        "content": "A source describes a supported change.",
        "labels": [],
        "upstream_state": "opened",
        "published_at": "2020-01-01T00:00:00Z",
        "updated_at": "2020-01-02T00:00:00Z",
    }
    return item(**{**defaults, **overrides})


def _cache_key_for(incoming=None, previous=None, **llm_overrides):
    settings = {**copy.deepcopy(DEFAULTS["llm"]), "model": "writer-model", **llm_overrides}
    return cache_key({"content_hash": item_hash(incoming or _cache_source())}, settings, previous)


def _reasoning_settings(enabled=False):
    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://model.example/v1", model="writer-model",
                      api_key_env="NATIVE_WRITER_TEST_KEY", writer_reasoning=enabled, timeout_seconds=3600)
    cfg["review"]["model"] = "review-model"
    return cfg


def _saved_item(description, *, legacy, notes, updated_at):
    value = item(content=description, public_comments=notes, updated_at=updated_at)
    if legacy:
        value["source_content"] = description
        value["content"] = "Previously composed description and comment text."
    return value


@pytest.fixture
def capture(monkeypatch):
    """Yield a runner capturing wire HTTP requests and effective LLM settings for a stage class."""
    monkeypatch.setenv("NATIVE_WRITER_TEST_KEY", "synthetic-fixture-value")

    def _run(cls, settings):
        observed = []
        client = cls(settings)

        def _reply(request):
            observed.append(request)
            return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": "{}"}}]})

        client.client = HttpClient(client.http_settings, transport=httpx.MockTransport(_reply), resolver=public_dns)
        try:
            assert client.complete(REASONING_PROMPT, REASONING_PAYLOAD, REASONING_SCHEMA, "profile_probe") == {}
            assert len(observed) == client.calls == 1
            return observed[0], copy.deepcopy(client.llm), copy.deepcopy(client.http_settings)
        finally:
            client.close()

    return _run


@pytest.mark.parametrize("text", ['{"publish": false, "priority": NaN}', '{"publish": false, "x": 1e999}', "[" * 10000 + "]" * 10000])
def test_json_object_rejects_nonstandard_and_deep_json(text):
    """Reject NaN, overflowing floats, and deeply nested JSON payloads."""
    with pytest.raises(AnalysisError, match="invalid JSON"):
        json_object(text)


def test_historical_impact_and_mandatory_draft(monkeypatch):
    """Accept source-grounded drafts and reject publish=false responses."""
    saved = analysis(why_it_matters="The report concerns directory authority trust.")
    assert validate_analysis(saved, item()) == saved
    assert wire_analyzer(monkeypatch, analysis(why_it_matters="")).analyze(item())["why_it_matters"] == ""

    claim = "Operators must update their configurations to exclude the node."
    draft = analysis(summary=claim, why_it_matters="", confidence="reported", state="fixed")
    llm = wire_analyzer(monkeypatch, draft)
    assert llm.analyze(item()) == draft and len(llm.client.requests) == 1

    ignore = analysis(publish=False, title="", summary="", why_it_matters="", evidence=[], products=[], tags=[])
    llm_ig = wire_analyzer(monkeypatch, ignore)
    with pytest.raises(AnalysisError, match="draft for publication review") as caught:
        llm_ig.analyze(item())
    assert not caught.value.retryable and len(llm_ig.client.requests) == 1


@pytest.mark.parametrize("use_fallback", [False, True])
def test_writer_keeps_a_source_stated_impact_sentence(monkeypatch, use_fallback):
    """Retain a source-supported why_it_matters sentence across primary and fallback endpoints."""
    responses = [FetchError("network request failed", retryable=True)] if use_fallback else []
    sentence = "The report says the keys must no longer be trusted."
    responses.append(analysis(why_it_matters=f" {sentence} "))
    llm = wire_analyzer(monkeypatch, *responses, fallbacks=["https://fallback.example/v1"])
    assert llm.analyze(item())["why_it_matters"] == sentence and llm.clears == 0
    assert len(llm.client.requests) == llm.calls == 1 + use_fallback
    assert all("enum" not in req[1]["response_format"]["json_schema"]["schema"]["properties"]["why_it_matters"]
               for req in llm.client.requests)


@pytest.mark.parametrize("sentence,kept", [
    ("The announcement asks operators to upgrade to 0.4.9.16.", True),
    ("The announcement says 0.4.8.20 is released.", True),
    ("The announcement says three authorities voted.", True),
    ("The announcement says it ships on Nov 9.", True),
    ("The announcement often matters to one canine.", True),
    ("The announcement asks operators to upgrade.", True),
    ("The announcement asks operators to upgrade to 0.4.8.15.", False),
    ("The announcement asks operators to upgrade to 0.4.9.", False),
    ("The announcement says Tor Browser 15.0 is affected.", False),
    ("The announcement says four authorities voted.", False),
])
def test_impact_sentence_numbers_and_versions_must_appear_in_the_source(sentence, kept):
    """Clear why_it_matters when numbers or versions do not match source text."""
    draft = analysis(why_it_matters=sentence, evidence=["Upgrade to 0.4.9.16 now."])
    assert validate_analysis(copy.deepcopy(draft), NUMBERED) == {**draft, "why_it_matters": sentence if kept else ""}


@pytest.mark.parametrize("source_version, sentence_version, kept", [
    ("1.2.3-rc1", "1.2.3-rc1", True),
    ("1.2.3-rc.1", "1.2.3-rc.1", True),
    ("1.2.3-rc-1", "1.2.3-rc-1", True),
    ("1.2.3-alpha", "1.2.3-alpha", True),
    ("1.2.3-beta2", "1.2.3-beta2", True),
    ("1.2.3-pre.2", "1.2.3-pre.2", True),
    ("1.2.3-dev4", "1.2.3-dev4", True),
    ("1.2-rc1a", "1.2-rc1a", True),
    ("1.2.3-rc1", "1.2.3", False),
    ("1.2.3-rc.1", "1.2.3", False),
    ("1.2.3-alpha", "1.2.3", False),
    ("1.2.3-beta2", "1.2.3", False),
    ("1.2.3-pre.2", "1.2.3", False),
    ("1.2.3-dev4", "1.2.3", False),
    ("1.2.3-rc1", "1.2.3-rc2", False),
    ("1.2.3-rc1", "1.2.3-beta1", False),
    ("1.2.3", "1.2.3-rc1", False),
])
def test_impact_versions_keep_their_prerelease_qualifier(source_version, sentence_version, kept):
    """Require prerelease suffixes in why_it_matters versions to match the source."""
    src_text = f"Version {source_version} includes the reported correction."
    sentence = f"The report says version {sentence_version} includes the correction."
    draft = analysis(why_it_matters=sentence, evidence=[src_text])
    assert validate_analysis(copy.deepcopy(draft), item(title="Software correction", content=src_text)) == {
        **draft, "why_it_matters": sentence if kept else ""}


def test_prerelease_words_in_prose_do_not_change_a_count():
    """Keep spelled-out prose counts distinct from prerelease version tokens."""
    src_text = "The developers corrected 3 connection failures. A separate release candidate is under review."
    sentence = "The report says developers corrected three connection failures."
    draft = analysis(why_it_matters=sentence, evidence=[src_text])
    assert validate_analysis(copy.deepcopy(draft), item(title="Connection correction", content=src_text)) == draft


def test_impact_clears_across_comments_decisions_retries_and_approvals(context, monkeypatch):
    """Track writer_clears across comment bodies, retries, operator approvals, and decision summaries."""
    note = make_note(1, "Relays running 0.4.8.17 must upgrade.", url="https://example.org/issue", kind="DiscussionNote")
    kept, dated = "A comment says relays running 0.4.8.17 must upgrade.", "The report was filed in 2026."
    llm = wire_analyzer(monkeypatch, analysis(why_it_matters=kept), analysis(why_it_matters=dated))
    assert llm.analyze(item(public_comments=[note]))["why_it_matters"] == kept and llm.clears == 0
    assert llm.analyze(item(public_comments=[note]))["why_it_matters"] == "" and llm.clears == 1
    assert llm.analyze(item(kind="tag", title="tor-0.4.9.16", content=""))["why_it_matters"] == "" and llm.clears == 0
    assert len(llm.client.requests) == 2

    cfg, store = context
    cleared = "The report says relays running 0.4.8.17 must upgrade."
    for url, sentence in (("https://example.org/news/1", cleared), ("https://example.org/news/2", "The report says the keys must no longer be trusted.")):
        w = wire_analyzer(monkeypatch, analysis(why_it_matters=sentence))
        assert run_gate(cfg, store, pending(store, item(url=url)), w, Reviewer(verdict()))["status"] == "published"
    assert [r["detail"].get("writer_clears") for r in decision_rows(store)] == [1, None]
    assert decisions.summary(store.db, DATE)["writer_clears"] == 1

    store.db.execute("DELETE FROM decision_log")
    w1 = wire_analyzer(monkeypatch, analysis(why_it_matters=cleared))
    r1 = pending(store, item(url="https://example.org/news/retry-clear"))
    assert run_gate(cfg, store, r1, w1, Reviewer(verdict(), verdict("hold", criterion="news_value")))["status"] == "held"
    with store.db:
        store.db.execute("UPDATE items SET status='pending' WHERE id=?", (r1["id"],))
    r1 = store.pending(1, DATE)[0]
    assert run_gate(cfg, store, r1, w1, Reviewer())["status"] == "held"
    rejection.retry_item(store, r1["id"], r1["content_hash"], "Retry kept draft", observed=DATE)
    assert run_gate(cfg, store, store.pending(1, DATE)[0], w1, Reviewer(verdict()))["status"] == "published"

    w2 = wire_analyzer(monkeypatch, analysis(why_it_matters=cleared, evidence=["Second distinct report body."]))
    r2 = pending(store, item(url="https://example.org/news/approve-clear", content="Second distinct report body. " * 5))
    assert run_gate(cfg, store, r2, w2, Reviewer(verdict(), verdict("hold", criterion="news_value")))["status"] == "held"
    shown = rejection.show_item(store, r2["id"], config=cfg)
    rejection.approve_item(cfg, store, r2["id"], shown["final_review"]["approval"]["hash"], "Worth publishing", observed=DATE)

    w3 = wire_analyzer(monkeypatch, analysis(why_it_matters=cleared, evidence=["Third distinct report body."]))
    r3 = pending(store, item(url="https://example.org/news/skip-clear", content="Third distinct report body. " * 5))
    assert run_gate(cfg, store, r3, w3, Reviewer(verdict("skip", criterion="news_value")))["status"] == "ignored"
    store.reject(pending(store, item(url="https://example.org/news/fail-clear", content="Fourth distinct report body. " * 5))["id"],
                 "Invalid review reply", "failed.review.invalid_reply", DATE)

    rows = [(r["code"], r["detail"].get("writer_clears")) for r in decision_rows(store)]
    assert rows == [
        ("held.verification.disagreed_news", 1), ("held.gate.repeat_hold", 1), ("operator.retried", None),
        ("published.new", None), ("held.verification.disagreed_news", 1), ("operator.approved", None),
        ("skipped.review.news_value", 1), ("failed.review.invalid_reply", None),
    ]
    assert decisions.summary(store.db, DATE)["writer_clears"] == 4


@pytest.mark.parametrize("src_item,confidence,state,categories", [
    (item(), ["reported", "suspected", "observed-anomaly"], [s for s in NON_TAG_STATES if s != "released"], CATEGORIES),
    (item(kind="gitlab_mr", upstream_state="merged"), CONFIDENCES, ["merged"], NON_RELEASE_CATEGORIES),
    (item(kind="feed", authority="official"), CONFIDENCES, NON_TAG_STATES, CATEGORIES),
], ids=["issue", "merged-request", "official-feed"])
def test_writer_schema_limits_labels_by_source(monkeypatch, src_item, confidence, state, categories):
    """Restrict writer schema label enums according to source kind and authority."""
    llm = wire_analyzer(monkeypatch, analysis(why_it_matters="", state=state[0]))
    llm.analyze(src_item)
    fields = llm.client.requests[0][1]["response_format"]["json_schema"]["schema"]["properties"]
    assert (fields["confidence"]["enum"], fields["state"]["enum"]) == (confidence, state)
    assert fields["category"]["enum"] == fields["tags"]["items"]["enum"] == categories
    assert (SCHEMA["properties"]["confidence"]["enum"], SCHEMA["properties"]["state"]["enum"],
            SCHEMA["properties"]["category"]["enum"]) == (CONFIDENCES, STATES, CATEGORIES)


@pytest.mark.parametrize("use_fallback", [False, True])
@pytest.mark.parametrize("src_item,labels", [
    (item(), {"confidence": "confirmed"}),
    (item(), {"state": "tagged"}),
    (item(kind="gitlab_mr", upstream_state="merged"), {"state": "released"}),
    (item(kind="gitlab_mr", upstream_state="merged"), {"state": "merged", "category": "release"}),
], ids=["confirmed-issue", "tagged-issue", "released-mr", "release-category-mr"])
def test_writer_rejects_labels_outside_source_limits(monkeypatch, use_fallback, src_item, labels):
    """Refuse writer responses whose labels exceed source-derived limits."""
    responses = [FetchError("network request failed", retryable=True)] if use_fallback else []
    responses.append(analysis(why_it_matters="", **labels))
    llm = wire_analyzer(monkeypatch, *responses, fallbacks=["https://fallback.example/v1"])
    with pytest.raises(AnalysisError, match="labels exceed") as caught:
        llm.analyze(src_item)
    assert not caught.value.retryable and len(llm.client.requests) == llm.calls == 1 + use_fallback


@pytest.mark.parametrize("overrides,match", [
    ({"tags": ["release", "unknown-label"]}, "Invalid model tags"),
    ({"priority": []}, "Invalid model priority"),
    ({"priority": {}}, "Invalid model priority"),
    ({"priority": 1}, "Invalid model priority"),
    ({"priority": None}, "Invalid model priority"),
    ({"title": " \ufffe "}, "Invalid model title"),
    ({"title": " \uffff "}, "Invalid model title"),
])
def test_validate_analysis_rejects_malformed_scalars_and_noncharacters(overrides, match):
    """Reject invalid enum values, non-string scalars, and XML noncharacters."""
    with pytest.raises(AnalysisError, match=match) as caught:
        validate_analysis(analysis(**overrides), item())
    assert not caught.value.retryable


def test_label_normalization_schema_limits_and_release_tag_stripping(monkeypatch):
    """Deduplicate array labels, enforce length caps, and strip unannounced release tags."""
    merged_mr = item(kind="gitlab_mr", upstream_state="merged")
    draft = analysis(why_it_matters="", state="merged", category="feature", tags=["feature", "release"])
    assert wire_analyzer(monkeypatch, draft).analyze(merged_mr)["tags"] == ["feature"]
    released = analysis(why_it_matters="", state="released", category="feature", tags=["feature", "release"])
    assert wire_analyzer(monkeypatch, released).analyze(item(kind="feed", authority="official"))["tags"] == ["feature", "release"]
    misclassified = analysis(why_it_matters="", state="developing", category="release", tags=["release"])
    assert wire_analyzer(monkeypatch, misclassified).analyze(item())["tags"] == ["release"]
    assert validate_analysis(draft, merged_mr)["tags"] == ["feature", "release"]

    quote = "The operator\nreported a plausible\tcompromise"
    accepted = validate_analysis(analysis(products=["tor", "tor"], tags=["security", "security"], evidence=[quote]), item())
    assert accepted["products"] == ["tor"] and accepted["tags"] == ["security"] and accepted["evidence"] == [quote]

    with monkeypatch.context() as mp:
        mp.setitem(SCHEMA["properties"]["title"], "maxLength", 10)
        with pytest.raises(AnalysisError, match="Invalid model title"):
            validate_analysis(analysis(title="       short       "), item())
        mp.setitem(SCHEMA["properties"]["products"], "maxItems", 1)
        with pytest.raises(AnalysisError, match="Invalid model products"):
            validate_analysis(analysis(title="Short", products=["tor", "tor"]), item())
        mp.setitem(SCHEMA["properties"]["evidence"]["items"], "maxLength", 10)
        with pytest.raises(AnalysisError, match="Invalid model evidence"):
            validate_analysis(analysis(title="Short"), item())


@pytest.mark.parametrize("sent", [0, 1])
def test_endpoint_deadlines_bound_retries(monkeypatch, sent):
    """Stop retrying across fallback endpoints once `DeadlineReached` fires."""
    responses = [FetchError("network request failed", retryable=True)] * sent + [DeadlineReached()] * (3 - sent)
    llm = wire_analyzer(monkeypatch, *responses, fallbacks=["https://fallback.example/v1", "https://third.example/v1"])
    with pytest.raises(AnalysisError, match="LLM request failed") as caught:
        llm.analyze(item())
    assert caught.value.retryable and llm.calls == sent and len(llm.client.requests) == sent + 1


def test_endpoint_failover_and_malformed_completions(monkeypatch):
    """Distinguish retryable transport/auth failures from terminal truncation and evidence errors."""
    llm_ok = wire_analyzer(monkeypatch, FetchError("network request failed", retryable=True),
                           analysis(why_it_matters=""), fallbacks=["https://fallback.example/v1"])
    assert llm_ok.analyze(item())["title"] == analysis()["title"] and llm_ok.client.requests[0][0].startswith("https://llm.example")

    for reply, fallbacks, match, retryable in (
        (FetchError("HTTP 401", status=401), (), "HTTP 401", True),
        (analysis(evidence=["words the source never says"]), ("https://fallback.example/v1",), "evidence", False),
        (completion(analysis(), finish_reason="length"), (), "truncated", False),
        (Response(200, b'{"error": "busy"}', {}, "https://llm.example/v1"), (), "unexpected response", True),
    ):
        client = wire_analyzer(monkeypatch, reply, fallbacks=fallbacks)
        with pytest.raises(AnalysisError, match=match) as caught:
            client.analyze(item())
        assert caught.value.retryable is retryable and len(client.client.requests) == 1


@pytest.mark.parametrize("body,quotes,match", [
    ('The result is **available** under "policy beta".', ['The result is **available** under "policy beta".'], None),
    ("> An earlier report spans\n> two quoted source lines.", ["An earlier report spans\n> two quoted source lines."], None),
    ("The `sample_metric` counter remains unchanged.", ["The `sample_metric` counter remains unchanged."], None),
    ("It’s a security release — operators should upgrade.", ["It's a security release"], None),
    ("It’s a security release — operators should upgrade.", ["it’s A SECURITY release"], None),
    ("It’s a security release — operators should upgrade.", ["release - operators should"], None),
    ("The result is **available** under the policy.", ["The result is available under the policy."], "not an exact excerpt"),
    ('The result uses "policy beta".', ["The result uses 'policy beta'."], "not an exact excerpt"),
    ("> An earlier report spans\n> two quoted source lines.", ["An earlier report spans two quoted source lines."], "not an exact excerpt"),
    ("The `sample_metric` counter remains unchanged.", ["The sample_metric counter remains unchanged."], "not an exact excerpt"),
    ("The old keys are not trusted.", ["The old keys are trusted."], "not an exact excerpt"),
    ("It’s a security release — operators should upgrade.", [" " * 8], "evidence"),
    ("It’s a security release — operators should upgrade.", ["release"], "evidence"),
    ("It’s a security release — operators should upgrade.", ["not a quote from the source"], "evidence"),
    ("The reply was ACK.", ["ACK"], "quote 1 is shorter"),
    ("The reply was acknowledged.", ["The reply was", "An invented quotation"], "quote 2 is not an exact excerpt"),
    ("The reply was acknowledged.", [], "needs text and source evidence"),
])
def test_literal_evidence_formatting_and_reformatting_guards(body, quotes, match):
    """Require exact normalized source excerpts while preserving Markdown, quotes, and > markers."""
    if match is None:
        assert validate_analysis(analysis(evidence=quotes), item(content=body))["evidence"] == quotes
    else:
        with pytest.raises(AnalysisError, match=match):
            validate_analysis(analysis(evidence=quotes), item(content=body))


@pytest.mark.parametrize("text", ["Straße!", "ßßßß", "ﬃﬃﬃ"])
def test_writer_schema_rejects_short_nfkc_titles(text):
    """Refuse inputs whose normalized literal excerpts fall below MIN_EVIDENCE_CHARS."""
    with pytest.raises(AnalysisError, match="no qualifying literal evidence"):
        _writer_schema({"title": text, "content": ""})


def test_evidence_matching_diagnostics_and_grammar_bounds(monkeypatch):
    """Bound evidence enum choices to MAX_EVIDENCE_CHOICES across descriptions and comments."""
    llm = wire_analyzer(monkeypatch, analysis(why_it_matters=""))
    llm.analyze(item())
    fields = llm.client.requests[0][1]["response_format"]["json_schema"]["schema"]["properties"]
    assert fields["publish"]["enum"] == [True] and "enum" not in fields["why_it_matters"]
    assert fields["evidence"]["items"]["minLength"] == MIN_EVIDENCE_CHARS
    assert fields["title"]["minLength"] == fields["summary"]["minLength"] == fields["evidence"]["minItems"] == 1
    assert "minLength" not in SCHEMA["properties"]["title"] | SCHEMA["properties"]["summary"]

    supplied = {"title": "An example source", "content": '> A quoted **status** uses "policy alpha".\nA second literal line.'}
    choices = _writer_schema(supplied)["properties"]["evidence"]["items"]["enum"]
    assert '> A quoted **status** uses "policy alpha".' in choices
    assert all((c in supplied["title"] or c in supplied["content"]) and MIN_EVIDENCE_CHARS <= len(c) <= 500 for c in choices)

    note_body = 'The later **clarification** retains "quoted text".'
    with_note = item(content="Original description",
                     public_comments=[make_note(1, note_body, url="https://example.org/issue", kind="DiscussionNote")])
    llm_n = wire_analyzer(monkeypatch, analysis(why_it_matters="", evidence=[note_body]))
    assert llm_n.analyze(with_note)["evidence"] == [note_body]
    req_n = llm_n.client.requests[0][1]
    sent_n = json.loads(req_n["messages"][1]["content"])
    n_choices = req_n["response_format"]["json_schema"]["schema"]["properties"]["evidence"]["items"]["enum"]
    texts = [sent_n["title"], sent_n["content"], *(n["body"] for n in sent_n["public_comments"])]
    assert note_body in n_choices and all(any(c in t for t in texts) for c in n_choices)

    long_line = "x" * 1500 + "END"
    tail_choices = _writer_schema({"title": "A source title", "content": long_line})["properties"]["evidence"]["items"]["enum"]
    assert all(len(c) <= 500 and (c in long_line or c == "A source title") for c in tail_choices) and any(c.endswith("END") for c in tail_choices)
    short_choices = _writer_schema({"title": "Ack", "content": "one\ntwo\nthree\nend"})["properties"]["evidence"]["items"]["enum"]
    assert short_choices and any(c.endswith("end") for c in short_choices)

    llm_empty = wire_analyzer(monkeypatch)
    with pytest.raises(AnalysisError, match="no qualifying literal evidence"):
        llm_empty.analyze(item(title="Ack", content="OK"))
    assert llm_empty.client.requests == []

    many = "".join(f"row-{idx:04d}\n" for idx in range(1550)) + "Final comment"
    assert len(many) <= INPUT_CHARS
    m_choices = _writer_schema({"title": "Source title", "content": many})["properties"]["evidence"]["items"]["enum"]
    assert len(m_choices) == MAX_EVIDENCE_CHOICES and m_choices[0] == "Source title" and m_choices[-1] == "Final comment"
    assert any("row-07" in c for c in m_choices) and sum(map(len, m_choices)) <= MAX_EVIDENCE_CHOICES * 500


def test_rejection_strikes_run_endpoint_circuit_breaker_and_source_snapshot(tmp_path, monkeypatch):
    """Stop retrying after three terminal strikes and trip the run circuit breaker on endpoint errors."""
    llm_cfg = DEFAULTS["llm"]
    with Store(tmp_path / "state.db") as store:
        src = item()
        row = pending(store, src, at=DATE, ready=DATE)
        finish_reviewed(store, row, analysis(), "first-analysis", DATE)
        src["content"] += " A later source correction."
        store.ingest(src, DATE)
        saved = store.db.execute("SELECT source_payload,source_item_id FROM analyses WHERE cache_key='first-analysis'").fetchone()
        assert json.loads(saved[0])["content"] == json.loads(row["payload"])["content"] and saved[1] == row["id"]

        row_id = row["id"]
        for _ in range(4):
            store.defer(row_id, "LLM request failed (HTTP 503)", llm_cfg, DATE, terminal=False)
        for _ in range(2):
            store.defer(row_id, "Model evidence is not present in source", llm_cfg, DATE, terminal=True)
        assert store.db.execute("SELECT status FROM items WHERE id=?", (row_id,)).fetchone()[0] == "pending"
        store.defer(row_id, "Model evidence is not present in source", llm_cfg, DATE, terminal=True)
        assert tuple(store.db.execute("SELECT status, attempts, rejections FROM items WHERE id=?", (row_id,)).fetchone()) == ("rejected", 7, 3)
        store.ingest(item(content="Edited: the operator now confirms the compromise."), DATE)
        assert tuple(store.db.execute("SELECT status, attempts, rejections FROM items WHERE id=?", (row_id,)).fetchone()) == ("pending", 0, 0)

    calls = []
    failing_endpoint = False

    def _step(payload):
        calls.append(payload["url"])
        if payload["url"].endswith("/bad") or failing_endpoint:
            raise AnalysisError("LLM request failed (HTTP 400)", retryable=True)
        return analysis()

    patch_cli_pipeline(monkeypatch, analyzer=Writer.factory(_step), reviewer=ApprovingReviewer)
    cfg = {**copy.deepcopy(DEFAULTS), "sources": []}
    for failing_endpoint, expected in [(False, 3), (True, 2)]:
        calls.clear()
        with Store(tmp_path / f"state-{failing_endpoint}.db") as store:
            for url in ("https://example.org/bad", "https://example.org/a", "https://example.org/b"):
                store.ingest(item(id=url, url=url, content=f"{url} the operator reported a plausible compromise.",
                                  labels=["Security"] if url.endswith("bad") else []), DATE)
            cli.run(cfg, store)
        assert len(calls) == expected


@pytest.mark.parametrize("bad_update", [
    {"title": "Forbidden"},
    {"update": "   "},
    {"update": "x" * 301},
    {"update": "Truncated mid-word without punctuation"},
    {"update": "."},
    {"evidence": ["Distinct prior summary that must never enter evidence choices."]},
])
def test_validate_update_analysis_rejects_invalid_payloads(bad_update):
    """Reject malformed, empty, unpunctuated, or prior-story-quoting update drafts."""
    base = update_analysis(update="Packages for Debian are now published.", confidence="confirmed",
                           state="released", evidence=[item()["title"]])
    with pytest.raises(AnalysisError):
        validate_analysis({**base, **bad_update}, item(), UPDATE_SCHEMA)


def test_update_mode_sends_prior_context_narrows_schema_and_validates(monkeypatch):
    """Bound prior_story updates, narrow update state/confidence enums, and bind cache keys."""
    prior = _prior_story(
        category="release",
        confidence="confirmed",
        tags=["release"],
        sources=[{"url": "https://example.org/release", "title": "Release"}],
        updates=[{"at": f"2026-11-08T12:{n:02d}:00Z", "text": f"Update {n}.",
                  "sources": [{"url": "https://example.org/release", "title": "Release"}]} for n in range(12)],
    )
    src_item = item(authority="community", kind="feed")
    draft = update_analysis(update="Packages for Debian are now published.", confidence="confirmed",
                            state="released", evidence=[src_item["title"]])
    llm = wire_analyzer(monkeypatch, draft)
    assert llm.analyze(src_item, prior=prior) == draft
    _, body = llm.client.requests[0]
    assert body["messages"][0]["content"] == UPDATE_PROMPT and body["response_format"]["json_schema"]["name"] == "onionflash_update"
    schema = body["response_format"]["json_schema"]["schema"]
    assert set(schema["properties"]) == {"publish", "update", "confidence", "state", "evidence"}
    assert (schema["properties"]["state"]["enum"], schema["properties"]["confidence"]["enum"]) == (["released"], ["confirmed"])

    tagged_llm = wire_analyzer(monkeypatch, draft)
    tagged_llm.analyze(src_item, prior={**prior, "state": "tagged"})
    assert tagged_llm.client.requests[0][1]["response_format"]["json_schema"]["schema"]["properties"]["state"]["enum"] == ["released", "tagged"]

    dev_prior = {**prior, "category": "security", "confidence": "reported", "state": "developing", "tags": ["security"]}
    dev_llm = wire_analyzer(monkeypatch, {**draft, "confidence": "reported", "state": "developing"})
    dev_llm.analyze(src_item, prior=dev_prior)
    assert dev_llm.client.requests[0][1]["response_format"]["json_schema"]["schema"]["properties"]["state"]["enum"] == NON_TAG_STATES
    with pytest.raises(AnalysisError, match="limits"):
        wire_analyzer(monkeypatch, {**draft, "confidence": "reported", "state": "tagged"}).analyze(src_item, prior=dev_prior)
    assert all("Distinct prior" not in c for c in schema["properties"]["evidence"]["items"]["enum"])
    sent = json.loads(body["messages"][1]["content"])
    assert len(sent["prior_story"]["updates"]) == 10 and sent["prior_story"]["updates"][0]["text"] == "Update 2."

    tag = item(kind="tag", title="tor-0.4.9.16", content="")
    tag_llm = wire_analyzer(monkeypatch)
    literal = tag_llm.analyze(tag, prior=prior)
    assert literal == tag_update(tag, prior) and literal["update"] == "The upstream feed lists the tag “tor-0.4.9.16”."
    assert (literal["confidence"], literal["state"]) == ("confirmed", "released")
    assert tag_update(tag, {**prior, "state": "merged"})["state"] == "tagged" and tag_llm.client.requests == []

    row = {"content_hash": "h1"}
    base_key = cache_key(row, DEFAULTS["llm"], prior)
    assert base_key != cache_key(row, DEFAULTS["llm"])
    assert base_key != cache_key(row, DEFAULTS["llm"], {**prior, "state": "tagged"})
    assert base_key != cache_key(row, DEFAULTS["llm"], {**prior, "updates": prior["updates"][:-1]})


def test_shouting_caps_and_malformed_tor_version_helpers_and_validation(monkeypatch):
    """Detect ALL-CAPS shouting and three-part C-Tor version typos across writer validation."""
    for clean in (
        "TCP SYN flood on relays", "HTTP CONNECT proxy", "CVE-2026-1234",
        "BSD PF firewall", "TLS SNI ALPN", "IPV4 IPV6 NAT64", "HSDir and DoS on macOS",
        "CELL_STATS_EXTEND counter",
    ):
        assert not has_shouting_caps(clean)
    for shouted in (
        "AT RISK FOR DEANONYMIZATION AND CONNECTION TRACKING",
        "ROOT CAUSE & BULLETPROOF FIX",
        "DO NOT UPGRADE NOW",
        "THIS IS A CRITICAL WARNING",
    ):
        assert has_shouting_caps(shouted)

    for bad_ver in (
        "Tor 0.4.17 relays", "post-0.4.17 upgrade", "0.4.15 relays",
        "upgrading to v0.4.17", "basic Tor 0.4.17 daemon",
        "Tor 0.4.17 release notes were written today.",
        "The post written yesterday cites Tor 0.4.17.",
        "A sic transit provider upgraded to Tor 0.4.17.",
    ):
        assert has_malformed_tor_version(bad_ver)
        assert has_malformed_tor_version(bad_ver, ["tor"])
        assert has_malformed_tor_version(bad_ver, ["network"])
        assert not has_malformed_tor_version(bad_ver, ["arti"])
    for valid_ver in (
        "Tor 0.4.9.17 is released", "Tor 0.4.9 branch", "Tor 0.4.10.1 alpha",
        "Tor 0.4.17 [sic]", "Tor 0.4.17 (sic)", 'written as "Tor 0.4.17"',
        "written as Tor 0.4.17 in the message", "the 0.4.17 release typo",
        "a 0.4.17 upgrade (version typo in subject)", "10.0.4.17 release",
    ):
        assert not has_malformed_tor_version(valid_ver, ["tor"])

    src = item(content="Operators reported a relay issue on 0.4.17 and 0.4.9.17.")
    ev = ["Operators reported a relay issue"]
    for draft, schema in (
        (analysis(title="DO NOT UPGRADE NOW", evidence=ev), SCHEMA),
        (analysis(summary="Relays are AT RISK FOR DEANONYMIZATION.", evidence=ev), SCHEMA),
        (update_analysis(update="OPERATORS MUST UPGRADE NOW.", evidence=ev), UPDATE_SCHEMA),
    ):
        with pytest.raises(AnalysisError, match="all-caps shouting"):
            validate_analysis(draft, src, schema)

    list_url = "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/abc/"
    impact = "The post says operators should monitor relay load."
    for auth, expected in (("community", ""), ("trusted-operator", impact), ("project-sender", impact)):
        mail_item = item(url=list_url, authority=auth, content="Operators should monitor relay load.")
        assert validate_analysis(analysis(why_it_matters=impact, evidence=["Operators should monitor relay load."]), mail_item)["why_it_matters"] == expected

    llm_clear = wire_analyzer(
        monkeypatch,
        analysis(why_it_matters="The report warns DO NOT UPGRADE NOW.", evidence=ev),
        analysis(why_it_matters="The report warns about a post-0.4.17 upgrade.", evidence=ev),
    )
    assert llm_clear.analyze(src)["why_it_matters"] == "" and llm_clear.clears == 1
    assert llm_clear.analyze(src)["why_it_matters"] == "" and llm_clear.clears == 1


def test_mailing_list_blockquote_unquoted_mail_text_and_sender_domain_guards(monkeypatch, tmp_path):
    """Preserve blockquote breaks and isolate unquoted mail text, sender_domain, and reply evidence."""
    html_reply = (
        "<p>Hi Adam,</p><p>Three corrections follow.</p>"
        "<blockquote>&gt; Please create a merge request.<br>&gt; Many relays are falling.</blockquote>"
    )
    assert "\n> Please create a merge request.\n> Many relays are falling." in plain_text(html_reply, 2000, html=True)

    sample_reply = (
        "Hi Adam,\n\n"
        "Three corrections:\n"
        "buf_new() allocates an empty buffer structure.\n\n"
        "[1] Our measurements:\n"
        "https://1aeo.com/blog/tor-begindir-hsdir-mitigation-pressure.html\n\n"
        "On Friday, November 13th, 2026 at 11:02 AM, forest via tor-dev wrote:\n\n"
        "> On 2026-11-11 15:13, keevesadam98--- via tor-dev wrote:\n"
        "> > We are happy to submit this logic as a formal merge request.\n"
        "> Please do. Many of our 42 relays are falling due to this continued attack.\n"
        ">\n"
        "> Regards,\n"
        "> forest"
    )
    stripped = unquoted_mail_text(sample_reply)
    assert "[1] Our measurements:\nhttps://1aeo.com/blog/tor-begindir-hsdir-mitigation-pressure.html" in stripped
    assert all(tok not in stripped for tok in ("On Friday, November 13th", "forest", "keevesadam98"))
    assert unquoted_mail_text("Top reply text.\n\n-----Original Message-----\nFrom: someone@example.org\n\n> Quoted line") == "Top reply text."

    msg_base = "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/message"
    rss_xml = list_rss(
        {"title": "[tor-dev] Re: BEGIN_DIR buffer behavior", "link": f"{msg_base}/MSG1/",
         "author": "tor\uff201aeo.com (Tor at 1AEO)", "description": "Unquoted operator clarification."},
        {"title": "[tor-dev] Core update", "link": f"{msg_base}/MSG2/",
         "author": "nickm\uff20torproject.org (Nick Mathewson)", "description": "Project sender note."},
        {"title": "[tor-dev] Community question", "link": f"{msg_base}/MSG3/",
         "author": "forest\uff20example.net (forest)", "description": "Community note."},
    )
    feed_url = "https://lists.torproject.org/mailman3/hyperkitty/list/tor-dev@lists.torproject.org/feed/"
    list_src = source(id="tor-dev", url=feed_url, kind="feed", authority="community", product="tor")
    settings = {**DEFAULTS["collection"], "trusted_operator_domains": ["1aeo.com"]}
    collected = collect.collect_source(FakeClient([response(rss_xml, url=feed_url)]), list_src, {}, settings, "2026-11-15T12:05:00Z")
    by_msg = {entry["url"].rstrip("/").rsplit("/", 1)[-1]: entry for entry in collected["items"]}
    assert by_msg["MSG1"]["authority"] == "trusted-operator" and by_msg["MSG1"]["sender_domain"] == "1aeo.com"
    assert by_msg["MSG2"]["authority"] == "project-sender" and by_msg["MSG2"]["sender_domain"] == "torproject.org"
    assert by_msg["MSG3"]["authority"] == "community" and "sender_domain" not in by_msg["MSG3"]

    without_domain = {k: v for k, v in by_msg["MSG1"].items() if k != "sender_domain"}
    assert item_hash(by_msg["MSG1"]) != item_hash(without_domain)
    assert source_packet.source_fingerprint(by_msg["MSG1"]) != source_packet.source_fingerprint(without_domain)

    reply_item = {**by_msg["MSG1"], "content": sample_reply}
    valid_draft = analysis(
        title="Relay operator clarifies BEGIN_DIR buffer allocation on tor-dev",
        summary="A relay operator at 1aeo.com clarifies that buf_new() allocates an empty buffer structure.",
        why_it_matters="", confidence="reported", evidence=["buf_new() allocates an empty buffer structure."],
    )
    with Store(tmp_path / "reply.sqlite3") as store:
        row = pending(store, dict(reply_item), at="2026-11-15T12:05:00Z", ready="2026-11-15T12:05:00Z")
        pkt_src = store.prepare_candidate(row, valid_draft, "2026-11-15T12:05:00Z")["packet"]["sources"][0]
        assert pkt_src["sender_domain"] == "1aeo.com"
        assert "buf_new() allocates an empty buffer structure." in pkt_src["unquoted_content"]
        assert "forest" not in pkt_src["unquoted_content"]

    writer = wire_analyzer(monkeypatch, valid_draft)
    writer.analyze(dict(reply_item))
    sent_payload = json.loads(writer.client.requests[0][1]["messages"][1]["content"])
    assert sent_payload["sender_domain"] == "1aeo.com" and "forest" not in sent_payload["unquoted_content"]

    short_reply = {**reply_item, "content": "ACK.\n> Our 42 relays are failing right now."}
    subject_reply = {**reply_item, "title": "Re: 42 relays are failing right now",
                     "content": "That count is incorrect and should not be cited.\n> 42 relays are failing right now."}
    assert "failed.writer.quoted_only_evidence" in decisions.CODES
    for target_item, quote in (
        (reply_item, "> Please do. Many of our 42 relays are falling due to this continued attack."),
        (short_reply, "> Our 42 relays are failing right now."),
        (subject_reply, "Re: 42 relays are failing right now"),
    ):
        with pytest.raises(AnalysisError, match="unquoted author text") as err:
            validate_analysis(analysis(title="Relay operator replies on tor-dev",
                                       summary="A relay operator replied to the thread.", evidence=[quote]), target_item)
        assert err.value.code == "writer.quoted_only_evidence"

    for target_item, impact, quote, expected in (
        (reply_item, "The post notes 42 relays are falling.", "buf_new() allocates an empty buffer structure.", ""),
        (reply_item, "The post gives three corrections on buffer allocation.", "buf_new() allocates an empty buffer structure.",
         "The post gives three corrections on buffer allocation."),
        (subject_reply, "The post says 42 relays are failing.", "That count is incorrect and should not be cited.", ""),
    ):
        checked = validate_analysis(analysis(title="Relay operator clarifies BEGIN_DIR buffer allocation",
                                             summary="A relay operator clarifies buf_new() behavior.",
                                             why_it_matters=impact, evidence=[quote]), target_item)
        assert checked["why_it_matters"] == expected


@pytest.mark.parametrize("update", [False, True])
def test_active_prompt_and_base_schema_changes_invalidate_writer_cache(monkeypatch, update):
    """Invalidate `cache_key` whenever the active prompt text or schema bounds change."""
    previous = _prior_story() if update else None
    before = _cache_key_for(previous=previous)
    prompt = "UPDATE_PROMPT" if update else "SYSTEM_PROMPT"
    schema = analyze.UPDATE_SCHEMA if update else analyze.SCHEMA
    with monkeypatch.context() as changed:
        changed.setattr(analyze, prompt, getattr(analyze, prompt) + "\nA changed writer instruction.")
        assert _cache_key_for(previous=previous) != before
    field = "update" if update else "title"
    with monkeypatch.context() as changed:
        changed.setitem(schema["properties"][field], "maxLength", schema["properties"][field]["maxLength"] - 1)
        assert _cache_key_for(previous=previous) != before
    assert _cache_key_for(previous=previous) == before


@pytest.mark.parametrize("update", [False, True])
def test_schema_property_order_is_part_of_writer_identity(monkeypatch, update):
    """Include JSON-schema property order in `cache_key` even when canonical `digest` matches."""
    previous = _prior_story() if update else None
    schema = analyze.UPDATE_SCHEMA if update else analyze.SCHEMA
    before, canonical = _cache_key_for(previous=previous), digest(schema)
    monkeypatch.setitem(schema, "properties", dict(reversed(list(schema["properties"].items()))))
    assert digest(schema) == canonical and _cache_key_for(previous=previous) != before


def test_update_input_policy_invalidates_only_update_drafts(monkeypatch):
    """Invalidate update-mode `cache_key` values without affecting story-mode keys."""
    ordinary, update = _cache_key_for(), _cache_key_for(previous=_prior_story())
    monkeypatch.setattr(analyze, "UPDATE_INPUT_VERSION", analyze.UPDATE_INPUT_VERSION + 1)
    assert _cache_key_for() == ordinary and _cache_key_for(previous=_prior_story()) != update


def test_unchanged_inputs_hit_and_existing_content_model_version_components_remain(monkeypatch):
    """Hit on identical inputs while invalidating on content, model, or `PROMPT_VERSION` changes."""
    original = _cache_key_for()
    assert _cache_key_for(_cache_source()) == original
    assert _cache_key_for(_cache_source(content="A different supported source change.")) != original
    assert _cache_key_for(model="another-writer-model") != original
    monkeypatch.setattr(analyze, "PROMPT_VERSION", analyze.PROMPT_VERSION + "-next")
    assert _cache_key_for() != original


@pytest.mark.parametrize("field,value", [
    ("title", "Changed title"), ("summary", "Changed summary."), ("why_it_matters", "Changed impact."),
    ("confidence", "confirmed"), ("state", "fixed"), ("updated_at", "2020-01-03T00:00:00Z"),
    ("updates", [{"at": "2020-01-02T00:00:00Z", "text": "Another prior update."}]),
])
def test_prior_prompt_context_remains_in_cache_identity(field, value):
    """Bind every writer-visible `prior_story` field into update `cache_key` identity."""
    before = _prior_story()
    after = {**copy.deepcopy(before), field: value}
    assert _cache_key_for(previous=before) != _cache_key_for(previous=after)
    assert _cache_key_for(previous=before) != _cache_key_for()


@pytest.mark.parametrize("incoming,before,after", [
    (_cache_source(), _prior_story(), {**_prior_story(), "category": "release"}),
    (_cache_source(kind="gitlab_mr", upstream_state="merged"), _prior_story(state="merged"),
     {**_prior_story(state="merged"), "sources": [{"url": "https://source.example/project/-/issues/1", "title": "Source"}]}),
])
def test_prior_grammar_dependencies_are_bound_without_changing_prompt_context(incoming, before, after):
    """Bind grammar-driving `prior_story` category and merge-source predicates into `cache_key`."""
    assert analyze.prior_context(before) == analyze.prior_context(after)
    assert _writer_schema(incoming, analyze.UPDATE_SCHEMA, prior=before) != _writer_schema(incoming, analyze.UPDATE_SCHEMA, prior=after)
    assert _cache_key_for(incoming, before) != _cache_key_for(incoming, after)


def test_closed_at_and_prior_source_metadata_do_not_invalidate_writer_cache():
    """Ignore `closed_at` and non-grammar source metadata in `item_hash` and `cache_key`."""
    incoming, before = _cache_source(), _prior_story()
    after = copy.deepcopy(before)
    after["closed_at"] = "2020-02-01T00:00:00Z"
    after["sources"][0].update(closed_at="2020-02-01T00:00:00Z", title="Changed caption", id="extra-metadata")
    changed = {**incoming, "closed_at": "2020-02-01T00:00:00Z"}
    assert item_hash(incoming) == item_hash(changed)
    assert _cache_key_for(changed) == _cache_key_for(incoming)
    assert _cache_key_for(changed, after) == _cache_key_for(incoming, before)
    after["sources"][0]["url"] = "https://source.example/project/-/merge_requests/99"
    assert _cache_key_for(changed, after) == _cache_key_for(incoming, before)


@pytest.mark.parametrize("mutate,invalidates", [
    (lambda d: d["public_comments"][0].update(author="other-author"), True),
    (lambda d: d["public_comments"][0].update(created_at="2020-01-03T00:00:00Z"), True),
    (lambda d: d["public_comments"][0].update(body="A changed public observation."), True),
    (lambda d: (d.update(comments_checked_at="2020-01-04T00:00:00Z", comments_source_key="poll-marker"),
                d["public_comments"][0].update(id="another-id", url="https://source.example/other", edited_at="2020-01-04T00:00:00Z")), False),
])
def test_writer_comment_cache_invalidation_and_polling_exclusions(mutate, invalidates):
    """Invalidate `cache_key` on writer-visible comment changes while ignoring polling metadata."""
    note = make_note(1, "A public source observation.", author="author", created_at="2020-01-02T00:00:00Z",
                     url="https://source.example/note#note_1", note_id="note-1")
    incoming = _cache_source(public_comments=[note])
    changed = copy.deepcopy(incoming)
    mutate(changed)
    assert (_cache_key_for(incoming) != _cache_key_for(changed)) is invalidates


@pytest.mark.parametrize("field,value", [
    ("model", "another-model"), ("base_url", "https://another.example/v1"),
    ("fallback_base_urls", ["https://fallback.example/v1"]),
    ("temperature", 0.4), ("top_p", 0.9), ("top_k", 15), ("min_p", 0.2),
    ("presence_penalty", 0.2), ("repetition_penalty", 1.2), ("reasoning_effort", "medium"),
    ("max_output_tokens", 4096), ("max_response_bytes", 131072),
    ("enable_thinking", True), ("send_chat_template_kwargs", False), ("writer_reasoning", True),
])
@pytest.mark.parametrize("update", [False, True])
def test_effective_generation_contract_changes_invalidate_writer_cache(field, value, update):
    """Invalidate `cache_key` whenever any effective LLM generation parameter changes."""
    previous = _prior_story() if update else None
    assert _cache_key_for(previous=previous, **{field: value}) != _cache_key_for(previous=previous)


def test_writer_cache_uses_effective_options_and_excludes_credentials(monkeypatch):
    """Hash effective reasoning-profile options while ignoring overridden scalars and API keys."""
    previous = _prior_story()
    before = _cache_key_for(writer_reasoning=True)
    before_update = _cache_key_for(previous=previous, writer_reasoning=True)
    overrides = dict(writer_reasoning=True, temperature=0, max_output_tokens=7, enable_thinking=False,
                     api_key_env="ANOTHER_PRIVATE_KEY_NAME", credential="not-part-of-generation")
    monkeypatch.setenv("ANOTHER_PRIVATE_KEY_NAME", "synthetic-private-value")
    assert _cache_key_for(**overrides) == before
    assert _cache_key_for(previous=previous, **overrides) == before_update
    assert before_update != before


def test_fallback_order_is_part_of_writer_identity():
    """Treat `fallback_base_urls` ordering as part of `cache_key` identity."""
    urls = ["https://first.example/v1", "https://second.example/v1"]
    assert _cache_key_for(fallback_base_urls=urls) != _cache_key_for(fallback_base_urls=list(reversed(urls)))


def test_enabled_writer_sends_the_declared_profile_exactly(capture):
    """Send the exact `writer_reasoning` sampling and thinking wire payload without mutating config."""
    config = _reasoning_settings(True)
    before = copy.deepcopy(config)
    sent, effective, transport = capture(Analyzer, config)
    expected = {
        "model": "writer-model",
        "messages": [{"role": "system", "content": REASONING_PROMPT},
                     {"role": "user", "content": json.dumps(REASONING_PAYLOAD, ensure_ascii=False, allow_nan=False)}],
        "temperature": 1.0, "max_tokens": 32768,
        "response_format": {"type": "json_schema", "json_schema": {"name": "profile_probe", "strict": True, "schema": REASONING_SCHEMA}},
        "top_p": 0.95, "top_k": 20, "min_p": 0.0,
        "presence_penalty": 0.0, "repetition_penalty": 1.0, "reasoning_effort": "xhigh",
        "chat_template_kwargs": {"enable_thinking": True},
        "stream": True,
    }
    assert json.loads(sent.content) == expected
    assert transport["max_response_bytes"] == 2097152
    assert transport["timeout_seconds"] == effective["timeout_seconds"] == 3600
    assert transport["total_timeout_seconds"] == 3610
    assert config == before


@pytest.mark.parametrize("cls", [RealReviewer, LinkChecker])
def test_writer_option_does_not_change_other_stages(capture, cls):
    """Keep `Reviewer` and `LinkChecker` wire profiles isolated from `writer_reasoning`."""
    off = _reasoning_settings(False)
    before, effective_before, transport_before = capture(cls, off)
    enabled = _reasoning_settings(True)
    original = copy.deepcopy(enabled)
    capture(Analyzer, enabled)
    after, effective_after, transport_after = capture(cls, enabled)
    before_body, after_body = json.loads(before.content), json.loads(after.content)
    assert before_body == after_body and transport_before == transport_after and enabled == original
    assert after_body["chat_template_kwargs"] == {"enable_thinking": False}
    assert "reasoning_effort" not in after_body
    assert effective_before["max_output_tokens"] == effective_after["max_output_tokens"]


@pytest.mark.parametrize("template", [False, True])
def test_disabled_writer_keeps_existing_wire_semantics(capture, template):
    """Preserve non-reasoning `Analyzer` wire defaults when `writer_reasoning` is disabled."""
    config = _reasoning_settings(False)
    config["llm"]["send_chat_template_kwargs"] = template
    sent, effective, transport = capture(Analyzer, config)
    body = json.loads(sent.content)
    assert body["temperature"] == 0 and body["max_tokens"] == 1200
    assert transport["max_response_bytes"] == 65536 and not effective["enable_thinking"]
    assert ("chat_template_kwargs" in body) is template
    assert not {"top_p", "top_k", "min_p", "presence_penalty", "repetition_penalty", "reasoning_effort"} & body.keys()


def test_profile_does_not_override_the_configured_timeout(capture):
    """Honor custom `llm.timeout_seconds` values when `writer_reasoning` is enabled."""
    config = _reasoning_settings(True)
    config["llm"]["timeout_seconds"] = 45
    _, effective, transport = capture(Analyzer, config)
    assert effective["timeout_seconds"] == transport["timeout_seconds"] == 45


@pytest.mark.parametrize("enabled", [False, True])
def test_writer_reasoning_is_a_validated_operator_setting(tmp_path, enabled):
    """Load boolean `llm.writer_reasoning` values cleanly from TOML."""
    path = write_toml(tmp_path, f"[llm]\nwriter_reasoning = {str(enabled).lower()}", name="app.toml")
    assert load_config(path)["llm"]["writer_reasoning"] is enabled


def test_reasoning_requires_the_declared_chat_template_contract():
    """Reject `writer_reasoning = true` when `send_chat_template_kwargs` is disabled in `Analyzer`."""
    config = _reasoning_settings(True)
    config["llm"]["send_chat_template_kwargs"] = False
    with pytest.raises(ValueError, match="writer_reasoning requires"):
        Analyzer(config)


@pytest.mark.parametrize("toml_body,match", [
    ("[llm]\nwriter_reasoning=true\nsend_chat_template_kwargs=false", "writer_reasoning requires"),
    *[(f"[llm]\nwriter_reasoning={v}", "writer_reasoning must be a boolean") for v in ('"true"', "1", "[]")],
])
def test_writer_reasoning_rejects_invalid_toml_settings(tmp_path, toml_body, match):
    """Reject incompatible or non-boolean `llm.writer_reasoning` TOML configurations."""
    with pytest.raises(ValueError, match=match):
        load_config(write_toml(tmp_path, toml_body, name="app.toml"))


@pytest.mark.parametrize("prior_legacy", [False, True])
@pytest.mark.parametrize("current_legacy", [False, True])
@pytest.mark.parametrize("body_changed", [False, True])
def test_update_writer_receives_only_effective_new_description_and_notes(
        store, monkeypatch, prior_legacy, current_legacy, body_changed):
    """Filter unchanged/quoted descriptions and old notes across legacy and modern item formats."""
    description = "The original report describes a circuit allocation defect."
    old_note = make_note("1", "The original reporter is investigating the defect.", author="reporter",
                         created_at=DATE, url="https://example.org/news/1", note_id="1")
    original = _saved_item(description, legacy=prior_legacy, notes=[old_note], updated_at=DATE)
    seed_story(store, original, analysis(summary=description, evidence=[description]), key="first")
    added = "The reporter has prepared a patch for the allocation defect."
    new_note = make_note("2", added, author="reporter", created_at=LATER, url="https://example.org/news/1", note_id="2")
    changed = "The updated description identifies the affected allocation path."
    latest_body = changed + "\n> An old quoted claim must not be new evidence." if body_changed else description
    incoming = _saved_item(latest_body, legacy=current_legacy, notes=[new_note, old_note], updated_at=LATER)
    row = pending(store, incoming, at=LATER, ready=LATER)
    original_payload = json.loads(row["payload"])
    untouched = copy.deepcopy(original_payload)
    mode, filtered = candidate.own_update_input(store.db, row, original_payload)
    assert mode == "update" and original_payload == untouched
    assert "source_content" not in filtered
    assert filtered["content"] == (changed if body_changed else "")
    assert filtered["public_comments"] == [new_note]
    captured = {}

    def _complete(self, _prompt, payload, schema, schema_name):
        captured.update(payload=payload, schema=schema, name=schema_name)
        return update_analysis(update=added, evidence=[added])

    monkeypatch.setattr(Analyzer, "complete", _complete)
    with Analyzer(DEFAULTS) as writer:
        writer.analyze(filtered, candidate.update_target(store.db, row))
    assert captured["name"] == "onionflash_update"
    assert captured["payload"]["content"] == (changed if body_changed else "")
    assert captured["payload"]["public_comments"] == [{key: new_note[key] for key in ("author", "created_at", "body")}]
    choices = captured["schema"]["properties"]["evidence"]["items"]["enum"]
    assert added in choices and description not in choices
    assert not any("old quoted claim" in choice for choice in choices)


def test_legacy_reply_description_cannot_restore_quoted_history(store):
    """Strip quoted reply history from legacy `source_content` during `own_update_input`."""
    seed_story(store, item(), analysis(), key="first")
    existing = dict(store.db.execute("SELECT * FROM stories").fetchone())
    reply = item(id="reply", kind="feed", url="https://example.org/reply", title="Re: Allocation defect",
                 content="An obsolete composed body.", source_content="A new patch was proposed.\n> Old quoted history.",
                 updated_at=LATER)
    mode, filtered = candidate.own_update_input(store.db, {"id": "reply"}, reply, existing=existing)
    assert mode == "update" and filtered["content"] == "A new patch was proposed."
    assert analysis_context(filtered)[0] == "A new patch was proposed."
    assert "source_content" not in filtered and reply["source_content"].endswith("Old quoted history.")


def test_description_format_does_not_change_identity_but_effective_body_does():
    """Compute identical `item_hash` values across legacy and modern description representations."""
    description = "The original report describes a circuit allocation defect."
    modern = _saved_item(description, legacy=False, notes=[], updated_at=DATE)
    legacy = _saved_item(description, legacy=True, notes=[], updated_at=DATE)
    assert item_hash(legacy) == item_hash(modern)
    assert item_hash({**legacy, "content": "Different obsolete composed text."}) == item_hash(legacy)
    changed = {**legacy, "source_content": "The updated report describes a second affected allocation path."}
    assert item_hash(changed) != item_hash(legacy)


def test_legacy_description_edit_alone_is_queued_and_reaches_update_writer(store):
    """Queue a legacy `source_content` edit and pass its updated text into update mode."""
    original = _saved_item("The original report describes a circuit allocation defect.",
                           legacy=True, notes=[], updated_at=DATE)
    seed_story(store, original, analysis(evidence=[original["source_content"]]), key="first")
    changed = "The updated report identifies another affected allocation path."
    incoming = {**original, "source_content": changed, "updated_at": LATER}
    row = pending(store, incoming, at=LATER, ready=LATER)
    mode, filtered = candidate.own_update_input(store.db, row, json.loads(row["payload"]))
    assert mode == "update" and analysis_context(filtered) == (changed, [])


def test_unquoted_mail_text_preserves_dated_headings_eof_from_and_strips_wrapped_on_wrote():
    """Preserve dated author timelines and EOF `From:` prose while stripping wrapped `On ... wrote:` headers."""
    assert unquoted_mail_text("2026-11-15 status update:\nOn 2026-11-14, Bob wrote:\n> Any update on CPU load?") == "2026-11-15 status update:"
    multi_dated = "2026-11-14 rollout started:\n2026-11-15 CPU load stabilized:\nOn 2026-11-13, Bob wrote:\n> Status?"
    assert unquoted_mail_text(multi_dated) == "2026-11-14 rollout started:\n2026-11-15 CPU load stabilized:"
    assert unquoted_mail_text("On Wednesday,\n2026-11-16 at 10:00 UTC, Alice wrote:\n> Any update on CPU load?") == ""
    eof_from = "We tested the patch on 3 relays.\nFrom: our Prometheus metrics, CPU dropped 40%."
    assert unquoted_mail_text(eof_from) == eof_from
    assert unquoted_mail_text("From: Alice\n> Any update on CPU load?") == ""

    author_on = (
        "On Tor 0.4.8.19, our relay crashed at startup.\n"
        "On Mon, Nov 16, 2026 at 10:00 AM Alice wrote:\n"
        "> Did anyone else see this?"
    )
    assert unquoted_mail_text(author_on) == "On Tor 0.4.8.19, our relay crashed at startup."
    list_item = item(
        url="https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/M1/",
        kind="feed",
        authority="community",
        title="[tor-relays] Re: Relay startup crash",
        content=author_on,
    )
    valid_draft = analysis(
        title="Relay operator reports startup crash on Tor 0.4.8.19",
        summary="A relay operator reports a startup crash on Tor 0.4.8.19.",
        why_it_matters="",
        category="relay",
        tags=["relay"],
        confidence="reported",
        state="developing",
        evidence=["On Tor 0.4.8.19, our relay crashed at startup."],
    )
    assert validate_analysis(copy.deepcopy(valid_draft), list_item)["evidence"] == [
        "On Tor 0.4.8.19, our relay crashed at startup."
    ]
    for wrapped in (
        "Am 16.11.2026 um 10:00 schrieb Alice Example\n<alice@torproject.org>:\n> Quote",
        "Le 16/11/2026 à 10:00, Alice Example\n<alice@torproject.org> a écrit :\n> Quote",
        "On Mon, Nov 16, 2026 at 10:00 AM Alice wrote :\n> Quote",
        "On Mon, Nov 16, 2026 at 10:00 AM\nAlice Example <alice@torproject.org>\nwrote:\n> Quote",
    ):
        assert unquoted_mail_text(wrapped) == ""


def test_writer_schema_separates_short_quoted_lines_and_fails_fast_on_ack_only_replies(monkeypatch):
    """Prevent short `>`-quoted lines from poisoning unquoted excerpts and fail fast before HTTP on ack-only replies."""
    list_url = "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/M2/"
    short_quote_body = "> Hi,\nWe saw the exact same relay crash on Tor 0.4.8.19 today."
    post = item(
        url=list_url,
        kind="feed",
        authority="community",
        title="[tor-relays] Relay crash",
        content=short_quote_body,
    )
    schema = _writer_schema(post)
    expected_exc = "We saw the exact same relay crash on Tor 0.4.8.19 today."
    assert expected_exc in schema["properties"]["evidence"]["items"]["enum"]

    reply_draft = analysis(
        title="Operator reports relay crash on Tor 0.4.8.19",
        summary="An operator reports seeing the same relay crash on Tor 0.4.8.19.",
        why_it_matters="",
        category="relay",
        tags=["relay"],
        confidence="reported",
        state="developing",
        evidence=[expected_exc],
    )
    writer = wire_analyzer(monkeypatch, reply_draft)
    out = writer.analyze(post)
    assert out["evidence"] == [expected_exc] and writer.calls == 1

    for ack_body in (
        "On Mon, Nov 16, 2026 at 10:00 AM Alice wrote:\n> Our relay crashed on Tor 0.4.8.19.\n\n+1",
        "On Mon, Nov 16, 2026 at 10:00 AM Alice wrote:\n> Our relay crashed on Tor 0.4.8.19.",
    ):
        ack_writer = wire_analyzer(monkeypatch, reply_draft)
        with pytest.raises(AnalysisError) as err:
            ack_writer.analyze({**post, "content": ack_body})
        assert err.value.code == "writer.quoted_only_evidence" and ack_writer.calls == 0


def test_validate_schema_field_enforces_booleans_unsupported_types_and_clean_evidence():
    """Validate boolean types, reject unknown schema rule types, and reject control/noncharacter evidence."""
    assert validate_schema_field(True, {"type": "boolean"}, error=AnalysisError) is True
    assert validate_schema_field(False, {"type": "boolean"}, error=AnalysisError) is False
    for bad_bool in (1, 0, "true", None):
        with pytest.raises(AnalysisError):
            validate_schema_field(bad_bool, {"type": "boolean"}, error=AnalysisError)
    with pytest.raises(ValueError, match="Unsupported schema rule type"):
        validate_schema_field(1, {"type": "integer"}, error=AnalysisError)

    src = item(content="Tor 0.4.8.13 fixes relay bug now.")
    for bad_char in ("\x00", "\x1f", "\ufffe"):
        bad_draft = analysis(
            title="Tor 0.4.8.13 fixes relay bug",
            summary="Tor 0.4.8.13 fixes relay bug now.",
            evidence=[f"Tor 0.4.8.13 fixes relay bug{bad_char} now."],
        )
        with pytest.raises(AnalysisError, match="evidence"):
            validate_analysis(bad_draft, src)


def test_unquoted_mail_text_preserves_on_prose_before_wrapped_and_dated_quote_intros(monkeypatch):
    """Preserve unquoted 'On ...' author prose above wrapped multi-line or dated quote headers."""
    list_url = "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/M3/"
    wrapped_intro = (
        "On Tor 0.4.8.19, our relay crashed at startup\n"
        "On Mon, Nov 16, 2026 Alice Example\n"
        "wrote:\n"
        "> Did anyone else see this?"
    )
    assert unquoted_mail_text(wrapped_intro) == "On Tor 0.4.8.19, our relay crashed at startup"

    dated_intro = (
        "On Tor 0.4.8.19 we saw a regression\n"
        "2026-11-16 10:00 Alice wrote:\n"
        "> Did anyone else see this?"
    )
    assert unquoted_mail_text(dated_intro) == "On Tor 0.4.8.19 we saw a regression"
    assert unquoted_mail_text("On Wednesday,\n2026-11-16 at 10:00 UTC,\nAlice wrote:\n> Any update on CPU load?") == ""

    for body, quote in (
        (wrapped_intro, "On Tor 0.4.8.19, our relay crashed at startup"),
        (dated_intro, "On Tor 0.4.8.19 we saw a regression"),
    ):
        post = item(url=list_url, kind="feed", authority="community", title="[tor-relays] Re: Crash", content=body)
        draft = analysis(
            title="Relay operator reports crash on Tor 0.4.8.19",
            summary=f"{quote}.",
            why_it_matters="",
            category="relay",
            tags=["relay"],
            confidence="reported",
            state="developing",
            evidence=[quote],
        )
        writer = wire_analyzer(monkeypatch, draft)
        assert writer.analyze(post)["evidence"] == [quote] and writer.calls == 1


def test_unquoted_mail_text_strips_time_colon_initial_abbrev_and_nfd_headers_and_fails_fast(monkeypatch):
    """Strip wrapped HH:MM:, initial/month-abbreviation, and NFD quote headers while keeping author prose."""
    list_url = "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/M4/"
    headers = (
        "On Mon, Nov 16, 2026 at 10:00:\nAlice Example wrote:\n> Our relay crashed on Tor 0.4.8.19.",
        "On Mon, 16 Nov. 2026, J.\nDoe wrote:\n> Our relay crashed on Tor 0.4.8.19.",
        "Am 16.11.2026 um 10:00\nUhr schrieb J.\nDoe:\n> Our relay crashed on Tor 0.4.8.19.",
        "Le 16/11/2026 à 10:00, Alice a e\u0301crit :\n> Our relay crashed on Tor 0.4.8.19.",
        "Le 16 nov.\n2026 à 10:00, Alice a e\u0301crit :\n> Our relay crashed on Tor 0.4.8.19.",
    )
    for body in headers:
        assert unquoted_mail_text(body) == ""
        ack_post = item(
            url=list_url,
            kind="feed",
            authority="community",
            title="[tor-relays] Re: Crash",
            content=f"{body}\n\n+1",
        )
        writer = wire_analyzer(monkeypatch, analysis())
        with pytest.raises(AnalysisError) as err:
            writer.analyze(ack_post)
        assert err.value.code == "writer.quoted_only_evidence" and writer.calls == 0

    for prose_body, expected in (
        ("On Tor 0.4.8.19, our relay crashed.\nOn 2026-11-16 Alice wrote:\n> Quote", "On Tor 0.4.8.19, our relay crashed."),
        ("On Tor 0.4.8.19, status update:\nOn 2026-11-16 Alice wrote:\n> Quote", "On Tor 0.4.8.19, status update:"),
        ("On Tor 0.4.8.19, we tested Tor.\nOn 2026-11-16 Alice wrote:\n> Quote", "On Tor 0.4.8.19, we tested Tor."),
        ("On Tor 0.4.8.19, our relay crashed.\nwrote:\n> Quote", "On Tor 0.4.8.19, our relay crashed.\nwrote:"),
    ):
        assert unquoted_mail_text(prose_body) == expected


def test_unquoted_mail_text_keeps_from_prose_and_dated_headings_before_quotes(store):
    """Keep `From:` prose above attributions and dated author headings directly above quotes."""
    from_prose = "From: our metrics, CPU dropped 40%.\nOn Tuesday, Alice wrote:\n> Any update?"
    assert unquoted_mail_text(from_prose) == "From: our metrics, CPU dropped 40%."
    assert unquoted_mail_text(
        "From: our metrics, CPU dropped 40%.\n-----Original Message-----\nFrom: someone@example.org\n> Any update?"
    ) == "From: our metrics, CPU dropped 40%."
    assert unquoted_mail_text("From: Alice\n> Any update on CPU load?") == ""
    assert unquoted_mail_text(
        "Top reply.\n\n-----Original Message-----\nFrom: Alice <alice@example.org>\n"
        "Sent: Tuesday, Nov 16, 2026 10:00 AM\nTo: tor-relays@lists.torproject.org\n"
        "Subject: Re: CPU load\n\n> Quoted line"
    ) == "Top reply."
    assert unquoted_mail_text(
        "Top reply.\n\nFrom: Alice <alice@example.org>\nDate: Tue, 16 Nov 2026 10:00:00 +0000\n"
        "Subject: Re: CPU load\n\n> Quoted line"
    ) == "Top reply."

    dated_heading = "2026-11-15 CPU load returned to baseline:\n> Did CPU load recover?"
    assert unquoted_mail_text(dated_heading) == "2026-11-15 CPU load returned to baseline:"
    assert unquoted_mail_text("2026-11-15 Alice wrote:\n> Did CPU load recover?") == ""
    assert unquoted_mail_text("2026-11-15 10:00 schrieb Alice:\n> Did CPU load recover?") == ""

    base_url = "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message"
    original = item(
        url=f"{base_url}/CPU1/",
        kind="feed",
        authority="community",
        title="[tor-relays] Relay CPU load spike",
        content="Relays observed elevated CPU load after deployment.",
        published_at=DATE,
        updated_at=DATE,
    )
    seeded = seed_story(store, original, analysis(summary=original["content"], evidence=[original["content"]]), key="cpu-1")
    for idx, (reply_body, expected_kept) in enumerate((
        (from_prose, "From: our metrics, CPU dropped 40%."),
        (dated_heading, "2026-11-15 CPU load returned to baseline:"),
    ), 2):
        reply = item(
            url=f"{base_url}/CPU{idx}/",
            kind="feed",
            authority="community",
            title="[tor-relays] Re: Relay CPU load spike",
            content=reply_body,
            published_at=LATER,
            updated_at=LATER,
        )
        row = pending(store, reply, at=LATER, ready=LATER)
        with store.db:
            store.db.execute("UPDATE items SET story_id=? WHERE id=?", (seeded["id"], row["id"]))
        row = {**row, "story_id": seeded["id"]}
        mode, filtered = candidate.own_update_input(store.db, row, json.loads(row["payload"]))
        assert mode == "update" and filtered["content"] == expected_kept


def test_editorial_polish_pass_thread_root_label_normalization_and_fallback(monkeypatch):
    """Run two-stage polish when enabled, forward thread_root safely, normalize labels, and fall back on invalid polish."""
    from onionflash.llm import CompletionDeferred

    # 1. Story polish (2 calls), headline refinement, why_it_matters preservation, and label retention.
    src_item = item(
        title="tor#41500: Consensus votes exceeding 16 MB fail serialization",
        content="Consensus votes larger than 16 MB are truncated before signing on Tor 0.4.9.16.",
        labels=[],
    )
    initial_draft = analysis(
        title="Tor issue reports consensus vote truncation over 16 MB",
        summary="A GitLab issue says consensus votes larger than 16 MB are truncated before signing on Tor 0.4.9.16.",
        why_it_matters="Large directory votes exceeding 16 MB can be truncated before signing.",
        category="network",
        priority="normal",
        confidence="reported",
        state="developing",
        products=["tor"],
        tags=["network"],
        evidence=["Consensus votes larger than 16 MB are truncated before signing on Tor 0.4.9.16."],
    )
    polished_reply = {
        "title": "Tor consensus votes over 16 MB truncated before signing",
        "summary": "Votes larger than 16 MB are truncated before signing on Tor 0.4.9.16.",
        "why_it_matters": "Directory authority votes exceeding 16 MB on Tor 0.4.9.16 can be truncated before signing.",
    }
    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1")
    monkeypatch.setenv(cfg["llm"]["api_key_env"], "test-key")
    polished_writer = Analyzer(cfg, editorial_polish=True)
    polished_writer.client = FakeLLM(initial_draft, polished_reply)
    out = polished_writer.analyze(src_item)
    assert len(polished_writer.client.requests) == 2 and polished_writer.calls == 2
    assert out["title"] == polished_reply["title"]
    assert out["summary"] == polished_reply["summary"]
    assert out["why_it_matters"] == polished_reply["why_it_matters"]
    assert out["evidence"] == initial_draft["evidence"]
    assert out["category"] == "network" and out["state"] == "developing"
    polish_req = polished_writer.client.requests[1][1]
    assert polish_req["messages"][0]["content"] == analyze.POLISH_PROMPT
    assert polish_req["response_format"]["json_schema"]["name"] == "onionflash_polish"
    assert polish_req["response_format"]["json_schema"]["schema"] == analyze.POLISH_SCHEMA
    polish_payload = json.loads(polish_req["messages"][1]["content"])
    assert polish_payload["draft"]["why_it_matters"] == initial_draft["why_it_matters"]

    # 2. Partial polish reply retains omitted why_it_matters and validated fields; ungrounded polish clears why_it_matters.
    omitted_wim_writer = Analyzer(cfg, editorial_polish=True)
    omitted_wim_writer.client = FakeLLM(initial_draft, {"title": "Polished headline", "summary": "Polished summary."})
    out_omitted = omitted_wim_writer.analyze(src_item)
    assert out_omitted["title"] == "Polished headline"
    assert out_omitted["why_it_matters"] == initial_draft["why_it_matters"] and omitted_wim_writer.clears == 0

    bad_num_writer = Analyzer(cfg, editorial_polish=True)
    bad_num_writer.client = FakeLLM(initial_draft, {**polished_reply, "why_it_matters": "Votes over 64 MB fail."})
    out_cleared = bad_num_writer.analyze(src_item)
    assert out_cleared["why_it_matters"] == "" and bad_num_writer.clears == 1

    # 3. Fallback on non-retryable AnalysisError (invalid schema keys, shouting caps, truncated), while propagating retryable / Deadline.
    for bad_reply in (
        {"unexpected": "field"},
        {**polished_reply, "title": "RELAYS AT RISK FOR DEANONYMIZATION"},
        completion(polished_reply, finish_reason="length"),
        {**polished_reply, "title": ""},
    ):
        fb_writer = Analyzer(cfg, editorial_polish=True)
        fb_writer.client = FakeLLM(initial_draft, bad_reply)
        fallback_out = fb_writer.analyze(src_item)
        assert fallback_out == initial_draft and len(fb_writer.client.requests) == 2

    retry_writer = Analyzer(cfg, editorial_polish=True)
    retry_writer.client = FakeLLM(initial_draft, FetchError("unavailable", status=503))
    with pytest.raises(AnalysisError) as retry_err:
        retry_writer.analyze(src_item)
    assert retry_err.value.retryable is True

    defer_writer = Analyzer(cfg, editorial_polish=True)
    defer_writer.client = FakeLLM(initial_draft, CompletionDeferred("deadline"))
    assert defer_writer.analyze(src_item) == initial_draft and len(defer_writer.client.requests) == 2

    cfg_reasoning = copy.deepcopy(cfg)
    cfg_reasoning["llm"].update(writer_reasoning=True, send_chat_template_kwargs=True)
    clock_now = [0.0]
    expired_writer = Analyzer(cfg_reasoning, deadline=10.0, editorial_polish=True)
    expired_writer.clock = lambda: clock_now[0]

    def _expiring_complete(prompt, payload, schema, schema_name, *, on_request=None):
        clock_now[0] = 15.0
        return initial_draft

    monkeypatch.setattr(expired_writer, "complete", _expiring_complete)
    assert expired_writer.analyze(src_item) == initial_draft

    polish_profile_writer = Analyzer(cfg_reasoning, editorial_polish=True)
    polish_profile_writer.client = FakeLLM(initial_draft, polished_reply)
    assert polish_profile_writer.analyze(src_item)["title"] == polished_reply["title"]
    assert polish_profile_writer.client.requests[0][1]["max_tokens"] == 32768
    assert polish_profile_writer.client.requests[1][1]["max_tokens"] == 1200
    assert polish_profile_writer.client.requests[1][1]["chat_template_kwargs"] == {"enable_thinking": False}

    # 4. Polish skipped on tag items and update mode (prior is not None), and default editorial_polish=False makes 1 call.
    default_writer = wire_analyzer(monkeypatch, initial_draft)
    assert default_writer.analyze(src_item) == initial_draft and len(default_writer.client.requests) == 1

    tag_writer = Analyzer(cfg, editorial_polish=True)
    tag_writer.client = FakeLLM()
    assert tag_writer.analyze(item(kind="tag", title="tor-0.4.9.16", content=""))["state"] == "tagged"
    assert tag_writer.client.requests == []

    upd_draft = update_analysis(update="A follow-up patch landed.", evidence=[src_item["content"]])
    upd_writer = Analyzer(cfg, editorial_polish=True)
    upd_writer.client = FakeLLM(upd_draft)
    assert upd_writer.analyze(src_item, prior=_prior_story())["update"] == upd_draft["update"]
    assert len(upd_writer.client.requests) == 1

    # 5. thread_root forwarded into bounded payload (never into evidence or impact_context).
    list_url = "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/R2/"
    reply_item = item(
        url=list_url, kind="feed", authority="trusted-operator",
        title="[tor-relays] Re: Guard bandwidth drop",
        content="Our 5 relays saw stable throughput today.\n> Earlier 99 relays dropped.",
        labels=[],
        thread_root={"title": "[tor-relays] Guard bandwidth drop", "published_at": DATE,
                     "url": "https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/R1/",
                     "excerpt": "We saw 77 relays drop bandwidth earlier."},
    )
    reply_draft = analysis(
        title="Guard bandwidth steady on 5 observed relays",
        summary="A relay operator reports stable throughput across 5 relays.",
        why_it_matters="5 observed relays maintained stable throughput.",
        category="relay", tags=["relay"], confidence="reported",
        evidence=["Our 5 relays saw stable throughput today."],
    )
    tr_writer = Analyzer(cfg, editorial_polish=True)
    tr_writer.client = FakeLLM(reply_draft, {
        "title": "Guard bandwidth steady on 5 observed relays",
        "summary": "A relay operator reports stable throughput across 5 relays.",
        "why_it_matters": "77 relays dropped bandwidth earlier.",
    })
    tr_out = tr_writer.analyze(reply_item)
    first_sent = json.loads(tr_writer.client.requests[0][1]["messages"][1]["content"])
    first_evidence_enum = tr_writer.client.requests[0][1]["response_format"]["json_schema"]["schema"]["properties"]["evidence"]["items"]["enum"]
    assert first_sent["thread_root"] == reply_item["thread_root"]
    assert all("77 relays" not in exc for exc in first_evidence_enum)
    assert tr_out["why_it_matters"] == "" and tr_writer.clears == 1

    # 6. Merged MR confidence=confirmed & dirauth operational category=directory-authority normalization in polish mode only.
    mr_item = item(kind="gitlab_mr", upstream_state="merged", title="Fix descriptor retry timer", content="Merged fix for descriptor retries.", labels=[])
    mr_draft = analysis(title="Fix descriptor retry timer", summary="Merged fix for descriptor retries.", why_it_matters="",
                        category="network", state="merged", confidence="reported", tags=["network"],
                        evidence=["Merged fix for descriptor retries."])
    mr_polish = {"title": "Tor merges descriptor retry timer fix", "summary": "A merged MR fixes descriptor retry timing.", "why_it_matters": ""}
    mr_writer = Analyzer(cfg, editorial_polish=True)
    mr_writer.client = FakeLLM(mr_draft, mr_polish)
    assert mr_writer.analyze(mr_item)["confidence"] == "confirmed"

    da_item = item(
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/41920",
        kind="gitlab_issue", authority="dirauth-operator", author="linus",
        title="Planned IPv4/IPv6 migration for maatuska",
        content="maatuska will migrate to a new dual-stack subnet.", labels=["Directory Authority (dirauth)"],
    )
    da_draft = analysis(
        title="Maatuska directory authority plans dual-stack migration",
        summary="A ticket plans a dual-stack IP migration for maatuska.",
        why_it_matters="", category="network", tags=["network"],
        evidence=["maatuska will migrate to a new dual-stack subnet."],
    )
    da_polish = {"title": "Maatuska directory authority plans dual-stack IP migration",
                 "summary": "maatuska will migrate to a new dual-stack subnet.", "why_it_matters": ""}
    da_writer = Analyzer(cfg, editorial_polish=True)
    da_writer.client = FakeLLM(da_draft, da_polish)
    da_out = da_writer.analyze(da_item)
    assert da_out["category"] == "directory-authority" and da_out["tags"] == ["directory-authority"]

    with monkeypatch.context() as mp:
        mp.setattr(analyze._util, "should_confirm_merged_mr", lambda srcs: srcs[0].get("kind") == "gitlab_mr", raising=False)
        mp.setattr(analyze._util, "is_dirauth_category_story", lambda srcs: "maatuska" in srcs[0].get("title", ""), raising=False)
        mr_hook = Analyzer(cfg, editorial_polish=True)
        mr_hook.client = FakeLLM(mr_draft, mr_polish)
        assert mr_hook.analyze(mr_item)["confidence"] == "confirmed"
        da_hook = Analyzer(cfg, editorial_polish=True)
        da_hook.client = FakeLLM(da_draft, da_polish)
        assert da_hook.analyze(da_item)["category"] == "directory-authority"

    direct_writer = Analyzer(cfg)
    direct_writer.client = FakeLLM(polished_reply)
    assert direct_writer.polish_draft(initial_draft, src_item, src_item)["title"] == polished_reply["title"]

    # 7. cache_key invalidates on POLISH_PROMPT / POLISH_SCHEMA for story mode, not update mode.
    story_key = _cache_key_for()
    upd_key = _cache_key_for(previous=_prior_story())
    with monkeypatch.context() as mp:
        mp.setattr(analyze, "POLISH_PROMPT", analyze.POLISH_PROMPT + "\nExtra polish note.")
        assert _cache_key_for() != story_key and _cache_key_for(previous=_prior_story()) == upd_key
    with monkeypatch.context() as mp:
        mp.setitem(
            analyze.POLISH_SCHEMA["properties"]["title"],
            "maxLength",
            analyze.POLISH_SCHEMA["properties"]["title"]["maxLength"] - 1,
        )
        assert _cache_key_for() != story_key and _cache_key_for(previous=_prior_story()) == upd_key


def test_polish_preserves_advisory_ids_and_issue_completed_action_verbs(monkeypatch):
    """Fall back to pre-polish draft if polish drops TROVE/CVE IDs or introduces unstated completed-action verbs."""
    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1")
    monkeypatch.setenv(cfg["llm"]["api_key_env"], "test-key")
    # 1. Dropping TROVE or CVE identifier from title triggers deterministic fallback.
    trove_item = item(
        kind="gitlab_issue",
        title="TROVE-2026-025: conflux LINK crash",
        content="Conflux bug causes crash before fix.",
        labels=["Security"],
    )
    trove_draft = analysis(
        title="TROVE-2026-025: Conflux LINK bug can crash relays",
        summary="A Conflux bug can crash relays.",
        why_it_matters="Malicious clients could crash relays.",
        category="security", tags=["security"],
        evidence=["Conflux bug causes crash before fix."],
    )
    w_drop = Analyzer(cfg, editorial_polish=True)
    w_drop.client = FakeLLM(trove_draft, {
        "title": "Conflux LINK bug can crash relays in 0.4.9.10",
        "summary": trove_draft["summary"],
        "why_it_matters": trove_draft["why_it_matters"],
    })
    assert w_drop.analyze(trove_item)["title"] == trove_draft["title"]

    cve_item = item(kind="feed", authority="official", title="CVE-2026-1234 release", content="Patches CVE-2026-1234 in client.", labels=[])
    cve_draft = analysis(
        title="CVE-2026-1234 client vulnerability patched",
        summary="The release patches CVE-2026-1234.",
        why_it_matters="", category="security", tags=["security"], confidence="confirmed", state="released",
        evidence=["Patches CVE-2026-1234 in client."],
    )
    w_cve = Analyzer(cfg, editorial_polish=True)
    w_cve.client = FakeLLM(cve_draft, {
        "title": "Client vulnerability patched in latest release",
        "summary": cve_draft["summary"],
        "why_it_matters": "",
    })
    assert w_cve.analyze(cve_item)["title"] == cve_draft["title"]

    # 2. Unstated completed-action verb on gitlab_issue falls back; stated verb or non-issue source succeeds.
    iss_item = item(
        kind="gitlab_issue",
        title="TROVE-2026-013: assert on missing cert",
        content="Closing ticket now that the fix is in 0.4.9.9.",
        labels=["Security"],
    )
    iss_draft = analysis(
        title="TROVE-2026-013: client assert on missing cert; fix reported in 0.4.9.9",
        summary="Ticket closed after reporter said the fix is in 0.4.9.9.",
        why_it_matters="A crafted descriptor can make a client assert.",
        category="security", tags=["security"],
        evidence=["Closing ticket now that the fix is in 0.4.9.9."],
    )
    w_verb = Analyzer(cfg, editorial_polish=True)
    w_verb.client = FakeLLM(iss_draft, {
        "title": iss_draft["title"],
        "summary": iss_draft["summary"],
        "why_it_matters": "A failure path removed by the fix in Tor 0.4.9.9 could crash clients.",
    })
    assert w_verb.analyze(iss_item)["why_it_matters"] == iss_draft["why_it_matters"]

    stated_item = item(
        kind="gitlab_issue",
        title="Legacy flag removed in cleanup",
        content="Maintainer removed the legacy flag in upstream commit.",
        labels=[],
    )
    stated_draft = analysis(
        title="Legacy flag update",
        summary="Upstream updated flag handling.",
        why_it_matters="", category="protocol", tags=["protocol"],
        evidence=["Maintainer removed the legacy flag in upstream commit."],
    )
    w_stated = Analyzer(cfg, editorial_polish=True)
    w_stated.client = FakeLLM(stated_draft, {
        "title": "Legacy flag removed in upstream commit",
        "summary": "Maintainer removed the legacy flag in an upstream commit.",
        "why_it_matters": "",
    })
    assert w_stated.analyze(stated_item)["title"] == "Legacy flag removed in upstream commit"

    non_iss = item(kind="gitlab_mr", upstream_state="merged", title="Drop old cipher", content="MR cleanup complete.", labels=[])
    non_iss_draft = analysis(
        title="Drop old cipher", summary="Cleanup complete.", why_it_matters="",
        category="feature", state="merged", confidence="confirmed", tags=["feature"],
        evidence=["MR cleanup complete."],
    )
    w_mr = Analyzer(cfg, editorial_polish=True)
    w_mr.client = FakeLLM(non_iss_draft, {
        "title": "Old cipher removed cleanly",
        "summary": "Merged change removed old cipher support.",
        "why_it_matters": "",
    })
    assert w_mr.analyze(non_iss)["title"] == "Old cipher removed cleanly"

    # 3. Unstated "merged" on gitlab_issue falls back; source-stated or qualified "to be merged" passes.
    req_merge_item = item(
        kind="gitlab_issue",
        title="Parser cleanup request",
        content="This issue requests parser cleanup to be merged in core.",
        labels=[],
    )
    req_merge_draft = analysis(
        title="Parser cleanup merge requested",
        summary="Issue requests parser cleanup to be merged.",
        why_it_matters="Parser leaks memory before cleanup.",
        category="protocol",
        tags=["protocol"],
        evidence=["This issue requests parser cleanup to be merged in core."],
    )
    w_bad_merged = Analyzer(cfg, editorial_polish=True)
    w_bad_merged.client = FakeLLM(req_merge_draft, {
        "title": "Parser cleanup merged in core",
        "summary": "Parser cleanup was merged.",
        "why_it_matters": "Parser leaks memory before cleanup.",
    })
    assert w_bad_merged.analyze(req_merge_item)["title"] == req_merge_draft["title"]

    w_qual_merged = Analyzer(cfg, editorial_polish=True)
    w_qual_merged.client = FakeLLM(req_merge_draft, {
        "title": "Parser cleanup requests to be merged",
        "summary": "Issue requests parser cleanup to be merged.",
        "why_it_matters": "",
    })
    assert w_qual_merged.analyze(req_merge_item)["title"] == "Parser cleanup requests to be merged"
    # Non-empty grounded draft why_it_matters is retained when polish returns "".
    w_keep_wim = Analyzer(cfg, editorial_polish=True)
    w_keep_wim.client = FakeLLM(req_merge_draft, {
        "title": "Parser cleanup requests to be merged",
        "summary": "Issue requests parser cleanup to be merged.",
        "why_it_matters": "",
    })
    assert w_keep_wim.analyze(req_merge_item)["why_it_matters"] == req_merge_draft["why_it_matters"]

    stated_merged_item = item(
        kind="gitlab_issue",
        title="Parser fix merged",
        content="Maintainer noted the parser fix was merged yesterday.",
        labels=[],
    )
    w_stated_merged = Analyzer(cfg, editorial_polish=True)
    w_stated_merged.client = FakeLLM(
        analysis(
            title="Parser fix update", summary="Ticket updated.", why_it_matters="",
            category="protocol", tags=["protocol"],
            evidence=["Maintainer noted the parser fix was merged yesterday."],
        ),
        {
            "title": "Parser fix merged upstream",
            "summary": "Maintainer noted the parser fix was merged yesterday.",
            "why_it_matters": "",
        },
    )
    assert w_stated_merged.analyze(stated_merged_item)["title"] == "Parser fix merged upstream"


def test_polish_strips_spurious_directory_authority_labels_and_keeps_genuine(monkeypatch):
    """Strip spurious directory-authority labels on non-dirauth stories while preserving genuine dirauth mentions."""
    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1")
    monkeypatch.setenv(cfg["llm"]["api_key_env"], "test-key")

    # 1. Non-dirauth TLS / SOCKS / PoW / relay-directory-stream / CA stories lose spurious dirauth tags & category.
    for title, content, draft_cat, draft_tags, exp_cat, exp_tags in (
        (
            "OpenSSL TLS groups negotiation fix",
            "Client TLS groups negotiation update for OpenSSL integration.",
            "protocol",
            ["protocol", "directory-authority"],
            "protocol",
            ["protocol"],
        ),
        (
            "SOCKS5 handshake status handling",
            "Fixes SOCKS5 handshake error handling on local client listeners.",
            "directory-authority",
            ["directory-authority", "feature"],
            "feature",
            ["feature"],
        ),
        (
            "Arti onion-service PoW queue limit",
            "Bounded PoW queue prevents memory exhaustion in onion services.",
            "directory-authority",
            ["directory-authority"],
            "network",
            ["network"],
        ),
        (
            "Relay directory-stream write fairness",
            "Relay directory-stream buffering avoids starving circuit writes under load.",
            "relay",
            ["relay", "directory-authority"],
            "relay",
            ["relay"],
        ),
        (
            "Certificate Authority revocation check update",
            "Certificate Authority revocation checks validate sender authority headers safely.",
            "security",
            ["security", "directory-authority"],
            "security",
            ["security"],
        ),
    ):
        src = item(kind="gitlab_mr", upstream_state="merged", title=title, content=content, labels=[])
        draft = analysis(
            title=title,
            summary=content,
            why_it_matters="",
            category=draft_cat,
            state="merged",
            confidence="confirmed",
            tags=draft_tags,
            evidence=[content],
        )
        polish = {"title": title, "summary": content, "why_it_matters": ""}
        writer = Analyzer(cfg, editorial_polish=True)
        writer.client = FakeLLM(draft, polish)
        out = writer.analyze(src)
        assert out["category"] == exp_cat
        assert out["tags"] == exp_tags

    # 2. Genuine dirauth stories (even when release/metrics, not category=directory-authority) retain the tag.
    for title, content, cat in (
        (
            "Tor 0.4.9.15 release notes",
            "Tor 0.4.9.15 adds metrics export for directory authorities.",
            "release",
        ),
        (
            "Security fix deployed on bastet",
            "CVE-2026-9999 mitigation applied after bastet observed vote delays.",
            "security",
        ),
    ):
        src = item(
            kind="feed",
            authority="official",
            title=title,
            content=content,
            labels=[],
        )
        draft = analysis(
            title=title,
            summary=content,
            why_it_matters="",
            category=cat,
            state="released" if cat == "release" else "fixed",
            confidence="confirmed",
            tags=[cat, "directory-authority"],
            evidence=[content],
        )
        writer = Analyzer(cfg, editorial_polish=True)
        writer.client = FakeLLM(draft, {"title": title, "summary": content, "why_it_matters": ""})
        out = writer.analyze(src)
        assert out["category"] == cat
        assert out["tags"] == [cat, "directory-authority"]

    # 3. A tor#41477-style ticket with an `arma` comment (promoting authority="dirauth-operator")
    # and "offline" in the body must still strip spurious directory-authority labels.
    tls_src = item(
        kind="gitlab_issue",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/41477",
        authority="development",
        title="Tor falls back to OpenSSL default TLS groups",
        content="Start it offline:\n\n tor --DisableNetwork 1",
        public_comments=[{
            "author": "arma",
            "created_at": DATE,
            "url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/41477#note_1",
            "body": "A friend also reported this bug from their relay.",
        }],
        labels=[],
    )
    tls_draft = analysis(
        title="Tor falls back to OpenSSL default TLS groups",
        summary="An issue reports TLS group fallback on OpenSSL 4.x.",
        why_it_matters="",
        category="directory-authority",
        state="developing",
        confidence="reported",
        tags=["directory-authority", "security", "relay"],
        evidence=["Start it offline:\n\n tor --DisableNetwork 1"],
    )
    tls_writer = Analyzer(cfg, editorial_polish=True)
    tls_writer.client = FakeLLM(tls_draft, {
        "title": tls_draft["title"],
        "summary": tls_draft["summary"],
        "why_it_matters": "",
    })
    tls_out = tls_writer.analyze(tls_src)
    assert tls_out["category"] == "security"
    assert tls_out["tags"] == ["security", "relay"]

    # 4. Excluded security + dirauth-labeled stories never retain category="directory-authority",
    # even though has_dirauth_signal is True, while keeping the "directory-authority" tag.
    sec_da_src = item(
        kind="gitlab_issue",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/41999",
        authority="dirauth-operator",
        title="Security vulnerability in directory authority vote parser",
        content="CVE-2026-4444 allows crashing a directory authority during vote parsing.",
        labels=["Directory Authority (dirauth)", "Security"],
    )
    sec_da_draft = analysis(
        title="CVE-2026-4444 crash reported in directory authority vote parser",
        summary="A security issue affects directory authority vote parsing.",
        why_it_matters="",
        category="directory-authority",
        state="developing",
        confidence="reported",
        tags=["directory-authority", "security"],
        evidence=["CVE-2026-4444 allows crashing a directory authority during vote parsing."],
    )
    sec_da_writer = Analyzer(cfg, editorial_polish=True)
    sec_da_writer.client = FakeLLM(sec_da_draft, {
        "title": sec_da_draft["title"],
        "summary": sec_da_draft["summary"],
        "why_it_matters": "",
    })
    sec_da_out = sec_da_writer.analyze(sec_da_src)
    assert sec_da_out["category"] == "security"
    assert sec_da_out["tags"] == ["directory-authority", "security"]


def test_best_of_three_parallel_drafting_selector_and_polish(monkeypatch):
    """Draft 3 candidates concurrently on isolated clients, select winner, and apply polish."""
    from onionflash import llm as llm_mod

    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1", api_key_env="BEST_OF_TEST_KEY")
    monkeypatch.setenv("BEST_OF_TEST_KEY", "synthetic-fixture-value")
    probe_row = {"content_hash": "b" * 64}
    k_before = analyze.cache_key(probe_row, cfg["llm"], best_of=3, quote_digest=True)
    monkeypatch.setattr(analyze, "PROMPT_VERSION", analyze.PROMPT_VERSION + "-next")
    assert analyze.cache_key(probe_row, cfg["llm"], best_of=3, quote_digest=True) != k_before
    monkeypatch.undo()
    monkeypatch.setenv("BEST_OF_TEST_KEY", "synthetic-fixture-value")

    src = item(
        title="tor#41555: OpenSSL fallback affects custom cipher builds",
        content="Reported defect affects custom OpenSSL 4.x builds when DisableNetwork is unset.",
        labels=[],
    )
    ev = "Reported defect affects custom OpenSSL 4.x builds when DisableNetwork is unset."
    drafts_by_temp = {
        0.0: analysis(
            title="Tor issue reports OpenSSL fallback on custom builds",
            summary="A GitLab issue says custom OpenSSL 4.x builds fall back to default groups.",
            why_it_matters="Improves reliability.",  # Generic filler cleared? No, validated or outperformed by slot 1.
            category="protocol", tags=["protocol"], evidence=[ev],
        ),
        0.25: analysis(
            title="OpenSSL 4.x fallback reported on custom Tor builds",
            summary="A report states custom OpenSSL 4.x builds fall back to default TLS groups when DisableNetwork is unset.",
            why_it_matters="",
            category="protocol", tags=["protocol"], evidence=[ev],
        ),
        0.45: analysis(
            title="OpenSSL 4.x builds fall back on custom Tor configs",
            summary="Custom OpenSSL 4.x builds may fall back to default groups.",
            why_it_matters="",
            category="protocol", tags=["protocol"], evidence=[ev],
        ),
    }

    barrier = threading.Barrier(3, timeout=5.0)
    lock = threading.Lock()
    observed_draft_calls: list[tuple[float, str, list[str]]] = []
    selector_payloads: list[dict] = []
    polish_payloads: list[dict] = []

    def _handle(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        name = body["response_format"]["json_schema"]["name"]
        if name == "onionflash_news":
            temp = float(body["temperature"])
            sys_prompt = body["messages"][0]["content"]
            ev_enum = body["response_format"]["json_schema"]["schema"]["properties"]["evidence"]["items"]["enum"]
            with lock:
                observed_draft_calls.append((temp, sys_prompt, ev_enum))
            barrier.wait()
            reply = drafts_by_temp[temp]
        elif name == "onionflash_select":
            assert body["temperature"] == 0 and "chat_template_kwargs" in body
            assert body["chat_template_kwargs"] == {"enable_thinking": False}
            sel_payload = json.loads(body["messages"][1]["content"])
            selector_payloads.append(sel_payload)
            reply = {"winner": 2, "reason": "Preserves exact OpenSSL 4.x scope without filler."}
        elif name == "onionflash_polish":
            pol_payload = json.loads(body["messages"][1]["content"])
            polish_payloads.append(pol_payload)
            reply = {
                "title": "OpenSSL 4.x fallback reported on custom Tor builds",
                "summary": "Custom OpenSSL 4.x builds reportedly fall back to default TLS groups when DisableNetwork is unset.",
                "why_it_matters": "",
            }
        else:
            raise AssertionError(f"Unexpected schema {name}")
        return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(reply)}}]})

    monkeypatch.setattr(
        llm_mod,
        "HttpClient",
        lambda settings, **kwargs: HttpClient(
            settings, **kwargs, transport=httpx.MockTransport(_handle), resolver=public_dns
        ),
    )

    with Analyzer(cfg, editorial_polish=True, best_of=3) as writer:
        out = writer.analyze(src)
        assert writer.calls == 5  # 3 parallel drafts + 1 selector + 1 polish
        assert writer.clears == 0

    assert sorted(t for t, _, _ in observed_draft_calls) == [0.0, 0.25, 0.45]
    assert len({sys_p for _, sys_p, _ in observed_draft_calls}) == 3
    assert all(enum == observed_draft_calls[0][2] for _, _, enum in observed_draft_calls)
    assert len(selector_payloads) == 1
    assert [c["index"] for c in selector_payloads[0]["candidates"]] == [1, 2, 3]
    assert selector_payloads[0]["mode"] == "story"
    assert len(polish_payloads) == 1
    assert polish_payloads[0]["draft"]["summary"] == drafts_by_temp[0.25]["summary"]
    assert out["title"] == "OpenSSL 4.x fallback reported on custom Tor builds"
    assert "Custom OpenSSL 4.x builds reportedly" in out["summary"]


def test_best_of_three_resilience_selector_fallbacks_update_mode_and_validation(monkeypatch):
    """Handle partial candidate failures, selector errors/bad indices, update mode, and parameter validation."""
    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1", api_key_env="BEST_OF_RESIL_KEY")
    monkeypatch.setenv("BEST_OF_RESIL_KEY", "synthetic-fixture-value")

    for bad_bo in (0, -1, True, "3"):
        with pytest.raises(ValueError, match="best_of"):
            Analyzer(cfg, best_of=bad_bo)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="best_of"):
            cache_key({"content_hash": "h"}, cfg["llm"], best_of=bad_bo)  # type: ignore[arg-type]
    for bad_qd in (1, "yes"):
        with pytest.raises(ValueError, match="quote_digest"):
            Analyzer(cfg, quote_digest=bad_qd)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="quote_digest"):
            cache_key({"content_hash": "h"}, cfg["llm"], quote_digest=bad_qd)  # type: ignore[arg-type]

    src = item(title="Tor consensus bug", content="Maintainers investigate a consensus vote edge case.", labels=[])
    ev = "Maintainers investigate a consensus vote edge case."
    d1 = analysis(title="Consensus edge case 1", summary="Slot 1 summary.", why_it_matters="", evidence=[ev])
    d2 = analysis(title="Consensus edge case 2", summary="Slot 2 summary.", why_it_matters="", evidence=[ev])
    d3 = analysis(title="Consensus edge case 3", summary="Slot 3 summary.", why_it_matters="", evidence=[ev])

    # 1. One candidate fails validate_analysis -> 2 survive -> selector narrows winner enum to [1, 2] and picks 2.
    bad_d1 = analysis(title="Bad", summary="Bad.", why_it_matters="", evidence=["Not present in source text."])
    w_partial = Analyzer(cfg, best_of=3)
    w_partial.client = FakeLLM(bad_d1, d2, d3, {"winner": 2, "reason": "Stronger survivor."})
    assert w_partial.analyze(src)["title"] == d3["title"]
    assert w_partial.calls == 4
    sel_enum = w_partial.client.requests[3][1]["response_format"]["json_schema"]["schema"]["properties"]["winner"]["enum"]
    assert sel_enum == [1, 2]

    # 2. Two candidates fail -> 1 survives -> returned directly with zero selector call.
    w_one = Analyzer(cfg, best_of=3)
    w_one.client = FakeLLM(FetchError("HTTP 503", status=503), d2, analysis(publish=False, evidence=[ev]))
    assert w_one.analyze(src)["title"] == d2["title"] and w_one.calls == 3

    # 3. All 3 candidates fail -> raises underlying AnalysisError.
    w_all_fail = Analyzer(cfg, best_of=3)
    w_all_fail.client = FakeLLM(bad_d1, bad_d1, bad_d1)
    with pytest.raises(AnalysisError, match="exact excerpt"):
        w_all_fail.analyze(src)

    # 4. Selector failure (503 / invalid JSON) or invalid index falls back cleanly to candidate 1 (temp=0.0).
    for bad_sel in (
        FetchError("selector down", status=503),
        {"winner": 9, "reason": "Out of range."},
        {"winner": True, "reason": "Boolean must not act as int."},
        completion({"winner": 2, "reason": "Truncated"}, finish_reason="length"),
    ):
        w_sel_fb = Analyzer(cfg, best_of=3)
        w_sel_fb.client = FakeLLM(d1, d2, d3, bad_sel)
        assert w_sel_fb.analyze(src)["title"] == d1["title"] and w_sel_fb.calls == 4

    # 5. Update mode (prior is not None) runs best_of=3 + selector cleanly, skipping polish even if enabled.
    prior = _prior_story()
    u1 = update_analysis(update="Update candidate one.", evidence=[ev])
    u2 = update_analysis(update="Update candidate two with exact scope.", evidence=[ev])
    u3 = update_analysis(update="Update candidate three.", evidence=[ev])
    w_upd = Analyzer(cfg, editorial_polish=True, best_of=3)
    w_upd.client = FakeLLM(u1, u2, u3, {"winner": 2, "reason": "Exact scope."})
    assert w_upd.analyze(src, prior=prior)["update"] == u2["update"]
    assert w_upd.calls == 4
    sel_sent = json.loads(w_upd.client.requests[3][1]["messages"][1]["content"])
    assert sel_sent["mode"] == "update" and sel_sent["prior_story"] == analyze.prior_context(prior)

    # 6. Tag item skips best_of=3 and quote_digest with zero calls.
    w_tag = Analyzer(cfg, editorial_polish=True, best_of=3, quote_digest=True)
    w_tag.client = FakeLLM()
    assert w_tag.analyze(item(kind="tag", title="tor-0.4.9.16", content=""))["state"] == "tagged"
    assert w_tag.calls == 0


def test_quote_digest_injection_no_evidence_leak_and_cache_key_isolation(monkeypatch):
    """Inject verified thread_digest into writer & selector without leaking non-verbatim quotes into evidence."""
    from onionflash import comments as comments_mod

    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1", api_key_env="DIGEST_TEST_KEY")
    monkeypatch.setenv("DIGEST_TEST_KEY", "synthetic-fixture-value")

    issue_url = "https://gitlab.torproject.org/tpo/core/tor/-/work_items/41990"
    notes = [
        make_note(1, "Initial crash reported on relay start.", author="alice",
                  created_at="2026-11-08T10:00:00Z", url=issue_url),
        make_note(2, "Wait: this only occurs with custom OpenSSL 4.x builds.", author="bob",
                  created_at="2026-11-08T10:10:00Z", url=issue_url),
        make_note(3, "Disagree that Linux relays are affected; cannot confirm.", author="carol",
                  created_at="2026-11-08T10:20:00Z", url=issue_url),
        make_note(4, "MR !777 proposed to guard cipher fallback.", author="bob",
                  created_at="2026-11-08T10:30:00Z", url=issue_url),
    ]
    long_item = item(
        url=issue_url,
        title="Custom OpenSSL cipher fallback bug",
        content="Initial report on OpenSSL fallback.",
        labels=[],
        public_comments=list(reversed(notes)),
        comments_truncated=True,
    )

    digest_reply = {
        "timeline": [
            {"author": "alice", "created_at": "2026-11-08T10:00:00Z", "url": f"{issue_url}#note_1",
             "point": "Initial crash reported."},
            {"author": "bob", "created_at": "2026-11-08T10:30:00Z", "url": f"{issue_url}#note_4",
             "point": "PARAPHRASED_DIGEST_TIMELINE_ONLY MR !777 proposed."},
        ],
        "anchors": [
            {"quote": "Wait: this only occurs with custom OpenSSL 4.x builds.", "author": "bob", "url": f"{issue_url}#note_2"},
            {"quote": "NON_VERBATIM_FABRICATED_DIGEST_QUOTE", "author": "carol", "url": f"{issue_url}#note_3"},
        ],
        "disagreements": ["@carol: Cannot confirm impact on Linux relays."],
    }
    ev = "Wait: this only occurs with custom OpenSSL 4.x builds."
    d1 = analysis(title="OpenSSL fallback affects custom builds", summary="A report notes fallback on custom OpenSSL 4.x builds.",
                  why_it_matters="", category="protocol", tags=["protocol"], evidence=[ev])
    d2 = analysis(title="OpenSSL fallback narrowed to custom 4.x builds", summary="Comments narrow the fallback to custom OpenSSL 4.x builds.",
                  why_it_matters="", category="protocol", tags=["protocol"], evidence=[ev])
    d3 = analysis(title="Custom OpenSSL 4.x cipher fallback reported", summary="Maintainers discuss MR !777 while Linux impact remains unconfirmed.",
                  why_it_matters="", category="protocol", tags=["protocol"], evidence=[ev])

    writer = Analyzer(cfg, best_of=3, quote_digest=True)
    writer.client = FakeLLM(digest_reply, d1, d2, d3, {"winner": 3, "reason": "Captures narrowing and caveat."})
    out = writer.analyze(long_item)
    assert out["title"] == d3["title"] and writer.calls == 5

    # Check writer and selector saw verified thread_digest without non-verbatim anchor or evidence leakage.
    first_writer_req = writer.client.requests[1][1]
    sent_payload = json.loads(first_writer_req["messages"][1]["content"])
    ev_enum = first_writer_req["response_format"]["json_schema"]["schema"]["properties"]["evidence"]["items"]["enum"]
    assert "thread_digest" in sent_payload
    assert len(sent_payload["thread_digest"]["anchors"]) == 1
    assert sent_payload["thread_digest"]["anchors"][0]["quote"] == ev
    assert "NON_VERBATIM_FABRICATED_DIGEST_QUOTE" not in json.dumps(sent_payload)
    assert all("PARAPHRASED_DIGEST_TIMELINE_ONLY" not in exc for exc in ev_enum)
    assert "thread_digest" in json.loads(writer.client.requests[4][1]["messages"][1]["content"])["source"]

    # Non-verbatim digest text CANNOT pass validate_analysis evidence check.
    with pytest.raises(AnalysisError, match="not an exact excerpt"):
        validate_analysis(
            analysis(evidence=["PARAPHRASED_DIGEST_TIMELINE_ONLY MR !777 proposed."]),
            long_item,
        )

    # Fast-fail quoted-only mailing-list ack skips digest LLM call completely (0 calls).
    list_ack = item(
        url="https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/ACK1/",
        kind="feed", authority="community", title="[tor-relays] Re: Crash",
        content="On Mon Alice wrote:\n> Relay crashed on startup.\n\n+1",
        public_comments=list(reversed(notes)), comments_truncated=True,
    )
    ack_writer = Analyzer(cfg, best_of=3, quote_digest=True)
    ack_writer.client = FakeLLM()
    with pytest.raises(AnalysisError) as ack_err:
        ack_writer.analyze(list_ack)
    assert ack_err.value.code == "writer.quoted_only_evidence" and ack_writer.calls == 0

    # cache_key preserves default key parity while isolating best_of and quote_digest contracts.
    row = {"content_hash": "h1"}
    base_k = cache_key(row, cfg["llm"])
    assert cache_key(row, cfg["llm"], best_of=1, quote_digest=False) == base_k
    bo_k = cache_key(row, cfg["llm"], best_of=3)
    qd_k = cache_key(row, cfg["llm"], quote_digest=True)
    assert len({base_k, bo_k, qd_k}) == 3
    with monkeypatch.context() as mp:
        mp.setattr(analyze, "SELECTOR_PROMPT", analyze.SELECTOR_PROMPT + "\nExtra rule.")
        assert cache_key(row, cfg["llm"]) == base_k and cache_key(row, cfg["llm"], best_of=3) != bo_k
    with monkeypatch.context() as mp:
        mp.setattr(comments_mod, "THREAD_DIGEST_PROMPT", comments_mod.THREAD_DIGEST_PROMPT + "\nExtra rule.")
        assert cache_key(row, cfg["llm"]) == base_k and cache_key(row, cfg["llm"], quote_digest=True) != qd_k


def test_best_of_three_clears_tracking_reasoning_profile_and_deadline_guards(monkeypatch):
    """Track winning candidate clears accurately, preserve writer_reasoning, and respect admission deadlines."""
    from onionflash import llm as llm_mod

    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1", api_key_env="BO_CLEARS_KEY")
    monkeypatch.setenv("BO_CLEARS_KEY", "synthetic-fixture-value")

    src = item(title="Tor consensus weight bug", content="Observed 3 affected authorities on 0.4.9.16.", labels=[])
    ev = "Observed 3 affected authorities on 0.4.9.16."
    cleared_draft = analysis(
        title="Authority consensus weight bug 1",
        summary="Observed 3 affected authorities on 0.4.9.16.",
        why_it_matters="Observed 99 affected authorities.",
        evidence=[ev],
    )
    clean_draft = analysis(
        title="Authority consensus weight bug 2",
        summary="Observed 3 affected authorities on 0.4.9.16.",
        why_it_matters="Three authorities were affected on 0.4.9.16.",
        evidence=[ev],
    )
    # Candidate 1 has ungrounded number cleared (clears=1), candidate 2 is clean (clears=0) and wins -> self.clears == 0.
    w_clean = Analyzer(cfg, best_of=3)
    w_clean.client = FakeLLM(cleared_draft, clean_draft, clean_draft, {"winner": 2, "reason": "Preserves exact count."})
    res_clean = w_clean.analyze(src)
    assert res_clean["why_it_matters"] == clean_draft["why_it_matters"] and w_clean.clears == 0

    # If candidate 1 wins (with cleared why_it_matters), self.clears == 1.
    w_cleared = Analyzer(cfg, best_of=3)
    w_cleared.client = FakeLLM(cleared_draft, clean_draft, clean_draft, {"winner": 1, "reason": "Selected slot 1."})
    res_cleared = w_cleared.analyze(src)
    assert res_cleared["why_it_matters"] == "" and w_cleared.clears == 1

    # Expired deadline before best_of=3 admission raises CompletionDeferred with 0 calls.
    clock_now = [100.0]
    w_expired = Analyzer(cfg, deadline=50.0, best_of=3)
    w_expired.clock = lambda: clock_now[0]
    w_expired.client = FakeLLM()
    with pytest.raises(llm_mod.CompletionDeferred):
        w_expired.analyze(src)
    assert w_expired.calls == 0

    # Deadline expiring after 3 drafts skips selector call and returns candidate 1 cleanly.
    seen_drafts = []
    drafts_lock = threading.Lock()
    cfg_r = copy.deepcopy(cfg)
    cfg_r["llm"].update(writer_reasoning=True, send_chat_template_kwargs=True)

    def _handle_r(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        name = body["response_format"]["json_schema"]["name"]
        assert name == "onionflash_news"
        assert body["chat_template_kwargs"] == {"enable_thinking": True}
        assert body["max_tokens"] == 32768
        with drafts_lock:
            seen_drafts.append(body["temperature"])
            if len(seen_drafts) == 3:
                clock_now[0] = 200.0
        return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(clean_draft)}}]})

    monkeypatch.setattr(
        llm_mod,
        "HttpClient",
        lambda settings, **kwargs: HttpClient(
            settings, **kwargs, transport=httpx.MockTransport(_handle_r), resolver=public_dns
        ),
    )
    clock_now[0] = 0.0
    with Analyzer(cfg_r, deadline=150.0, best_of=3) as w_r:
        w_r.clock = lambda: clock_now[0]
        res_r = w_r.analyze(src)
        assert res_r["title"] == clean_draft["title"]
        assert w_r.calls == 3  # Selector skipped because clock crossed deadline after the 3 drafts.


def test_cache_key_digest_modes_update_truncation_selector_bounds_and_issue_release_schema(monkeypatch):
    """Verify digest mode cache parity, selector/truncation keys, truncated 1-note update digests, strict selector bounds, and issue release limits."""
    row = {"content_hash": "c" * 64}
    k_none = analyze.cache_key(row, DEFAULTS["llm"], best_of=3, quote_digest=False)
    k_det = analyze.cache_key(row, DEFAULTS["llm"], best_of=3)
    k_llm = analyze.cache_key(row, DEFAULTS["llm"], best_of=3, quote_digest=True)
    assert len({k_none, k_det, k_llm}) == 3

    # Best-of keys ignore base max_output_tokens when writer_reasoning=True (selector shares reasoning profile),
    # while non-reasoning best-of keys still bind base max_output_tokens.
    llm_900 = {**DEFAULTS["llm"], "writer_reasoning": True, "max_output_tokens": 900}
    llm_1200 = {**DEFAULTS["llm"], "writer_reasoning": True, "max_output_tokens": 1200}
    llm_1400 = {**DEFAULTS["llm"], "writer_reasoning": True, "max_output_tokens": 1400}
    llm_2400 = {**DEFAULTS["llm"], "writer_reasoning": True, "max_output_tokens": 2400}
    assert analyze.cache_key(row, llm_1200) == analyze.cache_key(row, llm_2400)
    assert analyze.cache_key(row, llm_1200, best_of=3) == analyze.cache_key(row, llm_2400, best_of=3)
    assert analyze.cache_key(row, llm_1200, best_of=3) != analyze.cache_key(row, {**llm_1200, "writer_reasoning": False}, best_of=3)
    assert analyze.cache_key(row, {**DEFAULTS["llm"], "max_output_tokens": 1200}, best_of=3) != analyze.cache_key(
        row, {**DEFAULTS["llm"], "max_output_tokens": 2400}, best_of=3
    )
    # Effective LLM digest contract (with 1400-token floor) binds only when digest mode is "llm".
    assert analyze.cache_key(row, llm_1400, quote_digest=True) != analyze.cache_key(row, llm_2400, quote_digest=True)
    assert analyze.cache_key(row, llm_900, quote_digest=True) == analyze.cache_key(row, llm_1400, quote_digest=True)
    assert analyze.cache_key(row, llm_1400, quote_digest=False) == analyze.cache_key(row, llm_2400, quote_digest=False)
    assert analyze.cache_key(row, llm_1400, best_of=1, quote_digest=None) == analyze.cache_key(row, llm_1400, best_of=1, quote_digest=False)
    det_key = analyze.cache_key(row, llm_1400, best_of=3, quote_digest=None)
    off_key = analyze.cache_key(row, llm_1400, best_of=3, quote_digest=False)
    llm_key = analyze.cache_key(row, llm_1400, best_of=3, quote_digest=True)
    with monkeypatch.context() as mp:
        mp.setattr(analyze._comments, "THREAD_DIGEST_PROMPT", "changed-digest-prompt")
        assert analyze.cache_key(row, llm_1400, best_of=3, quote_digest=None) == det_key
        assert analyze.cache_key(row, llm_1400, best_of=3, quote_digest=False) == off_key
        assert analyze.cache_key(row, llm_1400, best_of=3, quote_digest=True) != llm_key
    # Standalone comments_truncated binds only when digests are active (best_of>1 or quote_digest=True).
    row_untrunc_sa = {"content_hash": "c" * 64, "payload": json.dumps({"comments_truncated": False})}
    row_trunc_sa = {"content_hash": "c" * 64, "payload": json.dumps({"comments_truncated": True})}
    assert analyze.cache_key(row_untrunc_sa, DEFAULTS["llm"]) == analyze.cache_key(row_trunc_sa, DEFAULTS["llm"])
    assert analyze.cache_key(row_untrunc_sa, DEFAULTS["llm"], quote_digest=True) != analyze.cache_key(row_trunc_sa, DEFAULTS["llm"], quote_digest=True)
    assert analyze.cache_key(row_untrunc_sa, DEFAULTS["llm"], best_of=3) != analyze.cache_key(row_trunc_sa, DEFAULTS["llm"], best_of=3)

    prior_dev = {
        "id": "a" * 24,
        "title": "Relay issue under investigation",
        "summary": "Initial report.",
        "why_it_matters": "",
        "category": "security",
        "priority": "normal",
        "confidence": "reported",
        "state": "developing",
        "products": ["tor"],
        "tags": ["security"],
        "updated_at": DATE,
        "sources": [{"url": "https://gitlab.torproject.org/tpo/core/tor/-/work_items/1", "title": "Issue 1"}],
        "updates": [],
    }
    row_untrunc = {"content_hash": "c" * 64, "payload": json.dumps({"comments_truncated": False})}
    row_trunc = {"content_hash": "c" * 64, "payload": json.dumps({"comments_truncated": True})}
    assert (
        analyze.cache_key(row_untrunc, DEFAULTS["llm"], prior_dev, best_of=3)
        != analyze.cache_key(row_trunc, DEFAULTS["llm"], prior_dev, best_of=3)
    )
    assert (
        analyze.cache_key(row, DEFAULTS["llm"], prior_dev, best_of=3, item={"comments_truncated": False})
        != analyze.cache_key(row, DEFAULTS["llm"], prior_dev, best_of=3, item={"comments_truncated": True})
    )

    upd_item = item(
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/1",
        title="Truncated follow-up note",
        content="Issue description.",
        public_comments=[make_note(1, "Maintainers narrowed the reproducer to OpenSSL 4.x builds.")],
        comments_truncated=True,
    )
    upd_draft = update_analysis()
    w = Analyzer(DEFAULTS, best_of=1)
    assert w._build_thread_digest(upd_item, upd_item["public_comments"], is_update=True, use_llm=False) is not None

    sel_cfg = copy.deepcopy(DEFAULTS)
    sel_cfg["llm"].update(base_url="https://llm.example/v1", api_key_env="SEL_TEST_KEY")
    monkeypatch.setenv("SEL_TEST_KEY", "synthetic-fixture-value")
    sel_writer = Analyzer(sel_cfg, best_of=3)
    cands = [upd_draft, {**upd_draft, "update": "Alternative valid sentence."}]
    sel_writer.client = FakeLLM({"winner": 2})
    assert sel_writer._select_winner(cands, {"title": "T"}, prior_dev, is_update=True) == 0 and sel_writer.calls == 1
    sel_writer.client = FakeLLM({"winner": 2, "reason": "   "})
    assert sel_writer._select_winner(cands, {"title": "T"}, prior_dev, is_update=True) == 0 and sel_writer.calls == 2
    sel_writer.client = FakeLLM({"winner": 2, "reason": "x" * 241})
    assert sel_writer._select_winner(cands, {"title": "T"}, prior_dev, is_update=True) == 0 and sel_writer.calls == 3
    sel_writer.client = FakeLLM({"winner": 2, "reason": "Second draft captures the update cleanly."})
    assert sel_writer._select_winner(cands, {"title": "T"}, prior_dev, is_update=True) == 1 and sel_writer.calls == 4

    schema_dev = analyze._writer_schema({"title": "T", "content": "Issue body.", "kind": "gitlab_issue"}, analyze.UPDATE_SCHEMA, prior=prior_dev)
    assert "released" not in schema_dev["properties"]["state"]["enum"]
    schema_rel = analyze._writer_schema({"title": "T", "content": "Issue body.", "kind": "gitlab_issue"}, analyze.UPDATE_SCHEMA, prior={**prior_dev, "state": "released"})
    assert "released" in schema_rel["properties"]["state"]["enum"]
    schema_tagged_rel = analyze._writer_schema({"title": "T", "content": "Issue body.", "kind": "gitlab_issue"}, analyze.UPDATE_SCHEMA, prior={**prior_dev, "state": "tagged", "category": "release"})
    assert "released" not in schema_tagged_rel["properties"]["state"]["enum"]


def test_selector_inherits_writer_reasoning_profile_and_cache_key(monkeypatch):
    """Inherit full reasoning profile in `_select_winner` when `writer_reasoning=True`, keeping non-thinking temp=0 when False."""
    from onionflash import llm as llm_mod

    src = item(title="Tor TLS handshake defect", content="Reported defect affects OpenSSL builds.", labels=[])
    ev = "Reported defect affects OpenSSL builds."
    d1 = analysis(title="Draft one", summary="First candidate.", why_it_matters="", evidence=[ev])
    d2 = analysis(title="Draft two", summary="Second candidate.", why_it_matters="", evidence=[ev])
    d3 = analysis(title="Draft three", summary="Third candidate.", why_it_matters="", evidence=[ev])
    drafts = [d1, d2, d3]

    def _run_case(reasoning: bool) -> dict:
        cfg = copy.deepcopy(DEFAULTS)
        cfg["llm"].update(
            base_url="https://llm.example/v1",
            api_key_env="SEL_REASONING_KEY",
            writer_reasoning=reasoning,
            send_chat_template_kwargs=True,
        )
        monkeypatch.setenv("SEL_REASONING_KEY", "synthetic-fixture-value")
        select_bodies: list[dict] = []
        select_transport_bytes: list[int] = []

        def _factory(settings, **kwargs):
            def _handle(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content)
                name = body["response_format"]["json_schema"]["name"]
                if name == "onionflash_news":
                    sys_msg = body["messages"][0]["content"]
                    slot = next(i for i, hint in enumerate(analyze._STORY_FOCUS_HINTS) if hint in sys_msg)
                    reply = drafts[slot]
                elif name == "onionflash_select":
                    select_bodies.append(body)
                    select_transport_bytes.append(settings["max_response_bytes"])
                    reply = {"winner": 2, "reason": "Clearer candidate."}
                else:
                    raise AssertionError(f"Unexpected schema {name}")
                return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(reply)}}]})

            return HttpClient(settings, **kwargs, transport=httpx.MockTransport(_handle), resolver=public_dns)

        monkeypatch.setattr(llm_mod, "HttpClient", _factory)
        with Analyzer(cfg, best_of=3) as writer:
            out = writer.analyze(src)
            assert out["title"] == d2["title"]
            assert writer.calls == 4
        assert len(select_bodies) == 1
        return {"body": select_bodies[0], "max_response_bytes": select_transport_bytes[0]}

    on_res = _run_case(True)
    on_body = on_res["body"]
    assert on_body["chat_template_kwargs"] == {"enable_thinking": True}
    assert on_body["temperature"] == 1.0
    assert on_body["max_tokens"] == 32768
    assert on_body["top_p"] == 0.95
    assert on_body["top_k"] == 20
    assert on_body["min_p"] == 0.0
    assert on_body["presence_penalty"] == 0.0
    assert on_body["repetition_penalty"] == 1.0
    assert on_body["reasoning_effort"] == "xhigh"
    assert on_res["max_response_bytes"] == 2097152

    off_res = _run_case(False)
    off_body = off_res["body"]
    assert off_body["chat_template_kwargs"] == {"enable_thinking": False}
    assert off_body["temperature"] == 0
    assert off_body["max_tokens"] == 1200
    assert "reasoning_effort" not in off_body
    assert off_res["max_response_bytes"] == 65536

    row = {"content_hash": "d" * 64}
    k_on = cache_key(row, {**DEFAULTS["llm"], "writer_reasoning": True}, best_of=3)
    k_on_t0 = cache_key(row, {**DEFAULTS["llm"], "writer_reasoning": True, "temperature": 0}, best_of=3)
    k_off = cache_key(row, {**DEFAULTS["llm"], "writer_reasoning": False}, best_of=3)
    k_off_t = cache_key(row, {**DEFAULTS["llm"], "writer_reasoning": False, "temperature": 0.4}, best_of=3)
    assert k_on == k_on_t0
    assert k_on != k_off
    assert k_off != k_off_t


def test_impact_reask_recovers_attributed_why_it_matters_and_guards_failures(monkeypatch):
    """Run one bounded non-thinking re-ask only when `has_unattributed_advice` solely clears `why_it_matters`."""
    from onionflash import llm as llm_mod

    src = item(
        kind="feed",
        authority="official",
        url="https://blog.torproject.org/security-update/",
        title="Tor 0.4.9.16 security release",
        content="This release fixes a relay crash. If you run a relay on Windows, please upgrade to 0.4.9.16.",
    )
    ev = "If you run a relay on Windows, please upgrade to 0.4.9.16."
    unattr_draft = analysis(
        title="Tor 0.4.9.16 security release",
        summary="The Tor Project released 0.4.9.16 fixing a relay crash.",
        why_it_matters="Relay operators must upgrade to 0.4.9.16 immediately.",
        category="release",
        tags=["release"],
        confidence="confirmed",
        state="released",
        evidence=[ev],
    )
    attributed = "The announcement asks relay operators on Windows to upgrade to 0.4.9.16."

    # 1. Direct validate_analysis stays pure and fail-closed.
    assert validate_analysis(copy.deepcopy(unattr_draft), src)["why_it_matters"] == ""

    # 2. Analyzer.analyze re-asks once (non-thinking, temp=0 even when writer_reasoning=True) and recovers.
    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1", api_key_env="REASK_KEY", writer_reasoning=True)
    monkeypatch.setenv("REASK_KEY", "synthetic-fixture-value")
    writer = Analyzer(cfg)
    writer.client = FakeLLM(unattr_draft, {"why_it_matters": f" {attributed} "})
    out = writer.analyze(src)
    assert out["why_it_matters"] == attributed and writer.clears == 0 and writer.calls == 2
    reask_req = writer.client.requests[1][1]
    assert reask_req["response_format"]["json_schema"]["name"] == "onionflash_impact_reask"
    assert reask_req["response_format"]["json_schema"]["schema"] == analyze.IMPACT_REASK_SCHEMA
    assert reask_req["messages"][0]["content"] == analyze.IMPACT_REASK_PROMPT
    assert reask_req["temperature"] == 0 and reask_req["chat_template_kwargs"] == {"enable_thinking": False}
    reask_payload = json.loads(reask_req["messages"][1]["content"])
    assert reask_payload["draft"]["rejected_why_it_matters"] == "Relay operators must upgrade to 0.4.9.16 immediately."

    # 3. Best-of-3 re-asks ONLY on winning candidate when it fails sole unattributed advice, and skips if clean wins.
    clean_winner = {**unattr_draft, "title": "Clean winner", "why_it_matters": attributed}
    bo_clean = Analyzer(cfg, best_of=3)
    bo_clean.client = FakeLLM(unattr_draft, clean_winner, unattr_draft, {"winner": 2, "reason": "Attributed impact."})
    res_clean = bo_clean.analyze(src)
    assert res_clean["why_it_matters"] == attributed and bo_clean.clears == 0 and bo_clean.calls == 4

    bo_reask = Analyzer(cfg, best_of=3)
    bo_reask.client = FakeLLM(
        unattr_draft,
        {**unattr_draft, "title": "Slot two"},
        {**unattr_draft, "title": "Slot three"},
        {"winner": 2, "reason": "Clearer summary."},
        {"why_it_matters": attributed},
    )
    res_bo_reask = bo_reask.analyze(src)
    assert res_bo_reask["title"] == "Slot two" and res_bo_reask["why_it_matters"] == attributed
    assert bo_reask.clears == 0 and bo_reask.calls == 5

    # 4. No re-ask when another clearing reason is also present, on update mode, or past deadline.
    for other_bad in (
        "Operators must upgrade to 0.4.8.99 immediately.",
        "OPERATORS MUST UPGRADE NOW.",
        "Operators must upgrade to Tor 0.4.17.",
        "Operators must upgrade to improve overall security and reliability.",
        "Operators must upgrade immediately",
    ):
        no_reask = Analyzer(cfg)
        no_reask.client = FakeLLM({**unattr_draft, "why_it_matters": other_bad})
        res_no = no_reask.analyze(src)
        assert res_no["why_it_matters"] == "" and no_reask.clears == 1 and no_reask.calls == 1

    comm_src = item(
        url="https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/C1/",
        kind="feed",
        authority="community",
        content="Operators should check logs.",
    )
    comm_writer = Analyzer(cfg)
    comm_writer.client = FakeLLM(
        analysis(why_it_matters="Operators must check logs.", evidence=["Operators should check logs."])
    )
    assert comm_writer.analyze(comm_src)["why_it_matters"] == "" and comm_writer.clears == 1 and comm_writer.calls == 1

    upd_writer = Analyzer(cfg)
    upd_writer.client = FakeLLM(update_analysis(update="The announcement asks operators to upgrade.", evidence=[ev]))
    assert upd_writer.analyze(src, prior=_prior_story())["update"] == "The announcement asks operators to upgrade."
    assert upd_writer.calls == 1

    clock_now = [0.0]
    exp_writer = Analyzer(cfg, deadline=10.0)
    exp_writer.clock = lambda: clock_now[0]
    monkeypatch.setattr(exp_writer, "complete", lambda *_a, **_kw: clock_now.__setitem__(0, 15.0) or copy.deepcopy(unattr_draft))
    exp_out = exp_writer.analyze(src)
    assert exp_out["why_it_matters"] == "" and exp_writer.clears == 1

    # 5. Re-ask fails closed to "" and clears=1 on invalid/empty/unguarded rewrites and transport/deadline errors.
    for bad_rewritten in (
        {"why_it_matters": ""},
        {"unexpected": "field"},
        {"why_it_matters": "Relay operators must upgrade to 0.4.9.16 immediately."},
        {"why_it_matters": "The announcement asks relay operators on Windows to upgrade to 0.4.8.99."},
        {"why_it_matters": "The announcement asks OPERATORS TO UPGRADE NOW."},
        {"why_it_matters": "The announcement asks Tor 0.4.17 operators on Windows to upgrade."},
        {"why_it_matters": "The announcement asks relay operators on Windows to upgrade without punctuation"},
        {"why_it_matters": "This update improves overall security and reliability."},
        {"why_it_matters": "The announcement asks relay operators on Windows to upgrade. " + "x" * 500},
        llm_mod.CompletionDeferred("deadline"),
        AnalysisError("HTTP 503", retryable=True),
        FetchError("timeout", status=504),
    ):
        fb = Analyzer(cfg)
        fb.client = FakeLLM(unattr_draft, bad_rewritten)
        fb_out = fb.analyze(src)
        assert fb_out["why_it_matters"] == "" and fb.clears == 1 and fb.calls == 2

    # 6. cache_key binds IMPACT_REASK_PROMPT and IMPACT_REASK_SCHEMA only when prior is None.
    row = {"content_hash": "e" * 64}
    k_story = cache_key(row, DEFAULTS["llm"])
    k_upd = cache_key(row, DEFAULTS["llm"], prior=_prior_story())
    with monkeypatch.context() as mp:
        mp.setattr(analyze, "IMPACT_REASK_PROMPT", analyze.IMPACT_REASK_PROMPT + "\nExtra rule.")
        assert cache_key(row, DEFAULTS["llm"]) != k_story
        assert cache_key(row, DEFAULTS["llm"], prior=_prior_story()) == k_upd
    with monkeypatch.context() as mp:
        mp.setitem(analyze.IMPACT_REASK_SCHEMA["properties"]["why_it_matters"], "maxLength", 499)
        assert cache_key(row, DEFAULTS["llm"]) != k_story
        assert cache_key(row, DEFAULTS["llm"], prior=_prior_story()) == k_upd


def test_polish_completed_action_excuses_dependency_behavior_and_accepts_source_frames(monkeypatch):
    """Allow descriptive dependency behavior and source-stated past-action frames in polish while blocking unstated Tor verbs."""
    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1")
    monkeypatch.setenv(cfg["llm"]["api_key_env"], "test-key")

    assert analyze._claimed_done_words("OpenSSL 4.x disables RFC 8422-deprecated curves by default.") == set()
    assert analyze._claimed_done_words("RFC 8422-deprecated curves are disabled by default in OpenSSL 4.x.") == set()
    assert analyze._claimed_done_words("Debian 13 removes legacy configuration.") == set()
    assert analyze._claimed_done_words("Tor removes bastet from the directory authority list.") == {"removes"}
    assert analyze._claimed_done_words("Tor disables TLS 1.1 by default.") == {"disables"}

    openssl_issue = item(
        kind="gitlab_issue",
        title="Tor falls back to OpenSSL default TLS groups",
        content="OpenSSL 4.0.0 compiles deprecated RFC 8422 curves out by default.",
        labels=[],
    )
    openssl_draft = analysis(
        title="Tor falls back to OpenSSL 4.x default TLS groups",
        summary="OpenSSL 4.0.0 compiles deprecated curves out by default.",
        why_it_matters="", category="protocol", tags=["protocol"],
        evidence=["OpenSSL 4.0.0 compiles deprecated RFC 8422 curves out by default."],
    )
    w_dep = Analyzer(cfg, editorial_polish=True)
    w_dep.client = FakeLLM(openssl_draft, {
        "title": "Tor falls back to OpenSSL 4.x default TLS groups",
        "summary": "Tor falls back because OpenSSL 4.x disables RFC 8422-deprecated curves by default.",
        "why_it_matters": "",
    })
    assert "OpenSSL 4.x disables RFC 8422-deprecated curves by default." in w_dep.analyze(openssl_issue)["summary"]

    mitigation_issue = item(
        kind="gitlab_issue",
        title="Upgrade Nginx on snowflake broker",
        content=(
            "I applied the recommended mitigation of disabling HTTP/2. "
            "What I did was edit four files in /etc/nginx: sites-available/a, sites-enabled/b, "
            "and remove `http2` from the `listen` line."
        ),
        labels=["Security"],
    )
    mitigation_draft = analysis(
        title="Snowflake broker HTTP/2 mitigation applied",
        summary="An operator edited /etc/nginx configuration.",
        why_it_matters="", category="security", tags=["security"],
        evidence=["I applied the recommended mitigation of disabling HTTP/2."],
    )
    w_mit = Analyzer(cfg, editorial_polish=True)
    w_mit.client = FakeLLM(mitigation_draft, {
        "title": "Snowflake broker HTTP/2 disabled after mitigation",
        "summary": "An operator removed `http2` from `/etc/nginx` listen lines.",
        "why_it_matters": "",
    })
    mit_out = w_mit.analyze(mitigation_issue)
    assert "disabled" in mit_out["title"] and "removed" in mit_out["summary"]

    open_req = item(
        kind="gitlab_issue",
        title="dirauth: Remove bastet from list",
        content="In the meantime, remove bastet from source as we cannot trust it.",
        labels=["Security"],
    )
    open_req_draft = analysis(
        title="Issue requests removing bastet from authority list",
        summary="The issue requests removing bastet from source.",
        why_it_matters="", category="security", tags=["security"],
        evidence=["In the meantime, remove bastet from source as we cannot trust it."],
    )
    w_req = Analyzer(cfg, editorial_polish=True)
    w_req.client = FakeLLM(open_req_draft, {
        "title": "Tor removes bastet from authority list",
        "summary": "Tor removed bastet from source.",
        "why_it_matters": "",
    })
    assert w_req.analyze(open_req)["title"] == open_req_draft["title"]


def test_headline_limits_software_fallback_summary_opener_guard_and_survey_category_guard(monkeypatch):
    """Enforce 110-char writer title limit, software-named fallback, tracker summary guard, and survey category guard."""
    from onionflash.schema import FIELD_LIMITS

    assert analyze.SCHEMA["properties"]["title"]["maxLength"] == 110
    assert analyze.POLISH_SCHEMA["properties"]["title"]["maxLength"] == 110
    assert FIELD_LIMITS["title"] == 180

    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1")
    monkeypatch.setenv(cfg["llm"]["api_key_env"], "test-key")

    # 1. Selector fallback prefers non-tracker title, non-tracker summary, and software-named headline.
    ev = "Snowflake proxy connections stall during WebRTC ICE restarts."
    src = item(
        kind="gitlab_issue",
        product="snowflake",
        url="https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/-/issues/999",
        title="WebRTC ICE restart stall",
        content=ev,
        labels=[],
    )
    cand_tracker_sum = analysis(
        title="Snowflake WebRTC ICE restart stall",
        summary="A GitLab issue opened by alice reports WebRTC ICE restart stalls.",
        why_it_matters="",
        products=["snowflake"],
        evidence=[ev],
    )
    cand_no_sw = analysis(
        title="WebRTC ICE restart stall reported",
        summary="Snowflake proxy connections stall during WebRTC ICE restarts.",
        why_it_matters="",
        products=["snowflake"],
        evidence=[ev],
    )
    cand_best = analysis(
        title="Snowflake proxy connections stall on WebRTC ICE restart",
        summary="Snowflake proxy connections stall during WebRTC ICE restarts.",
        why_it_matters="",
        products=["snowflake"],
        evidence=[ev],
    )
    w_fb = Analyzer(cfg, best_of=3, editorial_polish=False, metadata_impact_pass=False)
    w_fb.client = FakeLLM(cand_tracker_sum, cand_no_sw, cand_best, {"unexpected": "selector"})
    assert w_fb.analyze(src)["title"] == cand_best["title"]

    w_sw_fb = Analyzer(cfg, best_of=2, editorial_polish=False, metadata_impact_pass=False)
    w_sw_fb.client = FakeLLM(cand_no_sw, cand_best, {"unexpected": "selector"})
    assert w_sw_fb.analyze(src)["title"] == cand_best["title"]

    # 2. Polish introducing a tracker summary opener falls back cleanly to pre-polish draft.
    clean_draft = analysis(
        title="Snowflake proxy stalls on ICE restart",
        summary="Snowflake proxy connections stall during WebRTC ICE restarts.",
        why_it_matters="",
        products=["snowflake"],
        evidence=[ev],
    )
    bad_summary_polish = {
        "title": "Snowflake proxy stalls on ICE restart",
        "summary": "A GitLab issue opened by alice reports Snowflake proxy connections stall.",
        "why_it_matters": "",
    }
    w_sum = Analyzer(cfg, editorial_polish=True)
    w_sum.client = FakeLLM(clean_draft, bad_summary_polish)
    assert w_sum.analyze(src)["summary"] == clean_draft["summary"]

    # 3. Non-vulnerability survey/census guard reclassifies security->feature (client software) or network.
    survey_browser = item(
        kind="feed",
        authority="official",
        product="tor-browser",
        url="https://blog.torproject.org/tor-browser-user-survey-2026/",
        title="Tor Browser User Survey 2026",
        content="The annual survey asks how users bypass censorship with Tor Browser.",
        labels=[],
    )
    survey_draft = analysis(
        title="Tor Browser launches 2026 user survey",
        summary="The Tor Project launched its 2026 Tor Browser user survey.",
        why_it_matters="",
        category="security",
        tags=["security", "feature"],
        products=["tor-browser"],
        confidence="confirmed",
        evidence=["The annual survey asks how users bypass censorship with Tor Browser."],
    )
    w_survey = Analyzer(cfg, editorial_polish=True)
    w_survey.client = FakeLLM(survey_draft, {
        "title": survey_draft["title"],
        "summary": survey_draft["summary"],
        "why_it_matters": "",
    })
    out_browser = w_survey.analyze(survey_browser)
    assert out_browser["category"] == "feature"
    assert out_browser["tags"] == ["feature"]

    census_net = item(
        kind="feed",
        authority="official",
        product="tor",
        url="https://blog.torproject.org/tor-network-census-2026/",
        title="Tor Network Census Report 2026",
        content="The 2026 census report summarizes relay capacity and bridge adoption.",
        labels=[],
    )
    census_draft = analysis(
        title="Tor Project publishes 2026 network census report",
        summary="The 2026 Tor network census report summarizes relay capacity and bridge adoption.",
        why_it_matters="",
        category="security",
        tags=["security"],
        products=["tor"],
        confidence="confirmed",
        evidence=["The 2026 census report summarizes relay capacity and bridge adoption."],
    )
    w_census = Analyzer(cfg, editorial_polish=True)
    w_census.client = FakeLLM(census_draft, {
        "title": census_draft["title"],
        "summary": census_draft["summary"],
        "why_it_matters": "",
    })
    out_census = w_census.analyze(census_net)
    assert out_census["category"] == "network"
    assert out_census["tags"] == ["network"]

    # Survey mentioning a real CVE keeps category="security".
    cve_survey = item(
        kind="feed",
        authority="official",
        product="tor-browser",
        url="https://blog.torproject.org/survey-results-cve-2026-7777/",
        title="Tor Browser Survey Results on CVE-2026-7777",
        content="Survey results document user exposure to CVE-2026-7777.",
        labels=[],
    )
    cve_draft = analysis(
        title="Tor Browser survey results track CVE-2026-7777",
        summary="Survey results document user exposure to CVE-2026-7777.",
        why_it_matters="",
        category="security",
        tags=["security"],
        products=["tor-browser"],
        confidence="confirmed",
        evidence=["Survey results document user exposure to CVE-2026-7777."],
    )
    w_cve_survey = Analyzer(cfg, editorial_polish=True)
    w_cve_survey.client = FakeLLM(cve_draft, {
        "title": cve_draft["title"],
        "summary": cve_draft["summary"],
        "why_it_matters": "",
    })
    out_cve_survey = w_cve_survey.analyze(cve_survey)
    assert out_cve_survey["category"] == "security"
    assert out_cve_survey["tags"] == ["security"]

    # Survey-titled post describing an un-CVE'd DNS/IP exposure keeps category="security".
    leak_survey = item(
        kind="feed",
        authority="official",
        product="tor-browser",
        url="https://blog.torproject.org/tor-browser-survey-results-dns/",
        title="Tor Browser survey results",
        content="Tor Browser sends DNS requests outside Tor, exposing users' IP addresses.",
        labels=[],
    )
    leak_draft = analysis(
        title="Tor Browser survey results note DNS IP-address exposure",
        summary="Tor Browser sends DNS requests outside Tor, exposing users' IP addresses.",
        why_it_matters="Users' IP addresses can be exposed outside Tor.",
        category="security",
        tags=["security"],
        products=["tor-browser"],
        confidence="confirmed",
        evidence=["Tor Browser sends DNS requests outside Tor, exposing users' IP addresses."],
    )
    w_leak_survey = Analyzer(cfg)
    w_leak_survey.client = FakeLLM(leak_draft)
    out_leak = w_leak_survey.analyze(leak_survey)
    assert out_leak["category"] == "security"
    assert out_leak["tags"] == ["security"]

    # Default Analyzer(cfg) with editorial_polish=False & metadata_impact_pass=False still normalizes non-vuln surveys.
    w_default_survey = Analyzer(cfg)
    w_default_survey.client = FakeLLM(survey_draft)
    out_default_survey = w_default_survey.analyze(survey_browser)
    assert out_default_survey["category"] == "feature"
    assert out_default_survey["tags"] == ["feature"]

    # Survey stating "expose users' preferences" (not IP/identity/keys) is still treated as non-vulnerability survey.
    prefs_survey = item(
        kind="feed",
        authority="official",
        product="tor-browser",
        url="https://blog.torproject.org/tor-browser-survey-preferences/",
        title="Tor Browser survey results",
        content="The survey results expose users' preferences for Tor Browser features.",
        labels=[],
    )
    prefs_draft = analysis(
        title="Tor Browser survey results summarize user preferences",
        summary="The survey results expose users' preferences for Tor Browser features.",
        why_it_matters="",
        category="security",
        tags=["security"],
        products=["tor-browser"],
        confidence="confirmed",
        evidence=["The survey results expose users' preferences for Tor Browser features."],
    )
    w_prefs = Analyzer(cfg)
    w_prefs.client = FakeLLM(prefs_draft)
    out_prefs = w_prefs.analyze(prefs_survey)
    assert out_prefs["category"] == "feature"
    assert out_prefs["tags"] == ["feature"]


def test_priority_calibration_prompts_and_normalize_priority(monkeypatch):
    """Calibrate priority against test-only/experimental caps and official security/TROVE/PSA floors."""
    from onionflash.llm import normalize_priority
    from onionflash.schema import FIELD_LIMITS

    assert analyze.PROMPT_VERSION == "onionflash-29"
    assert FIELD_LIMITS["title"] == 180
    assert analyze.SCHEMA["properties"]["title"]["maxLength"] == 110
    assert analyze.POLISH_SCHEMA["properties"]["title"]["maxLength"] == 110
    for prompt in (analyze.SYSTEM_PROMPT, analyze.METADATA_IMPACT_PROMPT):
        norm = " ".join(prompt.split())
        assert "active network-wide outage" in norm
        assert "official security releases" in norm
        assert "non-default experimental" in norm

    # 1. Test-only failures and non-default/experimental-only configs cap critical/high -> normal.
    for draft_prio in ("critical", "high"):
        openbsd_test = item(
            kind="gitlab_issue",
            title="OpenBSD TLS test SIGSEGV",
            content="The OpenBSD .text TLS test fails with SIGSEGV during build checks.",
            labels=[],
        )
        assert normalize_priority(
            analysis(title="OpenBSD TLS test SIGSEGV", summary="An OpenBSD TLS test hits SIGSEGV.", priority=draft_prio),
            openbsd_test,
        ) == "normal"

        unit_test = item(
            kind="gitlab_issue",
            title="Unit test crash in tor-hsservice",
            content="A unit test crashes in tor-hsservice during cargo test.",
            labels=[],
        )
        assert normalize_priority(
            analysis(title="Arti unit test crashes in tor-hsservice", summary="A unit test crashes.", priority=draft_prio),
            unit_test,
        ) == "normal"

        chutney_test = item(
            kind="gitlab_issue",
            title="Chutney test suite failure on relay exit",
            content="Chutney test fails in CI test runner.",
            labels=[],
        )
        assert normalize_priority(
            analysis(title="Tor chutney test suite fails in CI", summary="A chutney test suite fails in CI.", priority=draft_prio),
            chutney_test,
        ) == "normal"

        exp_only = item(
            kind="gitlab_issue",
            title="Experimental opt-in PoW queue crash",
            content="With non-default __IsExperimental enabled, relays crash. Default builds are unaffected.",
            labels=[],
        )
        assert normalize_priority(
            analysis(
                title="Tor experimental opt-in PoW queue crash",
                summary="An experimental opt-in feature crashes when enabled.",
                priority=draft_prio,
            ),
            exp_only,
        ) == "normal"

    # 2. Official security releases, qualifying TROVE advisories, and official emergency PSAs elevate normal/low -> high.
    for low_prio in ("normal", "low"):
        sec_release = item(
            kind="feed",
            authority="official",
            url="https://lists.torproject.org/pipermail/tor-announce/2026-November/001100.html",
            title="[tor-announce] Tor 0.4.9.17 Security Release",
            content="Tor 0.4.9.17 is a security release fixing CVE-2026-4111.",
            labels=[],
        )
        assert normalize_priority(
            analysis(title="Tor 0.4.9.17 security release fixes CVE-2026-4111", priority=low_prio),
            sec_release,
        ) == "high"

        trove_high = item(
            kind="gitlab_issue",
            authority="tor-core",
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42300",
            title="TROVE-2026-030: Unauthenticated relay crash",
            content="An unauthenticated client can trigger a crash on released relays.",
            labels=["Security"],
        )
        assert normalize_priority(
            analysis(title="TROVE-2026-030: Unauthenticated Tor relay crash", priority=low_prio),
            trove_high,
        ) == "high"

        trove_labeled_high = item(
            kind="gitlab_issue",
            authority="tor-core",
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42301",
            title="TROVE-2026-031: Descriptor parser flaw",
            content="Affects released versions.",
            labels=["Security", "Severity::high"],
        )
        assert normalize_priority(
            analysis(title="TROVE-2026-031: Tor descriptor parser flaw", priority=low_prio),
            trove_labeled_high,
        ) == "high"

        psa_item = item(
            kind="feed",
            authority="official",
            url="https://blog.torproject.org/psa-critical-xss/",
            title="[PSA] Emergency security advisory for CVE-2026-9001",
            content="Emergency PSA addressing critical XSS in CVE-2026-9001.",
            labels=[],
        )
        assert normalize_priority(
            analysis(title="Tor Project issues emergency PSA for CVE-2026-9001", priority=low_prio),
            psa_item,
        ) == "high"

    # 3. Explicitly justified critical stays critical; routine release and low-severity TROVE stay normal; CVE + regression unit test is not capped.
    justified_critical = item(
        kind="feed",
        authority="official",
        url="https://blog.torproject.org/emergency-rce/",
        title="[PSA] Unauthenticated RCE CVE-2026-9999 actively exploited",
        content="Unauthenticated remote code execution affecting deployed infrastructure; emergency out-of-band patch released.",
        labels=[],
    )
    assert normalize_priority(
        analysis(title="Tor emergency patch addresses actively exploited CVE-2026-9999 RCE", priority="critical"),
        justified_critical,
    ) == "critical"

    routine_release = item(
        kind="feed",
        authority="official",
        url="https://blog.torproject.org/new-release-tor-0-4-9-16/",
        title="New Release: Tor 0.4.9.16",
        content="Tor 0.4.9.16 is now available with routine bug fixes and changelog updates.",
        labels=[],
    )
    assert normalize_priority(analysis(title="Tor 0.4.9.16 released", priority="normal"), routine_release) == "normal"

    low_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42302",
        title="TROVE-2026-032: Minor log sanitization issue",
        content="Maintainers rated this low severity with local config prerequisite.",
        labels=["Security", "Severity::low"],
    )
    assert normalize_priority(analysis(title="TROVE-2026-032: Minor log sanitization issue", priority="normal"), low_trove) == "normal"

    # Negated RCE/code-execution wording on low-severity TROVE items must not elevate to high.
    for negated_rce in (
        "Low severity bug. This issue does not allow remote code execution.",
        "Low severity parser bug with no RCE impact.",
        "Low severity flaw; this is not an RCE vulnerability.",
        "Unauthenticated users cannot execute arbitrary code; local log leakage only.",
    ):
        negated_trove = item(
            kind="gitlab_issue",
            authority="tor-core",
            url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42303",
            title="TROVE-2026-033: Minor parsing flaw",
            content=negated_rce,
            labels=["Security", "Severity::low"],
        )
        assert normalize_priority(
            analysis(title="TROVE-2026-033: Minor parsing flaw", summary=negated_rce, priority="normal"),
            negated_trove,
        ) == "normal"

    pos_rce_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42304",
        title="TROVE-2026-034: Relay parsing flaw",
        content="This issue allows remote code execution in deployed relays.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-034: Tor relay flaw enables RCE", priority="normal"),
        pos_rce_trove,
    ) == "high"

    unauth_no_creds_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42305",
        title="TROVE-2026-035: Relay crash via malformed cell",
        content="Unauthenticated attackers without credentials can crash relays.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-035: Relay crash via malformed cell", priority="normal"),
        unauth_no_creds_trove,
    ) == "high"

    neg_unauth_dos_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42306",
        title="TROVE-2026-036: Minor relay validation note",
        content="Severity: low. Unauthenticated attackers cannot induce denial-of-service.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-036: Minor relay validation note", priority="normal"),
        neg_unauth_dos_trove,
    ) == "normal"

    mixed_neg_pos_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42307",
        title="TROVE-2026-037: Relay protocol state issue",
        content="Severity: low. Unauthenticated attackers cannot induce packet reordering, but can crash relays.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-037: Relay protocol state issue", priority="normal"),
        mixed_neg_pos_trove,
    ) == "high"

    mixed_dos_neg_crash_pos_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42308",
        title="TROVE-2026-038: Relay state bug",
        content="Severity: low. Unauthenticated attackers cannot induce denial-of-service, but can crash relays.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-038: Relay state bug", priority="normal"),
        mixed_dos_neg_crash_pos_trove,
    ) == "high"

    neg_with_pos_unauth_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42309",
        title="TROVE-2026-039: Relay privilege check bug",
        content="Unauthenticated attackers do not need credentials to crash relays.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-039: Relay privilege check bug", priority="normal"),
        neg_with_pos_unauth_trove,
    ) == "high"

    auth_contrast_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42310",
        title="TROVE-2026-040: Authenticated relay crash",
        content="Severity: low. Unauthenticated users cannot crash relays, but authenticated users can crash relays.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-040: Authenticated relay crash", priority="normal"),
        auth_contrast_trove,
    ) == "normal"

    unauth_and_auth_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42322",
        title="TROVE-2026-052: Relay access-control issue",
        content="Severity: low. Unauthenticated users can crash relays, but authenticated users can crash relays.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-052: Relay access-control issue", priority="normal"),
        unauth_and_auth_trove,
    ) == "high"

    neg_reverse_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42311",
        title="TROVE-2026-041: Minor relay state note",
        content="Severity: low. Crashes are not possible, even for unauthenticated users.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-041: Minor relay state note", priority="normal"),
        neg_reverse_trove,
    ) == "normal"

    auth_target_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42312",
        title="TROVE-2026-042: Authenticated relay crash via malformed cell",
        content="Unauthenticated attackers send malformed cells, causing authenticated relays to crash.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-042: Authenticated relay crash via malformed cell", priority="normal"),
        auth_target_trove,
    ) == "high"

    unblocked_rce_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42313",
        title="TROVE-2026-043: Sandbox bypass parser flaw",
        content="Remote code execution is not blocked by the sandbox.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-043: Sandbox bypass parser flaw", priority="normal"),
        unblocked_rce_trove,
    ) == "high"

    impossible_rce_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42314",
        title="TROVE-2026-044: Minor parser hardening note",
        content="Severity: low. Remote code execution is not possible.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-044: Minor parser hardening note", priority="normal"),
        impossible_rce_trove,
    ) == "normal"

    currently_impossible_rce_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42315",
        title="TROVE-2026-045: Defense-in-depth parser note",
        content="Severity: low. Remote code execution is not currently possible.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-045: Defense-in-depth parser note", priority="normal"),
        currently_impossible_rce_trove,
    ) == "normal"

    not_only_possible_rce_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42316",
        title="TROVE-2026-046: Parser exploitability finding",
        content="Severity: low. Remote code execution is not only possible, but trivial.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-046: Parser exploitability finding", priority="normal"),
        not_only_possible_rce_trove,
    ) == "high"

    not_yet_possible_rce_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42317",
        title="TROVE-2026-047: Hardening parser follow-up",
        content="Severity: low. Remote code execution is not yet possible.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-047: Hardening parser follow-up", priority="normal"),
        not_yet_possible_rce_trove,
    ) == "normal"

    adversative_yet_crash_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42318",
        title="TROVE-2026-048: Relay packet state flaw",
        content="Severity: low. Unauthenticated attackers cannot induce packet reordering yet can crash relays.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-048: Relay packet state flaw", priority="normal"),
        adversative_yet_crash_trove,
    ) == "high"

    adversative_yet_auth_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42319",
        title="TROVE-2026-049: Authenticated relay crash follow-up",
        content="Severity: low. Unauthenticated users cannot induce packet reordering yet authenticated users can crash relays.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-049: Authenticated relay crash follow-up", priority="normal"),
        adversative_yet_auth_trove,
    ) == "normal"

    crashes_not_yet_possible_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42320",
        title="TROVE-2026-050: Relay defensive check note",
        content="Severity: low. Crashes are not yet possible, even for unauthenticated users.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-050: Relay defensive check note", priority="normal"),
        crashes_not_yet_possible_trove,
    ) == "normal"

    crashes_not_even_yet_possible_trove = item(
        kind="gitlab_issue",
        authority="tor-core",
        url="https://gitlab.torproject.org/tpo/core/tor/-/work_items/42321",
        title="TROVE-2026-051: Relay defensive hardening note",
        content="Severity: low. Crashes are not even yet possible, even for unauthenticated users.",
        labels=["Security"],
    )
    assert normalize_priority(
        analysis(title="TROVE-2026-051: Relay defensive hardening note", priority="normal"),
        crashes_not_even_yet_possible_trove,
    ) == "normal"

    # An unqualified draft headline ("Tor relays crash") must not override experimental-only
    # or test-only restrictions in the summary and grounded source.
    assert normalize_priority(
        analysis(
            title="Tor relays crash",
            summary="Relays crash only when the non-default experimental mode is enabled.",
            priority="high",
        ),
        item(
            kind="issue",
            title="Experimental mode relay crash",
            content="Relays crash only when the non-default experimental mode is enabled. Default builds are unaffected.",
            labels=[],
        ),
    ) == "normal"
    assert normalize_priority(
        analysis(
            title="Tor relays crash",
            summary="The chutney test suite crashes during CI runs.",
            priority="high",
        ),
        item(
            kind="issue",
            title="CI chutney test failure",
            content="Relays crash only during chutney test runs in CI.",
            labels=[],
        ),
    ) == "normal"

    cve_with_test = item(
        kind="feed",
        authority="official",
        url="https://lists.torproject.org/pipermail/tor-announce/2026-November/001101.html",
        title="[tor-announce] Tor 0.4.9.18 Security Release",
        content="Fixes CVE-2026-5555 affecting deployed relays and adds a unit test and chutney test for regression coverage.",
        labels=[],
    )
    assert normalize_priority(
        analysis(title="Tor 0.4.9.18 security release fixes CVE-2026-5555", priority="high"),
        cve_with_test,
    ) == "high"

    # Negated security release wording must not trigger the high-priority security floor.
    for negated_content in (
        "Tor 0.4.9.16 is now available. This release contains no security fixes.",
        "Tor 0.4.9.16 is now available. This release does not include security fixes.",
        "Tor 0.4.9.16 is now available. This release does not contain security fixes.",
        "Tor 0.4.9.16 is now available. It doesn't address any known security issues.",
        "Tor 0.4.9.16 is now available. This is not a security release; it only updates packaging.",
        "Tor 0.4.9.16 released without security fixes, updating build scripts.",
    ):
        negated_rel = item(
            kind="feed",
            authority="official",
            url="https://blog.torproject.org/tor-0-4-9-16/",
            title="New Release: Tor 0.4.9.16",
            content=negated_content,
            labels=[],
        )
        assert normalize_priority(
            analysis(title="Tor 0.4.9.16 released with packaging updates", priority="normal"),
            negated_rel,
        ) == "normal"

    positive_rel = item(
        kind="feed",
        authority="official",
        url="https://blog.torproject.org/tor-0-4-9-17/",
        title="New Release: Tor 0.4.9.17",
        content="Tor 0.4.9.17 is now available. This release contains security fixes for relays.",
        labels=[],
    )
    assert normalize_priority(
        analysis(title="Tor 0.4.9.17 released with relay fixes", priority="normal"),
        positive_rel,
    ) == "high"

    # Production crash that also mentions a reproducing unit test must not be capped as test-only,
    # whereas test-only stack-trace matches and released-software experimental-only failures must stay normal.
    prod_crash_with_unit_test = item(
        kind="issue",
        authority="official",
        url="https://gitlab.torproject.org/tpo/core/tor/-/issues/41150",
        title="All released Tor relays crash on startup",
        content="All released Tor relays crash on startup with default settings. A unit test fails with the same stack trace.",
        labels=[],
    )
    assert normalize_priority(
        analysis(title="Tor relays crash on startup with default settings", priority="critical"),
        prod_crash_with_unit_test,
    ) == "critical"
    assert normalize_priority(
        analysis(title="Tor relays crash on startup with default settings", priority="high"),
        prod_crash_with_unit_test,
    ) == "high"

    unit_tests_same_trace = item(
        kind="issue",
        title="Unit test failures in relay parser",
        content="Two unit tests fail with the same stack trace.",
        labels=[],
    )
    assert normalize_priority(
        analysis(title="Two Tor unit tests fail with the same stack trace", priority="critical"),
        unit_tests_same_trace,
    ) == "normal"

    released_exp_only = item(
        kind="issue",
        title="Experimental mode crash on released Tor relays",
        content="All released Tor relays crash when the non-default experimental mode is enabled. Default builds are unaffected.",
        labels=[],
    )
    assert normalize_priority(
        analysis(title="Released Tor relays crash under experimental mode", priority="critical"),
        released_exp_only,
    ) == "normal"

    # Negated and non-default/test-scoped default-build impact claims keep failures capped,
    # whereas affirmative default impact stays uncapped.
    for negated_default in (
        "No default builds are affected; crash occurs only with experimental mode enabled.",
        "Experimental mode crash: default builds are not affected.",
        "This experimental feature crash does not affect default builds.",
        "Only non-default builds are affected by this experimental mode crash.",
        "Default builds are affected only when running unit tests. Runtime operation is unaffected.",
    ):
        assert normalize_priority(
            analysis(title="Experimental or test-only crash report", priority="critical"),
            item(kind="issue", title="Scoped crash report", content=negated_default, labels=[]),
        ) == "normal"

    assert normalize_priority(
        analysis(title="Tor bug affects default builds and experimental mode", priority="critical"),
        item(
            kind="issue",
            title="Relay crash in default and experimental mode",
            content="Default builds are affected. Experimental mode is also affected.",
            labels=[],
        ),
    ) == "critical"

    assert normalize_priority(
        analysis(title="Tor bug affects default builds and experimental mode", priority="high"),
        item(
            kind="issue",
            title="Relay crash in default and experimental mode",
            content="Default builds are affected, and experimental mode is also affected.",
            labels=[],
        ),
    ) == "high"

    assert normalize_priority(
        analysis(title="Tor bug affects default builds only under experimental mode", priority="critical"),
        item(
            kind="issue",
            title="Experimental-only crash clause",
            content="Default builds are affected only when experimental mode is enabled.",
            labels=[],
        ),
    ) == "normal"

    # Experimental-only reproduction of a production crash stays capped, whereas non-restricted reproduction stays uncapped.
    assert normalize_priority(
        analysis(title="Tor experimental mode crash reproduction", priority="critical"),
        item(
            kind="issue",
            title="Reproduced crash in experimental mode",
            content="Maintainers reproduced the production crash only with the non-default experimental mode enabled. Default builds are unaffected.",
            labels=[],
        ),
    ) == "normal"
    assert normalize_priority(
        analysis(title="Tor unit test reproduces production crash", priority="critical"),
        item(
            kind="issue",
            title="Unit test reproduces production crash",
            content="A unit test reproduces the production crash.",
            labels=[],
        ),
    ) == "critical"

    # Explicit default-setting runtime failure remains uncapped even when experimental mode is also mentioned.
    assert normalize_priority(
        analysis(title="Tor clients crash with default settings", priority="critical"),
        item(
            kind="issue",
            title="Tor clients crash with default settings",
            content="Tor clients crash with default settings. The experimental mode is also affected.",
            labels=[],
        ),
    ) == "critical"

    # 4. Analyzer applies normalize_priority across default and metadata/polish paths.
    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1")
    monkeypatch.setenv(cfg["llm"]["api_key_env"], "test-key")
    w_cap = Analyzer(cfg)
    w_cap.client = FakeLLM(
        analysis(
            title="OpenBSD TLS test SIGSEGV",
            summary="An OpenBSD TLS test fails with SIGSEGV.",
            why_it_matters="",
            category="protocol",
            tags=["protocol"],
            priority="critical",
            evidence=["The OpenBSD .text TLS test fails with SIGSEGV during build checks."],
        )
    )
    assert w_cap.analyze(openbsd_test)["priority"] == "normal"

    w_elev = Analyzer(cfg, metadata_impact_pass=True)
    elev_draft = analysis(
        title="Tor 0.4.9.17 security release fixes CVE-2026-4111",
        summary="Tor 0.4.9.17 fixes CVE-2026-4111.",
        why_it_matters="",
        category="security",
        tags=["security"],
        priority="normal",
        confidence="confirmed",
        state="released",
        evidence=["Tor 0.4.9.17 is a security release fixing CVE-2026-4111."],
    )
    w_elev.client = FakeLLM(
        elev_draft,
        {
            "category": "security",
            "priority": "normal",
            "confidence": "confirmed",
            "state": "released",
            "products": ["tor"],
            "tags": ["security"],
            "why_it_matters": "",
        },
    )
    assert w_elev.analyze(sec_release)["priority"] == "high"


def test_redundant_impact_detection_and_headline_craft_hygiene(monkeypatch):
    """Detect redundant why_it_matters, strip title backticks cleanly, and reject/penalize handle-led titles."""
    from onionflash.llm import CompletionDeferred, has_handle_led_title, is_redundant_impact, strip_title_backticks

    # 1. is_redundant_impact checks near-verbatim restatements and substrings while sparing distinct impacts.
    summary = "Tor Browser 16.0 fixes a WebRTC IP leak on macOS and Windows."
    assert is_redundant_impact(summary, "Tor Browser 16.0 fixes a WebRTC IP leak on macOS and Windows.") is True
    assert is_redundant_impact(
        f"Release notes are out. {summary}",
        "Tor Browser 16.0 fixes a WebRTC IP leak on macOS and Windows.",
    ) is True
    assert is_redundant_impact(
        summary,
        "A WebRTC IP leak on macOS and Windows was fixed in Tor Browser 16.0.",
    ) is True
    assert is_redundant_impact(
        summary,
        "Users on macOS and Windows avoid WebRTC IP leaks when upgrading to Tor Browser 16.0.",
    ) is False
    assert is_redundant_impact(summary, "Malicious peers could learn user IPs.") is False
    assert is_redundant_impact(summary, "") is False

    polish_norm = " ".join(analyze.POLISH_PROMPT.split())
    mi_norm = " ".join(analyze.METADATA_IMPACT_PROMPT.split())
    for prompt in (polish_norm, mi_norm):
        assert "who is affected and what changes operationally or for users" in prompt
        assert "never copy or paraphrase the same sentence already in" in prompt.lower()

    # 2. metadata_impact and polish fall back to valid non-redundant impact or clear redundant impact to "".
    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1")
    monkeypatch.setenv(cfg["llm"]["api_key_env"], "test-key")
    ev = "WebRTC ICE restarts leak local IP addresses on macOS and Windows."
    src = item(
        kind="feed",
        authority="official",
        product="tor-browser",
        url="https://blog.torproject.org/tor-browser-16-0/",
        title="Tor Browser 16.0 released",
        content=f"{ev} Users on macOS and Windows should upgrade.",
        labels=[],
    )
    valid_wim = "MacOS and Windows users risk exposing local IP addresses unless they upgrade."
    draft_with_wim = analysis(
        title="Tor Browser 16.0 fixes WebRTC IP leak",
        summary=summary,
        why_it_matters=valid_wim,
        category="security",
        tags=["security"],
        confidence="confirmed",
        state="released",
        products=["tor-browser"],
        evidence=[ev],
    )
    w_fallback = Analyzer(cfg, metadata_impact_pass=True, editorial_polish=True)
    w_fallback.client = FakeLLM(
        draft_with_wim,
        {
            "category": "security",
            "priority": "high",
            "confidence": "confirmed",
            "state": "released",
            "products": ["tor-browser"],
            "tags": ["security"],
            "why_it_matters": summary,  # redundant with summary -> falls back to valid_wim
        },
        {
            "title": "Tor Browser 16.0 fixes `WebRTC` IP leak",
            "summary": "Tor Browser 16.0 fixes a `WebRTC` IP leak on macOS and Windows.",
            "why_it_matters": "Tor Browser 16.0 fixes a WebRTC IP leak on macOS and Windows.",  # redundant -> falls back
        },
    )
    out_fb = w_fallback.analyze(src)
    assert out_fb["why_it_matters"] == valid_wim
    assert w_fallback.clears == 0
    # Title strips inline backticks while summary preserves them!
    assert out_fb["title"] == "Tor Browser 16.0 fixes WebRTC IP leak"
    assert "`WebRTC`" in out_fb["summary"]

    # When draft had "", redundant MI or polish output clears to "" and increments clears.
    draft_empty_wim = {**draft_with_wim, "why_it_matters": ""}
    w_clear = Analyzer(cfg, editorial_polish=True)
    w_clear.client = FakeLLM(
        draft_empty_wim,
        {
            "title": "Tor Browser 16.0 fixes WebRTC IP leak",
            "summary": summary,
            "why_it_matters": "A WebRTC IP leak on macOS and Windows was fixed in Tor Browser 16.0.",
        },
    )
    out_clr = w_clear.analyze(src)
    assert out_clr["why_it_matters"] == ""
    assert w_clear.clears == 1

    # 3. strip_title_backticks and has_handle_led_title unit checks + Best-of-3 / polish guards.
    assert strip_title_backticks("Arti merge adds `CircuitCloseGuard` for circuit-close metrics") == (
        "Arti merge adds CircuitCloseGuard for circuit-close metrics"
    )
    assert strip_title_backticks("No backticks here") == "No backticks here"

    for bad_title in (
        "arma reports directory authority vote delay",
        "aayankarmali's merged change fixes circuit padding",
        "Opara reports relay descriptor parsing bug",
        "1aeo.com reply offers BEGIN_DIR measurements",
        "@arma flags consensus vote timeout",
        "nickm: refactor circuit timeout helper",
    ):
        assert has_handle_led_title(bad_title) is True

    for good_title in (
        "Tor consensus votes over 16 MB truncated before signing",
        "Arti merge adds CircuitCloseGuard for circuit-close metrics",
        "Snowflake broker handles closed WebRTC channels cleanly",
        "Orbot 17.9.9-BETA-2 fixes split-tunnel leak on Android",
        "Tails 7.0 fixes network isolation bug",
        "WebTunnel nginx websocket handshake stalls",
        "Lyrebird fixes obfs4 handshake failures",
        "Obfs4proxy updates pluggable transport config",
        "Meek updates domain-fronting headers",
        "Conjure handles registration retries cleanly",
        "Shadow simulates relay bandwidth metrics",
        "Stem parses consensus microdescriptors",
        "Nyx displays relay circuit metrics",
        "OONIprobe adds WebTunnel reachability check",
        "Oniux isolates Tor client processes",
        "oniux isolates Tor client processes",
        "OONI probe measures bridge reachability",
        "Onionoo adds overload timestamp field",
        "Torspec proposal 360 updates guard selection",
        "OpenSSL 4.x fallback reported on custom Tor builds",
        "LibreSSL compatibility fix merged in Arti",
        "Firefox ESR update ships in Tor Browser 16.0",
        "Nginx reverse proxy timeout affects WebTunnel",
        "Linux sandbox blocks syscall in Tor 0.4.9",
        "OpenBSD TLS test SIGSEGV reported",
        "Windows installer fails on Tor Browser 16.0",
        "Android Orbot build drops legacy ABI",
        "macOS build fixes hardened runtime issue",
        "FreeBSD port updates Tor 0.4.9.16",
        "GitLab runner image updated for Arti CI",
        "GitHub release tag v2.15.4 observed",
        "Merged Arti patch bounds PoW queue",
        "Opened Tor Browser ticket investigates leak",
        "Open relay metrics question on tor-relays",
        "Reported Snowflake broker stall under load",
        "Issue asks whether relays should enforce strict TLS",
        "Proposal 361 updates circuit padding",
        "Directory authority maatuska plans dual-stack migration",
        "Bridge authority Serge observes vote delay",
        "Consensus votes over 16 MB truncated",
        "arti-relay adds descriptor cache metric",
        "tor-netdoc: parser handles malformed certs",
        "tor-rtcompat fixes async timer leak",
        "hs_address_is_valid rejects malformed v3 addresses",
        "TROVE-2026-025: Conflux LINK bug can crash relays",
        "CVE-2026-1234 client vulnerability patched",
        "connection.rs: reject malformed relay cells",
        "connection.rs fixes relay parsing",
        "tortls.c fixes certificate validation",
        "main.go updates Snowflake broker",
        "Cargo.toml adds metric feature",
        "README.md clarifies relay setup",
    ):
        assert has_handle_led_title(good_title) is False

    # Best-of-3 fallback penalizes handle-led title in favor of software+event title; polish cannot introduce handle-led title.
    mr_src = item(
        kind="gitlab_mr",
        upstream_state="merged",
        product="arti",
        url="https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/3400",
        title="Add `CircuitCloseGuard` for circuit-close metrics",
        content="Merged MR adds `CircuitCloseGuard` for circuit-close metrics.",
        labels=[],
    )
    cand_handle = analysis(
        title="aayankarmali's merged change adds `CircuitCloseGuard`",
        summary="Merged MR adds `CircuitCloseGuard` for circuit-close metrics.",
        why_it_matters="",
        products=["arti"],
        state="merged",
        confidence="confirmed",
        evidence=["Merged MR adds `CircuitCloseGuard` for circuit-close metrics."],
    )
    cand_clean = analysis(
        title="Arti merge adds `CircuitCloseGuard` for circuit-close metrics",
        summary="Merged MR adds `CircuitCloseGuard` for circuit-close metrics.",
        why_it_matters="",
        products=["arti"],
        state="merged",
        confidence="confirmed",
        evidence=["Merged MR adds `CircuitCloseGuard` for circuit-close metrics."],
    )
    w_bo = Analyzer(cfg, best_of=2, editorial_polish=False, metadata_impact_pass=False)
    w_bo.client = FakeLLM(cand_handle, cand_clean, CompletionDeferred("selector timeout"))
    bo_out = w_bo.analyze(mr_src)
    assert bo_out["title"] == "Arti merge adds CircuitCloseGuard for circuit-close metrics"
    assert "`CircuitCloseGuard`" in bo_out["summary"]

    w_pol_handle = Analyzer(cfg, editorial_polish=True)
    w_pol_handle.client = FakeLLM(
        cand_clean,
        {
            "title": "Opara reports Arti CircuitCloseGuard merge",
            "summary": cand_clean["summary"],
            "why_it_matters": "",
        },
    )
    pol_out = w_pol_handle.analyze(mr_src)
    assert pol_out["title"] == "Arti merge adds CircuitCloseGuard for circuit-close metrics"

    # Single-pass analyze() (both polish and metadata_impact disabled) clears redundant why_it_matters
    # while keeping distinct grounded why_it_matters unchanged.
    w_single = Analyzer(cfg)
    w_single.client = FakeLLM(
        {
            **draft_with_wim,
            "why_it_matters": "Tor Browser 16.0 fixes a WebRTC IP leak affecting macOS and Windows users.",
        }
    )
    single_clr = w_single.analyze(src)
    assert single_clr["why_it_matters"] == ""
    assert w_single.clears == 1

    w_single_keep = Analyzer(cfg)
    w_single_keep.client = FakeLLM(draft_with_wim)
    single_keep = w_single_keep.analyze(src)
    assert single_keep["why_it_matters"] == draft_with_wim["why_it_matters"]
    assert w_single_keep.clears == 0


def test_prose_craft_cleanup_generic_boilerplate_and_platform_conflation_integration(monkeypatch):
    """Integrate title-lead capitalization, @handle stripping, generic impact clearing, and platform separation across Analyzer."""
    from onionflash.llm import CompletionDeferred

    assert analyze.PROMPT_VERSION == "onionflash-29"
    for prompt in (analyze.SYSTEM_PROMPT, analyze.POLISH_PROMPT, analyze.METADATA_IMPACT_PROMPT):
        norm = " ".join(prompt.split())
        assert "firefox esr" in norm.lower()
        assert "geckoview" in norm.lower()
        assert "without a leading '@'" in norm or "without '@'" in norm

    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1")
    monkeypatch.setenv(cfg["llm"]["api_key_env"], "test-key")

    # 1. Single-pass cleanup: capitalizes lowercase product lead, strips @handles in prose (keeping backticks/URLs/emails),
    #    and clears standalone generic upgrade exhortation while preserving specific consequence/version.
    ev_handle = "Reported by @dgoulet and @HotDogTorFan at https://example.org/@dgoulet; email ops@example.org. Please upgrade as soon as possible."
    src_handle = item(
        kind="gitlab_issue",
        product="arti",
        url="https://gitlab.torproject.org/tpo/core/arti/-/work_items/1990",
        title="arti channel build timeout",
        content=ev_handle,
        labels=[],
    )
    raw_draft = analysis(
        title="arti channel timeout reported by @dgoulet",
        summary="Contributor @dgoulet and @HotDogTorFan reported a timeout (`@dgoulet` test; ops@example.org, https://example.org/@dgoulet).",
        why_it_matters="The announcement asks relay operators to upgrade as soon as possible.",
        products=["arti"],
        evidence=[ev_handle],
    )
    w_clean = Analyzer(cfg)
    w_clean.client = FakeLLM(raw_draft)
    out_clean = w_clean.analyze(src_handle)
    assert out_clean["title"] == "Arti channel timeout reported by dgoulet"
    assert out_clean["summary"] == (
        "Contributor dgoulet and HotDogTorFan reported a timeout (`@dgoulet` test; ops@example.org, https://example.org/@dgoulet)."
    )
    assert out_clean["why_it_matters"] == ""
    assert w_clean.clears == 1

    # Preserves lowercase crate lead (tor-dirauth, oniux) and specific consequence in why_it_matters.
    upgrade_ev = "Please upgrade as soon as possible, as Tor 0.4.8 and earlier will no longer work on the network."
    src_upgrade = item(
        kind="feed",
        authority="official",
        product="tor",
        url="https://blog.torproject.org/tor-upgrade/",
        title="Tor upgrade notice",
        content=upgrade_ev,
        labels=[],
    )
    crate_draft = analysis(
        title="tor-dirauth rejects oversized votes",
        summary="Contributor @arma flagged oversized votes.",
        why_it_matters="The announcement asks relay operators to upgrade as soon as possible, as Tor 0.4.8 and earlier will no longer work on the network.",
        products=["tor"],
        evidence=[upgrade_ev],
    )
    w_crate = Analyzer(cfg)
    w_crate.client = FakeLLM(crate_draft)
    out_crate = w_crate.analyze(src_upgrade)
    assert out_crate["title"] == "tor-dirauth rejects oversized votes"
    assert out_crate["summary"] == "Contributor arma flagged oversized votes."
    assert out_crate["why_it_matters"].endswith("will no longer work on the network.")
    assert w_crate.clears == 0

    # 2. Best-of-3 _candidate_craft_score fallback & polish regression guard on platform component conflation.
    tb_ev = "Tor Browser 16.0 updates Firefox to 140.5.0esr on Windows, macOS, and Linux, and updates GeckoView and Material Design 3 on Android."
    tb_src = item(
        kind="feed",
        authority="official",
        product="tor-browser",
        url="https://blog.torproject.org/tor-browser-16-0-release/",
        title="New Release: Tor Browser 16.0",
        content=tb_ev,
        labels=[],
    )
    cand_conflated = analysis(
        title="Tor Browser 16.0 updates Firefox 140.5.0esr",
        summary="Tor Browser 16.0 updates Firefox 140.5.0esr on Windows, macOS, Linux, and Android.",
        why_it_matters="",
        category="release",
        tags=["release"],
        confidence="confirmed",
        state="released",
        products=["tor-browser"],
        evidence=[tb_ev],
    )
    cand_separated = analysis(
        title="Tor Browser 16.0 updates desktop Firefox ESR and Android GeckoView",
        summary="Tor Browser 16.0 updates Firefox to 140.5.0esr on desktop and GeckoView with Material Design 3 on Android.",
        why_it_matters="",
        category="release",
        tags=["release"],
        confidence="confirmed",
        state="released",
        products=["tor-browser"],
        evidence=[tb_ev],
    )
    assert Analyzer._candidate_craft_score(cand_separated, tb_src) < Analyzer._candidate_craft_score(cand_conflated, tb_src)

    w_tb_bo = Analyzer(cfg, best_of=2, editorial_polish=False, metadata_impact_pass=False)
    w_tb_bo.client = FakeLLM(cand_conflated, cand_separated, CompletionDeferred("selector timeout"))
    assert w_tb_bo.analyze(tb_src)["summary"] == cand_separated["summary"]

    # Polish introducing platform component conflation falls back cleanly to pre-polish draft.
    w_tb_pol = Analyzer(cfg, editorial_polish=True)
    w_tb_pol.client = FakeLLM(
        cand_separated,
        {
            "title": "Tor Browser 16.0 updates Firefox 140.5.0esr",
            "summary": "Tor Browser 16.0 updates Firefox 140.5.0esr on Windows, macOS, Linux, and Android.",
            "why_it_matters": "",
        },
    )
    assert w_tb_pol.analyze(tb_src)["summary"] == cand_separated["summary"]

    # Metadata impact + polish fall back or clear generic upgrade exhortation and strip @handles.
    w_mi_pol = Analyzer(cfg, metadata_impact_pass=True, editorial_polish=True)
    w_mi_pol.client = FakeLLM(
        cand_separated,
        {
            "category": "release",
            "priority": "normal",
            "confidence": "confirmed",
            "state": "released",
            "products": ["tor-browser"],
            "tags": ["release"],
            "why_it_matters": "Users are advised to upgrade as soon as possible.",
        },
        {
            "title": "tor browser 16.0 updates desktop Firefox ESR and Android GeckoView",
            "summary": "Tor Browser 16.0 updates Firefox to 140.5.0esr on desktop, while Android updates GeckoView as noted by @arma.",
            "why_it_matters": "The announcement asks relay operators to upgrade immediately.",
        },
    )
    out_mi_pol = w_mi_pol.analyze(tb_src)
    assert out_mi_pol["title"] == "Tor browser 16.0 updates desktop Firefox ESR and Android GeckoView"
    assert "by arma." in out_mi_pol["summary"] and "@arma" not in out_mi_pol["summary"]
    assert out_mi_pol["why_it_matters"] == ""
    assert w_mi_pol.clears == 1

    # 3. Best-of-2 fallback preserves raw handle-led penalty for @external_contributor_90210 after @ stripping.
    ext_ev = "Relay descriptor timeout reported during bootstrap."
    ext_src = item(
        kind="gitlab_issue",
        product="arti",
        url="https://gitlab.torproject.org/tpo/core/arti/-/work_items/1995",
        title="Arti relay descriptor timeout",
        content=ext_ev,
        labels=[],
    )
    cand_raw_at_underscore = analysis(
        title="@external_contributor_90210 reports Arti relay descriptor timeout",
        summary="Contributor @external_contributor_90210 reports an Arti relay descriptor timeout.",
        why_it_matters="",
        products=["arti"],
        evidence=[ext_ev],
    )
    cand_clean_ext = analysis(
        title="Arti relay descriptor timeout reported",
        summary="An Arti relay descriptor timeout occurs during bootstrap.",
        why_it_matters="",
        products=["arti"],
        evidence=[ext_ev],
    )
    w_ext_bo = Analyzer(cfg, best_of=2, editorial_polish=False, metadata_impact_pass=False)
    w_ext_bo.client = FakeLLM(cand_raw_at_underscore, cand_clean_ext, CompletionDeferred("selector timeout"))
    assert w_ext_bo.analyze(ext_src)["title"] == cand_clean_ext["title"]

    # 4. Metadata-impact introducing platform component conflation falls back cleanly even with polish disabled.
    w_tb_mi = Analyzer(cfg, metadata_impact_pass=True, editorial_polish=False)
    w_tb_mi.client = FakeLLM(
        cand_separated,
        {
            "category": "release",
            "priority": "normal",
            "confidence": "confirmed",
            "state": "released",
            "products": ["tor-browser"],
            "tags": ["release"],
            "why_it_matters": "Android users receive Firefox ESR security fixes.",
        },
    )
    out_tb_mi = w_tb_mi.analyze(tb_src)
    assert out_tb_mi["why_it_matters"] == ""
    assert out_tb_mi["summary"] == cand_separated["summary"]


def test_analyzer_use_parallel_workers_allows_real_httpclient_only(monkeypatch):
    """Allow isolated parallel workers when `self.client` is `None` or an unmodified `HttpClient`, keeping injected transports working."""
    cfg = copy.deepcopy(DEFAULTS)
    cfg["llm"].update(base_url="https://llm.example/v1")
    monkeypatch.setenv(cfg["llm"]["api_key_env"], "test-key")
    a = Analyzer(cfg)
    assert a._use_parallel_workers() is True
    a.client = HttpClient(cfg["http"], allowed_networks=cfg["llm"]["allowed_networks"], allow_http=True)
    try:
        assert a._use_parallel_workers() is True
    finally:
        a.client.close()

    transport_calls: list[str] = []
    valid_draft = analysis(
        title="Tor 0.4.9.16 fixes relay memory leak",
        summary="A memory leak in relay descriptor parsing was fixed.",
        why_it_matters="",
        confidence="confirmed",
        state="released",
        products=["tor"],
        tags=["release"],
        evidence=["Relay memory leak fixed in Tor 0.4.9.16."],
    )

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        transport_calls.append(str(request.url))
        return httpx.Response(
            200,
            json={"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(valid_draft)}}]},
        )

    a_inj = Analyzer(cfg, best_of=2)
    a_inj.client = HttpClient(
        cfg["http"],
        allowed_networks=["8.8.8.8/32"],
        transport=httpx.MockTransport(_mock_handler),
        resolver=public_dns,
    )
    try:
        assert a_inj._use_parallel_workers() is False
        out = a_inj.analyze(
            item(
                kind="feed",
                authority="official",
                url="https://blog.torproject.org/tor-0-4-9-16/",
                title="Tor 0.4.9.16 released",
                content="Relay memory leak fixed in Tor 0.4.9.16.",
                labels=[],
            )
        )
        assert out["title"] == valid_draft["title"]
        assert len(transport_calls) >= 2
    finally:
        a_inj.client.close()

    a.client = object()
    assert a._use_parallel_workers() is False
