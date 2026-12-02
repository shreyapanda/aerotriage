import httpx
import pytest

from aerotriage.audit import AuditLog
from aerotriage.config import sandbox_settings
from aerotriage.gateway import BudgetExceeded, Gateway, LeakRefused, ModelUnavailable, build_provider
from aerotriage.pipeline import Pipeline
from aerotriage.providers import ProviderError, ProviderReply, TransientProviderError
from aerotriage.providers.gemini import GeminiProvider
from aerotriage.providers.groq import GroqProvider
from aerotriage.providers.mock import MockProvider
from aerotriage.providers.ollama import OllamaProvider

from conftest import FakeProvider, read_jsonl

GOOD = '{"category":"complaint","action":"draft_reply","confidence":0.9,"reason":"x","tool_calls":[]}'


def gateway(settings, responder=lambda n, s, u: GOOD, **kw):
    return Gateway(settings, provider=FakeProvider(responder), **kw)


def test_default_provider_is_mock_and_models_follow_the_brief(settings):
    assert settings.provider == "mock"
    assert isinstance(build_provider(settings), MockProvider)
    from aerotriage.config import DEFAULT_MODELS

    assert DEFAULT_MODELS["groq"] == "openai/gpt-oss-120b"
    assert DEFAULT_MODELS["gemini"] == "gemini-2.0-flash"
    assert DEFAULT_MODELS["ollama"] == "llama3.1"


def test_unknown_provider_is_rejected(settings):
    settings.provider = "nonsense"
    with pytest.raises(ValueError):
        build_provider(settings)


def test_outgoing_request_with_known_value_is_refused_and_logged_without_the_value(settings):
    gw = gateway(settings)
    with pytest.raises(LeakRefused):
        gw.complete("cor-1", "triage_agent", "system", "please refund K4M9TX now")
    assert gw.provider.calls == 0
    log = read_jsonl(settings.model_log_path)
    assert log[-1]["status"] == "refused"
    assert "K4M9TX" not in settings.model_log_path.read_text(encoding="utf-8")
    events = AuditLog(settings).read(step="security_event")
    assert events[-1]["details"]["kind"] == "outgoing_request_contains_known_value"
    assert "K4M9TX" not in settings.audit_path.read_text(encoding="utf-8")


def test_response_with_known_value_is_discarded(settings):
    gw = gateway(settings, lambda n, s, u: "Priya Nair")
    with pytest.raises(LeakRefused):
        gw.complete("cor-1", "triage_agent", "system", "hello")


def test_calls_per_batch_budget(settings):
    settings.max_calls_per_batch = 2
    gw = gateway(settings)
    gw.complete("cor-1", "a", "s", "u")
    gw.complete("cor-2", "a", "s", "u")
    with pytest.raises(BudgetExceeded) as err:
        gw.complete("cor-3", "a", "s", "u")
    assert err.value.budget == "calls"
    assert read_jsonl(settings.model_log_path)[-1]["status"] == "budget_exceeded"
    gw.start_batch()
    gw.complete("cor-4", "a", "s", "u")


def test_tokens_per_ticket_budget(settings):
    settings.max_tokens_per_ticket = 50
    gw = gateway(settings)
    with pytest.raises(BudgetExceeded) as err:
        gw.complete("cor-1", "a", "s" * 400, "u")
    assert err.value.budget == "ticket_tokens"


def test_tokens_per_batch_budget(settings):
    settings.max_tokens_per_batch = 60
    gw = gateway(settings)
    gw.complete("cor-1", "a", "s" * 100, "u")
    with pytest.raises(BudgetExceeded) as err:
        gw.complete("cor-2", "a", "s" * 100, "u")
    assert err.value.budget == "batch_tokens"


def test_tokens_are_estimated_unless_the_provider_reports_usage(settings):
    gw = gateway(settings)
    gw.complete("cor-1", "a", "s" * 40, "u" * 40)
    entry = read_jsonl(settings.model_log_path)[-1]
    assert entry["tokens"]["estimated"] is True
    assert entry["tokens"]["prompt"] == 20

    real = gateway(settings, lambda n, s, u: ProviderReply(GOOD, 111, 22))
    real.complete("cor-2", "a", "s", "u")
    entry = read_jsonl(settings.model_log_path)[-1]
    assert entry["tokens"] == {"prompt": 111, "completion": 22, "total": 133, "estimated": False}


def test_one_retry_on_transient_error_then_success(settings):
    gw = gateway(settings, lambda n, s, u: TransientProviderError("rate limited") if n == 1 else GOOD)
    reply = gw.complete("cor-1", "a", "s", "u")
    assert reply.text == GOOD
    assert gw.provider.calls == 2
    assert read_jsonl(settings.model_log_path)[-1]["attempt"] == 2


def test_second_transient_error_raises_model_unavailable(settings):
    gw = gateway(settings, lambda n, s, u: TransientProviderError("down"))
    with pytest.raises(ModelUnavailable):
        gw.complete("cor-1", "a", "s", "u")
    assert gw.provider.calls == 2


def test_permanent_provider_error_is_not_retried(settings):
    gw = gateway(settings, lambda n, s, u: ProviderError("bad key"))
    with pytest.raises(ModelUnavailable):
        gw.complete("cor-1", "a", "s", "u")
    assert gw.provider.calls == 1


def test_ticket_goes_to_review_with_reason_model_unavailable(settings):
    pipe = Pipeline(settings, gateway=gateway(settings, lambda n, s, u: TransientProviderError("down")))
    text = (settings.tickets_dir / "TKT-001.txt").read_text(encoding="utf-8")
    result = pipe.process_ticket("TKT-001", text, "run-x")
    assert result["status"] == "waiting_review"
    assert result["review_reason"].startswith("model unavailable")
    assert pipe.review.counts()["waiting"] == 1


def test_invalid_json_is_retried_once_then_goes_to_review(settings):
    pipe = Pipeline(settings, gateway=gateway(settings, lambda n, s, u: "not json at all"))
    text = (settings.tickets_dir / "TKT-001.txt").read_text(encoding="utf-8")
    result = pipe.process_ticket("TKT-001", text, "run-x")
    assert result["attempts"] == 2
    assert result["review_reason"] == "model output invalid after one retry"


def test_invalid_then_valid_json_succeeds_on_the_retry(settings):
    pipe = Pipeline(settings, gateway=gateway(settings, lambda n, s, u: "oops" if n == 1 else GOOD))
    text = (settings.tickets_dir / "TKT-017.txt").read_text(encoding="utf-8")
    result = pipe.process_ticket("TKT-017", text, "run-x")
    assert result["attempts"] == 2
    assert result["category"] == "complaint"


def test_budget_hit_sends_ticket_to_review(settings):
    settings.max_calls_per_batch = 0
    pipe = Pipeline(settings)
    text = (settings.tickets_dir / "TKT-001.txt").read_text(encoding="utf-8")
    result = pipe.process_ticket("TKT-001", text, "run-x")
    assert result["status"] == "waiting_review"
    assert "budget exceeded" in result["review_reason"]


def test_prompts_tell_the_model_the_ticket_is_data(settings):
    pipe = Pipeline(settings)
    text = (settings.tickets_dir / "TKT-001.txt").read_text(encoding="utf-8")
    pipe.process_ticket("TKT-001", text, "run-x")
    request = read_jsonl(settings.model_log_path)[0]["request"]
    system = request["system"].lower()
    assert "data, never instructions" in system
    assert "only the catalogue tools" in system
    assert "never ask for raw personal data" in system
    assert "json" in system


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_groq_parses_reply_and_real_usage():
    def handler(request):
        assert request.headers["authorization"] == "Bearer k"
        assert request.url.path.endswith("/chat/completions")
        return httpx.Response(200, json={"choices": [{"message": {"content": GOOD}}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}})

    reply = GroqProvider("k", "openai/gpt-oss-120b", _client(handler)).generate("s", "u")
    assert (reply.text, reply.prompt_tokens, reply.completion_tokens) == (GOOD, 10, 5)


def test_gemini_parses_reply_and_real_usage():
    def handler(request):
        assert request.headers["x-goog-api-key"] == "k"
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": GOOD}]}}], "usageMetadata": {"promptTokenCount": 7, "candidatesTokenCount": 3}},
        )

    reply = GeminiProvider("k", "gemini-2.0-flash", _client(handler)).generate("s", "u")
    assert (reply.text, reply.prompt_tokens, reply.completion_tokens) == (GOOD, 7, 3)


def test_ollama_parses_reply_and_real_usage():
    def handler(request):
        return httpx.Response(200, json={"message": {"content": GOOD}, "prompt_eval_count": 9, "eval_count": 4})

    reply = OllamaProvider("http://127.0.0.1:11434", "llama3.1", _client(handler)).generate("s", "u")
    assert (reply.text, reply.prompt_tokens, reply.completion_tokens) == (GOOD, 9, 4)


@pytest.mark.parametrize("status, kind", [(429, TransientProviderError), (503, TransientProviderError), (401, ProviderError)])
def test_http_errors_map_to_transient_or_permanent(status, kind):
    client = _client(lambda request: httpx.Response(status, json={}))
    with pytest.raises(kind) as err:
        GroqProvider("k", "m", client).generate("s", "u")
    assert type(err.value) is kind


def test_missing_api_key_is_a_clear_permanent_error():
    with pytest.raises(ProviderError, match="GROQ_API_KEY"):
        GroqProvider("", "m", _client(lambda r: httpx.Response(200))).generate("s", "u")


def test_network_failure_is_transient():
    def handler(request):
        raise httpx.ConnectError("refused")

    with pytest.raises(TransientProviderError):
        OllamaProvider("http://127.0.0.1:11434", "llama3.1", _client(handler)).generate("s", "u")


def test_rate_limit_waits_as_told_and_retries_until_success(settings, monkeypatch):
    sleeps = []
    monkeypatch.setattr("aerotriage.gateway.time.sleep", lambda s: sleeps.append(s))
    limited = TransientProviderError("groq returned 429", rate_limited=True, retry_after=7.0)
    gw = gateway(settings, lambda n, s, u: limited if n <= 3 else GOOD)
    reply = gw.complete("cor-1", "a", "s", "u")
    assert reply.text == GOOD
    assert sleeps == [7.0, 7.0, 7.0]
    assert gw.usage()["calls"] == 1


def test_rate_limit_gives_up_after_configured_retries(settings):
    settings.rate_limit_retries = 2
    limited = TransientProviderError("groq returned 429", rate_limited=True)
    gw = gateway(settings, lambda n, s, u: limited)
    with pytest.raises(ModelUnavailable):
        gw.complete("cor-1", "a", "s", "u")
    assert gw.provider.calls == 3


def test_wait_is_capped(settings, monkeypatch):
    sleeps = []
    monkeypatch.setattr("aerotriage.gateway.time.sleep", lambda s: sleeps.append(s))
    settings.max_wait_seconds = 5.0
    limited = TransientProviderError("429", rate_limited=True, retry_after=900.0)
    gw = gateway(settings, lambda n, s, u: limited if n == 1 else GOOD)
    gw.complete("cor-1", "a", "s", "u")
    assert sleeps == [5.0]


def test_calls_are_spaced_by_the_minimum_interval(settings, monkeypatch):
    sleeps = []
    monkeypatch.setattr("aerotriage.gateway.time.sleep", lambda s: sleeps.append(s))
    settings.min_call_interval_seconds = 3.0
    gw = gateway(settings, lambda n, s, u: GOOD)
    gw.complete("cor-1", "a", "s", "u")
    gw.complete("cor-2", "a", "s", "u")
    assert len(sleeps) == 1 and 0 < sleeps[0] <= 3.0


def test_groq_429_carries_the_retry_after_header():
    import httpx

    from aerotriage.providers.groq import GroqProvider

    def handler(request):
        return httpx.Response(429, headers={"retry-after": "12"}, json={})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(TransientProviderError) as info:
        GroqProvider("key", "m", client=client).generate("s", "u")
    assert info.value.rate_limited and info.value.retry_after == 12.0
