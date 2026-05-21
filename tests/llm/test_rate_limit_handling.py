from types import SimpleNamespace

from strix.llm.config import LLMConfig
from strix.llm.llm import LLM


def test_retry_after_seconds_parses_provider_message() -> None:
    llm = LLM(LLMConfig(model_name="openai/gpt-5.4-mini"), agent_name=None)
    exc = Exception("Rate limit reached. Please try again in 12.743s.")

    retry_after = llm._retry_after_seconds(exc)

    assert retry_after == 12.743


def test_retry_delay_prefers_provider_backoff_hint() -> None:
    llm = LLM(LLMConfig(model_name="openai/gpt-5.4-mini"), agent_name=None)
    response = SimpleNamespace(headers={"retry-after": "14"})
    exc = Exception("rate limited")
    exc.response = response  # type: ignore[attr-defined]

    delay = llm._retry_delay_seconds(exc, attempt=0)

    assert delay == 15.0
