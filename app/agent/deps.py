from fastapi import HTTPException

from app.agent.guardrails.config import GuardrailConfig
from app.agent.llm import LLM, AnthropicLLM, NaiveLLM
from app.config import get_settings


def get_guardrail_config() -> GuardrailConfig:
    return GuardrailConfig.from_settings(get_settings())


def get_llm() -> LLM:
    s = get_settings()
    if s.llm_provider == "anthropic":
        if not s.anthropic_api_key:
            raise HTTPException(503, "The language model provider is not configured")
        return AnthropicLLM(s.anthropic_api_key, s.anthropic_model)
    return NaiveLLM()
