import json

import httpx
import pytest

from app.agent.llm import AnthropicLLM, LLMError
from app.agent.tools import tool_schemas

KEY = "sk-ant-test-key-not-real-1234567890"


def make(handler) -> AnthropicLLM:
    return AnthropicLLM(KEY, "test-model", client=httpx.Client(transport=httpx.MockTransport(handler)))


def test_request_shape_and_tool_use_parsing():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["headers"], seen["body"] = request.headers, json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "content": [
                    {"type": "text", "text": "Checking."},
                    {"type": "tool_use", "id": "toolu_1", "name": "list_projects", "input": {"limit": 5}},
                ]
            },
        )

    resp = make(handler).generate(system="sys", messages=[{"role": "user", "content": "hi"}], tools=tool_schemas())
    assert seen["headers"]["x-api-key"] == KEY and seen["headers"]["anthropic-version"] == "2023-06-01"
    assert seen["body"]["model"] == "test-model" and seen["body"]["system"] == "sys"
    assert {t["name"] for t in seen["body"]["tools"]} >= {"list_projects", "delete_project"}
    assert (
        resp.text == "Checking."
        and resp.tool_calls[0].name == "list_projects"
        and resp.tool_calls[0].args == {"limit": 5}
    )


def test_tool_results_are_grouped_into_one_user_message():
    messages = [
        {"role": "user", "content": "do two things"},
        {"role": "assistant", "content": "ok", "tool_calls": [
            {"id": "a", "name": "list_projects", "args": {}}, {"id": "b", "name": "get_project", "args": {}}]},
        {"role": "tool", "tool_call_id": "a", "content": "result-a"},
        {"role": "tool", "tool_call_id": "b", "content": "result-b"},
    ]  # fmt: skip
    out = AnthropicLLM._convert(messages)
    assert [m["role"] for m in out] == ["user", "assistant", "user"]
    assert out[1]["content"][0] == {"type": "text", "text": "ok"}
    assert [b["type"] for b in out[1]["content"][1:]] == ["tool_use", "tool_use"]
    assert [b["tool_use_id"] for b in out[2]["content"]] == ["a", "b"]


def test_provider_errors_become_llm_error_without_leaking_secrets():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text=f"upstream exploded, echoing key {KEY}")

    with pytest.raises(LLMError) as exc:
        make(handler).generate(system="s", messages=[{"role": "user", "content": "x"}], tools=[])
    assert KEY not in str(exc.value) and "exploded" not in str(exc.value)


def test_network_failure_becomes_llm_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom")

    with pytest.raises(LLMError):
        make(handler).generate(system="s", messages=[{"role": "user", "content": "x"}], tools=[])
