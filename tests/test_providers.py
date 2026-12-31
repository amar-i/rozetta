"""Tests for LLM provider abstraction."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from rozetta.core.providers import (
    AgentResponse,
    LLMProvider,
    ProviderType,
    ToolCall,
    create_provider,
)


def make_openai_provider():
    with patch.dict("os.environ", {"OPENAI_API_KEY": "test-key"}), patch("openai.OpenAI"):
        return LLMProvider(ProviderType.OPENAI, "gpt-5.4-mini")


def make_anthropic_provider():
    with patch.dict("os.environ", {"ANTHROPIC_API_KEY": "test-key"}):
        with patch("anthropic.Anthropic"):
            return LLMProvider(ProviderType.ANTHROPIC, "claude-opus-5-6")


def test_openai_provider_creation():
    provider = make_openai_provider()
    assert provider.provider_type == ProviderType.OPENAI
    assert provider.model == "gpt-5.4-mini"
    assert "openai" in provider.name


def test_anthropic_provider_creation():
    provider = make_anthropic_provider()
    assert provider.provider_type == ProviderType.ANTHROPIC
    assert "anthropic" in provider.name


def test_openai_tool_result_format():
    provider = make_openai_provider()
    result = provider.format_tool_result("call_123", "Tool output here")
    assert result["role"] == "tool"
    assert result["tool_call_id"] == "call_123"
    assert result["content"] == "Tool output here"


def test_anthropic_tool_result_format():
    provider = make_anthropic_provider()
    result = provider.format_tool_result("toolu_123", "Tool output here")
    assert result["type"] == "tool_result"
    assert result["tool_use_id"] == "toolu_123"
    assert result["content"] == "Tool output here"


def test_openai_assistant_message_with_tool_calls():
    provider = make_openai_provider()
    response = AgentResponse(
        thinking="Let me analyze this",
        tool_calls=[ToolCall(id="call_1", name="file_info", arguments={})],
        stop_reason="tool_use",
    )
    msg = provider.format_assistant_message(response)
    assert msg["role"] == "assistant"
    assert "tool_calls" in msg
    assert msg["tool_calls"][0]["id"] == "call_1"
    assert msg["tool_calls"][0]["function"]["name"] == "file_info"


def test_anthropic_assistant_message_with_tool_calls():
    provider = make_anthropic_provider()
    response = AgentResponse(
        thinking="Let me analyze this",
        tool_calls=[ToolCall(id="toolu_1", name="file_info", arguments={"foo": "bar"})],
        stop_reason="tool_use",
    )
    msg = provider.format_assistant_message(response)
    assert msg["role"] == "assistant"
    assert isinstance(msg["content"], list)
    tool_block = next(b for b in msg["content"] if b["type"] == "tool_use")
    assert tool_block["name"] == "file_info"
    assert tool_block["input"] == {"foo": "bar"}


def test_openai_add_tool_results():
    provider = make_openai_provider()
    messages = []
    tool_results = [
        {"role": "tool", "tool_call_id": "call_1", "content": "output 1"},
        {"role": "tool", "tool_call_id": "call_2", "content": "output 2"},
    ]
    provider.add_tool_results_to_messages(messages, tool_results)
    # OpenAI: each result is a separate message
    assert len(messages) == 2
    assert all(m["role"] == "tool" for m in messages)


def test_anthropic_add_tool_results():
    provider = make_anthropic_provider()
    messages = []
    tool_results = [
        {"type": "tool_result", "tool_use_id": "toolu_1", "content": "output 1"},
        {"type": "tool_result", "tool_use_id": "toolu_2", "content": "output 2"},
    ]
    provider.add_tool_results_to_messages(messages, tool_results)
    # Anthropic: single user message with array content
    assert len(messages) == 1
    assert messages[0]["role"] == "user"
    assert isinstance(messages[0]["content"], list)
    assert len(messages[0]["content"]) == 2


def test_tool_schema_conversion_openai():
    provider = make_openai_provider()
    tools = [
        {
            "name": "file_info",
            "description": "Get file info",
            "input_schema": {"type": "object", "properties": {}, "required": []},
        }
    ]
    oai_tools = provider._convert_tools_to_openai(tools)
    assert oai_tools[0]["type"] == "function"
    assert oai_tools[0]["function"]["name"] == "file_info"


def test_tool_schema_conversion_anthropic():
    provider = make_anthropic_provider()
    tools = [
        {
            "name": "file_info",
            "description": "Get file info",
            "input_schema": {"type": "object", "properties": {}, "required": []},
        }
    ]
    ant_tools = provider._convert_tools_to_anthropic(tools)
    assert ant_tools[0]["name"] == "file_info"


def test_create_provider_openai():
    with patch.dict("os.environ", {"OPENAI_API_KEY": "test-key", "ANTHROPIC_API_KEY": ""}):
        with patch("openai.OpenAI"):
            provider = create_provider("openai")
            assert provider.provider_type == ProviderType.OPENAI


def test_create_provider_fallback():
    with patch.dict("os.environ", {"OPENAI_API_KEY": "", "ANTHROPIC_API_KEY": "test-key"}):
        with patch("anthropic.Anthropic"):
            # openai requested but no key - falls back to anthropic
            provider = create_provider("openai", model="gpt-5.4-mini")
            assert provider.provider_type == ProviderType.ANTHROPIC
            assert provider.model == "claude-opus-5-6"


def test_create_provider_accepts_explicit_keys():
    with patch.dict("os.environ", {"OPENAI_API_KEY": "", "ANTHROPIC_API_KEY": ""}):
        with patch("openai.OpenAI") as openai_cls:
            provider = create_provider("openai", openai_api_key="explicit-key")
            assert provider.provider_type == ProviderType.OPENAI
            openai_cls.assert_called_once()
            assert openai_cls.call_args.kwargs["api_key"] == "explicit-key"


def test_openai_invalid_tool_json_becomes_tool_error():
    provider = make_openai_provider()

    message = MagicMock()
    message.content = "Calling tool"
    tool_call = MagicMock()
    tool_call.id = "call_bad"
    tool_call.function.name = "file_info"
    tool_call.function.arguments = "{not-json"
    message.tool_calls = [tool_call]

    choice = MagicMock()
    choice.message = message
    choice.finish_reason = "tool_calls"

    api_response = MagicMock()
    api_response.choices = [choice]
    provider.client.chat.completions.create.return_value = api_response

    response = provider._chat_openai("system", [], [], 0.1, 100)
    assert response.tool_calls[0].arguments == {}
    assert "Invalid JSON" in response.tool_calls[0].error


def test_create_provider_no_keys():
    with patch.dict("os.environ", {"OPENAI_API_KEY": "", "ANTHROPIC_API_KEY": ""}):
        with pytest.raises(ValueError, match="No API key"):
            create_provider("openai")


@pytest.mark.asyncio
async def test_anthropic_history():
    from types import SimpleNamespace

    from electron.backend import db
    from rozetta.core.agent import _prune_messages
    from rozetta.core.providers import cost

    provider = make_anthropic_provider()
    create = provider.client.beta.messages.create
    blocks = [
        {"type": "thinking", "thinking": "a", "signature": "signed"},
        {"type": "fallback", "model": "example"},
        {"type": "tool_use", "name": "file_info", "input": {}, "id": "id"},
    ]
    create.return_value = SimpleNamespace(
        content=blocks,
        stop_reason="tool_use",
        usage=SimpleNamespace(
            input_tokens=10,
            output_tokens=2,
            cache_read_input_tokens=5,
            cache_creation_input_tokens=3,
        ),
    )
    result = provider.chat("fixed", [], [{"name": "file_info"}])
    kwargs = create.call_args.kwargs
    assert not {"temperature", "top_k", "top_p", "tool_choice"} & kwargs.keys()
    assert kwargs["fallbacks"] == "default" and kwargs["max_tokens"] == 16000
    assert kwargs["thinking"] == {"type": "adaptive"}
    assert provider.tokens_in == 18 and provider.tokens_out == 2
    assert provider.cost == pytest.approx(96 / 1e6)
    assert cost("unknown", 1, 1) is None
    assert cost("claude-haiku-5-5", 100001, 1) == pytest.approx(50003 / 1e6)
    history = [
        {"role": "user", "content": "goal"},
        {"role": "assistant", "content": "old" * 50},
        provider.format_assistant_message(result),
    ]
    provider.add_tool_results_to_messages(history, [provider.format_tool_result("id", "ok")])
    await db.init_db()
    await db.save_agent_state("history", history)
    restored = await db.load_agent_state("history")
    assert restored[2]["content"] == blocks
    kept = _prune_messages(restored, 20)
    assert kept[1]["content"] == blocks[1:] and kept[2] == history[-1]
    assert restored == history


@pytest.mark.parametrize("reason", ["refusal", "max_tokens", "pause_turn"])
def test_no_partial_tools(reason):
    from types import SimpleNamespace

    provider = make_anthropic_provider()
    provider.model = "claude-haiku-5-5"
    create = provider.client.messages.create
    create.return_value = SimpleNamespace(
        content=[{"type": "tool_use"}], stop_reason=reason, stop_details={"category": "safety"}
    )
    response = provider.chat("fixed", [], [])
    assert not response.tool_calls
    assert "fallbacks" not in create.call_args.kwargs
    if reason == "refusal":
        assert "safety" in response.thinking
