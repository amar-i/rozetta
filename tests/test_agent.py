"""Tests for agent loop mechanics."""

from __future__ import annotations

from unittest.mock import MagicMock

from rozetta.core.config import Config
from rozetta.core.providers import AgentResponse, ProviderType, ToolCall


def make_mock_provider(responses):
    """Create a mock LLM provider that returns pre-defined responses."""
    provider = MagicMock()
    provider.provider_type = ProviderType.OPENAI
    provider.model = "gpt-4.1"
    provider.name = "openai/gpt-4.1"

    provider.chat.side_effect = responses

    def fmt_assistant(response):
        msg = {"role": "assistant", "content": response.thinking or ""}
        if response.tool_calls:
            msg["tool_calls"] = [{"id": tc.id, "type": "function",
                                   "function": {"name": tc.name, "arguments": "{}"}}
                                  for tc in response.tool_calls]
        return msg

    def fmt_tool_result(tc_id, content):
        return {"role": "tool", "tool_call_id": tc_id, "content": content}

    def add_tool_results(messages, results):
        messages.extend(results)  # OpenAI style

    provider.format_assistant_message.side_effect = fmt_assistant
    provider.format_tool_result.side_effect = fmt_tool_result
    provider.add_tool_results_to_messages.side_effect = add_tool_results

    return provider


def test_agent_solves_simple_challenge(tmp_path):
    """Agent receives a tool call response then a submit_solution."""
    from rozetta.core.agent import RozettaAgent

    binary = tmp_path / "test.bin"
    binary.write_bytes(b"FLAG{test_flag_here}")

    responses = [
        AgentResponse(
            thinking="Let me check this binary",
            tool_calls=[ToolCall(id="call_1", name="file_info", arguments={})],
            stop_reason="tool_use",
        ),
        AgentResponse(
            thinking="Found the flag in strings",
            tool_calls=[ToolCall(id="call_2", name="submit_solution", arguments={
                "solution": "FLAG{test_flag_here}",
                "explanation": "Found in plaintext strings",
                "confidence": "high",
            })],
            stop_reason="tool_use",
        ),
    ]

    provider = make_mock_provider(responses)
    config = Config.load(log_attempts=False)

    agent = RozettaAgent(provider, config)
    events = []
    result = agent.solve(str(binary), "find the flag", on_step=events.append)

    assert result["solved"] is True
    assert result["solution"] == "FLAG{test_flag_here}"
    assert result["steps"] == 2


def test_agent_stops_when_no_tool_calls(tmp_path):
    """Agent stops gracefully when LLM returns no tool calls.

    A clear statement that information is missing should stop immediately.
    """
    from rozetta.core.agent import RozettaAgent

    binary = tmp_path / "test.bin"
    binary.write_bytes(b"binary data")

    no_tools = AgentResponse(
        thinking="I cannot determine the flag from this binary.",
        tool_calls=[],
        stop_reason="end_turn",
    )
    responses = [no_tools, no_tools, no_tools]

    provider = make_mock_provider(responses)
    config = Config.load(log_attempts=False)

    agent = RozettaAgent(provider, config)
    result = agent.solve(str(binary), "find the flag")

    assert result["solved"] is False
    assert result["steps"] == 1
    assert provider.chat.call_count == 1
    assert not result["error"]


def test_agent_respects_max_steps(tmp_path):
    """Agent stops at max_steps even if not solved."""
    from rozetta.core.agent import RozettaAgent

    binary = tmp_path / "test.bin"
    binary.write_bytes(b"binary")

    # Return file_info call repeatedly
    def endless_responses(*args, **kwargs):
        return AgentResponse(
            thinking="Let me try file_info again",
            tool_calls=[ToolCall(id="call_1", name="file_info", arguments={})],
            stop_reason="tool_use",
        )

    provider = make_mock_provider([])
    provider.chat.side_effect = endless_responses
    config = Config.load(log_attempts=False, max_steps=3)

    agent = RozettaAgent(provider, config)
    result = agent.solve(str(binary), "find the flag")

    assert result["steps"] == 3
    assert result["solved"] is False


def test_agent_handles_missing_binary():
    from rozetta.core.agent import RozettaAgent

    provider = make_mock_provider([])
    config = Config.load(log_attempts=False)

    agent = RozettaAgent(provider, config)
    result = agent.solve("/nonexistent/binary", "find the flag")

    assert result["solved"] is False
    assert "error" in result


def test_agent_emits_step_events(tmp_path):
    """on_step callback receives the right event types."""
    from rozetta.core.agent import RozettaAgent

    binary = tmp_path / "test.bin"
    binary.write_bytes(b"test")

    responses = [
        AgentResponse(
            thinking="Analyzing...",
            tool_calls=[ToolCall(id="c1", name="strings_extract", arguments={"min_length": 4})],
            stop_reason="tool_use",
        ),
        AgentResponse(
            thinking="Found it",
            tool_calls=[ToolCall(id="c2", name="submit_solution",
                                  arguments={"solution": "FLAG{x}", "explanation": "test"})],
            stop_reason="tool_use",
        ),
    ]

    provider = make_mock_provider(responses)
    config = Config.load(log_attempts=False)
    agent = RozettaAgent(provider, config)

    events = []
    agent.solve(str(binary), "find flag", on_step=events.append)

    event_types = [e["type"] for e in events]
    assert "thinking" in event_types
    assert "tool_call" in event_types
    assert "solved" in event_types
