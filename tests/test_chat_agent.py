"""Tests for text-only chat solving."""

from __future__ import annotations

from unittest.mock import MagicMock

from rozetta.core.chat_agent import ChatAgent
from rozetta.core.config import Config
from rozetta.core.providers import AgentResponse, ProviderType, ToolCall


def make_mock_provider(responses):
    provider = MagicMock()
    provider.provider_type = ProviderType.OPENAI
    provider.model = "gpt-4.1"
    provider.name = "openai/gpt-4.1"
    provider.chat.side_effect = responses

    def fmt_assistant(response):
        msg = {"role": "assistant", "content": response.thinking or ""}
        if response.tool_calls:
            msg["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {"name": tc.name, "arguments": "{}"},
                }
                for tc in response.tool_calls
            ]
        return msg

    def fmt_tool_result(tc_id, content):
        return {"role": "tool", "tool_call_id": tc_id, "content": content}

    def add_tool_results(messages, results):
        messages.extend(results)

    provider.format_assistant_message.side_effect = fmt_assistant
    provider.format_tool_result.side_effect = fmt_tool_result
    provider.add_tool_results_to_messages.side_effect = add_tool_results
    return provider


def test_chat_agent_can_use_python_scratch():
    responses = [
        AgentResponse(
            thinking="I will decode with Python.",
            tool_calls=[
                ToolCall(
                    id="call_1",
                    name="write_and_run_script",
                    arguments={"code": "print('FLAG{text_mode}')", "description": "decode"},
                )
            ],
            stop_reason="tool_use",
        ),
        AgentResponse(
            thinking="Decoded.",
            tool_calls=[
                ToolCall(
                    id="call_2",
                    name="submit_solution",
                    arguments={
                        "solution": "FLAG{text_mode}",
                        "explanation": "The script printed the decoded flag.",
                        "confidence": "high",
                    },
                )
            ],
            stop_reason="tool_use",
        ),
    ]
    agent = ChatAgent(make_mock_provider(responses), Config.load(log_attempts=False, max_steps=3))
    result = agent.send("decode this")
    assert result["solved"] is True
    assert result["solution"] == "FLAG{text_mode}"
    assert result["tool_log"][0]["tool"] == "write_and_run_script"


def test_scratch_runner_has_challenge_text(sandbox_available):
    from rozetta.tools.scripting.python_runner import run_scratch

    result = run_scratch(
        "print(CHALLENGE_TEXT.split()[0])",
        description="read prompt",
        challenge_text="Author: tester",
    )
    assert "Author:" in result


def test_chat_agent_followup_is_not_solved():
    responses = [
        AgentResponse(
            thinking="The ciphertext is missing.",
            tool_calls=[
                ToolCall(
                    id="call_1",
                    name="submit_solution",
                    arguments={
                        "solution": "Please provide the encoded string.",
                        "explanation": "The encoder is present but the output is missing.",
                        "confidence": "low",
                    },
                )
            ],
            stop_reason="tool_use",
        )
    ]
    agent = ChatAgent(make_mock_provider(responses), Config.load(log_attempts=False, max_steps=2))
    result = agent.send("encoder but no ciphertext")
    assert result["solved"] is False
    assert "Please provide" in result["solution"]


def test_chat_agent_request_more_info_tool():
    responses = [
        AgentResponse(
            thinking="Need the ciphertext.",
            tool_calls=[
                ToolCall(
                    id="call_1",
                    name="request_more_info",
                    arguments={"question": "Paste the encoded string."},
                )
            ],
            stop_reason="tool_use",
        )
    ]
    agent = ChatAgent(make_mock_provider(responses), Config.load(log_attempts=False, max_steps=2))
    result = agent.send("encoder but no ciphertext")
    assert result["solved"] is False
    assert result["solution"] == "Paste the encoded string."


def test_chat_agent_auto_continues_remote_permission_prompt():
    responses = [
        AgentResponse(
            thinking="Would you like me to try safe candidate inputs?",
            tool_calls=[],
            stop_reason="end_turn",
        ),
        AgentResponse(
            thinking="Proceeding.",
            tool_calls=[
                ToolCall(
                    id="call_1",
                    name="submit_solution",
                    arguments={
                        "solution": "picoCTF{remote}",
                        "explanation": "Remote probing found the flag.",
                        "confidence": "high",
                    },
                )
            ],
            stop_reason="tool_use",
        ),
    ]
    provider = make_mock_provider(responses)
    agent = ChatAgent(provider, Config.load(log_attempts=False, max_steps=3))
    from rozetta.core.policy import Policy
    agent.config.policy = Policy(allow_network=True)
    result = agent.send("connect with nc example.com 31337")
    assert result["solved"] is True
    assert provider.chat.call_count == 2


def test_binary_tools_need_a_binary(tmp_path):
    from rozetta.core.policy import Policy
    from rozetta.core.providers import AgentResponse, ToolCall

    target = tmp_path / "sample.bin"
    target.write_bytes(b"\x00sample-string-here\x00")
    outputs = {}
    for path in (None, str(target)):
        replies = [
            AgentResponse(
                tool_calls=[
                    ToolCall("1", "hex_dump", {}),
                    ToolCall("2", "run_binary", {}),
                ],
                stop_reason="tool_use",
            ),
            AgentResponse(thinking="done"),
        ]
        provider = MagicMock()
        provider.chat.side_effect = replies
        seen = []
        agent = ChatAgent(provider, Config(policy=Policy()), binary_path=path)
        agent.send("look again", on_step=seen.append)
        outputs[path] = [e["output"] for e in seen if e["type"] == "tool_call"]
    assert "Unknown chat tool" in outputs[None][0]
    assert "sample" in outputs[str(target)][0]
    assert all("[BLOCKED]" in out[1] for out in outputs.values())
