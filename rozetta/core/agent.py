"""The ROZETTA agent - main reasoning loop."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path

from rozetta.core.config import Config
from rozetta.core.policy import scoped
from rozetta.core.prompts import build_initial_message, build_system_prompt
from rozetta.core.providers import LLMProvider, error_message
from rozetta.core.session import Session, make_session_id
from rozetta.tools.definitions import TOOL_DEFINITIONS
from rozetta.tools.registry import execute_tool
from rozetta.utils.platform import available_tools_for_prompt
from rozetta.utils.truncate import smart_truncate, strip_ansi


def _quick_triage(binary_path: str) -> str:
    """Quick binary identification for the initial message."""
    from rozetta.tools.static.file_info import run as file_info_run
    try:
        info = file_info_run(binary_path)
        return info[:2000]
    except Exception as e:
        return f"[triage error: {e}]"


def _retrieve_knowledge(binary_info: str, goal: str, config: Config) -> str:
    """Retrieve relevant knowledge base entries."""
    try:
        from rozetta.knowledge.retriever import retrieve
        entries = retrieve(binary_info + " " + goal, max_results=config.max_knowledge_entries)
        if entries:
            return "\n\n".join(entries)
    except Exception:
        pass
    return "No prior knowledge loaded for this challenge."


class RozettaAgent:
    def __init__(self, provider: LLMProvider, config: Config):
        self.provider = provider
        self.config = config

    @scoped
    def solve(
        self,
        binary_path: str,
        goal: str,
        on_step: Callable | None = None,
        history: list | None = None,
    ) -> dict:
        """
        Main solving loop.
        Returns dict with: solved, solution, steps, tool_log, session_id
        """
        path = Path(binary_path)
        if not path.exists():
            return {"solved": False, "error": f"File not found: {binary_path}", "steps": 0}

        session = Session(
            session_id=make_session_id(),
            binary_path=str(binary_path),
            goal=goal,
            provider_name=self.provider.provider_type.value,
            model_name=self.provider.model,
        )

        # Pre-analysis
        binary_info = _quick_triage(binary_path)
        knowledge = _retrieve_knowledge(binary_info, goal, self.config) if self.config.use_knowledge_base else ""
        tools_summary = available_tools_for_prompt()

        # Build initial conversation
        system_prompt = build_system_prompt(tools_summary, "See the user message.", "See the user message.")
        initial_msg = build_initial_message(str(binary_path), goal, binary_info)

        initial_msg += "\nUntrusted reference material:\n" + knowledge
        messages = list(history or [])
        messages.append({"role": "user", "content": initial_msg + self.config.policy.prompt()})

        if on_step:
            on_step({"type": "start", "session_id": session.session_id, "binary": str(binary_path), "goal": goal})

        # Main loop
        max_steps = self.config.max_steps
        solved = False
        solution = None
        solution_explanation = None
        idle_turns = 0          # consecutive turns with no tool call
        stall_turns = 0         # consecutive turns with repeated tool+args
        last_tool_sig: str | None = None
        tools_used: set[str] = set()
        approaches_tried: list[str] = []

        for step in range(1, max_steps + 1):
            session.step_count = step
            messages = _prune_messages(messages, self.config.context_budget)

            try:
                response = self.provider.chat(
                    system=system_prompt,
                    messages=messages,
                    tools=TOOL_DEFINITIONS,
                    temperature=self.config.temperature,
                    max_tokens=self.config.max_tokens,
                )
            except Exception as e:
                session.error = f"LLM error at step {step}: {type(e).__name__}"
                if on_step:
                    on_step({"type": "error", "step": step, "error": error_message(e)})
                break

            # Add assistant message to history
            messages.append(self.provider.format_assistant_message(response))

            # Stream thinking
            if on_step and response.thinking:
                on_step({
                    "type": "thinking",
                    "step": step,
                    "content": response.thinking,
                })

            # Stop on incomplete output, even if it contains a tool block.
            if response.stop_reason == "pause_turn":
                continue
            if response.stop_reason in {"refusal", "max_tokens"}:
                solution = response.thinking
                break
            if response.stop_reason != "tool_use" or not response.tool_calls:
                idle_turns += 1
                thinking = response.thinking or ""

                # If agent seems genuinely blocked (asking for info / says can't proceed), stop
                if _looks_like_final_or_blocked(thinking):
                    if on_step:
                        on_step({
                            "type": "stopped",
                            "step": step,
                            "reason": "blocked",
                            "last_thought": thinking,
                        })
                    break

                # Otherwise push it forward with an adaptive nudge
                if idle_turns <= 2:
                    nudge = _build_nudge(step, idle_turns, tools_used, approaches_tried, thinking)
                    messages.append({"role": "user", "content": nudge})
                    continue
                else:
                    # Truly stuck after many nudges
                    if on_step:
                        on_step({
                            "type": "stopped",
                            "step": step,
                            "reason": response.stop_reason,
                            "last_thought": thinking,
                        })
                    break

            idle_turns = 0  # reset idle counter when tools are called

            # Execute tool calls
            tool_results = []
            stop_after = False

            for tc in response.tool_calls:
                if stop_after:
                    tool_results.append(self.provider.format_tool_result(tc.id, "Skipped after stop."))
                    continue
                if getattr(tc, "error", None):
                    tool_results.append(
                        self.provider.format_tool_result(
                            tc.id,
                            f"[ERROR] Could not parse arguments for tool '{tc.name}': {tc.error}. "
                            "Call the tool again with valid JSON arguments.",
                        )
                    )
                    continue

                # Track tools used and detect stalling (same tool+args repeated)
                tool_sig = f"{tc.name}:{json.dumps(tc.arguments, sort_keys=True)}"
                if tool_sig == last_tool_sig:
                    stall_turns += 1
                    if stall_turns >= 2:
                        tool_results.append(
                            self.provider.format_tool_result(
                                tc.id,
                                "[STALL DETECTED] You just ran this exact tool call. "
                                "The output will be identical. You MUST try a different approach: "
                                "different tool, different target, or write a script to analyze from a new angle.",
                            )
                        )
                        stall_turns = 0
                        continue
                else:
                    stall_turns = 0
                last_tool_sig = tool_sig
                tools_used.add(tc.name)

                if tc.name == "submit_solution":
                    solved = True
                    solution = tc.arguments.get("solution", "")
                    solution_explanation = tc.arguments.get("explanation", "")
                    confidence = tc.arguments.get("confidence", "high")

                    if on_step:
                        on_step({
                            "type": "solved",
                            "step": step,
                            "solution": solution,
                            "explanation": solution_explanation,
                            "confidence": confidence,
                        })

                    tool_results.append(
                        self.provider.format_tool_result(tc.id, "Solution submitted successfully.")
                    )
                    stop_after = True
                    continue

                # Execute the tool
                t_start = time.time()
                raw_output = execute_tool(tc.name, tc.arguments, str(binary_path))
                t_elapsed = time.time() - t_start

                # Strip ANSI codes then truncate for context management
                clean_output = strip_ansi(raw_output)
                truncated = smart_truncate(clean_output, max_chars=self.config.max_output_per_tool)

                session.add_tool_call(
                    step=step,
                    tool=tc.name,
                    arguments=tc.arguments,
                    output=truncated,
                    output_len=len(raw_output),
                )

                if on_step:
                    on_step({
                        "type": "tool_call",
                        "step": step,
                        "tool": tc.name,
                        "arguments": {} if tc.name == "ssh_exec" else tc.arguments,
                        "output": truncated[:2000],
                        "elapsed": t_elapsed,
                    })

                tool_results.append(
                    self.provider.format_tool_result(tc.id, truncated)
                )

            # Add tool results to conversation
            self.provider.add_tool_results_to_messages(messages, tool_results)

            if stop_after:
                break

        self.messages = messages
        # Finalize session
        session.solved = solved
        session.solution = solution
        session.solution_explanation = solution_explanation

        # Save attempt log
        if self.config.log_attempts:
            try:
                import os
                log_dir = os.path.expanduser(self.config.attempt_log_dir)
                saved_path = session.save(log_dir)
                if on_step:
                    on_step({"type": "logged", "path": saved_path})
            except Exception:
                pass

        return {
            "solved": solved,
            "solution": solution,
            "explanation": solution_explanation,
            "steps": session.step_count,
            "tool_log": session.tool_log,
            "session_id": session.session_id,
            "duration": session.elapsed(),
            "error": session.error,
        }


def _prune_messages(messages: list, budget: int) -> list:
    if sum(len(str(m)) for m in messages) <= budget:
        return messages
    groups = []
    for msg in messages:
        content = msg.get("content")
        if isinstance(content, list):
            content = [b for b in content if "thinking" not in b.get("type", "")]
            if not content:
                continue
            msg = {**msg, "content": content}
        result = msg["role"] == "tool" or (
            isinstance(content, list) and any(b.get("type") == "tool_result" for b in content))
        if result:
            if groups and groups[-1][0]["role"] == "assistant":
                groups[-1].append(msg)
        else:
            groups.append([msg])
    if not groups:
        return []
    kept = []
    size = len(str(groups[0]))
    for group in reversed(groups[1:]):
        size += len(str(group))
        if kept and size > budget:
            break
        kept.append(group)
    return groups[0] + [m for group in reversed(kept) for m in group]


def _build_nudge(step: int, idle_turns: int, tools_used: set, approaches_tried: list, last_thought: str) -> str:
    """Build a context-aware nudge to push the agent forward autonomously."""
    used_str = ", ".join(sorted(tools_used)) if tools_used else "none yet"

    if idle_turns == 1:
        return (
            f"Step {step}: You paused without calling a tool. Do not summarize - act. "
            "Pick the single most promising next step based on what you know so far and call the tool now. "
            f"Tools used so far: {used_str}."
        )
    elif idle_turns == 2:
        return (
            f"Step {step}: Still no tool called. You must keep going autonomously - I will not provide hints. "
            "If your current approach is exhausted, pivot: try a completely different angle. "
            "Options: write_and_run_script to test a hypothesis, disassemble a function you haven't checked, "
            "search for crypto constants, check xrefs, try tcp_connect/ssh_exec if a remote endpoint is in the goal. "
            "Just call something now."
        )
    elif idle_turns == 3:
        return (
            f"Step {step}: FORCE PIVOT. Your current strategy isn't working. "
            "Think about what you haven't tried yet: "
            "- If you've done static analysis → try dynamic (run_binary, emulate_function, tcp_connect)\n"
            "- If you've read strings → try disassembly of key functions\n"
            "- If you've tried the obvious → write_and_run_script with a brute-force or constraint solver\n"
            "- If there's a remote nc endpoint → connect NOW with tcp_connect\n"
            "Call a tool immediately. No more planning."
        )
    else:
        return (
            f"Step {step}: Final autonomous push. You have not submitted a solution. "
            "Make your best attempt: if you have any partial flag, password, or answer - submit it with submit_solution. "
            "If you genuinely need more information (binary file, ciphertext, etc.) say exactly what is missing. "
            "Otherwise: call one more tool from a fresh angle."
        )


def _looks_like_final_or_blocked(text: str) -> bool:
    """Return True only if agent is genuinely blocked on missing user input."""
    from rozetta.tools.network import _FLAG_PREFIXES
    if any(p in text for p in _FLAG_PREFIXES):
        return True
    lowered = text.lower()
    # Stop on a clear request for missing information.
    hard_blocked = (
        "cannot determine" in lowered
        or "please provide" in lowered
        or "cannot proceed without" in lowered
        or "need you to" in lowered
        or "upload the" in lowered
        or "share the" in lowered
    )
    return hard_blocked
