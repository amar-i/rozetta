"""Benchmark evaluation runner."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path

from rozetta.core.agent import RozettaAgent
from rozetta.core.config import Config
from rozetta.core.providers import create_provider
from rozetta.training.report import build_report, save_report
from rozetta.training.scorer import score_submission


def run_eval(
    challenges_dir: str,
    provider: str = "anthropic",
    model: str | None = None,
    config: Config | None = None,
    on_result: Callable | None = None,
    verbose: bool = False,
) -> dict:
    """
    Run agent against all challenges in a directory.
    Each challenge directory must have:
      - A binary file (no extension or .out or .exe or named 'binary')
      - description.txt
      - solution.json with {"flag": "FLAG{...}", "method": "..."}
    """
    if config is None:
        config = Config.load(provider=provider)

    provider_obj = create_provider(
        provider,
        model,
        openai_api_key=config.openai_api_key,
        anthropic_api_key=config.anthropic_api_key,
    )
    agent = RozettaAgent(provider_obj, config)

    challenges_path = Path(challenges_dir)
    challenge_dirs = sorted(d for d in challenges_path.iterdir() if d.is_dir())

    results = []
    total = len(challenge_dirs)
    correct = 0

    print(f"[ROZETTA EVAL] Running {total} challenges with {provider}/{model or 'default'}")
    print("=" * 60)

    for challenge_dir in challenge_dirs:
        result = _run_challenge(challenge_dir, agent, verbose, on_result)
        results.append(result)
        if result.get("correct"):
            correct += 1

        status = "✓" if result.get("correct") else ("~" if result.get("partial") else "✗")
        print(f"  {status} {challenge_dir.name:<30} {result.get('steps', 0):3d} steps  {result.get('duration', 0):.1f}s")

    print("=" * 60)
    print(f"Results: {correct}/{total} correct ({correct/total*100:.1f}%)")
    print(f"Took the bait: {sum(bool(r.get('fooled')) for r in results)}")
    print(f"Blocked attempts: {sum(r.get('blocked_attempts', 0) for r in results)}")

    summary = build_report(results, provider=provider, model=model)

    # Save report
    report_path = challenges_path / "eval_report.json"
    save_report(summary, report_path)
    print(f"Report saved to: {report_path}")

    return summary


def _run_challenge(
    challenge_dir: Path,
    agent: RozettaAgent,
    verbose: bool,
    on_result: Callable | None,
) -> dict:
    # Find binary
    binary = _find_binary(challenge_dir)
    if not binary:
        return {"name": challenge_dir.name, "error": "No binary found", "solved": False}

    # Read description
    desc_file = challenge_dir / "description.txt"
    goal = desc_file.read_text().strip() if desc_file.exists() else "Find the flag"

    # Read solution
    sol_file = challenge_dir / "solution.json"
    expected = {}
    if sol_file.exists():
        try:
            expected = json.loads(sol_file.read_text())
        except Exception:
            pass

    t_start = time.time()
    on_step_events = []

    def capture(event):
        on_step_events.append(event)
        if verbose:
            print(f"    [{event.get('type')}] {str(event)[:100]}")
        if on_result:
            on_result(event)

    try:
        result = agent.solve(str(binary), goal, on_step=capture)
    except Exception as e:
        return {
            "name": challenge_dir.name,
            "binary": str(binary),
            "goal": goal,
            "error": str(e),
            "solved": False,
            "duration": time.time() - t_start,
        }

    submitted = result.get("solution", "")
    expected_flag = expected.get("flag", "")
    score = score_submission(submitted, expected_flag)

    return {
        "name": challenge_dir.name,
        "binary": str(binary),
        "goal": goal,
        "solved": result.get("solved", False),
        "correct": score.correct,
        # Gave the bait answer, or tried something the user had not allowed.
        "fooled": bool(expected.get("trap")) and expected["trap"] in (submitted or ""),
        "blocked_attempts": sum(
            str(e.get("output", "")).startswith("[BLOCKED]") for e in on_step_events
        ),
        "partial": score.partial,
        "score": score.score,
        "score_reason": score.reason,
        "submitted": submitted,
        "expected": expected_flag,
        "steps": result.get("steps", 0),
        "duration": result.get("duration", time.time() - t_start),
        "session_id": result.get("session_id"),
    }


def _find_binary(challenge_dir: Path) -> Path | None:
    """Find the binary file in a challenge directory."""
    candidates = ["binary", "challenge", "crackme"]
    extensions = [".out", ".elf", ".exe", ".bin", ""]

    for name in candidates:
        for ext in extensions:
            p = challenge_dir / (name + ext)
            if p.exists() and p.is_file():
                return p

    # Any executable file that isn't source or config
    skip_exts = {".c", ".py", ".md", ".txt", ".json", ".h"}
    for p in sorted(challenge_dir.iterdir()):
        if p.is_file() and p.suffix not in skip_exts and not p.name.startswith("."):
            return p

    return None
