"""Evaluation report generation."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def build_report(results: list[dict[str, Any]], provider: str, model: str | None = None) -> dict[str, Any]:
    total = len(results)
    correct = sum(1 for item in results if item.get("correct"))
    partial = sum(1 for item in results if item.get("partial"))
    solved = sum(1 for item in results if item.get("solved"))
    avg_steps = sum(item.get("steps", 0) for item in results) / total if total else 0.0
    avg_duration = sum(item.get("duration", 0.0) for item in results) / total if total else 0.0
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "provider": provider,
        "model": model,
        "total": total,
        "solved": solved,
        "correct": correct,
        "partial": partial,
        "score": correct / total if total else 0.0,
        "average_steps": avg_steps,
        "average_duration_seconds": avg_duration,
        "results": results,
    }


def save_report(report: dict[str, Any], path: str | Path) -> str:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return str(path)


def render_text_summary(report: dict[str, Any]) -> str:
    total = report.get("total", 0)
    correct = report.get("correct", 0)
    partial = report.get("partial", 0)
    score = report.get("score", 0.0) * 100
    return (
        f"ROZETTA eval: {correct}/{total} correct, "
        f"{partial} partial, score {score:.1f}%, "
        f"avg steps {report.get('average_steps', 0.0):.1f}"
    )
