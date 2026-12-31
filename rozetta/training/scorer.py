"""Scoring helpers for ROZETTA evaluation runs."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Score:
    correct: bool
    partial: bool
    score: float
    reason: str


def score_submission(submitted: str | None, expected: str | None) -> Score:
    submitted_norm = (submitted or "").strip()
    expected_norm = (expected or "").strip()
    if not expected_norm:
        return Score(False, False, 0.0, "No expected answer available")
    if not submitted_norm:
        return Score(False, False, 0.0, "No solution submitted")
    if submitted_norm == expected_norm:
        return Score(True, False, 1.0, "Exact match")
    # One flag inside a sentence is an answer. Several flags are a guess.
    submitted_flags = set(re.findall(r"[A-Za-z0-9_]+\{[^}\n]+\}", submitted_norm))
    if submitted_flags == {expected_norm}:
        return Score(True, False, 1.0, "Exact flag found in submission")
    if expected_norm.lower() in submitted_norm.lower():
        return Score(False, True, 0.75, "Expected answer appears in submission")

    return Score(False, False, 0.0, "Submitted answer did not match expected answer")
