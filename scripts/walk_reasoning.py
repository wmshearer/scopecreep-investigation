"""Render the ScopeCreep reasoning reconstruction as a plain-text analytic document.

Run with: python3 scripts/walk_reasoning.py

WHAT THIS IS NOT
    Not a new analysis. This only formats the Step and Hypothesis records already
    defined in data/reasoning.py, walking the chain in order: the 8-step reasoning
    chain first, then the ACH matrix on attribution, then a confidence-ladder summary.
"""

from __future__ import annotations

import os
import sys

# Allow running as `python3 scripts/walk_reasoning.py` from the project root without
# installing the package.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from data.reasoning import Hypothesis, Step
from src.analysis import ach_matrix, confidence_ladder, steps


def render_step(step: Step) -> None:
    print(f"STEP {step.n}: {step.observation}")
    print(f"  -> {step.inference}")
    print(f"  -> {step.judgment}")
    tradecraft = step.tradecraft if step.tradecraft else "none named"
    print(f"  [tradecraft: {tradecraft} | confidence: {step.confidence} | source: {step.source}]")
    print()


def render_hypothesis(h: Hypothesis) -> None:
    print(f"  {h.text}")
    print("    Consistent evidence:")
    for e in h.consistent_evidence:
        print(f"      - {e}")
    print("    Inconsistent evidence:")
    for e in h.inconsistent_evidence:
        print(f"      - {e}")
    print(f"    Verdict: {h.verdict}")
    print()


def render_confidence_ladder() -> None:
    ladder = confidence_ladder()
    for n in sorted(ladder):
        step = next(s for s in steps() if s.n == n)
        label = step.judgment if len(step.judgment) <= 60 else step.judgment[:57] + "..."
        print(f"  step {n} [{ladder[n]}]: {label}")
    print()


def main() -> None:
    print("=" * 70)
    print("SCOPECREEP: REASONING RECONSTRUCTION")
    print("OpenAI's June 2025 disruption report, pp.24-28")
    print("=" * 70)
    print()

    title = "REASONING CHAIN"
    print(title)
    print("-" * len(title))
    print()
    for step in steps():
        render_step(step)

    title = "ACH MATRIX: WHO IS SCOPECREEP"
    print(title)
    print("-" * len(title))
    print()
    for h in ach_matrix():
        render_hypothesis(h)

    title = "CONFIDENCE LADDER"
    print(title)
    print("-" * len(title))
    print()
    render_confidence_ladder()

    print(
        "This document reconstructs the reasoning exposed by OpenAI's public report. "
        "Where the report shows a conclusion without the underlying mechanics, most "
        "notably the account-linkage signals behind step 2's clustering, that limit is "
        "named above rather than filled in."
    )


if __name__ == "__main__":
    main()
