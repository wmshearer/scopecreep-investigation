"""Small helpers over the ScopeCreep reasoning chain in data/reasoning.py.

This does not add new intelligence or new analytic steps. It groups and indexes the
Step and Hypothesis records already defined in data/reasoning.py so the reasoning
chain, the tradecraft grouping, the confidence calibration, and the LLM ATT&CK
capability tags can each be pulled out in one place instead of re-walking the chain by
hand.

WHAT THIS IS NOT
    Not a scoring model. It does not weigh steps against each other or produce a new
    verdict; it only reads and regroups what data/reasoning.py already states, with its
    citations intact.
"""

from __future__ import annotations

from data.reasoning import CHAIN, ACH_MATRIX, Hypothesis, Step


def steps() -> tuple[Step, ...]:
    """The 8-step reasoning chain, in order."""
    return CHAIN


def steps_by_tradecraft() -> dict[str, list[Step]]:
    """Steps grouped by their named tradecraft technique.

    Steps with no named technique (tradecraft == "") are grouped under the empty-string
    key rather than dropped, so every step in CHAIN is accounted for somewhere in the
    result.
    """
    grouped: dict[str, list[Step]] = {}
    for step in CHAIN:
        grouped.setdefault(step.tradecraft, []).append(step)
    return grouped


def ach_matrix() -> list[Hypothesis]:
    """The Analysis of Competing Hypotheses matrix for "who is ScopeCreep."."""
    return list(ACH_MATRIX)


def confidence_ladder() -> dict[int, str]:
    """Each step number mapped to its ICD 203 confidence band.

    Keyed by step number rather than by step text so the calibration can be read as a
    simple ladder: step 4's kill-chain assembly sits at "likely", while step 8's
    nation-state attribution sits at "withheld", visible side by side.
    """
    return {step.n: step.confidence for step in CHAIN}


# The LLM ATT&CK capability tags used in step 3 of the chain, each with the concrete
# prompt example the report gives and its own citation. Kept as a plain tuple of dicts,
# matching the level of structure the report itself uses (a short label plus example),
# rather than inventing a heavier taxonomy the source does not support.
_CAPABILITY_TAGS: tuple[dict[str, str], ...] = (
    {
        "tag": "LLM Aided Development",
        "example": 'Prompt troubleshooting SSL/TLS certificate handling in the loader.',
        "source": "OpenAI June 2025, p.27",
    },
    {
        "tag": "LLM-Enhanced Anomaly Detection Evasion",
        "example": "Prompt requesting PowerShell to add Windows Defender exclusions.",
        "source": "OpenAI June 2025, p.27",
    },
    {
        "tag": "LLM-Assisted Post-Compromise Activity",
        "example": (
            "Prompts for post-compromise tooling, including Telegram-based C2 "
            "alerting and SOCKS5 proxying."
        ),
        "source": "OpenAI June 2025, p.27",
    },
)


def capability_tags() -> list[dict[str, str]]:
    """The LLM ATT&CK capability categories used in step 3, each cited to the report."""
    return list(_CAPABILITY_TAGS)
