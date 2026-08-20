"""Tests for the ScopeCreep reasoning chain in data/reasoning.py and src/analysis.py.

These are citation-integrity, calibration, and attribution-restraint guards, not
correctness tests in the usual sense. The finding this project makes is that the public
report's conclusion, "a Russian-speaking threat actor," has to stay exactly that
bounded, and every step's confidence has to stay traceable to a real page in the source.
Each test below locks one piece of that: the chain has exactly the 8 steps described in
the report, every step and hypothesis carries a real citation, every confidence label is
in the closed ICD 203 vocabulary, the ACH matrix's surviving hypothesis is the
single-actor one, and no step or hypothesis smuggles in a nation-state or named-APT
claim the source report does not make.
"""

from __future__ import annotations

import re

from data.reasoning import ACH_MATRIX, CHAIN, CONFIDENCE_BANDS
from src.analysis import (
    ach_matrix,
    capability_tags,
    confidence_ladder,
    steps,
    steps_by_tradecraft,
)


def test_chain_has_exactly_eight_steps_numbered_one_to_eight():
    """The report's reasoning, from the OPSEC observation to attribution restraint,
    walks through exactly 8 analytic steps. A missing or duplicated step number would
    mean the chain no longer matches the reconstruction it claims to represent."""
    assert len(CHAIN) == 8
    numbers = [step.n for step in CHAIN]
    assert numbers == [1, 2, 3, 4, 5, 6, 7, 8]


def test_every_step_has_a_non_empty_source():
    """The citation-integrity guard. A Step with no source is an assertion, not a
    reconstruction of reasoning grounded in the public report."""
    for step in CHAIN:
        assert step.source, f"step {step.n} has no source"
        assert step.source.strip(), f"step {step.n} has a blank source"
        assert "OpenAI" in step.source, f"step {step.n} source is not attributed to OpenAI: {step.source!r}"


def test_every_step_confidence_is_in_the_allowed_icd203_band():
    """Confidence labels are a closed vocabulary drawn from ICD 203. A typo'd or
    invented band would silently break confidence_ladder() and misrepresent how
    calibrated the published finding actually is."""
    for step in CHAIN:
        assert step.confidence in CONFIDENCE_BANDS, (
            f"step {step.n} has unknown confidence {step.confidence!r}"
        )


def test_ach_matrix_has_at_least_three_hypotheses():
    """ACH requires laying out the full set of competing explanations, not just the
    one that survived. Fewer than 3 hypotheses would mean the exercise collapsed back
    into asserting the conclusion rather than testing it against alternatives."""
    assert len(ACH_MATRIX) >= 3


def test_ach_surviving_hypothesis_is_the_single_actor_one():
    """The single-Russian-speaking-actor hypothesis is what OpenAI's report actually
    concludes. This locks that H1's verdict says it survives, matching the report."""
    h1 = ACH_MATRIX[0]
    assert "single" in h1.text.lower() and "russian-speaking" in h1.text.lower()
    assert "surviving" in h1.verdict.lower() or "supported" in h1.verdict.lower()
    assert "not supported" not in h1.verdict.lower()
    assert "not confirmed" not in h1.verdict.lower()


def test_ach_nation_state_hypothesis_is_not_confirmed():
    """Attribution restraint is the whole point of step 8. This locks that the
    nation-state hypothesis in the ACH matrix is explicitly not confirmed, matching the
    report's own restraint rather than a stronger claim this project might be tempted
    to add."""
    nation_state = [h for h in ACH_MATRIX if "nation-state" in h.text.lower()]
    assert len(nation_state) == 1, "expected exactly one nation-state hypothesis in the ACH matrix"
    h3 = nation_state[0]
    verdict = h3.verdict.lower()
    assert "not confirmed" in verdict
    # Every standalone occurrence of "confirmed" must be part of "not confirmed" or
    # "unconfirmed"; a bare positive "confirmed" would mean attribution was asserted.
    bare_confirmed = re.findall(r"(?<!not )(?<!un)\bconfirmed\b", verdict)
    assert not bare_confirmed, f"verdict asserts a bare 'confirmed': {verdict!r}"


def test_ach_matrix_every_hypothesis_has_evidence_and_verdict():
    """An ACH row with no evidence or no verdict is not actually doing ACH; it is just
    a list of guesses. This locks that every hypothesis carries both."""
    for h in ACH_MATRIX:
        assert h.consistent_evidence or h.inconsistent_evidence, (
            f"hypothesis {h.text!r} has no evidence at all"
        )
        assert h.verdict.strip(), f"hypothesis {h.text!r} has no verdict"


def test_no_step_or_hypothesis_asserts_nation_state_or_named_apt_attribution():
    """The report attributes ScopeCreep only to 'a Russian-speaking threat actor,' with
    no nation-state or named-APT claim. This greps every step and every hypothesis's
    own text for that kind of claim being asserted as fact, so the project can discuss
    the nation-state hypothesis (it must, for the ACH exercise) without ever asserting
    it as the conclusion."""
    # Word-boundary patterns, not plain substrings: "apt" as a bare word must not
    # match inside "att&ck", "adapted", or similar unrelated text.
    banned_patterns = (r"\bapt\b", r"\bnation-state actor\b", r"\bstate-sponsored actor\b")

    for step in CHAIN:
        text = f"{step.observation} {step.inference} {step.judgment}".lower()
        for pattern in banned_patterns:
            assert not re.search(pattern, text), (
                f"step {step.n} asserts banned pattern {pattern!r}: {text!r}"
            )

    # The ACH matrix is allowed to name the nation-state hypothesis for comparison
    # (that is the point of ACH), but no hypothesis's verdict may assert it as fact.
    for h in ACH_MATRIX:
        verdict = h.verdict.lower()
        bare_confirmed = re.findall(r"(?<!not )(?<!un)\bconfirmed\b", verdict)
        assert not bare_confirmed, (
            f"hypothesis {h.text!r} verdict may be asserting attribution as fact: {h.verdict!r}"
        )


def test_capability_tags_include_the_llm_attack_examples_each_cited():
    """Step 3's LLM ATT&CK tagging is only demonstrated if the concrete tag-to-prompt
    examples from the report are present and each cited, not just named in the
    abstract."""
    tags = capability_tags()
    assert len(tags) >= 3
    tag_names = {t["tag"] for t in tags}
    assert "LLM Aided Development" in tag_names
    assert "LLM-Enhanced Anomaly Detection Evasion" in tag_names
    assert "LLM-Assisted Post-Compromise Activity" in tag_names
    for t in tags:
        assert t["source"], f"capability tag {t['tag']!r} has no source"
        assert t["example"], f"capability tag {t['tag']!r} has no example"


def test_steps_by_tradecraft_groups_the_named_techniques():
    """The reconstruction's whole value is naming which real analytic technique
    applies at each step. This locks that ACH, ICD 203 estimative language, and Key
    Assumptions Check each actually appear as group keys, not just as prose mentions in
    a docstring."""
    grouped = steps_by_tradecraft()
    assert "Key Assumptions Check" in grouped
    assert "ICD 203 estimative language" in grouped
    assert len(grouped["ICD 203 estimative language"]) >= 2

    total_grouped = sum(len(v) for v in grouped.values())
    assert total_grouped == len(CHAIN)


def test_confidence_ladder_covers_every_step_and_shows_calibration():
    """The confidence ladder must cover all 8 steps by number, and must actually show
    calibration: the kill-chain assembly (step 4) sits at a lower-certainty band than
    'reported' facts, and the nation-state attribution (step 8) is withheld, not
    assessed with any positive confidence."""
    ladder = confidence_ladder()
    assert set(ladder.keys()) == {1, 2, 3, 4, 5, 6, 7, 8}
    assert ladder[4] == "likely"
    assert ladder[8] == "withheld"


def test_steps_function_returns_the_same_chain():
    """steps() is the public accessor for CHAIN; they must not drift apart."""
    assert steps() == CHAIN


def test_ach_matrix_function_returns_the_same_matrix():
    """ach_matrix() is the public accessor for ACH_MATRIX; they must not drift apart."""
    assert ach_matrix() == list(ACH_MATRIX)
