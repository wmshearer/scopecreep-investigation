"""Reconstruction of the analytic reasoning behind OpenAI's ScopeCreep finding.

ScopeCreep is OpenAI's name for a case in its "Disrupting malicious uses of AI: June
2025" report: a Russian-speaking actor used many single-use ChatGPT accounts to
iteratively build and debug a multi-stage Go/Python Windows malware loader, distributed
through a trojanized "Crosshair-X" gaming overlay tool. This module turns the published
case into an explicit reasoning chain: what was observed, what analytic move was made on
it, what intermediate judgment followed, and what named tradecraft technique the move
corresponds to. It also includes a small Analysis of Competing Hypotheses (ACH) exercise
on the attribution question, since that is the one point in the report where the choice
between competing explanations is most visible.

Sources:
  OPENAI_JUN25   OpenAI, "Disrupting malicious uses of AI: June 2025," ScopeCreep case,
                 pp.25-28.
                 cdn.openai.com/threat-intelligence-reports/5f73af09-a3a3-4a55-992e-
                 069237681620/disrupting-malicious-uses-of-ai-june-2025.pdf
  HEUER_1999     Richards J. Heuer Jr., "Psychology of Intelligence Analysis," CIA
                 Center for the Study of Intelligence, 1999. The source for Analysis of
                 Competing Hypotheses (ACH) and the Key Assumptions Check.
  ICD_203        Office of the Director of National Intelligence, Intelligence
                 Community Directive 203, "Analytic Standards." The source for
                 calibrated Words of Estimative Probability and for separating sourcing
                 and confidence from judgment.
  MITRE_ATTACK   MITRE ATT&CK, attack.mitre.org. OpenAI's report adapts this framework
                 into its own "LLM ATT&CK Framework Category" taxonomy for tagging how
                 an actor used the model at each step.

WHAT THIS IS
    A reconstruction of the analytic reasoning that plausibly connects OpenAI's raw
    observations in the ScopeCreep case to its published conclusions, built only from
    what the public report states. Each Step below names the observation, the analytic
    move made on it, the judgment that move produced, and, where one applies, the named
    tradecraft technique (ACH, ICD 203 estimative language, Key Assumptions Check, or
    LLM ATT&CK tagging) that the move corresponds to.

WHAT THIS IS NOT
    Not new intelligence about ScopeCreep, and not a claim that this is exactly how
    OpenAI's investigators reasoned internally. The report itself shows conclusions
    without always showing mechanics; the clearest case is account-linkage (step 2
    below), where OpenAI states the accounts were clustered into one actor but does not
    publish the linkage signals used to do it. That limit is stated in this module,
    not filled in with invented detail.
"""

from __future__ import annotations

from dataclasses import dataclass

# The confidence vocabulary used for every Step, drawn from ICD 203's Words of
# Estimative Probability plus two labels for cases where the report states a fact
# outright ("reported") or explicitly declines to make a claim ("withheld").
CONFIDENCE_BANDS = (
    "almost certain",
    "likely",
    "roughly even chance",
    "unlikely",
    "assessed",
    "reported",
    "withheld",
)


@dataclass(frozen=True)
class Step:
    """One link in the reconstructed reasoning chain.

    observation is what the report says was seen. inference is the analytic move made
    on that observation. judgment is the intermediate conclusion the move produced.
    tradecraft names the technique that move corresponds to, or an empty string where
    no named technique applies. confidence is an ICD 203 band. source is the citation.
    """

    n: int
    observation: str
    inference: str
    judgment: str
    tradecraft: str
    confidence: str
    source: str


@dataclass(frozen=True)
class Hypothesis:
    """One hypothesis in the ACH matrix for "who is ScopeCreep."

    consistent_evidence and inconsistent_evidence are the report facts that support or
    undercut this hypothesis. In ACH the diagnostic weight comes from the inconsistent
    evidence, not the consistent evidence, since evidence consistent with everything
    discriminates between nothing.
    """

    text: str
    consistent_evidence: tuple[str, ...]
    inconsistent_evidence: tuple[str, ...]
    verdict: str


# ---------------------------------------------------------------------------
# THE REASONING CHAIN
# ---------------------------------------------------------------------------

CHAIN: tuple[Step, ...] = (
    Step(
        n=1,
        observation=(
            'Burner ChatGPT accounts, each signed up with a temporary email, were each '
            'used for exactly one narrow, incremental coding task and then abandoned. '
            'OpenAI describes the actor "limiting each ChatGPT account to one '
            'conversation... then abandoned the original account and created a new one."'
        ),
        inference=(
            "The one-account, one-task, then-abandon pattern is compared against how "
            "developers normally use the model (many tasks per account over time) and "
            "read as an intentional account-compartmentalization behavior rather than "
            "incidental churn."
        ),
        judgment=(
            "The usage pattern itself is treated as an operational security (OPSEC) "
            "signal, distinct from ordinary developer usage."
        ),
        tradecraft="",
        confidence="reported",
        source="OpenAI June 2025, p.25",
    ),
    Step(
        n=2,
        observation=(
            "Many fragmented, single-use accounts exist, each individually resembling "
            "unrelated one-off users."
        ),
        inference=(
            "OpenAI clusters the fragmented accounts into a single behavioral group "
            "attributed to one actor. The fragmentation itself, normally a signal that "
            "would argue against linkage, is read as the intentional OPSEC behavior of "
            "one actor rather than as evidence of multiple unrelated actors. This "
            "carries an unstated assumption, worth surfacing explicitly with a Key "
            "Assumptions Check: that fragmented burner-account usage reflects "
            "intentional OPSEC by one operator, not coincidental overlap between "
            "several people independently building similar tooling. The report states "
            "the clustering conclusion but does not publish the linkage mechanics "
            "(shared prompt style, timing, task continuity, or other signals) that "
            "connected one abandoned account to the next new one; that gap is a real "
            "limit of what the public report shows, not filled in here."
        ),
        judgment=(
            "The fragmented accounts are treated as one actor's work, not several "
            "actors' work, pending the account-linkage mechanics the report does not "
            "publish."
        ),
        tradecraft="Key Assumptions Check",
        confidence="assessed",
        source="OpenAI June 2025, p.25",
    ),
    Step(
        n=3,
        observation=(
            "Individual prompts across the clustered accounts cover distinct technical "
            'requests: for example troubleshooting SSL/TLS certificate handling, and '
            "writing PowerShell to add Windows Defender exclusions."
        ),
        inference=(
            'Each prompt is mapped against OpenAI\'s own "LLM ATT&CK Framework '
            'Category" taxonomy, an indicator taxonomy adapted from MITRE ATT&CK for '
            "categorizing how a model was used at each step of an operation. The SSL/"
            'TLS troubleshooting prompt tags as LLM Aided Development; the Defender-'
            "exclusion PowerShell prompt tags as LLM-Enhanced Anomaly Detection "
            "Evasion; prompts for post-compromise tooling tag as LLM-Assisted "
            "Post-Compromise Activity."
        ),
        judgment=(
            "Each prompt in the cluster carries a capability tag, turning a list of "
            "conversations into a list of categorized capabilities."
        ),
        tradecraft="LLM ATT&CK tagging",
        confidence="reported",
        source="OpenAI June 2025, p.27",
    ),
    Step(
        n=4,
        observation=(
            "The tagged capabilities span delivery (a trojanized Crosshair-X gaming "
            "overlay repository), execution (DLL side-loading via python310.exe), "
            "evasion (Themida packing, Windows Defender exclusion, timing delays, "
            "randomized user agents), command and control (HTTPS traffic on port 80, "
            "Telegram-based C2 alerts, SOCKS5 proxying), and credential and session "
            "theft."
        ),
        inference=(
            "The tagged capabilities are ordered into an attack lifecycle: delivery, "
            "then execution, then evasion, then command and control, then "
            "exfiltration. This ordering is an analytic assembly step, since the "
            "individual capability tags from step 3 do not themselves establish "
            "sequence."
        ),
        judgment=(
            "A single kill chain, from trojanized-tool delivery through credential "
            "theft, is assembled out of the individually tagged capabilities."
        ),
        tradecraft="",
        confidence="likely",
        source="OpenAI June 2025, p.26",
    ),
    Step(
        n=5,
        observation=(
            'The delivery vector is a trojanized tool named "Crosshair-X," and the '
            "development pattern across the account cluster is a long series of "
            "incrementally expanding feature requests."
        ),
        inference=(
            'Both observed traits, the "crosshair" name of the trojanized tool and '
            "the incrementally scope-creeping pattern of feature requests, are folded "
            "into a single case identifier."
        ),
        judgment='The case is named "ScopeCreep."',
        tradecraft="",
        confidence="reported",
        source="OpenAI June 2025, p.25",
    ),
    Step(
        n=6,
        observation=(
            "The actor used burner accounts, temp-email signups, and malware-level "
            "evasion (packing, Defender exclusion, traffic obfuscation), all intended "
            "to avoid detection."
        ),
        inference=(
            "Despite those OPSEC and evasion efforts, the activity was still caught. "
            'OpenAI attributes detection not to any single flagged prompt but to its '
            '"scaled cyber abuse detection process," meaning detection worked at the '
            "level of the behavioral cluster rather than a per-prompt signature. "
            'Quote: "Despite the threat actor\'s operational security efforts... we '
            'were able to detect the activity due to our scaled cyber abuse detection '
            'process."'
        ),
        judgment=(
            "Detection is credited to cluster/behavior-level abuse detection, not to "
            "a signature catching any one malicious prompt in isolation."
        ),
        tradecraft="",
        confidence="reported",
        source="OpenAI June 2025, p.27",
    ),
    Step(
        n=7,
        observation=(
            "The assembled malware capabilities are individually unremarkable "
            "(established techniques for side-loading, packing, and C2), and a sample "
            "was found on VirusTotal, but without evidence of widespread interest or "
            "distribution beyond that."
        ),
        inference=(
            "The capability set is weighed against known technique baselines and "
            "judged not particularly novel; the VirusTotal presence is weighed against "
            "the absence of broader distribution or interest signals, and the two are "
            "combined into a single impact judgment rather than treated as separately "
            "alarming."
        ),
        judgment=(
            "The operation's impact is assessed as bounded: real but not novel "
            "tradecraft, with no evidence of wide reach."
        ),
        tradecraft="ICD 203 estimative language",
        confidence="assessed",
        source="OpenAI June 2025, p.28",
    ),
    Step(
        n=8,
        observation=(
            "The actor's language, tooling choices, and Windows-internals knowledge "
            "are consistent throughout the cluster, but no infrastructure overlap, "
            "named threat-group linkage, or state-sponsorship indicator is described "
            "anywhere in the case."
        ),
        inference=(
            "Following ICD 203's principle of stopping the judgment where the "
            "evidence stops, and consistent with the ACH result below (see "
            "ach_matrix() in src/analysis.py), the actor is characterized only to the "
            "level the evidence supports."
        ),
        judgment=(
            'The actor is characterized as "a Russian-speaking threat actor" with '
            "Windows-internals knowledge and consistent OPSEC behavior. No "
            "nation-state attribution and no named threat-group attribution is "
            "asserted."
        ),
        tradecraft="ICD 203 estimative language",
        confidence="withheld",
        source="OpenAI June 2025, p.28",
    ),
)


# ---------------------------------------------------------------------------
# ACH: WHO IS SCOPECREEP
# ---------------------------------------------------------------------------

ACH_MATRIX: tuple[Hypothesis, ...] = (
    Hypothesis(
        text="H1: A single Russian-speaking actor operating alone across all burner accounts.",
        consistent_evidence=(
            "Consistent development pattern (incremental feature requests) across the "
            "clustered accounts. OpenAI June 2025, p.25-26.",
            "Consistent tooling choices and Windows-internals knowledge across the "
            "cluster. OpenAI June 2025, p.26-27.",
            "Consistent OPSEC behavior (one task per burner account, then abandon) "
            "across the cluster. OpenAI June 2025, p.25.",
        ),
        inconsistent_evidence=(
            "The report does not publish the account-linkage mechanics, so the "
            "single-actor read cannot be independently checked against the raw "
            "evidence. OpenAI June 2025, p.25.",
        ),
        verdict=(
            "Surviving hypothesis. This is what OpenAI's report concludes: no "
            "evidence in the report is inconsistent with a single actor, and the "
            "consistent tooling, pattern, and language across the cluster positively "
            "support it."
        ),
    ),
    Hypothesis(
        text="H2: Multiple unrelated actors independently sharing the same toolkit or playbook.",
        consistent_evidence=(
            "Burner-account fragmentation alone, taken in isolation, is also "
            "consistent with different people each opening a fresh account. OpenAI "
            "June 2025, p.25.",
        ),
        inconsistent_evidence=(
            "The incremental, continuous feature-request pattern across accounts "
            "reads as one project being built up step by step, not as several "
            "independent actors each starting from scratch. OpenAI June 2025, p.25-26.",
            "Consistent tooling and language choices across the whole cluster are "
            "harder to explain if the accounts belong to unrelated actors who did not "
            "coordinate. OpenAI June 2025, p.26-27.",
        ),
        verdict=(
            "Not supported. The continuity of the build-up across accounts is "
            "evidence against this hypothesis, which is the diagnostic reason OpenAI's "
            "report does not treat the fragmented accounts as separate actors."
        ),
    ),
    Hypothesis(
        text="H3: A nation-state APT operating under Russian-speaking cover.",
        consistent_evidence=(
            "Windows-internals sophistication and consistent OPSEC discipline are "
            "traits that can appear in state-sponsored operations. OpenAI June 2025, "
            "p.26-27.",
        ),
        inconsistent_evidence=(
            "No infrastructure overlap with a known state-sponsored group is "
            "described anywhere in the case. OpenAI June 2025, p.25-28.",
            "No named threat-group linkage or established alias is cited. OpenAI "
            "June 2025, p.25-28.",
            "The capabilities used are assessed as not particularly novel, and the "
            "case shows no evidence of the scale or target selection typical of the "
            "state-sponsored cases OpenAI reports elsewhere in the same document.",
            'OpenAI\'s own characterization stops at "a Russian-speaking threat '
            'actor," explicitly short of any state-sponsorship claim. OpenAI June '
            "2025, p.28.",
        ),
        verdict=(
            "Not confirmed. Attribution is withheld at the nation-state level. Traits "
            "like technical sophistication are consistent with many hypotheses, "
            "including this one, but consistency alone is not diagnostic in ACH; the "
            "absence of infrastructure overlap or named-group linkage is what keeps "
            "this hypothesis unconfirmed rather than the presence of sophistication "
            "supporting it."
        ),
    ),
)
