# Reproducing the ScopeCreep Investigation

A reconstruction of the investigative reasoning behind OpenAI's ScopeCreep finding, built
only from the public report. The interesting part of a disruption report is not the verdict.
It is the chain that gets you there: what was observed, what analytic move was made on it,
what intermediate judgment followed, and where the analyst chose to stop. This project lays
that chain out step by step, names the analytic tradecraft at each move, and attaches a
calibrated confidence level, so the reasoning can be read and checked rather than taken on
faith.

ScopeCreep is OpenAI's name for a case in its June 2025 report: a Russian-speaking actor used
many single-use ChatGPT accounts to iteratively build and debug a multi-stage Windows malware
loader, delivered through a trojanized Crosshair-X gaming overlay tool.

## The reasoning chain

Eight steps, from the first raw observation to the final withheld judgment. Each names the
tradecraft technique it uses and carries an ICD 203 confidence band.

1. The one-account, one-task, then-abandon usage pattern is read as an OPSEC signal.
2. The fragmented accounts are clustered into one actor. A Key Assumptions Check surfaces the
   unstated assumption, and the account-linkage mechanics the report does not publish are
   named as a real gap, not filled in.
3. Each prompt is tagged to a capability using OpenAI's own LLM ATT&CK category taxonomy.
4. The tagged capabilities are assembled into a kill chain (delivery, execution, evasion,
   command and control, exfiltration).
5. The operation is named ScopeCreep, from the crosshair tool and the scope-creeping requests.
6. Detection is attributed to a scaled cyber-abuse process, not a signature, despite the
   actor's OPSEC.
7. Impact is bounded: the capabilities are judged not particularly novel, and VirusTotal
   presence is weighed against the absence of wide distribution.
8. Attribution is held at "a Russian-speaking threat actor." No nation-state or named group is
   asserted. The judgment stops where the evidence stops.

## The competing-hypotheses check

The attribution question is worked as a small Analysis of Competing Hypotheses (Heuer, 1999).
Three hypotheses are tested against the report's evidence: a single Russian-speaking actor,
several unrelated actors sharing a toolkit, and a nation-state group. The diagnostic weight
sits on the inconsistent evidence, per the method. The single-actor hypothesis survives; the
nation-state hypothesis stays unconfirmed, because technical sophistication is consistent with
many explanations and consistency alone does not discriminate. What would have confirmed it,
infrastructure overlap or named-group linkage, is absent from the report.

## The analytic tradecraft

The project uses the real terms of art, correctly attributed:

- Analysis of Competing Hypotheses (ACH), from Heuer's "Psychology of Intelligence Analysis"
  (CIA, 1999).
- Intelligence Community Directive 203 (ODNI), for calibrated words of estimative probability
  and for keeping sourcing and confidence separate from the judgment.
- Key Assumptions Check, for surfacing the unstated assumption in the clustering step.
- MITRE ATT&CK, which OpenAI adapts into its own LLM ATT&CK category taxonomy for the tagging.

## What this is and is not

It is a reconstruction of the reasoning the public report exposes. It is not new intelligence
about ScopeCreep, and it is not a claim that this is exactly how OpenAI's investigators reasoned
internally. Where the report shows a conclusion without the mechanics behind it, most clearly
the account-linkage signals in step 2, that gap is named rather than invented. Every step cites
the report by page.

## Sources

Primary: OpenAI, "Disrupting malicious uses of AI: June 2025," the ScopeCreep case, pp.25-28.
Tradecraft: Heuer (ACH, 1999) and ODNI ICD 203. Every step and hypothesis names its source.

## Running

```
python3 -m pytest                  # 13 tests, including the attribution-restraint guard
python3 scripts/walk_reasoning.py  # the reasoning chain, ACH matrix, and confidence ladder
```
