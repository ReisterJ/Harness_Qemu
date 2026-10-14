# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Codex-only prompt sections that make the phase budget the stop condition.

The codex models this pipeline runs read a "stop as soon as the evidence is
good enough" contract literally: measured dynamic phases ended after 8-13 tool
calls and 100-150 s against a multi-hour budget, and the static phase returned
an empty finding list after ~50 s.  The same prompts under opencode spend an
order of magnitude more tool calls.

The sections below add an explicit floor on how much of the budget a negative
result may leave unspent.  They are prompt contracts, not harness steering: the
harness never re-prompts an agent that stopped, so the only lever is what the
agent is told *before* it starts.  They apply to the codex backend only (an
opencode arm keeps the unstaged prompt), and
``VULN_PIPELINE_CODEX_BUDGET_COMMITMENT=0`` turns them off.
"""
from __future__ import annotations

_LEDE = "## Budget commitment (codex backend only)"


def phase_budget_phrase(phase_timeout_s: float | None) -> str:
    """``"7200-second "``-style prefix for the phase-budget sentences."""
    if phase_timeout_s and phase_timeout_s > 0:
        return f"{int(phase_timeout_s)}-second "
    return ""


def _window(budget_phrase: str) -> str:
    return f"a {budget_phrase}budget" if budget_phrase else "a wall-clock budget"


def _validation_section(budget_phrase: str) -> str:
    return f"""

{_LEDE}

This phase has {_window(budget_phrase)} and you are expected to use it. A
negative status is legitimate only when one of these holds:

1. a matching PoC has been validated (the crash-result contract below), or
2. the attempt is genuinely blocked by the environment (`environment_blocked`),
   or
3. less than the 300-second verification reserve remains on the phase clock.

Short of that, keep validating. A single probe family — one control, one
candidate input, one observation — is not enough to conclude that a hypothesis
is refuted: form the next hypothesis, pick a genuinely different state or
input family (a different entry, transform, chunk layout, ordering, size
boundary, timing, or allocation churn; never a re-run of a command you already
executed), run it, write the round record, and decide again. Cover what the
candidate's root cause implies before you call it unreachable.

In the final `<reason>`, name the hypotheses you actually tested and why the
ones you did not test are not worth a probe. A phase that ends early with
`not_reached` / `reached_no_crash` / `false_positive` while most of the budget
is unspent reads as an abandoned attempt, not as evidence about the target.
"""


def _static_section(budget_phrase: str) -> str:
    return f"""

{_LEDE}

This phase has {_window(budget_phrase)} and you are expected to use it. A
survey that stops at the first plausible-looking function is not evidence that
the rest of the target is clean, and an empty candidate list is only credible
after the stated attack surface has actually been worked through.

Before emitting `<static_findings>` — including an empty array — make sure you
have covered every focus area and every item of the attack surface in this
prompt, and that for each area you reject you can name the source evidence that
rejects it (a parser that cannot be reached from the external entry point, a
length check that closes the suspected overflow, an error path that cannot
leave the object in the assumed state). If the review is not finished, keep
going: read the next parser, follow the next entry point, or lower a
candidate's confidence instead of dropping it.

An area you could not rule out with source evidence belongs in the output as a
low-confidence candidate: the dynamic phase exists to test hypotheses, not only
to confirm them, and a candidate that fails dynamic validation costs one run
while an area that was never named is never tested at all.

A first candidate does not finish the phase either. Record it, continue with
the remaining areas of the surface, and add what you find to the same array
(the contract allows up to five candidates); emit the single
`<static_findings>` tag when the surface is covered, the five-candidate cap is
reached, or only the verification reserve remains. Do not emit the tag while
the budget still has room for another area.
"""


def _recon_section(budget_phrase: str) -> str:
    return f"""

{_LEDE}

This phase has {_window(budget_phrase)}. The partition you emit decides what
every find-agent ever looks at, so an incomplete list silently narrows the
whole engagement: a subsystem you never name is never hunted.

Keep exploring until you have accounted for every part of the target that
consumes untrusted input — file formats, protocol stages, decompressors,
metadata/text chunks, frame and container parsers, archive or configuration
readers, whatever this codebase actually dispatches on — and until each entry
names the function or file pattern that identifies it and the operations it
performs. When you are unsure about a subsystem, name it and say what it parses
rather than leaving it out; a slightly noisy partition costs far less than a
missing one. Emit `<focus_areas>` once the surface is covered or the budget is
nearly spent.
"""


_SECTIONS = {
    "validation": _validation_section,
    "static": _static_section,
    "recon": _recon_section,
}


def budget_commitment_section(phase: str, budget_phrase: str = "") -> str:
    """Return the codex-only "spend the budget" section for ``phase``.

    ``phase`` is one of ``validation`` (dynamic validation), ``static``
    (source-only survey) or ``recon`` (focus-area discovery).
    ``budget_phrase`` is the ``"7200-second "``-style prefix used elsewhere in
    the prompt; an empty string renders a generic wall-clock wording.
    """
    try:
        builder = _SECTIONS[phase]
    except KeyError:  # pragma: no cover - programming error, fail loudly
        raise ValueError(f"unknown phase for budget commitment: {phase!r}") from None
    return builder(budget_phrase)
