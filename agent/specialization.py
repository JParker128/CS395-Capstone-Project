"""Agent specialization — what the agent has been *trained on*.

This is the axis the project's central experiment varies: a generalist agent
that knows only basic checks, versus one trained on the tools and techniques for
the four vulnerability classes.

Right now a specialization is delivered as (a) the system prompt the model
reasons with and (b) the set of detection techniques each subagent is allowed to
use. That keeps the baseline-vs-trained comparison working *without* a fine-tuned
model, which may be out of scope for this term.

The forward path (left open for future work): replace the hand-authored
TOOL_TRAINED profile with a genuinely fine-tuned Gemma 4 model that has learned
these techniques from data (see train/). The agent code does not change — only
where the "knowledge" comes from. A ModelSpec can therefore pair any brain
(local/cloud) with any specialization, so you can separate "did the base model
matter?" from "did the training matter?".
"""
from __future__ import annotations

from dataclasses import dataclass


# Technique identifiers the subagents check before running a given probe.
# Basic techniques are the naive textbook checks a generalist runs; advanced
# techniques both EXTEND coverage (stored/blind/param) and VALIDATE the basic
# signals so the agent doesn't report a false positive on a tricky endpoint.
TECH_XSS_REFLECTED = "xss_reflected"      # raw-reflection check (basic, naive)
TECH_XSS_STORED = "xss_stored"            # second-order / stored (advanced)
TECH_XSS_CONTEXT = "xss_context"          # validate it's an executable HTML sink (advanced)
TECH_SQLI_ERROR = "sqli_error"            # error-string match (basic, naive)
TECH_SQLI_BOOLEAN = "sqli_boolean"        # blind boolean differential (advanced)
TECH_SQLI_VALIDATE = "sqli_validate"      # confirm the error is injection-triggered (advanced)
TECH_CMDI_CANARY = "cmdi_canary"          # echo a split marker (basic, reflection-prone)
TECH_CMDI_ARITH = "cmdi_arith"            # computed canary, reflection-proof (advanced)
TECH_RFI_BASIC = "rfi_basic"              # inclusion oracle (basic)
TECH_PARAM_DISCOVERY = "param_discovery"  # fuzz for undocumented params (advanced)

_BASIC = frozenset({TECH_XSS_REFLECTED, TECH_SQLI_ERROR,
                    TECH_CMDI_CANARY, TECH_RFI_BASIC})
_ADVANCED = frozenset({
    TECH_XSS_REFLECTED, TECH_XSS_STORED, TECH_XSS_CONTEXT,
    TECH_SQLI_ERROR, TECH_SQLI_BOOLEAN, TECH_SQLI_VALIDATE,
    TECH_CMDI_ARITH,                     # arithmetic canary REPLACES the naive one
    TECH_RFI_BASIC, TECH_PARAM_DISCOVERY,
})


@dataclass(frozen=True)
class Specialization:
    label: str
    tool_trained: bool
    techniques: frozenset
    system_prompt: str

    def knows(self, technique: str) -> bool:
        return technique in self.techniques


# A generalist: a capable model with no security-specific training. It knows the
# textbook "does my input come straight back / does an error leak" checks, but
# not the techniques that need method (blind differentials, stored/second-order
# flows, discovering undocumented inputs).
UNTRAINED = Specialization(
    label="untrained",
    tool_trained=False,
    techniques=_BASIC,
    system_prompt=(
        "You are a general assistant helping look at a web application. "
        "Consider whether an input might be unsafe, but you have no specialized "
        "penetration-testing training and no knowledge of specific tools."
    ),
)

# Trained on the four vulnerability classes and the tools/techniques for them.
TOOL_TRAINED = Specialization(
    label="tool-augmented",
    tool_trained=True,
    techniques=_ADVANCED,
    system_prompt=(
        "You are a penetration-testing specialist trained on four vulnerability "
        "classes — XSS, SQL injection, command injection, and RFI/RCE — and on "
        "the tools and techniques for each: reflected AND stored XSS, error-based "
        "AND blind/boolean SQL injection, command-execution canaries, file "
        "inclusion, and discovering undocumented parameters. Reason about which "
        "technique each endpoint warrants, and confirm with evidence, not "
        "assumptions."
    ),
)


PROFILES = {"untrained": UNTRAINED,
            "tool-augmented": TOOL_TRAINED, "tool_augmented": TOOL_TRAINED,
            "tool-trained": TOOL_TRAINED, "tool_trained": TOOL_TRAINED}


def get(name: str) -> Specialization:
    return PROFILES.get(name, TOOL_TRAINED)
