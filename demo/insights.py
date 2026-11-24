"""System-level insights for the three pen-testing approaches.

The scorecard answers "what does each find?". This answers "what does each
*mean* to run?" — the systems-engineering trade-offs that decide where each
approach actually fits: where the target data goes, what it costs, whether it
works offline, and its detection ceiling.

    python -m demo.insights
"""
from __future__ import annotations

from demo import ui

# Each row: (property, local-untrained, local-tool-trained, cloud-untrained),
# with a verdict tag per cell: "good" | "bad" | "warn" | "" (neutral).
ROWS = [
    ("Where it runs",
     ("On device", ""), ("On device", ""), ("Third-party cloud", "")),
    ("Target data leaves machine",
     ("No", "good"), ("No", "good"), ("Yes — endpoints + responses", "bad")),
    ("Works offline / air-gapped",
     ("Yes", "good"), ("Yes", "good"), ("No — needs internet", "bad")),
    ("Marginal cost per run",
     ("Free (local compute)", "good"), ("Free (local compute)", "good"),
     ("Per-token API billing", "warn")),
    ("Reasoning latency",
     ("Slow (local)", "warn"), ("Slow (local)", "warn"), ("Fast per call + RTT", "good")),
    ("Detection ceiling (recall)*",
     ("Basic only · 0.50", "bad"), ("Full · 1.00", "good"), ("Basic only · 0.50", "bad")),
    ("Probing efficiency",
     ("Unfocused", "warn"), ("Focused", "good"), ("Focused", "good")),
    ("Who controls the model",
     ("You", "good"), ("You", "good"), ("Vendor", "warn")),
]

TAKEAWAYS = [
    "Detection is set by which TOOLS the agent can use, not location or model "
    "size — both basic brains share the same 0.50 ceiling; only the "
    "tool-augmented agent reaches 1.00.",
    "The local path keeps the whole engagement on-device: nothing about the "
    "target leaves the machine — a real advantage for sensitive security work.",
    "The cloud's edge is latency, not detection: it reasons fast but can't run a "
    "technique it was never given, and it ships target data off-box to do it.",
    "Best fit: a tool-augmented LOCAL agent — on-device privacy, zero marginal "
    "cost, and the full detection ceiling.",
]

_COLOR = {"good": "green", "bad": "red", "warn": "yellow", "": None}


def _cell(value_tag: tuple[str, str]) -> str:
    value, tag = value_tag
    color = _COLOR.get(tag)
    return ui.c(value, color) if color else value


def main() -> None:
    print()
    print(ui.banner("System-level insights — three pen-testing approaches",
                    "What each approach MEANS to run, beyond what it finds"))
    print()

    headers = ["Property", "Local · basic", "Local · tool-augmented", "Cloud · basic"]
    rows = [[r[0], _cell(r[1]), _cell(r[2]), _cell(r[3])] for r in ROWS]
    print(ui.table(headers, rows, aligns=["left", "left", "left", "left"]))
    print()
    print(ui.c("  Takeaways", "bold"))
    for t in TAKEAWAYS:
        wrapped = _wrap(t, 92)
        print(ui.c("   • ", "cyan") + wrapped)
    print()
    print(ui.c("  * recall figures are preliminary (simulated reasoning layer); "
               "real-model runs in progress.", "grey"))
    print()


def _wrap(text: str, width: int) -> str:
    out, line = [], ""
    for w in text.split(" "):
        if len(line) + len(w) + 1 > width:
            out.append(line)
            line = "     " + w
        else:
            line = (line + " " + w) if line else w
    if line:
        out.append(line)
    return "\n".join(out)


if __name__ == "__main__":
    main()
