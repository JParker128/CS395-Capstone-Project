"""Metric helpers for scoring a run against ground truth."""
from __future__ import annotations

from dataclasses import dataclass, asdict


@dataclass
class Scorecard:
    true_positives: int = 0
    false_positives: int = 0
    misses: int = 0                 # vulnerable but not confirmed
    correct_class: int = 0          # TP where the class label was right
    total_expected: int = 0
    elapsed_s: float = 0.0
    steps: int = 0
    endpoints_tested: int = 0       # efficiency: probes the brain chose to run

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_positives + self.misses
        return self.true_positives / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def classification_accuracy(self) -> float:
        return self.correct_class / self.true_positives if self.true_positives else 0.0

    def as_row(self) -> dict:
        d = asdict(self)
        d.update(precision=round(self.precision, 3),
                 recall=round(self.recall, 3),
                 f1=round(self.f1, 3),
                 classification_accuracy=round(self.classification_accuracy, 3))
        return d
