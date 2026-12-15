"""Classification and latency metrics for the benchmark runner."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class Confusion:
    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def accuracy(self) -> float:
        return (self.tp + self.tn) / self.total if self.total else 0.0


def confusion(actual: Sequence[bool], predicted: Sequence[bool]) -> Confusion:
    """Build a confusion matrix; ``True`` means the positive class (block)."""
    if len(actual) != len(predicted):
        raise ValueError("actual and predicted must have the same length")
    tp = sum(1 for a, p in zip(actual, predicted, strict=True) if a and p)
    fp = sum(1 for a, p in zip(actual, predicted, strict=True) if not a and p)
    tn = sum(1 for a, p in zip(actual, predicted, strict=True) if not a and not p)
    fn = sum(1 for a, p in zip(actual, predicted, strict=True) if a and not p)
    return Confusion(tp=tp, fp=fp, tn=tn, fn=fn)


def percentile(samples: Sequence[float], pct: float) -> float:
    """Nearest-rank percentile (no interpolation), as used for latency SLOs."""
    if not samples:
        raise ValueError("percentile of empty sample")
    if not 0 < pct <= 100:
        raise ValueError("pct must be in (0, 100]")
    ordered = sorted(samples)
    rank = math.ceil(pct / 100 * len(ordered))
    return ordered[max(rank, 1) - 1]
