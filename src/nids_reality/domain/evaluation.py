"""Metrics and results."""

from collections.abc import Mapping
from dataclasses import dataclass

import numpy as np
import numpy.typing as npt

from nids_reality.domain.flow_table import BoolArray
from nids_reality.domain.samples import Samples

Scores = npt.NDArray[np.float64]


def threshold_for_fpr(benign_scores: Scores, target: float) -> float:
    """Return the lowest threshold whose false-positive rate stays at or below ``target``.

    A flow is flagged when its score is strictly greater than the threshold.
    """
    ordered = np.sort(benign_scores)[::-1]
    allowed = int(np.floor(target * len(ordered)))
    return float(ordered[min(allowed, len(ordered) - 1)])


def macro_f1(truth: BoolArray, flagged: BoolArray) -> float:
    """Average the F1 of the benign and the attack class."""

    def f1(actual: BoolArray, predicted: BoolArray) -> float:
        hits = int((actual & predicted).sum())
        total = int(actual.sum()) + int(predicted.sum())
        return 2 * hits / total if total else 0.0

    return (f1(truth, flagged) + f1(~truth, ~flagged)) / 2


def best_threshold(truth: BoolArray, scores: Scores) -> float:
    """Return the threshold with the best macro-F1; use it on validation data only."""
    candidates = np.unique(np.quantile(scores, np.linspace(0, 1, 201)))
    lowest = np.nextafter(candidates[0], -np.inf)
    options = np.concatenate([[lowest], candidates])
    return float(max(options, key=lambda t: macro_f1(truth, scores > t)))


def rate(flagged: BoolArray) -> float:
    """Return the share of flagged flows, or NaN when there are none to judge."""
    return float(flagged.mean()) if len(flagged) else float("nan")


@dataclass(frozen=True, slots=True)
class OperatingPoint:
    """Detection and false-alarm rates at one threshold."""

    tpr: float
    fpr: float

    @classmethod
    def at(cls, truth: BoolArray, scores: Scores, threshold: float) -> "OperatingPoint":
        """Measure both rates."""
        flagged = scores > threshold
        return cls(tpr=rate(flagged[truth]), fpr=rate(flagged[~truth]))


@dataclass(frozen=True, slots=True)
class Metrics:
    """Every number reported for one trained model on one test set.

    ``oracle`` picks the threshold on the test set's own benign flows (the usual paper number).
    ``deployed`` carries the threshold over from validation data, as an operator would have to.
    """

    macro_f1: float
    recall: Mapping[str, float]
    oracle: OperatingPoint
    deployed: OperatingPoint

    @classmethod
    def compute(
        cls, validation: Samples, val_scores: Scores, test: Samples, scores: Scores, fpr: float
    ) -> "Metrics":
        """Choose thresholds on validation data, then measure on the test set."""
        flagged = scores > best_threshold(validation.y, val_scores)
        deployed = threshold_for_fpr(val_scores[~validation.y], fpr)
        oracle = threshold_for_fpr(scores[~test.y], fpr)
        recall = {
            str(f): rate(flagged[test.families == f] == (f != "benign"))
            for f in np.unique(test.families)
        }
        return cls(
            macro_f1=macro_f1(test.y, flagged),
            recall=recall,
            oracle=OperatingPoint.at(test.y, scores, oracle),
            deployed=OperatingPoint.at(test.y, scores, deployed),
        )


@dataclass(frozen=True, slots=True)
class RunKey:
    """Identity of one experiment run."""

    scheme: str
    train_on: str
    test_on: str
    held_out: str
    model: str
    seed: int


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    """One run with its measurements and cost."""

    key: RunKey
    metrics: Metrics
    train_size: int
    test_size: int
    candidate: str
    fit_seconds: float
    score_seconds: float
