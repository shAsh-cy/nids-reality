"""Metrics and results."""

from collections.abc import Mapping
from dataclasses import dataclass

import numpy as np
import numpy.typing as npt

from nids_reality.domain.flow_table import BoolArray
from nids_reality.domain.samples import Samples

Scores = npt.NDArray[np.float64]
MIN_FAMILY_SIZE = 20


@dataclass(frozen=True, slots=True)
class AlertRule:
    """Flags scores above a threshold and a fixed share of the scores tied with it.

    Trees give many flows the same score. Without the tie share, a detector whose top score is
    shared by more benign flows than the budget allows could flag nothing at all.
    """

    threshold: float
    tie_share: float

    @classmethod
    def for_fpr(cls, benign_scores: Scores, target: float) -> "AlertRule":
        """Return the rule that spends exactly the false-positive budget on these scores."""
        ordered = np.sort(benign_scores)[::-1]
        budget = target * len(ordered)
        threshold = ordered[min(int(budget), len(ordered) - 1)]
        above, tied = int((ordered > threshold).sum()), int((ordered == threshold).sum())
        return cls(float(threshold), min((budget - above) / tied, 1.0))

    def rate(self, scores: Scores) -> float:
        """Return the expected share of flagged flows."""
        if not len(scores):
            return float("nan")
        return float(
            (scores > self.threshold).mean() + self.tie_share * (scores == self.threshold).mean()
        )


def macro_f1(truth: BoolArray, flagged: BoolArray) -> float:
    """Average the F1 of the benign and the attack class."""

    def f1(actual: BoolArray, predicted: BoolArray) -> float:
        hits = int((actual & predicted).sum())
        total = int(actual.sum()) + int(predicted.sum())
        return 2 * hits / total if total else 0.0

    return (f1(truth, flagged) + f1(~truth, ~flagged)) / 2


def balanced_f1(tpr: float, fpr: float) -> float:
    """Return the macro-F1 that these rates give when attacks and benign flows are equally common.

    Plain macro-F1 depends on the share of attacks, which differs widely between test sets.
    """
    attack = 2 * tpr / (1 + tpr + fpr)
    benign = 2 * (1 - fpr) / (2 - fpr + 1 - tpr)
    return (attack + benign) / 2


def roc_auc(truth: BoolArray, scores: Scores) -> float:
    """Return the chance that a random attack outscores a random benign flow."""
    _, inverse, counts = np.unique(scores, return_inverse=True, return_counts=True)
    ranks = (np.cumsum(counts) - (counts - 1) / 2)[inverse]
    positives, negatives = int(truth.sum()), int((~truth).sum())
    excess = ranks[truth].sum() - positives * (positives + 1) / 2
    return float(excess / (positives * negatives))


def best_threshold(truth: BoolArray, scores: Scores) -> float:
    """Return the threshold with the best balanced macro-F1; use it on validation data only."""
    values, inverse = np.unique(scores, return_inverse=True)
    attacks = np.bincount(inverse[truth], minlength=len(values))[::-1].cumsum()[::-1]
    benign = np.bincount(inverse[~truth], minlength=len(values))[::-1].cumsum()[::-1]
    tpr, fpr = attacks / max(attacks[0], 1), benign / max(benign[0], 1)
    quality = (tpr / (1 + tpr + fpr)) + (1 - fpr) / (3 - fpr - tpr)
    best = int(np.argmax(quality))
    lower = values[best - 1] if best else values[0] - 1.0
    return float((lower + values[best]) / 2)


def rate(flagged: BoolArray) -> float:
    """Return the share of flagged flows, or NaN when there are none to judge."""
    return float(flagged.mean()) if len(flagged) else float("nan")


@dataclass(frozen=True, slots=True)
class OperatingPoint:
    """Detection and false-alarm rates at one threshold."""

    tpr: float
    fpr: float

    @classmethod
    def at(cls, truth: BoolArray, scores: Scores, rule: AlertRule) -> "OperatingPoint":
        """Measure both rates."""
        return cls(tpr=rule.rate(scores[truth]), fpr=rule.rate(scores[~truth]))


@dataclass(frozen=True, slots=True)
class Metrics:
    """Every number reported for one trained model on one test set.

    ``oracle`` picks the threshold on the test set's own benign flows (the usual paper number).
    ``deployed`` carries the threshold over from validation data, as an operator would have to.
    """

    macro_f1: float
    balanced_f1: float
    auc: float
    recall: Mapping[str, float]
    oracle: OperatingPoint
    deployed: OperatingPoint

    @classmethod
    def compute(
        cls, validation: Samples, val_scores: Scores, test: Samples, scores: Scores, fpr: float
    ) -> "Metrics":
        """Choose thresholds on validation data, then measure on the test set."""
        truth = test.y
        flagged = scores > best_threshold(validation.y, val_scores)
        deployed = AlertRule.for_fpr(val_scores[~validation.y], fpr)
        oracle = AlertRule.for_fpr(scores[~truth], fpr)
        return cls(
            macro_f1=macro_f1(truth, flagged),
            balanced_f1=balanced_f1(rate(flagged[truth]), rate(flagged[~truth])),
            auc=roc_auc(truth, scores),
            recall=_recall(test, flagged),
            oracle=OperatingPoint.at(truth, scores, oracle),
            deployed=OperatingPoint.at(truth, scores, deployed),
        )


def _recall(test: Samples, flagged: BoolArray) -> dict[str, float]:
    """Return per-family recall, leaving out families too small to judge."""
    names, counts = np.unique(test.families, return_counts=True)
    return {
        str(name): rate(flagged[test.families == name] == (name != "benign"))
        for name, count in zip(names, counts, strict=True)
        if count >= MIN_FAMILY_SIZE
    }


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
