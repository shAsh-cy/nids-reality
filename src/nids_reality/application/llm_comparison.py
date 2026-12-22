"""Same flows, same calibration: language model versus classical models."""

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

import numpy as np

from nids_reality.domain.comparison import ComparisonRow, Proportion, Usage
from nids_reality.domain.evaluation import Scores, balanced_f1, best_threshold, roc_auc
from nids_reality.domain.samples import Samples, Split
from nids_reality.ports.metered import MeteredDetector
from nids_reality.ports.model import Detector, DetectorFactory

_TIMED_FLOWS = 20


@dataclass(frozen=True, slots=True)
class SampleSizes:
    """How many flows the language model scores per split."""

    calibration: int
    test: int


def balanced_sample(samples: Samples, size: int, seed: int) -> Samples:
    """Draw half benign flows and half attacks, spreading attacks over the families."""
    rng = np.random.default_rng(seed)
    attacks = sorted(set(samples.families[samples.y]))
    quota = {"benign": size // 2} | {f: size // 2 // len(attacks) for f in attacks}
    rows = [
        rng.choice(found, min(quota[name], len(found)), replace=False)
        for name in quota
        if len(found := np.flatnonzero(samples.families == name))
    ]
    return samples.take(rng.permutation(np.concatenate(rows)))


class LlmComparison:
    """Scores one shared sample with a language model and with classical models.

    Every model gets its threshold from the same small calibration sample. Each classical model
    appears twice: with all features, and with only the values the language model reads.
    """

    def __init__(
        self,
        factories: Sequence[DetectorFactory],
        view: Callable[[Samples], Samples],
        sizes: SampleSizes,
    ) -> None:
        self._factories, self._view, self._sizes = factories, view, sizes

    def run(self, split: Split, llm: MeteredDetector, name: str, seed: int) -> list[ComparisonRow]:
        """Return one row per model."""
        calibration = balanced_sample(split.validation, self._sizes.calibration, seed)
        test = balanced_sample(split.test, self._sizes.test, seed)
        views = {"all features": _same, "same 14 values": self._view}
        rows = [
            self._classical(split, factory, (label, view), (calibration, test))
            for factory in self._factories
            for label, view in views.items()
        ]
        llm.fit(split.train)
        reference = llm.score(calibration)
        before = llm.usage
        scores = llm.score(test)
        return [*rows, _row(split.name, name, (calibration, reference), (test, scores),
                            llm.usage - before)]  # fmt: skip

    def _classical(
        self,
        split: Split,
        factory: DetectorFactory,
        labelled_view: tuple[str, Callable[[Samples], Samples]],
        samples: tuple[Samples, Samples],
    ) -> ComparisonRow:
        label, view = labelled_view
        calibration, test = samples
        detector = factory.build(factory.candidates[0], seed=0)
        detector.fit(view(split.train))
        reference, scores = (detector.score(view(s)) for s in (calibration, test))
        usage = _single_request_cost(detector, view(test))
        name = f"{factory.name} ({label})"
        return _row(split.name, name, (calibration, reference), (test, scores), usage)


def _same(samples: Samples) -> Samples:
    return samples


def _single_request_cost(detector: Detector, samples: Samples) -> Usage:
    """Time flows one by one, the way the language model receives them."""
    count = min(_TIMED_FLOWS, len(samples))
    started = time.perf_counter()
    for i in range(count):
        detector.score(samples.take(np.array([i])))
    return Usage(flows=count, seconds=time.perf_counter() - started)


def _row(
    split: str,
    model: str,
    calibration: tuple[Samples, Scores],
    test: tuple[Samples, Scores],
    usage: Usage,
) -> ComparisonRow:
    truth, scores = test[0].y, test[1]
    flagged = scores > best_threshold(calibration[0].y, calibration[1])
    detected = Proportion(int(flagged[truth].sum()), int(truth.sum()))
    alarms = Proportion(int(flagged[~truth].sum()), int((~truth).sum()))
    return ComparisonRow(
        split,
        model,
        roc_auc(truth, scores),
        balanced_f1(detected.value, alarms.value),
        detected,
        alarms,
        usage,
    )
