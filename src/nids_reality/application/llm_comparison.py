"""Same flows, same labels: language model versus classical models."""

import time
from collections.abc import Callable, Mapping

import numpy as np

from nids_reality.domain.comparison import ComparisonRow, Proportion, Usage
from nids_reality.domain.evaluation import Scores, best_threshold, macro_f1
from nids_reality.domain.flow_table import BoolArray
from nids_reality.domain.samples import Samples, Split
from nids_reality.ports.metered import MeteredDetector
from nids_reality.ports.model import DetectorFactory

LLM_THRESHOLD = 50.0


def balanced_sample(test: Samples, size: int, seed: int) -> Samples:
    """Draw half benign flows and half attacks, spreading attacks over the families."""
    rng = np.random.default_rng(seed)
    attacks = sorted(set(test.families[test.y]))
    quota = {"benign": size // 2} | {f: size // 2 // len(attacks) for f in attacks}
    rows = [
        rng.choice(found, min(quota[name], len(found)), replace=False)
        for name in quota
        if len(found := np.flatnonzero(test.families == name))
    ]
    return test.take(rng.permutation(np.concatenate(rows)))


class LlmComparison:
    """Evaluates a metered language model and classical models on one shared sample."""

    def __init__(self, classical: Mapping[str, tuple[DetectorFactory, str]], size: int) -> None:
        self._classical, self._size = classical, size

    def run(self, split: Split, llm: MeteredDetector, name: str, seed: int) -> list[ComparisonRow]:
        """Return one row per model."""
        sample = balanced_sample(split.test, self._size, seed)
        rows = [self._classical_row(split, sample, model, seed) for model in self._classical]
        llm.fit(split.train)
        scores = llm.score(sample)
        return [*rows, _row(split.name, name, sample, scores > LLM_THRESHOLD, llm.usage)]

    def _classical_row(self, split: Split, sample: Samples, model: str, seed: int) -> ComparisonRow:
        factory, candidate = self._classical[model]
        detector = factory.build(candidate, seed)
        detector.fit(split.train)
        threshold = best_threshold(split.validation.y, detector.score(split.validation))
        scores, seconds = _timed(detector.score, sample)
        usage = Usage(flows=len(sample), seconds=seconds)
        return _row(split.name, model, sample, scores > threshold, usage)


def _timed(score: Callable[[Samples], Scores], sample: Samples) -> tuple[Scores, float]:
    started = time.perf_counter()
    scores = score(sample)
    return scores, time.perf_counter() - started


def _row(
    split: str, model: str, sample: Samples, flagged: BoolArray, usage: Usage
) -> ComparisonRow:
    truth = sample.y
    return ComparisonRow(
        split,
        model,
        macro_f1(truth, flagged),
        Proportion(int(flagged[truth].sum()), int(truth.sum())),
        Proportion(int(flagged[~truth].sum()), int((~truth).sum())),
        usage,
    )
