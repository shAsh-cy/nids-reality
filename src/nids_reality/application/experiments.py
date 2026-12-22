"""Runs every model on every split scheme and seed."""

import logging
import time
from collections.abc import Sequence

from nids_reality.domain.evaluation import EvaluationResult, Metrics, RunKey
from nids_reality.domain.samples import Split
from nids_reality.ports.model import Detector, DetectorFactory
from nids_reality.ports.result_store import ResultStore
from nids_reality.ports.split_strategy import SplitStrategy

log = logging.getLogger(__name__)


class ExperimentRunner:
    """Tunes on validation data once per split, then evaluates every seed."""

    def __init__(
        self, factories: Sequence[DetectorFactory], store: ResultStore, target_fpr: float
    ) -> None:
        self._factories, self._store, self._fpr = factories, store, target_fpr
        self._chosen: dict[tuple[str, str], str] = {}

    def run(self, strategy: SplitStrategy, seeds: Sequence[int]) -> None:
        """Evaluate every factory on every split and seed, skipping stored runs."""
        for seed in seeds:
            for split in strategy.splits(seed):
                for factory in self._factories:
                    key = _key(split, factory.name, seed)
                    if not self._store.has(key):
                        self._store.add(self._evaluate(split, factory, key))

    def _evaluate(self, split: Split, factory: DetectorFactory, key: RunKey) -> EvaluationResult:
        candidate = self._tune(split, factory, key.seed)
        detector, fit_seconds = _fit(factory, candidate, key.seed, split)
        started = time.perf_counter()
        scores = detector.score(split.test)
        score_seconds = time.perf_counter() - started
        metrics = Metrics.compute(
            split.validation, detector.score(split.validation), split.test, scores, self._fpr
        )
        log.info(
            "evaluated %s %s seed=%d f1=%.3f", split.name, key.model, key.seed, metrics.macro_f1
        )
        return EvaluationResult(
            key, metrics, len(split.train), len(split.test), candidate, fit_seconds, score_seconds
        )

    def _tune(self, split: Split, factory: DetectorFactory, seed: int) -> str:
        slot = (split.name, factory.name)
        if len(factory.candidates) == 1:
            return factory.candidates[0]
        if slot not in self._chosen:
            self._chosen[slot] = max(
                factory.candidates, key=lambda c: self._validation_f1(split, factory, c, seed)
            )
        return self._chosen[slot]

    def _validation_f1(
        self, split: Split, factory: DetectorFactory, candidate: str, seed: int
    ) -> float:
        detector, _ = _fit(factory, candidate, seed, split)
        scores = detector.score(split.validation)
        return Metrics.compute(
            split.validation, scores, split.validation, scores, self._fpr
        ).macro_f1


def _fit(
    factory: DetectorFactory, candidate: str, seed: int, split: Split
) -> tuple[Detector, float]:
    detector = factory.build(candidate, seed)
    started = time.perf_counter()
    detector.fit(split.train)
    return detector, time.perf_counter() - started


def _key(split: Split, model: str, seed: int) -> RunKey:
    return RunKey(split.scheme.value, split.train_on, split.test_on, split.held_out, model, seed)
