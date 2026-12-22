"""The evaluation schemes."""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass

import numpy as np

from nids_reality.domain.samples import Samples, Split, SplitScheme
from nids_reality.domain.sampling import cap, partition
from nids_reality.domain.taxonomy import AttackFamily
from nids_reality.ports.split_strategy import SampleSource

_FRACTIONS = (0.6, 0.2)
_NO_TEST = (0.8, 0.2)


@dataclass(frozen=True, slots=True)
class Limits:
    """Caps that keep the study runnable on a laptop."""

    train: int = 100_000
    validation: int = 50_000
    test: int = 200_000

    def split(
        self,
        scheme: SplitScheme,
        names: tuple[str, str],
        parts: tuple[Samples, Samples, Samples],
        rng: np.random.Generator,
        held_out: str = "",
    ) -> Split:
        """Assemble a split from capped parts."""
        train, validation, test = parts
        return Split(
            scheme, names[0], names[1],
            cap(train, self.train, rng), cap(validation, self.validation, rng),
            cap(test, self.test, rng), held_out,
        )  # fmt: skip


class RandomSplit:
    """Random split inside each dataset."""

    def __init__(
        self, scheme: SplitScheme, source: SampleSource, datasets: Sequence[str], limits: Limits
    ) -> None:
        self._scheme, self._source = scheme, source
        self._datasets, self._limits = datasets, limits

    def splits(self, seed: int) -> Iterator[Split]:
        """Yield one split per dataset."""
        for name in self._datasets:
            rng = np.random.default_rng(seed)
            parts = partition(self._source.load(name), _FRACTIONS, rng)
            yield self._limits.split(self._scheme, (name, name), parts, rng)


class TemporalSplit:
    """Train on early capture days, test on later ones."""

    def __init__(
        self, source: SampleSource, first_test_day: Mapping[str, str], limits: Limits
    ) -> None:
        self._source, self._first_test_day, self._limits = source, first_test_day, limits

    def splits(self, seed: int) -> Iterator[Split]:
        """Yield one split per dataset."""
        for name, boundary in self._first_test_day.items():
            rng = np.random.default_rng(seed)
            days = self._source.load_by_day(name)
            early = Samples.concat([s for d, s in days.items() if d < boundary])
            late = Samples.concat([s for d, s in days.items() if d >= boundary])
            train, validation, _ = partition(early, _NO_TEST, rng)
            parts = (train, validation, late)
            yield self._limits.split(SplitScheme.TEMPORAL, (name, name), parts, rng)


class LeaveOneFamilyOut:
    """Hide one attack family from training and test on it."""

    def __init__(
        self, source: SampleSource, datasets: Sequence[str], limits: Limits, minimum: int = 30
    ) -> None:
        self._source, self._datasets = source, datasets
        self._limits, self._minimum = limits, minimum

    def splits(self, seed: int) -> Iterator[Split]:
        """Yield one split per dataset and sufficiently large family."""
        for name in self._datasets:
            samples = self._source.load(name)
            for family in self._families(samples):
                yield self._split(name, samples, family, seed)

    def _families(self, samples: Samples) -> list[str]:
        names, counts = np.unique(samples.families, return_counts=True)
        benign = AttackFamily.BENIGN.value
        return [
            str(n) for n, c in zip(names, counts, strict=True) if n != benign and c >= self._minimum
        ]

    def _split(self, name: str, samples: Samples, family: str, seed: int) -> Split:
        rng = np.random.default_rng(seed)
        related = samples.origins == family  # harmless attempts of the same tool leak it too
        hidden = samples.families == family
        train, validation, rest = partition(samples.take(~related), _FRACTIONS, rng)
        test = Samples.concat([rest.take(~rest.y), samples.take(hidden)])
        scheme = SplitScheme.LEAVE_ONE_FAMILY_OUT
        return self._limits.split(scheme, (name, name), (train, validation, test), rng, family)


class TransferSplit:
    """Train on some datasets and test on another, over the families both contain."""

    def __init__(
        self,
        scheme: SplitScheme,
        source: SampleSource,
        pairs: Sequence[tuple[tuple[str, ...], str]],
        limits: Limits,
    ) -> None:
        self._scheme, self._source, self._pairs, self._limits = scheme, source, pairs, limits

    def splits(self, seed: int) -> Iterator[Split]:
        """Yield one split per (training datasets, test dataset) pair."""
        for sources, target in self._pairs:
            rng = np.random.default_rng(seed)
            train_all = Samples.concat([self._source.load(s) for s in sources])
            test = self._source.load(target)
            shared = np.intersect1d(train_all.families, test.families)
            train, validation, _ = partition(_only(train_all, shared), _NO_TEST, rng)
            parts = (train, validation, _only(test, shared))
            yield self._limits.split(self._scheme, ("+".join(sources), target), parts, rng)


def _only(samples: Samples, families: np.ndarray) -> Samples:
    return samples.take(np.isin(samples.families, families))
