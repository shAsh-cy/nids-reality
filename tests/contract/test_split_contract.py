"""Every split strategy must yield leak-free, seed-stable splits."""

from typing import ClassVar

import numpy as np
import pytest

from nids_reality.adapters.splits.strategies import (
    LeaveOneFamilyOut,
    Limits,
    RandomSplit,
    TemporalSplit,
    TransferSplit,
)
from nids_reality.domain.samples import Samples, SplitScheme
from tests.conftest import make_samples


class FakeSamples:
    data: ClassVar = {
        "a": {
            "1": make_samples({"benign": 400, "dos": 100, "botnet": 5}, seed=1),
            "2": make_samples({"benign": 400, "web_attack": 100}, seed=2),
        },
        "b": {"1": make_samples({"benign": 300, "dos": 80, "exploit": 40}, seed=3)},
    }

    def load(self, dataset):
        return Samples.concat(list(self.data[dataset].values()))

    def load_by_day(self, dataset):
        return self.data[dataset]


SOURCE, LIMITS = FakeSamples(), Limits(300, 200, 400)
STRATEGIES = {
    "random": RandomSplit(SplitScheme.CORRECTED_RANDOM, SOURCE, ["a", "b"], LIMITS),
    "temporal": TemporalSplit(SOURCE, {"a": "2"}, LIMITS),
    "family": LeaveOneFamilyOut(SOURCE, ["a", "b"], LIMITS),
    "transfer": TransferSplit(SplitScheme.CROSS_DATASET, SOURCE, [(("a",), "b")], LIMITS),
}


def rows(samples):
    return {r.tobytes() for r in samples.x}


@pytest.fixture(params=STRATEGIES.values(), ids=STRATEGIES.keys())
def strategy(request):
    return request.param


def test_parts_are_disjoint(strategy):
    for split in strategy.splits(0):
        train, validation, test = map(rows, (split.train, split.validation, split.test))
        assert not (train & validation or train & test or validation & test)


def test_same_seed_same_split_and_other_seed_differs(strategy):
    first, again, other = (next(iter(strategy.splits(s))) for s in (7, 7, 8))
    np.testing.assert_array_equal(first.train.x, again.train.x)
    assert not np.array_equal(first.train.x, other.train.x)


def test_family_held_out_is_only_in_test():
    splits = list(STRATEGIES["family"].splits(0))
    assert {(s.train_on, s.held_out) for s in splits} == {
        ("a", "dos"), ("a", "web_attack"), ("b", "dos"), ("b", "exploit"),
    }  # fmt: skip
    for split in splits:
        assert set(split.test.families) == {"benign", split.held_out}


def test_attempts_of_the_hidden_attack_leave_training_too():
    """Regression: harmless attempts of the hidden tool once stayed in training as benign."""
    data = SOURCE.load("b")
    origins = data.origins.copy()
    attempts = np.flatnonzero(data.families == "benign")[:50]
    origins[attempts] = "dos"
    marked = Samples(data.x, data.families, data.feature_names, origins)

    class Marked:
        def load(self, dataset):
            return marked

    split = next(iter(LeaveOneFamilyOut(Marked(), ["b"], LIMITS).splits(0)))
    assert split.held_out == "dos"
    seen = rows(split.train) | rows(split.validation) | rows(split.test)
    assert not seen & rows(marked.take(attempts))


def test_temporal_tests_only_on_late_days():
    split = next(iter(STRATEGIES["temporal"].splits(0)))
    assert "web_attack" not in split.train.families
    assert set(split.test.families) == {"benign", "web_attack"}


def test_transfer_keeps_shared_families_only():
    split = next(iter(STRATEGIES["transfer"].splits(0)))
    assert set(split.train.families) == set(split.test.families) == {"benign", "dos"}
