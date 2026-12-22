"""Every detector must honour the same port contract."""

from pathlib import Path

import numpy as np
import pytest

from nids_reality.adapters.models.sklearn_models import GridFactory
from nids_reality.bootstrap.container import Container
from tests.conftest import make_samples

CONTAINER = Container(Path(__file__).parents[2])
CASES = [(n, c) for n in CONTAINER.models.names() for c in CONTAINER.study.models[n]]


@pytest.fixture(params=CASES, ids=lambda c: "-".join(c))
def build(request):
    name, candidate = request.param
    factory = GridFactory(name, CONTAINER.models.get(name), CONTAINER.study.models[name])
    return lambda seed: factory.build(candidate, seed)


def test_scores_are_finite_aligned_ordered_and_reproducible(build):
    train = make_samples({"benign": 1500, "dos": 500})
    test = make_samples({"benign": 200, "dos": 50}, seed=1)
    runs = []
    for _ in range(2):
        detector = build(3)
        detector.fit(train)
        runs.append(detector.score(test))
    scores = runs[0]
    assert scores.shape == (len(test),)
    assert np.isfinite(scores).all()
    assert scores[test.y].mean() > scores[~test.y].mean()
    np.testing.assert_allclose(runs[0], runs[1], rtol=1e-5)


def test_scoring_does_not_mutate_input(build):
    train = make_samples({"benign": 300, "dos": 100})
    before = train.x.copy()
    detector = build(0)
    detector.fit(train)
    detector.score(train)
    np.testing.assert_array_equal(before, train.x)
