"""Tree ensembles and the unsupervised baseline."""

from collections.abc import Callable, Mapping, Sequence
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

from nids_reality.domain.evaluation import Scores
from nids_reality.domain.samples import Samples
from nids_reality.ports.model import Detector

_JOBS = 4  # all 16 threads oversubscribe hybrid CPUs: XGBoost ran 8x slower


class ProbabilisticDetector:
    """Any classifier with ``predict_proba``."""

    def __init__(self, estimator: Any) -> None:  # noqa: ANN401 - scikit-learn has no types
        self._estimator = estimator

    def fit(self, train: Samples) -> None:
        """Learn from labelled samples."""
        self._estimator.fit(train.x, train.y.astype(np.int64))

    def score(self, samples: Samples) -> Scores:
        """Return the attack probability of each flow."""
        return np.asarray(self._estimator.predict_proba(samples.x)[:, 1], dtype=np.float64)


class IsolationForestDetector:
    """Learns benign traffic only and scores deviation from it."""

    def __init__(self, seed: int, **options: Any) -> None:  # noqa: ANN401
        self._forest = IsolationForest(random_state=seed, n_jobs=_JOBS, **options)

    def fit(self, train: Samples) -> None:
        """Learn the benign flows, ignoring attacks."""
        self._forest.fit(train.x[~train.y])

    def score(self, samples: Samples) -> Scores:
        """Return the anomaly score of each flow."""
        return np.asarray(-self._forest.score_samples(samples.x), dtype=np.float64)


class GridFactory:
    """Named hyperparameter candidates for one kind of detector."""

    def __init__(
        self,
        name: str,
        make: Callable[..., Detector],
        grid: Mapping[str, Mapping[str, Any]],
    ) -> None:
        self._name, self._make, self._grid = name, make, dict(grid)

    @property
    def name(self) -> str:
        """Model name used in results."""
        return self._name

    @property
    def candidates(self) -> Sequence[str]:
        """Names of the hyperparameter candidates."""
        return tuple(self._grid)

    def build(self, candidate: str, seed: int) -> Detector:
        """Create an untrained detector."""
        return self._make(seed=seed, **self._grid[candidate])


def make_decision_tree(seed: int, **options: Any) -> Detector:  # noqa: ANN401
    """Build a single decision tree."""
    return ProbabilisticDetector(DecisionTreeClassifier(random_state=seed, **options))


def make_random_forest(seed: int, **options: Any) -> Detector:  # noqa: ANN401
    """Build a random forest."""
    return ProbabilisticDetector(RandomForestClassifier(random_state=seed, n_jobs=_JOBS, **options))


def make_xgboost(seed: int, **options: Any) -> Detector:  # noqa: ANN401
    """Build gradient-boosted trees."""
    return ProbabilisticDetector(
        XGBClassifier(random_state=seed, n_jobs=_JOBS, tree_method="hist", **options)
    )
