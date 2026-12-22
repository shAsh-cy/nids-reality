import numpy as np
import pytest
from sklearn.metrics import f1_score, roc_auc_score

from nids_reality.domain.errors import DomainError
from nids_reality.domain.evaluation import (
    AlertRule,
    Metrics,
    OperatingPoint,
    balanced_f1,
    best_threshold,
    macro_f1,
    roc_auc,
)
from nids_reality.domain.samples import Samples, Split, SplitScheme
from nids_reality.domain.sampling import cap, partition
from tests.conftest import make_samples


@pytest.mark.parametrize("target", [0.0, 0.001, 0.01, 0.5])
@pytest.mark.parametrize("decimals", [1, 12])
def test_alert_rule_spends_exactly_the_budget(target, decimals):
    scores = np.round(np.random.default_rng(0).random(5000), decimals)
    assert AlertRule.for_fpr(scores, target).rate(scores) == pytest.approx(target)


def test_tied_top_scores_do_not_silence_a_detector():
    """Regression: 0.5% of benign flows sharing the top score once forced detection to zero."""
    benign = np.array([1.0] * 5 + [0.0] * 995)
    attacks = np.ones(100)
    rule = AlertRule.for_fpr(benign, 0.001)
    assert rule.rate(benign) == pytest.approx(0.001)
    assert rule.rate(attacks) == pytest.approx(0.2)


def test_auc_matches_sklearn_with_ties():
    rng = np.random.default_rng(2)
    truth, scores = rng.random(800) > 0.7, np.round(rng.random(800), 1)
    assert roc_auc(truth, scores) == pytest.approx(roc_auc_score(truth, scores))


def test_balanced_f1_ignores_attack_share():
    truth = np.array([True] * 100 + [False] * 100)
    flagged = np.array([True] * 80 + [False] * 20 + [True] * 10 + [False] * 90)
    assert balanced_f1(0.8, 0.1) == pytest.approx(f1_score(truth, flagged, average="macro"))


def test_best_threshold_is_exact():
    rng = np.random.default_rng(3)
    truth = rng.random(300) > 0.5
    scores = np.round(rng.random(300) + 0.4 * truth, 2)
    quality = lambda t: balanced_f1((scores[truth] > t).mean(), (scores[~truth] > t).mean())  # noqa: E731
    best = max(quality(t) for t in [-1.0, *np.unique(scores)])
    assert quality(best_threshold(truth, scores)) == pytest.approx(best)


def test_tiny_families_are_not_judged():
    data = make_samples({"benign": 100, "dos": 30, "exploit": 1})
    metrics = Metrics.compute(data, data.y * 1.0, data, data.y * 1.0, 0.001)
    assert set(metrics.recall) == {"benign", "dos"}


def test_macro_f1_matches_sklearn():
    rng = np.random.default_rng(1)
    truth, flagged = rng.random(500) > 0.8, rng.random(500) > 0.5
    assert macro_f1(truth, flagged) == pytest.approx(f1_score(truth, flagged, average="macro"))


def test_best_threshold_separates_separable_scores():
    truth = np.array([False] * 50 + [True] * 50)
    assert macro_f1(truth, truth * 1.0 > best_threshold(truth, truth * 1.0)) == 1.0


def test_metrics_on_perfect_scores():
    data = make_samples({"benign": 100, "dos": 30, "botnet": 20})
    metrics = Metrics.compute(data, data.y * 1.0, data, data.y * 1.0, 0.001)
    assert metrics.macro_f1 == 1.0
    assert metrics.recall == {"benign": 1.0, "botnet": 1.0, "dos": 1.0}
    assert metrics.oracle == metrics.deployed == OperatingPoint(tpr=1.0, fpr=pytest.approx(0.001))


def test_deployed_point_reveals_shifted_benign_traffic():
    data = make_samples({"benign": 100, "dos": 20})
    val, test = data.y * 1.0, data.y * 1.0 + 0.5
    metrics = Metrics.compute(data, val, data, test, 0.01)
    assert metrics.deployed.fpr == 1.0
    assert metrics.oracle.fpr == pytest.approx(0.01)


def test_partition_is_disjoint_complete_and_stratified():
    data = make_samples({"benign": 1000, "dos": 100})
    parts = partition(data, (0.6, 0.2), np.random.default_rng(0))
    assert [len(p) for p in parts] == [660, 220, 220]
    assert [int(p.y.sum()) for p in parts] == [60, 20, 20]
    rows = np.concatenate([p.x for p in parts])
    assert len(np.unique(rows, axis=0)) == len(data)


def test_cap_keeps_rare_families_whole():
    data = make_samples({"benign": 9000, "dos": 3000, "botnet": 40})
    small = cap(data, 5000, np.random.default_rng(0))
    counts = dict(zip(*np.unique(small.families, return_counts=True), strict=True))
    assert counts["botnet"] == 40
    assert 4500 < len(small) < 6500
    assert cap(data, 10**6, np.random.default_rng(0)) is data


def test_samples_must_align():
    with pytest.raises(DomainError):
        Samples(np.zeros((2, 1), np.float32), np.array(["benign"]), ("a",), np.array(["benign"]))
    with pytest.raises(DomainError):
        Samples.concat([make_samples({"benign": 2}), make_samples({"benign": 2}, features=3)])


def test_split_rejects_leaks_and_single_class_parts():
    ok, benign = make_samples({"benign": 5, "dos": 5}), make_samples({"benign": 5})
    with pytest.raises(DomainError, match="leaked"):
        Split(SplitScheme.LAB, "a", "b", ok, ok, ok, held_out="dos")
    with pytest.raises(DomainError, match="needs benign and attack"):
        Split(SplitScheme.LAB, "a", "b", ok, ok, benign)
