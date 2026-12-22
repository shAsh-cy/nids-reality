import json

import numpy as np
import pytest

from nids_reality.adapters.llm.flow_text import visible_only
from nids_reality.adapters.llm.ollama_detector import OllamaDetector
from nids_reality.adapters.models.sklearn_models import GridFactory, make_decision_tree
from nids_reality.application.llm_comparison import LlmComparison, SampleSizes, balanced_sample
from nids_reality.application.reporting import (
    Summary,
    arrangement_records,
    arrangement_table,
    by_arrangement,
    by_training,
    headline_table,
    summary_records,
)
from nids_reality.domain.comparison import Proportion, Usage
from nids_reality.domain.errors import DomainError
from nids_reality.domain.evaluation import EvaluationResult, Metrics, OperatingPoint, RunKey
from nids_reality.domain.features import FEATURES
from nids_reality.domain.samples import Split, SplitScheme
from tests.conftest import make_samples


def samples(seed=0):
    return make_samples({"benign": 200, "dos": 60, "botnet": 40}, seed=seed, features=len(FEATURES))


def flow_samples(seed=0):
    data = samples(seed)
    return type(data)(np.abs(data.x), data.families, FEATURES, data.origins)


def fake_llm(replies):
    sent = []

    def transport(payload):
        sent.append(payload)
        text = replies[(len(sent) - 1) % len(replies)]
        return {"response": text, "prompt_eval_count": 100, "eval_count": 5}

    template = "Examples:\n$examples\nFlow: $flow"
    return OllamaDetector("toy", template, seed=0, shots=4, transport=transport), sent


def test_llm_uses_training_examples_and_counts_cost():
    detector, sent = fake_llm(['{"suspicion": 90}', "nonsense"])
    detector.fit(flow_samples())
    scores = detector.score(flow_samples(1).take(np.arange(4)))
    assert scores.tolist() == [90, 0, 90, 0]
    assert sent[0]["prompt"].count('{"suspicion": 100}') == 2
    assert sent[0]["prompt"].count('{"suspicion": 0}') == 2
    usage = detector.usage
    assert (usage.flows, usage.prompt_tokens, usage.unparsable) == (4, 400, 2)


def test_prompt_never_contains_the_label_of_the_flow_in_question():
    detector, sent = fake_llm(['{"suspicion": 1}'])
    detector.fit(flow_samples())
    detector.score(flow_samples(1).take(np.arange(1)))
    assert "dos" not in json.dumps(sent[0]["prompt"])


def test_balanced_sample():
    sample = balanced_sample(samples(), 80, seed=0)
    assert int(sample.y.sum()) == 40
    assert len(sample) == 80


def test_comparison_treats_every_model_alike():
    split = Split(SplitScheme.LAB, "a", "b", *[flow_samples(s) for s in range(3)])
    factory = GridFactory("tree", make_decision_tree, {"d": {}})
    llm, sent = fake_llm(['{"suspicion": 40}'])
    comparison = LlmComparison([factory], visible_only, SampleSizes(calibration=20, test=40))
    rows = comparison.run(split, llm, "llm", seed=0)
    assert [r.model for r in rows] == ["tree (all features)", "tree (same 14 values)", "llm"]
    assert len(sent) == 60
    assert rows[2].usage.flows == 40
    assert rows[2].auc == 0.5
    assert rows[0].auc > 0.5


def test_view_holds_what_the_prompt_shows():
    view = visible_only(flow_samples())
    assert len(view.feature_names) == 14
    assert (view.x == np.round(view.x)).all()


def test_wilson_interval_and_usage():
    low, high = Proportion(8, 10).interval
    assert (round(low, 2), round(high, 2)) == (0.49, 0.94)
    with pytest.raises(DomainError):
        Proportion(1, 0)
    assert (Usage(flows=1) + Usage(flows=2, seconds=1.0) - Usage(flows=1)).flows == 2


def result(scheme, train, seed, value, model="tree"):
    point = OperatingPoint(0.5, 0.001)
    metrics = Metrics(value, value, value, {"benign": 1.0, "dos": 0.4, "botnet": 0.6}, point, point)
    return EvaluationResult(RunKey(scheme, train, "b", "", model, seed), metrics, 1, 1, "c", 0, 0)


def test_training_summary_averages_arrangements_before_seeds():
    data = [result("lab", "a", s, f) for s, f in [(0, 0.2), (0, 0.4), (1, 0.4), (1, 0.6)]]
    data.append(result("lab", "other", 0, 0.9))
    summary = by_training(data, "auc", "a")["lab", "tree"]
    assert (round(summary.mean, 3), round(summary.deviation, 3), summary.runs) == (0.4, 0.141, 2)
    assert by_arrangement(data, "attack_recall")["lab", "a → b", "tree"].mean == 0.5


def test_tables_and_records_render():
    data = [result("lab", "a", 0, 0.25)]
    assert "| a | lab | 0.250 ± 0.000 |" in headline_table(data, "auc")
    assert "| a → b | tree |" in arrangement_table(data, SplitScheme.LAB)
    (row,), (record,) = summary_records(data), arrangement_records(data)
    assert row["arrangements"] == record["runs"] == 1
    assert record["auc"] == {"mean": 0.25, "sd": 0.0}
    assert Summary.of([float("nan")]).record() == {"mean": None, "sd": None}
