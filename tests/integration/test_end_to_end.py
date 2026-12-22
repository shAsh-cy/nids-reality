"""The whole study on synthetic flows, through the real composition root."""

import json
import shutil
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import yaml

from nids_reality.adapters.storage.parquet_repository import ParquetDatasetRepository
from nids_reality.domain.features import FEATURES
from nids_reality.interfaces.cli import main
from tests.conftest import make_labelled

ROOT = Path(__file__).parents[2]


@pytest.fixture
def study(tmp_path):
    shutil.copytree(ROOT / "configs", tmp_path / "configs")
    (tmp_path / "dashboard").mkdir()
    (tmp_path / "dashboard" / "template.html").write_text("<script>__DASHBOARD_DATA__</script>")
    path = tmp_path / "configs" / "study.yaml"
    config = yaml.safe_load(path.read_text())
    config["seeds"] = [0, 1]
    config["models"] = {
        "decision_tree": {"d": {"max_depth": 3}},
        "isolation_forest": {"f": {"n_estimators": 10}},
    }
    path.write_text(yaml.safe_dump(config))
    repository = ParquetDatasetRepository(tmp_path / "data" / "datasets")
    for seed, (name, days) in enumerate({
        "cicids2017": ["2017-07-04", "2017-07-06"],
        "csecicids2018": ["2018-02-14", "2018-02-22"],
        "lab": ["2026-12-23"],
    }.items()):  # fmt: skip
        repository.save(name, _dataset(days, seed))
    published = tmp_path / "data" / "published"
    published.mkdir()
    x = np.random.default_rng(0).random((400, 3))
    labels = np.where(x[:, 0] > 0.7, "DoS Hulk", "BENIGN")
    pd.DataFrame(x, columns=["a", " b", "c"]).assign(Label=labels).to_parquet(
        published / "d.parquet"
    )
    return tmp_path


def _dataset(days, seed):
    rng = np.random.default_rng(seed)
    families = np.tile(["benign", "benign", "dos", "web_attack"], 100)
    values = rng.random((400, len(FEATURES))) + (families != "benign")[:, None]
    features = {n: values[:, i].astype(np.float32) for i, n in enumerate(FEATURES)}
    return make_labelled(families, day=np.repeat(days, 400 // len(days)), **features)


def test_run_and_report(study):
    main(["--root", str(study), "run", "--models", "decision_tree", "isolation_forest"])
    main(["--root", str(study), "report"])
    results = study / "results"
    tables = results / "tables"
    text = (tables / "headline_auc.md").read_text()
    for scheme in ("original_random", "corrected_random", "temporal", "leave_one_family_out",
                   "cross_dataset", "lab"):  # fmt: skip
        assert f"| {scheme} |" in text
    assert "dos unseen" in (tables / "leave_one_family_out.md").read_text()
    assert (results / "figures" / "tpr_oracle_cicids2017.png").stat().st_size > 5000
    data = json.loads((results / "dashboard.json").read_text())
    assert data["seeds"] == 2
    assert data["llm"] is None
    assert "__DASHBOARD_DATA__" not in (results / "dashboard.html").read_text()
