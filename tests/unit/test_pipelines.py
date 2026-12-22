import pytest

from nids_reality.adapters.labellers.exact_deduplicator import ExactDeduplicator
from nids_reality.adapters.storage.jsonl_results import JsonlResultStore
from nids_reality.adapters.storage.parquet_repository import (
    ParquetDatasetRepository,
    ParquetRawFlowRepository,
)
from nids_reality.application.experiments import ExperimentRunner
from nids_reality.application.extraction import ExtractionPipeline
from nids_reality.application.labelling import LabellingPipeline
from nids_reality.domain.capture import Capture
from nids_reality.domain.errors import DomainError
from nids_reality.domain.flow_table import FlowTable
from nids_reality.domain.samples import Split, SplitScheme
from tests.conftest import make_frame, make_labelled, make_samples


class FakeSource:
    def __init__(self, folder):
        self.folder, self.fetched = folder, 0

    def captures(self):
        return [Capture("toy", "2017-07-04", "a b.pcap", "nowhere")]

    def fetch(self, capture):
        self.fetched += 1
        path = self.folder / capture.slug
        path.write_bytes(b"x")
        return path


class FakeExporter:
    fingerprint = "fake-1"

    def export(self, capture, pcap):
        return FlowTable(make_frame(3))


def test_extraction_skips_finished_captures_and_redoes_stale_ones(tmp_path):
    source, repo = FakeSource(tmp_path), ParquetRawFlowRepository(tmp_path / "flows")
    exporter = FakeExporter()
    pipeline = ExtractionPipeline(exporter, repo, delete_pcaps=True)
    assert [pipeline.run(source), pipeline.run(source)] == [3, 0]
    assert source.fetched == 1
    assert not (tmp_path / source.captures()[0].slug).exists()
    assert pipeline.run(source, (1, 2)) == 0
    exporter.fingerprint = "fake-2"
    assert pipeline.run(source) == 3


def test_labelling_pipeline_reports_what_it_removed(tmp_path):
    raw = ParquetRawFlowRepository(tmp_path / "flows")
    capture = Capture("toy", "2017-07-04", "a", "x")
    raw.save(capture, "f", FlowTable(make_frame(4)))
    datasets = ParquetDatasetRepository(tmp_path / "datasets")

    class Labeller:
        def label(self, flows):
            table = make_labelled(["benign", "benign", "dos", "dos"], src2dst_bytes=0.0)
            table.frame["attack"] = ["", "", "Hulk", "Hulk"]
            return table

    report = LabellingPipeline(raw, datasets, ExactDeduplicator()).run("toy", Labeller())
    assert (report.raw, report.kept, report.per_attack) == (4, 2, {"Hulk": 2})
    assert report.duplicate_share == 0.5
    assert datasets.names() == ["toy"]
    assert len(datasets.load("toy")) == 2


class CountingFactory:
    name = "toy"
    candidates = ("bad", "good")

    def __init__(self):
        self.built = []

    def build(self, candidate, seed):
        self.built.append((candidate, seed))
        return ToyDetector(1.0 if candidate == "good" else 0.0)


class ToyDetector:
    def __init__(self, weight):
        self.weight = weight

    def fit(self, train):
        assert "botnet" not in train.origins

    def score(self, samples):
        return self.weight * samples.x[:, 0].astype(float)


class OneSplit:
    def splits(self, seed):
        known = make_samples({"benign": 200, "dos": 50}, seed=seed)
        test = make_samples({"benign": 200, "botnet": 50}, seed=seed + 100)
        yield Split(
            SplitScheme.LEAVE_ONE_FAMILY_OUT, "a", "a", known, known, test, held_out="botnet"
        )


def test_runner_tunes_once_and_resumes(tmp_path):
    factory, path = CountingFactory(), tmp_path / "runs.jsonl"
    ExperimentRunner([factory], JsonlResultStore(path), 0.01).run(OneSplit(), [0, 1])
    assert factory.built == [("bad", 0), ("good", 0), ("good", 0), ("good", 1)]
    store = JsonlResultStore(path)
    assert [r.candidate for r in store.all()] == ["good", "good"]
    assert store.all()[0].metrics.recall["botnet"] > 0.9
    ExperimentRunner([factory], store, 0.01).run(OneSplit(), [0, 1])
    assert len(factory.built) == 4


def test_capture_identity():
    assert Capture("d", "1", "pcap/a b", "o").slug == "d__1__pcap_a_b"
    with pytest.raises(DomainError):
        Capture("", "1", "n", "o")
