"""Composition root: the only place where concrete classes meet."""

from collections.abc import Sequence
from pathlib import Path

from nids_reality.adapters.exporters.nfstream_exporter import NFStreamExporter, NFStreamSettings
from nids_reality.adapters.labellers.exact_deduplicator import ExactDeduplicator
from nids_reality.adapters.labellers.rule_labeller import RuleLabeller
from nids_reality.adapters.llm.ollama_detector import OllamaDetector
from nids_reality.adapters.models import sklearn_models as trees
from nids_reality.adapters.models.mlp import MlpDetector
from nids_reality.adapters.sources.hashed_file_source import HashedFileSource
from nids_reality.adapters.sources.local_source import LocalDirectorySource
from nids_reality.adapters.sources.zip_member_source import ZipMemberSource
from nids_reality.adapters.splits.published_csv import PublishedCsvSource
from nids_reality.adapters.splits.sample_source import (
    BehaviouralFeatureSelector,
    RepositorySampleSource,
)
from nids_reality.adapters.splits.strategies import (
    LeaveOneFamilyOut,
    Limits,
    RandomSplit,
    TemporalSplit,
    TransferSplit,
)
from nids_reality.adapters.storage.comparison_json import save_comparison
from nids_reality.adapters.storage.jsonl_results import JsonlResultStore
from nids_reality.adapters.storage.parquet_repository import (
    ParquetDatasetRepository,
    ParquetRawFlowRepository,
)
from nids_reality.application.experiments import ExperimentRunner
from nids_reality.application.extraction import ExtractionPipeline
from nids_reality.application.labelling import LabellingPipeline
from nids_reality.application.llm_comparison import LlmComparison
from nids_reality.bootstrap import config as cfg
from nids_reality.bootstrap.registry import Registry
from nids_reality.domain.samples import SplitScheme
from nids_reality.ports.labeller import Labeller
from nids_reality.ports.model import Detector
from nids_reality.ports.pcap_source import PcapSource
from nids_reality.ports.split_strategy import SplitStrategy

LAB = "lab"


class Container:
    """Builds every object of the application from configuration."""

    def __init__(self, root: Path) -> None:
        self._configs, self._data = root / "configs", root / "data"
        self._results, self._root = root / "results", root
        self.study = cfg.load_study(self._configs)
        self.models = _model_registry()
        self.schemes = self._scheme_registry()

    def source(self, dataset: str) -> PcapSource:
        """Build the PCAP source of a dataset."""
        spec, cache = cfg.load_dataset(self._configs, dataset), self._data / "pcap"
        if isinstance(spec, cfg.HashedFilesConfig):
            return HashedFileSource(spec.to_captures(), cache)
        if isinstance(spec, cfg.ZipMembersConfig):
            return ZipMemberSource(spec.name, spec.to_archives(), cache)
        return LocalDirectorySource(spec.name, self._root / spec.directory)

    def labeller(self, dataset: str) -> Labeller:
        """Build the labeller of a dataset."""
        rules = cfg.load_rules(self._configs, dataset)
        return RuleLabeller(rules, cfg.load_taxonomy(self._configs))

    def extraction(self, *, delete_pcaps: bool) -> ExtractionPipeline:
        """Build the extraction pipeline."""
        settings = NFStreamSettings(**self.study.exporter.model_dump())
        return ExtractionPipeline(
            NFStreamExporter(settings), self._raw(), delete_pcaps=delete_pcaps
        )

    def labelling(self) -> LabellingPipeline:
        """Build the labelling pipeline."""
        return LabellingPipeline(self._raw(), self.datasets(), ExactDeduplicator())

    def datasets(self) -> ParquetDatasetRepository:
        """Build the repository of labelled datasets."""
        return ParquetDatasetRepository(self._data / "datasets")

    def results(self, name: str = "runs") -> JsonlResultStore:
        """Build a result store."""
        return JsonlResultStore(self._results / f"{name}.jsonl")

    def runner(self, model_names: Sequence[str]) -> ExperimentRunner:
        """Build the experiment runner for the named models."""
        grids = self.study.models
        factories = [
            trees.GridFactory(name, self.models.get(name), grids[name]) for name in model_names
        ]
        return ExperimentRunner(factories, self.results(), self.study.target_fpr)

    def compare_llm(self, model: str, size: int, schemes: Sequence[str]) -> Path:
        """Compare a local language model with trees and store the rows."""
        grids = self.study.models
        classical = {
            n: (trees.GridFactory(n, self.models.get(n), grids[n]), next(iter(grids[n])))
            for n in ("decision_tree", "xgboost")
        }
        template = (self._configs / "prompts" / "flow_classifier.v1.txt").read_text()
        comparison, seed = LlmComparison(classical, size), self.study.seeds[0]
        rows = [
            row
            for scheme in schemes
            for split in self.schemes.get(scheme)().splits(seed)
            for row in comparison.run(split, OllamaDetector(model, template, seed), model, seed)
        ]
        return save_comparison(rows, self.comparison_path)

    @property
    def comparison_path(self) -> Path:
        """Where the language-model comparison is stored."""
        return self._results / "llm_comparison.json"

    def _raw(self) -> ParquetRawFlowRepository:
        return ParquetRawFlowRepository(self._data / "flows")

    def _scheme_registry(self) -> Registry[SplitStrategy]:
        source = RepositorySampleSource(self.datasets(), BehaviouralFeatureSelector())
        published = PublishedCsvSource(self._data / "published")
        limits, names = Limits(**self.study.limits.model_dump()), self.study.datasets
        pairs = [((a,), b) for a in names for b in names if a != b]
        to_lab = [*(((a,), LAB) for a in names), (tuple(names), LAB)]
        registry: Registry[SplitStrategy] = Registry("split scheme")
        registry.register(
            SplitScheme.ORIGINAL_RANDOM,
            lambda: RandomSplit(SplitScheme.ORIGINAL_RANDOM, published, names[:1], limits),
        )
        registry.register(
            SplitScheme.CORRECTED_RANDOM,
            lambda: RandomSplit(SplitScheme.CORRECTED_RANDOM, source, names, limits),
        )
        registry.register(
            SplitScheme.TEMPORAL,
            lambda: TemporalSplit(source, self.study.temporal_first_test_day, limits),
        )
        registry.register(
            SplitScheme.LEAVE_ONE_FAMILY_OUT, lambda: LeaveOneFamilyOut(source, names, limits)
        )
        registry.register(
            SplitScheme.CROSS_DATASET,
            lambda: TransferSplit(SplitScheme.CROSS_DATASET, source, pairs, limits),
        )
        registry.register(
            SplitScheme.LAB, lambda: TransferSplit(SplitScheme.LAB, source, to_lab, limits)
        )
        return registry


def _model_registry() -> Registry[Detector]:
    registry: Registry[Detector] = Registry("model")
    registry.register("decision_tree", trees.make_decision_tree)
    registry.register("random_forest", trees.make_random_forest)
    registry.register("xgboost", trees.make_xgboost)
    registry.register("isolation_forest", trees.IsolationForestDetector)
    registry.register("mlp", MlpDetector)
    return registry
