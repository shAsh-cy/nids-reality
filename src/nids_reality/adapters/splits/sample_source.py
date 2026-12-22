"""Model-ready samples from the labelled datasets."""

from nids_reality.domain.features import FEATURES
from nids_reality.domain.flow_table import LabelledFlowTable
from nids_reality.domain.samples import Samples
from nids_reality.ports.feature_selector import FeatureSelector
from nids_reality.ports.flow_repository import DatasetRepository


class BehaviouralFeatureSelector:
    """Keeps traffic behaviour and drops every identifier (addresses, ports, timestamps)."""

    def select(self, flows: LabelledFlowTable) -> Samples:
        """Return model-ready samples."""
        return Samples(flows.matrix(FEATURES), flows.families, FEATURES, flows.origins)


class RepositorySampleSource:
    """Loads datasets through a feature selector, keeping the latest one in memory."""

    def __init__(self, repository: DatasetRepository, selector: FeatureSelector) -> None:
        self._repository, self._selector = repository, selector
        self._cache: dict[str, dict[str, Samples]] = {}

    def load(self, dataset: str) -> Samples:
        """Return all samples."""
        return Samples.concat(list(self.load_by_day(dataset).values()))

    def load_by_day(self, dataset: str) -> dict[str, Samples]:
        """Return samples grouped by capture day, in chronological order."""
        if dataset not in self._cache:
            flows = self._repository.load(dataset)
            days = flows.days
            self._cache[dataset] = {
                str(day): self._selector.select(flows.take(days == day))
                for day in sorted(set(days))
            }
        return self._cache[dataset]
