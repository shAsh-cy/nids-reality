"""Flows → labelled, deduplicated dataset."""

from dataclasses import dataclass

from nids_reality.ports.deduplicator import Deduplicator
from nids_reality.ports.flow_repository import DatasetRepository, RawFlowRepository
from nids_reality.ports.labeller import Labeller


@dataclass(frozen=True, slots=True)
class LabellingReport:
    """What labelling and deduplication did to one dataset."""

    dataset: str
    raw: int
    kept: int
    attempted: int
    per_attack: dict[str, int]

    @property
    def duplicate_share(self) -> float:
        """Fraction of flows removed as duplicates."""
        return 1 - self.kept / self.raw if self.raw else 0.0


class LabellingPipeline:
    """Labels a raw dataset, removes duplicates and stores the result."""

    def __init__(
        self, raw: RawFlowRepository, datasets: DatasetRepository, deduplicator: Deduplicator
    ) -> None:
        self._raw, self._datasets, self._deduplicator = raw, datasets, deduplicator

    def run(self, dataset: str, labeller: Labeller) -> LabellingReport:
        """Produce the final dataset and summarise it."""
        labelled = labeller.label(self._raw.load(dataset))
        clean = self._deduplicator.deduplicate(labelled)
        self._datasets.save(dataset, clean)
        counts = labelled.frame.loc[labelled.is_attack, "attack"].value_counts()
        return LabellingReport(
            dataset=dataset,
            raw=len(labelled),
            kept=len(clean),
            attempted=int(labelled.frame["attempted"].sum()),
            per_attack={str(k): int(v) for k, v in counts.items()},
        )
