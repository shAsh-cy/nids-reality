"""Exact deduplication on what a model can see."""

from nids_reality.domain.features import FEATURES
from nids_reality.domain.flow_table import LabelledFlowTable


class ExactDeduplicator:
    """Keeps the first of all flows that share every feature and the family."""

    def deduplicate(self, flows: LabelledFlowTable) -> LabelledFlowTable:
        """Return flows without repeats."""
        kept = flows.frame.drop_duplicates(subset=[*FEATURES, "family"], ignore_index=True)
        return LabelledFlowTable(kept)
