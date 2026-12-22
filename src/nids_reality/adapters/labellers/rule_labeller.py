"""Labeller driven by versioned rules."""

import numpy as np

from nids_reality.domain.flow_table import FlowTable, LabelledFlowTable
from nids_reality.domain.labelling import RuleBook
from nids_reality.domain.taxonomy import AttackFamily, AttackTaxonomy


class RuleLabeller:
    """Applies a rule book and maps attack names to families.

    Attempted attacks (no malicious payload was ever sent) count as benign, as the authors of
    the corrected datasets recommend; the native name and the flag are kept.
    """

    def __init__(self, rules: RuleBook, taxonomy: AttackTaxonomy) -> None:
        self._rules, self._taxonomy = rules, taxonomy

    def label(self, flows: FlowTable) -> LabelledFlowTable:
        """Return the same flows with labels."""
        attack, attempted = self._rules.assign(flows)
        lookup = {n: self._taxonomy.family_of(n).value for n in attack.unique() if n}
        origin = attack.map(lookup).fillna(AttackFamily.BENIGN.value)
        family = origin.where(~attempted, AttackFamily.BENIGN.value)
        labelled = flows.frame.assign(
            family=family, origin=origin, attack=attack, attempted=np.asarray(attempted)
        )
        return LabelledFlowTable(labelled)
