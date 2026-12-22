"""Labelling rules: who attacked whom, when, and which flows only look like the attack."""

import operator
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum

import numpy as np
import pandas as pd

from nids_reality.domain.errors import DomainError
from nids_reality.domain.features import FLOW_COLUMNS
from nids_reality.domain.flow_table import BoolArray, FlowTable


class Comparison(StrEnum):
    """Comparison operators allowed in rule conditions."""

    EQ = "eq"
    GT = "gt"
    GE = "ge"
    LT = "lt"
    LE = "le"


_OPERATORS: Mapping[Comparison, Callable[..., pd.Series]] = {
    Comparison.EQ: operator.eq,
    Comparison.GT: operator.gt,
    Comparison.GE: operator.ge,
    Comparison.LT: operator.lt,
    Comparison.LE: operator.le,
}


_SWAPPED = {"src": "dst", "dst": "src", "src2dst": "dst2src", "dst2src": "src2dst"}
_MIRROR = {
    column: "_".join([_SWAPPED[head], *rest])
    for column in FLOW_COLUMNS
    for head, *rest in [column.split("_")]
    if head in _SWAPPED
}


@dataclass(frozen=True, slots=True)
class Condition:
    """A numeric constraint on one flow column."""

    column: str
    comparison: Comparison
    value: float

    def __post_init__(self) -> None:
        if self.column not in FLOW_COLUMNS:
            raise DomainError(f"condition refers to unknown column {self.column!r}")

    def matches(self, frame: pd.DataFrame) -> BoolArray:
        """Evaluate the condition for every flow."""
        return _OPERATORS[self.comparison](frame[self.column], self.value).to_numpy(dtype=bool)


@dataclass(frozen=True, slots=True)
class Endpoints:
    """Address and port constraints; an empty set means anything matches."""

    src_ips: frozenset[str] = frozenset()
    dst_ips: frozenset[str] = frozenset()
    src_ports: frozenset[int] = frozenset()
    dst_ports: frozenset[int] = frozenset()
    not_src_ports: frozenset[int] = frozenset()

    def matches(self, frame: pd.DataFrame) -> BoolArray:
        """Evaluate the constraints for every flow."""
        mask = np.ones(len(frame), dtype=bool)
        for column in ("src_ip", "dst_ip", "src_port", "dst_port"):
            allowed = getattr(self, f"{column}s")
            if allowed:
                mask &= frame[column].isin(allowed).to_numpy()
        return mask & ~frame["src_port"].isin(self.not_src_ports).to_numpy()


@dataclass(frozen=True, slots=True)
class LabelRule:
    """Assigns one attack name to flows inside a time window."""

    attack: str
    start_ms: int
    end_ms: int
    endpoints: Endpoints
    conditions: tuple[Condition, ...] = field(default=())
    protocol: int | None = None
    attempted: bool = False

    def __post_init__(self) -> None:
        if self.start_ms >= self.end_ms:
            raise DomainError(f"{self.attack}: the window must end after it starts")

    def matches(self, frame: pd.DataFrame) -> BoolArray:
        """Return which flows the rule covers, whichever endpoint the exporter saw first."""
        forward = self._matches(frame)
        if not (self.endpoints.src_ips or self.endpoints.dst_ips):
            return forward  # without an address there is no direction to mirror
        return forward | self._matches(frame.rename(columns=_MIRROR))

    def _matches(self, frame: pd.DataFrame) -> BoolArray:
        seen = frame["bidirectional_first_seen_ms"].to_numpy()
        mask = (seen >= self.start_ms) & (seen <= self.end_ms) & self.endpoints.matches(frame)
        if self.protocol is not None:
            mask &= frame["protocol"].to_numpy() == self.protocol
        for condition in self.conditions:
            mask &= condition.matches(frame)
        return np.asarray(mask, dtype=bool)


@dataclass(frozen=True)
class RuleBook:
    """Ordered rules; a later match overrides an earlier one."""

    rules: Sequence[LabelRule]

    def assign(self, flows: FlowTable) -> tuple[pd.Series, BoolArray]:
        """Return the attack name ('' when benign) and the attempted flag for each flow."""
        attack = np.full(len(flows), "", dtype=object)
        attempted = np.zeros(len(flows), dtype=bool)
        for rule in self.rules:
            mask = rule.matches(flows.frame)
            attack[mask], attempted[mask] = rule.attack, rule.attempted
        return pd.Series(attack, index=flows.frame.index, dtype=str), attempted
