"""Columnar collection of flows with a validated schema.

Millions of flows make one object per flow impractical, so invariants are enforced on the
whole table instead (ADR 0004).
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Self

import numpy as np
import numpy.typing as npt
import pandas as pd

from nids_reality.domain.errors import DomainError
from nids_reality.domain.features import FEATURES, FLOW_COLUMNS, LABELS
from nids_reality.domain.taxonomy import AttackFamily

BoolArray = npt.NDArray[np.bool_]
FloatArray = npt.NDArray[np.float32]
IntArray = npt.NDArray[np.int64]


@dataclass(frozen=True)
class FlowTable:
    """Unlabelled flows in the shared schema."""

    frame: pd.DataFrame

    def __post_init__(self) -> None:
        missing = set(self._required()) - set(self.frame.columns)
        if missing:
            raise DomainError(f"flow table lacks columns {sorted(missing)}")
        if self.frame[list(FEATURES)].isna().to_numpy().any():
            raise DomainError("flow features must not contain missing values")

    @classmethod
    def _required(cls) -> Sequence[str]:
        return FLOW_COLUMNS

    @classmethod
    def concat(cls, tables: Iterable[Self]) -> Self:
        """Stack tables that share the schema."""
        return cls(pd.concat([t.frame for t in tables], ignore_index=True))

    def __len__(self) -> int:
        return len(self.frame)

    def take(self, rows: BoolArray | IntArray) -> Self:
        """Return the selected rows as a new table."""
        return type(self)(self.frame[rows] if rows.dtype == bool else self.frame.iloc[rows])

    def matrix(self, columns: Sequence[str]) -> FloatArray:
        """Return the chosen features as a dense matrix."""
        return self.frame[list(columns)].to_numpy(dtype=np.float32)


@dataclass(frozen=True)
class LabelledFlowTable(FlowTable):
    """Flows that carry a harmonised family and the native attack name."""

    @classmethod
    def _required(cls) -> Sequence[str]:
        return (*FLOW_COLUMNS, *LABELS)

    def __post_init__(self) -> None:
        super().__post_init__()
        unknown = set(self.frame["family"].unique()) - {f.value for f in AttackFamily}
        if unknown:
            raise DomainError(f"unknown attack families {sorted(unknown)}")

    @property
    def families(self) -> npt.NDArray[np.str_]:
        """Family of every flow."""
        return self.frame["family"].to_numpy(dtype=str)

    @property
    def origins(self) -> npt.NDArray[np.str_]:
        """Family of the tool behind every flow, attempted attacks included."""
        return self.frame["origin"].to_numpy(dtype=str)

    @property
    def is_attack(self) -> BoolArray:
        """Binary target."""
        return np.asarray(self.families != AttackFamily.BENIGN.value)

    @property
    def days(self) -> npt.NDArray[np.str_]:
        """Capture day of every flow."""
        return self.frame["day"].to_numpy(dtype=str)
