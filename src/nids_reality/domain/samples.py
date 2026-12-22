"""What a model is allowed to see: features and families, no identifiers."""

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

import numpy as np
import numpy.typing as npt

from nids_reality.domain.errors import DomainError
from nids_reality.domain.flow_table import BoolArray, FloatArray, IntArray
from nids_reality.domain.taxonomy import AttackFamily


@dataclass(frozen=True)
class Samples:
    """A feature matrix aligned with attack families.

    ``origins`` names the family of the tool that caused a flow, even when the attempt was
    harmless and the flow therefore counts as benign.
    """

    x: FloatArray
    families: npt.NDArray[np.str_]
    feature_names: tuple[str, ...]
    origins: npt.NDArray[np.str_]

    def __post_init__(self) -> None:
        aligned = len(self.origins) == len(self.families)
        if not aligned or self.x.shape != (len(self.families), len(self.feature_names)):
            raise DomainError("matrix, families and feature names are not aligned")

    def __len__(self) -> int:
        return len(self.families)

    @property
    def y(self) -> BoolArray:
        """Binary target: is this flow an attack?"""
        return np.asarray(self.families != AttackFamily.BENIGN.value)

    def take(self, rows: BoolArray | IntArray) -> "Samples":
        """Return the selected rows."""
        return Samples(self.x[rows], self.families[rows], self.feature_names, self.origins[rows])

    @classmethod
    def concat(cls, parts: Sequence["Samples"]) -> "Samples":
        """Stack samples that share features."""
        if len({p.feature_names for p in parts}) != 1:
            raise DomainError("cannot stack samples with different features")
        x = np.concatenate([p.x for p in parts])
        families = np.concatenate([p.families for p in parts])
        origins = np.concatenate([p.origins for p in parts])
        return cls(x, families, parts[0].feature_names, origins)


class SplitScheme(StrEnum):
    """The six evaluation schemes, from flattering to realistic."""

    ORIGINAL_RANDOM = "original_random"
    CORRECTED_RANDOM = "corrected_random"
    TEMPORAL = "temporal"
    LEAVE_ONE_FAMILY_OUT = "leave_one_family_out"
    CROSS_DATASET = "cross_dataset"
    LAB = "lab"


@dataclass(frozen=True)
class Split:
    """One train/validation/test arrangement."""

    scheme: SplitScheme
    train_on: str
    test_on: str
    train: Samples
    validation: Samples
    test: Samples
    held_out: str = ""

    def __post_init__(self) -> None:
        for part in (self.train, self.validation, self.test):
            if not (part.y.any() and (~part.y).any()):
                raise DomainError(f"{self.name}: every part needs benign and attack flows")
        if self.held_out and self.held_out in {*self.train.origins, *self.validation.origins}:
            raise DomainError(f"{self.name}: the held-out family leaked into training")

    @property
    def name(self) -> str:
        """Readable identifier."""
        suffix = f"/without-{self.held_out}" if self.held_out else ""
        return f"{self.scheme}:{self.train_on}->{self.test_on}{suffix}"
