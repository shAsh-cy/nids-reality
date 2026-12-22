"""Accuracy and cost of a language model next to classical models on identical flows."""

from dataclasses import dataclass
from math import sqrt

from nids_reality.domain.errors import DomainError

_Z95 = 1.96


@dataclass(frozen=True, slots=True)
class Usage:
    """What scoring some flows cost."""

    flows: int = 0
    prompt_tokens: int = 0
    output_tokens: int = 0
    seconds: float = 0.0
    unparsable: int = 0

    def __add__(self, other: "Usage") -> "Usage":
        return Usage(
            self.flows + other.flows,
            self.prompt_tokens + other.prompt_tokens,
            self.output_tokens + other.output_tokens,
            self.seconds + other.seconds,
            self.unparsable + other.unparsable,
        )

    def __sub__(self, other: "Usage") -> "Usage":
        return Usage(
            self.flows - other.flows,
            self.prompt_tokens - other.prompt_tokens,
            self.output_tokens - other.output_tokens,
            self.seconds - other.seconds,
            self.unparsable - other.unparsable,
        )


@dataclass(frozen=True, slots=True)
class Proportion:
    """A share with its 95% Wilson interval."""

    hits: int
    total: int

    def __post_init__(self) -> None:
        if not 0 <= self.hits <= self.total or self.total == 0:
            raise DomainError(f"invalid proportion {self.hits}/{self.total}")

    @property
    def value(self) -> float:
        """Point estimate."""
        return self.hits / self.total

    @property
    def interval(self) -> tuple[float, float]:
        """Return the 95% Wilson score interval."""
        n, p, z = self.total, self.value, _Z95
        centre = (p + z * z / (2 * n)) / (1 + z * z / n)
        half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
        return max(0.0, centre - half), min(1.0, centre + half)


@dataclass(frozen=True, slots=True)
class ComparisonRow:
    """One model on the shared sample."""

    split: str
    model: str
    auc: float
    balanced_f1: float
    detected: Proportion
    false_alarms: Proportion
    usage: Usage
