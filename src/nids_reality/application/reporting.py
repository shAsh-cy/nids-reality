"""Raw results → summary tables. Nothing here is typed in by hand."""

from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from statistics import fmean, stdev

from nids_reality.domain.evaluation import EvaluationResult
from nids_reality.domain.samples import SplitScheme


@dataclass(frozen=True, slots=True)
class Summary:
    """Mean and standard deviation over seeds."""

    mean: float
    deviation: float
    runs: int

    @classmethod
    def of(cls, values: Sequence[float]) -> "Summary":
        """Summarise at least one value."""
        return cls(fmean(values), stdev(values) if len(values) > 1 else 0.0, len(values))

    def __str__(self) -> str:
        return f"{self.mean:.3f} ± {self.deviation:.3f}"


type Measure = Callable[[EvaluationResult], float]

MEASURES: dict[str, Measure] = {
    "macro_f1": lambda r: r.metrics.macro_f1,
    "attack_recall": lambda r: fmean(v for k, v in r.metrics.recall.items() if k != "benign"),
    "tpr_oracle": lambda r: r.metrics.oracle.tpr,
    "tpr_deployed": lambda r: r.metrics.deployed.tpr,
    "fpr_deployed": lambda r: r.metrics.deployed.fpr,
}


def arrangement(result: EvaluationResult) -> str:
    """Name the train/test arrangement of a run."""
    key = result.key
    pair = key.train_on if key.train_on == key.test_on else f"{key.train_on} → {key.test_on}"
    return f"{pair}, {key.held_out} unseen" if key.held_out else pair


def by_arrangement(
    results: Iterable[EvaluationResult], measure: str
) -> dict[tuple[str, str, str], Summary]:
    """Average seeds for every (scheme, arrangement, model)."""
    groups: dict[tuple[str, str, str], list[float]] = defaultdict(list)
    for r in results:
        groups[r.key.scheme, arrangement(r), r.key.model].append(MEASURES[measure](r))
    return {k: Summary.of(v) for k, v in groups.items()}


def by_scheme(results: Iterable[EvaluationResult], measure: str) -> dict[tuple[str, str], Summary]:
    """Average a scheme's arrangements inside each seed, then summarise over seeds."""
    seeds: dict[tuple[str, str, int], list[float]] = defaultdict(list)
    for r in results:
        seeds[r.key.scheme, r.key.model, r.key.seed].append(MEASURES[measure](r))
    groups: dict[tuple[str, str], list[float]] = defaultdict(list)
    for (scheme, model, _), values in seeds.items():
        groups[scheme, model].append(fmean(values))
    return {k: Summary.of(v) for k, v in groups.items()}


def scheme_table(results: Sequence[EvaluationResult], measure: str) -> str:
    """Render schemes against models as Markdown."""
    cells = by_scheme(results, measure)
    models = sorted({m for _, m in cells})
    rows = [
        [s.value, *(str(cells.get((s.value, m), "-")) for m in models)]
        for s in SplitScheme
        if any(scheme == s.value for scheme, _ in cells)
    ]
    return markdown(["scheme", *models], rows)


def arrangement_table(results: Sequence[EvaluationResult], scheme: SplitScheme) -> str:
    """Render every arrangement of one scheme with all measures."""
    chosen = [r for r in results if r.key.scheme == scheme.value]
    columns = {m: by_arrangement(chosen, m) for m in MEASURES}
    keys = sorted(columns["macro_f1"])
    rows = [[k[1], k[2], *(str(columns[m][k]) for m in MEASURES)] for k in keys]
    return markdown(["arrangement", "model", *MEASURES], rows)


def markdown(header: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    """Render a Markdown table."""
    lines = [list(header), ["---"] * len(header), *rows]
    return "\n".join("| " + " | ".join(line) + " |" for line in lines) + "\n"
