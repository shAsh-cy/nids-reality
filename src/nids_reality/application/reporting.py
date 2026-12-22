"""Raw results → summary tables. Nothing here is typed in by hand."""

from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from math import isnan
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

    def record(self) -> dict[str, float | None]:
        """Return JSON-ready numbers; an undefined mean becomes null."""
        if isnan(self.mean):
            return {"mean": None, "sd": None}
        return {"mean": round(self.mean, 5), "sd": round(self.deviation, 5)}

    def __str__(self) -> str:
        return f"{self.mean:.3f} ± {self.deviation:.3f}"


type Measure = Callable[[EvaluationResult], float]


def _attack_recall(result: EvaluationResult) -> float:
    found = [v for k, v in result.metrics.recall.items() if k != "benign"]
    return fmean(found) if found else float("nan")


MEASURES: dict[str, Measure] = {
    "tpr_oracle": lambda r: r.metrics.oracle.tpr,
    "tpr_deployed": lambda r: r.metrics.deployed.tpr,
    "fpr_deployed": lambda r: r.metrics.deployed.fpr,
    "auc": lambda r: r.metrics.auc,
    "balanced_f1": lambda r: r.metrics.balanced_f1,
    "macro_f1": lambda r: r.metrics.macro_f1,
    "attack_recall": _attack_recall,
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


def by_training(
    results: Iterable[EvaluationResult], measure: str, train_on: str
) -> dict[tuple[str, str], Summary]:
    """Summarise one training dataset per (scheme, model).

    Arrangements are averaged inside each seed first. Datasets are never pooled, because the
    published CSVs exist for one dataset only.
    """
    seeds: dict[tuple[str, str, int], list[float]] = defaultdict(list)
    for r in results:
        if r.key.train_on == train_on:
            seeds[r.key.scheme, r.key.model, r.key.seed].append(MEASURES[measure](r))
    groups: dict[tuple[str, str], list[float]] = defaultdict(list)
    for (scheme, model, _), values in seeds.items():
        groups[scheme, model].append(fmean(values))
    return {k: Summary.of(v) for k, v in groups.items()}


def training_sets(results: Iterable[EvaluationResult]) -> list[str]:
    """List the training datasets."""
    return sorted({r.key.train_on for r in results})


def headline_table(results: Sequence[EvaluationResult], measure: str) -> str:
    """Render one measure for every training dataset and scheme."""
    models = sorted({r.key.model for r in results})
    rows = []
    for name in training_sets(results):
        cells = by_training(results, measure, name)
        rows += [
            [name, s.value, *(str(cells.get((s.value, m), "-")) for m in models)]
            for s in SplitScheme
            if any(scheme == s.value for scheme, _ in cells)
        ]
    return markdown(["trained on", "scheme", *models], rows)


def summary_records(results: Sequence[EvaluationResult]) -> list[dict[str, object]]:
    """Return one record per training dataset, scheme and model."""
    records = []
    for name in training_sets(results):
        columns = {m: by_training(results, m, name) for m in MEASURES}
        for scheme, model in sorted(columns["auc"]):
            found = {
                arrangement(r) for r in results if (r.key.train_on, r.key.scheme) == (name, scheme)
            }
            values = {m: columns[m][scheme, model].record() for m in MEASURES}
            records.append(
                {"train_on": name, "scheme": scheme, "model": model,
                 "arrangements": len(found), **values}
            )  # fmt: skip
    return records


def arrangement_records(results: Sequence[EvaluationResult]) -> list[dict[str, object]]:
    """Return one record per arrangement and model."""
    groups: dict[tuple[str, str, str, str, str], list[EvaluationResult]] = defaultdict(list)
    for r in results:
        k = r.key
        groups[k.scheme, k.train_on, k.test_on, k.held_out, k.model].append(r)
    names = ("scheme", "train_on", "test_on", "held_out", "model")
    return [
        dict(zip(names, key, strict=True))
        | {"runs": len(runs)}
        | {m: Summary.of([f(r) for r in runs]).record() for m, f in MEASURES.items()}
        for key, runs in sorted(groups.items())
    ]


def arrangement_table(results: Sequence[EvaluationResult], scheme: SplitScheme) -> str:
    """Render every arrangement of one scheme with all measures."""
    chosen = [r for r in results if r.key.scheme == scheme.value]
    columns = {m: by_arrangement(chosen, m) for m in MEASURES}
    keys = sorted(columns["auc"])
    rows = [[k[1], k[2], *(str(columns[m][k]) for m in MEASURES)] for k in keys]
    return markdown(["arrangement", "model", *MEASURES], rows)


def markdown(header: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    """Render a Markdown table."""
    lines = [list(header), ["---"] * len(header), *rows]
    return "\n".join("| " + " | ".join(line) + " |" for line in lines) + "\n"
