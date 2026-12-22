"""Writes every table and figure from the raw results."""

import json
from collections.abc import Sequence
from pathlib import Path

import numpy as np

from nids_reality.adapters.figures.matplotlib_figures import heatmap, scheme_bars
from nids_reality.application import reporting
from nids_reality.domain.evaluation import EvaluationResult
from nids_reality.domain.samples import SplitScheme

_FIGURES = {
    "macro_f1": "Macro-F1",
    "tpr_oracle": "Detection rate at 0.1% false positives",
}


def write_report(results: Sequence[EvaluationResult], comparison: Path, out: Path) -> list[Path]:
    """Regenerate all tables and figures."""
    tables, figures = out / "tables", out / "figures"
    tables.mkdir(parents=True, exist_ok=True)
    written = [
        _write(tables / f"schemes_{m}.md", reporting.scheme_table(results, m))
        for m in reporting.MEASURES
    ]
    written += [
        _write(tables / f"{s.value}.md", reporting.arrangement_table(results, s))
        for s in SplitScheme
        if any(r.key.scheme == s.value for r in results)
    ]
    written += [
        scheme_bars(reporting.by_scheme(results, m), label, figures / f"schemes_{m}.png")
        for m, label in _FIGURES.items()
    ]
    written.append(_unseen_families(results, figures / "unseen_families.png"))
    if comparison.exists():
        written.append(_write(tables / "llm_comparison.md", _comparison_table(comparison)))
    return written


def _write(path: Path, text: str) -> Path:
    path.write_text(text)
    return path


def _unseen_families(results: Sequence[EvaluationResult], target: Path) -> Path:
    chosen = [r for r in results if r.key.scheme == SplitScheme.LEAVE_ONE_FAMILY_OUT.value]
    cells = reporting.by_arrangement(chosen, "tpr_oracle")
    rows = sorted({k[1] for k in cells})
    models = sorted({k[2] for k in cells})
    scheme = SplitScheme.LEAVE_ONE_FAMILY_OUT.value
    values = np.array([[cells[scheme, r, m].mean for m in models] for r in rows])
    return heatmap(rows, models, values, target)


def _comparison_table(path: Path) -> str:
    header = ["split", "model", "macro-F1", "attacks detected (95% CI)", "false alarms (95% CI)",
              "seconds per flow", "tokens per flow"]  # fmt: skip
    return reporting.markdown(header, [_comparison_cells(r) for r in json.loads(path.read_text())])


def _comparison_cells(row: dict[str, object]) -> list[str]:
    return [str(row[k]) for k in ("split", "model", "macro_f1", "detected", "false_alarms",
                                  "seconds_per_flow", "tokens_per_flow")]  # fmt: skip
