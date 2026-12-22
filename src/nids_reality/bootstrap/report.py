"""Writes every table, figure and the dashboard from the raw results."""

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np

from nids_reality.adapters.figures.matplotlib_figures import heatmap, scheme_bars
from nids_reality.application import reporting
from nids_reality.domain.evaluation import EvaluationResult
from nids_reality.domain.samples import SplitScheme

_TOKEN = "__DASHBOARD_DATA__"  # noqa: S105 - a template placeholder
_FIGURES = {
    "tpr_oracle": "Detection rate at 0.1% false positives",
    "balanced_f1": "Balanced macro-F1",
}
_LLM_HEADER = ("split", "model", "ROC AUC", "balanced F1", "attacks detected (95% CI)",
               "false alarms (95% CI)", "seconds per flow", "tokens per flow", "flows",
               "unparsable")  # fmt: skip


def write_report(results: Sequence[EvaluationResult], root: Path) -> list[Path]:
    """Regenerate all outputs."""
    out = root / "results"
    llm = _load(out / "llm_comparison.json")
    data = _dashboard_data(results, out, llm)
    text = json.dumps(data, allow_nan=False).replace("<", "\\u003c")
    page = (root / "dashboard" / "template.html").read_text()
    return [
        *_tables(results, llm, out / "tables"),
        *_figures(results, out / "figures"),
        _write(out / "dashboard.json", json.dumps(data, indent=1)),
        _write(out / "dashboard.html", page.replace(_TOKEN, text)),
    ]


def _tables(results: Sequence[EvaluationResult], llm: Any, out: Path) -> list[Path]:  # noqa: ANN401
    present = {r.key.scheme for r in results}
    tables = {f"headline_{m}": reporting.headline_table(results, m) for m in reporting.MEASURES}
    tables |= {
        s.value: reporting.arrangement_table(results, s) for s in SplitScheme if s in present
    }
    if llm:
        tables["llm_comparison"] = reporting.markdown(_LLM_HEADER, [_llm_cells(r) for r in llm])
    return [_write(out / f"{name}.md", text) for name, text in tables.items()]


def _figures(results: Sequence[EvaluationResult], out: Path) -> list[Path]:
    written = [
        scheme_bars(reporting.by_training(results, m, dataset), label, out / f"{m}_{dataset}.png")
        for m, label in _FIGURES.items()
        for dataset in ("cicids2017", "csecicids2018")
    ]
    scheme = SplitScheme.LEAVE_ONE_FAMILY_OUT.value
    cells = reporting.by_arrangement([r for r in results if r.key.scheme == scheme], "tpr_oracle")
    rows, models = sorted({k[1] for k in cells}), sorted({k[2] for k in cells})
    missing = reporting.Summary(float("nan"), 0.0, 0)  # an interrupted study has gaps
    values = np.array([[cells.get((scheme, r, m), missing).mean for m in models] for r in rows])
    return [*written, heatmap(rows, models, values, out / "unseen_families.png")]


def _dashboard_data(
    results: Sequence[EvaluationResult],
    out: Path,
    llm: Any,  # noqa: ANN401
) -> dict[str, Any]:
    names = ("cicids2017", "csecicids2018", "lab")
    return {
        "generated": datetime.now(UTC).isoformat(timespec="seconds"),
        "seeds": len({r.key.seed for r in results}),
        "runs": len(results),
        "datasets": [_dataset(d) for n in names if (d := _load(out / f"labelling_{n}.json"))],
        "summary": reporting.summary_records(results),
        "arrangements": reporting.arrangement_records(results),
        "label_check": _load(out / "label_check.json") or [],
        "llm": llm,
    }


def _dataset(report: Mapping[str, Any]) -> dict[str, Any]:
    share = 1 - report["kept"] / report["raw"]
    return {**report, "name": report["dataset"], "duplicate_share": share}


def _llm_cells(r: Mapping[str, Any]) -> list[str]:
    def span(name: str) -> str:
        return f"{r[name]:.2f} ({r[f'{name}_low']:.2f}-{r[f'{name}_high']:.2f})"

    return [r["split"], r["model"], f"{r['auc']:.3f}", f"{r['balanced_f1']:.3f}",
            span("detected"), span("false_alarms"), f"{r['seconds_per_flow']:.2g}",
            f"{r['tokens_per_flow']:.0f}", str(r["flows"]), str(r["unparsable"])]  # fmt: skip


def _load(path: Path) -> Any:  # noqa: ANN401 - results are plain JSON
    return json.loads(path.read_text()) if path.exists() else None


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path
