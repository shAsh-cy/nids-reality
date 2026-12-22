"""Figures drawn from summarised results."""

from collections.abc import Mapping, Sequence
from pathlib import Path

import matplotlib as mpl
import numpy as np

mpl.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.figure import Figure

from nids_reality.application.reporting import Summary
from nids_reality.domain.samples import SplitScheme

_COLOURS = ("#2a6fbb", "#d1702b", "#3c8d5a", "#8a5fb0", "#6b6b6b")


def scheme_bars(cells: Mapping[tuple[str, str], Summary], label: str, target: Path) -> Path:
    """Draw one bar per model inside each evaluation scheme."""
    schemes = [s.value for s in SplitScheme if any(k[0] == s.value for k in cells)]
    models = sorted({m for _, m in cells})
    figure, axes = plt.subplots(figsize=(10, 4.2), layout="constrained")
    width = 0.8 / len(models)
    for i, (model, colour) in enumerate(zip(models, _COLOURS, strict=False)):
        found = [cells.get((s, model)) for s in schemes]
        axes.bar(
            np.arange(len(schemes)) + (i - (len(models) - 1) / 2) * width,
            [c.mean if c else 0 for c in found], width * 0.92,
            yerr=[c.deviation if c else 0 for c in found],
            color=colour, label=model.replace("_", " "), error_kw={"elinewidth": 0.8},
        )  # fmt: skip
    axes.set_xticks(range(len(schemes)), [s.replace("_", "\n") for s in schemes])
    axes.set_ylim(0, 1.02)
    axes.set_ylabel(label)
    axes.spines[["top", "right"]].set_visible(False)
    figure.legend(loc="outside upper center", ncols=len(models), frameon=False)
    return _save(figure, target)


def heatmap(rows: Sequence[str], columns: Sequence[str], values: np.ndarray, target: Path) -> Path:
    """Draw a labelled matrix of values between 0 and 1."""
    figure, axes = plt.subplots(
        figsize=(2.5 + 1.1 * len(columns), 1.2 + 0.36 * len(rows)), layout="constrained"
    )
    axes.imshow(values, vmin=0, vmax=1, cmap="Blues", aspect="auto")
    axes.set_xticks(range(len(columns)), [c.replace("_", "\n") for c in columns])
    axes.set_yticks(range(len(rows)), rows)
    for (i, j), v in np.ndenumerate(values):
        text = "-" if np.isnan(v) else f"{v:.2f}"
        axes.text(j, i, text, ha="center", va="center", color="white" if v > 0.6 else "#222")  # noqa: PLR2004
    axes.spines[:].set_visible(False)
    axes.tick_params(length=0)
    return _save(figure, target)


def _save(figure: Figure, target: Path) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(target, dpi=160)
    plt.close(figure)
    return target
