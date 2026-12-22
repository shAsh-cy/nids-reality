"""JSON persistence of the language-model comparison."""

import json
from collections.abc import Sequence
from pathlib import Path

from nids_reality.domain.comparison import ComparisonRow, Proportion


def save_comparison(rows: Sequence[ComparisonRow], path: Path) -> Path:
    """Write readable rows with intervals and unit costs."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps([_readable(r) for r in rows], indent=1))
    return path


def _readable(row: ComparisonRow) -> dict[str, object]:
    usage = row.usage
    tokens = usage.prompt_tokens + usage.output_tokens
    return {
        "split": row.split,
        "model": row.model,
        "macro_f1": f"{row.macro_f1:.3f}",
        "detected": _interval(row.detected),
        "false_alarms": _interval(row.false_alarms),
        "seconds_per_flow": f"{usage.seconds / usage.flows:.2g}",
        "tokens_per_flow": f"{tokens / usage.flows:.0f}",
        "flows": usage.flows,
        "unparsable": usage.unparsable,
    }


def _interval(p: Proportion) -> str:
    low, high = p.interval
    return f"{p.value:.2f} ({low:.2f}-{high:.2f})"
