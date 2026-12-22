"""JSON persistence of the language-model comparison."""

import json
from collections.abc import Sequence
from pathlib import Path

from nids_reality.domain.comparison import ComparisonRow


def save_comparison(rows: Sequence[ComparisonRow], path: Path) -> Path:
    """Write rows with intervals and unit costs."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps([_readable(r) for r in rows], indent=1))
    return path


def _readable(row: ComparisonRow) -> dict[str, object]:
    usage = row.usage
    found, alarms = row.detected.interval, row.false_alarms.interval
    return {
        "split": row.split,
        "model": row.model,
        "auc": row.auc,
        "balanced_f1": row.balanced_f1,
        "detected": row.detected.value,
        "detected_low": found[0],
        "detected_high": found[1],
        "false_alarms": row.false_alarms.value,
        "false_alarms_low": alarms[0],
        "false_alarms_high": alarms[1],
        "seconds_per_flow": usage.seconds / usage.flows,
        "tokens_per_flow": (usage.prompt_tokens + usage.output_tokens) / usage.flows,
        "flows": row.detected.total + row.false_alarms.total,
        "unparsable": usage.unparsable,
    }
