"""Append-only JSON Lines result store."""

import json
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from nids_reality.domain.evaluation import EvaluationResult, Metrics, OperatingPoint, RunKey


class JsonlResultStore:
    """One JSON document per run."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._results = [_parse(line) for line in _lines(path)]
        self._keys = {r.key for r in self._results}

    def has(self, key: RunKey) -> bool:
        """Tell whether a run is already stored."""
        return key in self._keys

    def add(self, result: EvaluationResult) -> None:
        """Append one result to the file."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a") as handle:
            handle.write(json.dumps(asdict(result)) + "\n")
        self._results.append(result)
        self._keys.add(result.key)

    def all(self) -> Sequence[EvaluationResult]:
        """Return every stored result."""
        return tuple(self._results)


def _lines(path: Path) -> list[str]:
    return path.read_text().splitlines() if path.exists() else []


def _parse(line: str) -> EvaluationResult:
    raw: dict[str, Any] = json.loads(line)
    values = raw.pop("metrics")
    metrics = Metrics(
        macro_f1=values["macro_f1"],
        balanced_f1=values["balanced_f1"],
        auc=values["auc"],
        recall=values["recall"],
        oracle=OperatingPoint(**values["oracle"]),
        deployed=OperatingPoint(**values["deployed"]),
    )
    return EvaluationResult(key=RunKey(**raw.pop("key")), metrics=metrics, **raw)
