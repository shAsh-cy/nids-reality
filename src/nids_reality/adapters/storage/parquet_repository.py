"""Parquet persistence."""

import json
from collections.abc import Sequence
from pathlib import Path

import pandas as pd

from nids_reality.domain.capture import Capture
from nids_reality.domain.flow_table import FlowTable, LabelledFlowTable


class ParquetRawFlowRepository:
    """One Parquet file per capture plus a sidecar recording the exporter fingerprint."""

    def __init__(self, root: Path) -> None:
        self._root = root

    def has(self, capture: Capture, fingerprint: str) -> bool:
        """Tell whether flows from this exact exporter configuration exist."""
        sidecar = self._path(capture).with_suffix(".json")
        if not sidecar.exists():
            return False
        return bool(json.loads(sidecar.read_text())["exporter"] == fingerprint)

    def save(self, capture: Capture, fingerprint: str, flows: FlowTable) -> None:
        """Persist the flows, writing the sidecar last so partial writes never count."""
        path = self._path(capture)
        path.parent.mkdir(parents=True, exist_ok=True)
        flows.frame.to_parquet(path, index=False, compression="zstd")
        sidecar = {"exporter": fingerprint, "origin": capture.origin, "flows": len(flows)}
        path.with_suffix(".json").write_text(json.dumps(sidecar, indent=1))

    def load(self, dataset: str) -> FlowTable:
        """Load every flow of a dataset."""
        files = sorted((self._root / dataset).glob("*.parquet"))
        if not files:
            raise FileNotFoundError(f"no extracted flows for {dataset}")
        return FlowTable.concat(FlowTable(pd.read_parquet(f)) for f in files)

    def _path(self, capture: Capture) -> Path:
        return self._root / capture.dataset / f"{capture.slug}.parquet"


class ParquetDatasetRepository:
    """One Parquet file per labelled dataset."""

    def __init__(self, root: Path) -> None:
        self._root = root

    def save(self, name: str, flows: LabelledFlowTable) -> None:
        """Persist a labelled dataset."""
        self._root.mkdir(parents=True, exist_ok=True)
        flows.frame.to_parquet(self._root / f"{name}.parquet", index=False, compression="zstd")

    def load(self, name: str) -> LabelledFlowTable:
        """Load a labelled dataset."""
        return LabelledFlowTable(pd.read_parquet(self._root / f"{name}.parquet"))

    def names(self) -> Sequence[str]:
        """List the available datasets."""
        return sorted(p.stem for p in self._root.glob("*.parquet"))
