"""The published CIC-IDS2017 flow CSVs, with their original features and labels."""

from pathlib import Path

import numpy as np
import pandas as pd

from nids_reality.domain.samples import Samples
from nids_reality.domain.taxonomy import AttackFamily

_FAMILY = {
    "BENIGN": AttackFamily.BENIGN, "FTP-Patator": AttackFamily.BRUTE_FORCE,
    "SSH-Patator": AttackFamily.BRUTE_FORCE, "DoS slowloris": AttackFamily.DOS,
    "DoS Slowhttptest": AttackFamily.DOS, "DoS Hulk": AttackFamily.DOS,
    "DoS GoldenEye": AttackFamily.DOS, "Heartbleed": AttackFamily.EXPLOIT,
    "Infiltration": AttackFamily.INFILTRATION, "Bot": AttackFamily.BOTNET,
    "PortScan": AttackFamily.PORT_SCAN, "DDoS": AttackFamily.DDOS,
}  # fmt: skip


class PublishedCsvSource:
    """Uses the files the way most papers do: every feature, no deduplication."""

    def __init__(self, directory: Path) -> None:
        self._directory = directory

    def load(self, dataset: str) -> Samples:
        """Return all samples."""
        return Samples.concat(list(self.load_by_day(dataset).values()))

    def load_by_day(self, dataset: str) -> dict[str, Samples]:
        """Return samples per published file."""
        files = sorted(self._directory.glob("*.parquet"))
        if not files:
            raise FileNotFoundError(f"no published CSVs for {dataset} in {self._directory}")
        return {f.stem: _samples(pd.read_parquet(f)) for f in files}


def _samples(frame: pd.DataFrame) -> Samples:
    frame = frame.rename(columns=lambda c: str(c).strip())
    frame = frame.replace([np.inf, -np.inf], np.nan).dropna()
    names = tuple(c for c in frame.columns if c != "Label")
    families = frame["Label"].map(_family).to_numpy(dtype=str)
    return Samples(frame[list(names)].to_numpy(np.float32), families, names, families)


def _family(label: str) -> str:
    if label.startswith("Web Attack"):
        return AttackFamily.WEB_ATTACK.value
    return _FAMILY[label].value
