"""NFStream flow exporter."""

from dataclasses import asdict, dataclass
from pathlib import Path

import nfstream
import pandas as pd

from nids_reality.domain.capture import Capture
from nids_reality.domain.features import FEATURES, FLOW_COLUMNS
from nids_reality.domain.flow_table import FlowTable

_ACCOUNT_PAYLOAD_ONLY = 3


@dataclass(frozen=True, slots=True)
class NFStreamSettings:
    """Settings that change what a flow is; they are part of every result's provenance."""

    idle_timeout_s: int = 120
    active_timeout_s: int = 1800
    bpf_filter: str = "ip"


class NFStreamExporter:
    """Bidirectional flows with payload-only byte counts and no payload inspection."""

    def __init__(self, settings: NFStreamSettings, meters: int = 4) -> None:
        self._settings, self._meters = settings, meters

    @property
    def fingerprint(self) -> str:
        """Identify the exporter, its version and its settings."""
        options = ",".join(f"{k}={v}" for k, v in asdict(self._settings).items())
        return f"nfstream-{nfstream.__version__}({options},accounting=payload)"

    def export(self, capture: Capture, pcap: Path) -> FlowTable:
        """Extract every IPv4 flow of the capture."""
        frame = nfstream.NFStreamer(
            source=str(pcap),
            bpf_filter=self._settings.bpf_filter,
            idle_timeout=self._settings.idle_timeout_s,
            active_timeout=self._settings.active_timeout_s,
            accounting_mode=_ACCOUNT_PAYLOAD_ONLY,
            statistical_analysis=True,
            n_dissections=0,
            n_meters=self._meters,
        ).to_pandas()
        return FlowTable(_to_schema(frame, capture))


def _to_schema(frame: pd.DataFrame | None, capture: Capture) -> pd.DataFrame:
    if frame is None:
        frame = pd.DataFrame(columns=list(FLOW_COLUMNS))
    provenance = {"dataset": capture.dataset, "day": capture.day, "capture": capture.name}
    shaped = frame.assign(**provenance)[list(FLOW_COLUMNS)]
    return shaped.astype(dict.fromkeys(FEATURES, "float32"))
