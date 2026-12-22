"""Repairs two capture faults that silently distort flows (ADR 0007).

* Some capture points record a packet twice within microseconds.
* With segmentation offload, hosts record large outgoing packets with an IPv4 total length of
  zero. NFStream drops those packets without a warning, so their length is restored here.
"""

import mmap
import struct
from collections import deque
from dataclasses import dataclass
from pathlib import Path

from nids_reality.domain.capture import Capture
from nids_reality.domain.flow_table import FlowTable
from nids_reality.ports.flow_exporter import FlowExporter

_FILE_HEADER, _RECORD_HEADER, _ETHERNET = 24, 16, 14
_LITTLE_ENDIAN_MICROSECONDS = b"\xd4\xc3\xb2\xa1"
_MAX_IP_LENGTH, _MIN_FRAME, _WINDOW_US, _LOOKBACK = 65535, 60, 100, 5
_NONE = b"\0\0"


@dataclass(slots=True)
class RepairStats:
    """What was changed in one capture."""

    packets: int = 0
    duplicates: int = 0
    restored: int = 0


def repair(source: Path, target: Path) -> RepairStats:
    """Copy a PCAP without duplicate packets and with zero IPv4 lengths restored."""
    stats, recent = RepairStats(), deque[tuple[int, bytes]](maxlen=_LOOKBACK)
    with (
        source.open("rb") as raw,
        target.open("wb", buffering=1 << 22) as out,
        mmap.mmap(raw.fileno(), 0, access=mmap.ACCESS_READ) as data,
    ):
        if data[:4] != _LITTLE_ENDIAN_MICROSECONDS:
            raise ValueError(f"{source.name}: expected a little-endian microsecond PCAP")
        out.write(data[:_FILE_HEADER])
        position, end = _FILE_HEADER, len(data)
        while position < end:
            seconds, micros, kept, size = struct.unpack_from("<IIII", data, position)
            stop = position + _RECORD_HEADER + kept
            packet = data[position + _RECORD_HEADER : stop]
            moment = seconds * 1_000_000 + micros
            stats.packets += 1
            if _is_repeat(packet, moment, recent):
                stats.duplicates += 1
            else:
                out.write(data[position : position + _RECORD_HEADER])
                out.write(_with_length(packet, size, stats))
                recent.append((moment, packet))
            position = stop
    return stats


def _is_repeat(packet: bytes, moment: int, recent: deque[tuple[int, bytes]]) -> bool:
    if packet[18:20] == _NONE:  # without an IP identifier two equal packets may both be real
        return False
    return any(p == packet and moment - t <= _WINDOW_US for t, p in recent)


def _with_length(packet: bytes, size: int, stats: RepairStats) -> bytes:
    if packet[12:14] != b"\x08\x00" or packet[16:18] != _NONE or size <= _MIN_FRAME:
        return packet
    stats.restored += 1
    length = min(size - _ETHERNET, _MAX_IP_LENGTH)
    return packet[:16] + struct.pack("!H", length) + packet[18:]


class RepairingExporter:
    """Repairs each capture before another exporter reads it."""

    def __init__(self, inner: FlowExporter) -> None:
        self._inner = inner

    @property
    def fingerprint(self) -> str:
        """Identify the inner exporter and the repair step."""
        return f"{self._inner.fingerprint}+repair-v1"

    def export(self, capture: Capture, pcap: Path) -> FlowTable:
        """Export the flows of the repaired capture."""
        fixed = pcap.with_suffix(".repaired")
        try:
            repair(pcap, fixed)
            return self._inner.export(capture, fixed)
        finally:
            fixed.unlink(missing_ok=True)
