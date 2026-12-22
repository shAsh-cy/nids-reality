"""PCAP → flows."""

import logging

from nids_reality.ports.flow_exporter import FlowExporter
from nids_reality.ports.flow_repository import RawFlowRepository
from nids_reality.ports.pcap_source import PcapSource

log = logging.getLogger(__name__)


class ExtractionPipeline:
    """Runs one exporter over every capture of a source, skipping finished work."""

    def __init__(
        self, exporter: FlowExporter, repository: RawFlowRepository, *, delete_pcaps: bool = False
    ) -> None:
        self._exporter, self._repository = exporter, repository
        self._delete = delete_pcaps

    def run(self, source: PcapSource, shard: tuple[int, int] = (0, 1)) -> int:
        """Extract missing captures of one shard and return how many flows were added."""
        added = 0
        index, count = shard
        for capture in source.captures()[index::count]:
            if self._repository.has(capture, self._exporter.fingerprint):
                continue
            pcap = source.fetch(capture)
            flows = self._exporter.export(capture, pcap)
            self._repository.save(capture, self._exporter.fingerprint, flows)
            if self._delete:
                pcap.unlink()
            added += len(flows)
            log.info("extracted", extra={"capture": capture.slug, "flows": len(flows)})
        return added
