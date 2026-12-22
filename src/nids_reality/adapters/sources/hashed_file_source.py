"""Whole-file PCAPs served over HTTPS with pinned SHA-256 digests (CIC-IDS2017 mirror)."""

import hashlib
from collections.abc import Iterator, Sequence
from pathlib import Path

from nids_reality.adapters.sources.header_only import write_header_only
from nids_reality.adapters.sources.http_stream import content_length, stream
from nids_reality.domain.capture import Capture
from nids_reality.domain.errors import IntegrityError


class HashedFileSource:
    """Streams each file once, verifying the digest of the full original bytes."""

    def __init__(self, captures: Sequence[Capture], cache: Path) -> None:
        self._captures = tuple(captures)
        self._cache = cache

    def captures(self) -> Sequence[Capture]:
        """Return the configured captures."""
        return self._captures

    def fetch(self, capture: Capture) -> Path:
        """Download, verify and store the header-only capture."""
        target = self._cache / f"{capture.slug}.pcap"
        if not target.exists():
            write_header_only(self._verified(capture), target)
        return target

    @staticmethod
    def _verified(capture: Capture) -> Iterator[bytes]:
        digest = hashlib.sha256()
        for chunk in stream(capture.origin, 0, content_length(capture.origin)):
            digest.update(chunk)
            yield chunk
        if digest.hexdigest() != capture.checksum:
            raise IntegrityError(f"{capture.name}: SHA-256 mismatch")
