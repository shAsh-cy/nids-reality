"""Single PCAPs read out of huge remote ZIP archives (CSE-CIC-IDS2018 on AWS open data)."""

import io
import struct
import zipfile
import zlib
from collections.abc import Collection, Iterator, Mapping, Sequence
from functools import cache
from pathlib import Path

from nids_reality.adapters.sources.header_only import write_header_only
from nids_reality.adapters.sources.http_stream import content_length, open_range, stream
from nids_reality.domain.capture import Capture
from nids_reality.domain.errors import DomainError, IntegrityError

_LOCAL_HEADER = 30


class RemoteFile(io.RawIOBase):
    """Seekable read-only view of a remote file, enough for zipfile to read the directory."""

    def __init__(self, url: str) -> None:
        self._url, self._position, self._size = url, 0, content_length(url)

    def seekable(self) -> bool:
        """Report random access support."""
        return True

    def readable(self) -> bool:
        """Report read support."""
        return True

    def tell(self) -> int:
        """Return the current offset."""
        return self._position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        """Move the current offset."""
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._position, io.SEEK_END: self._size}[whence]
        self._position = base + offset
        return self._position

    def readinto(self, buffer: memoryview) -> int:  # type: ignore[override]
        """Fill the buffer from the current offset."""
        if self._position >= self._size:
            return 0
        end = min(self._position + len(buffer), self._size) - 1
        with open_range(self._url, self._position, end) as response:
            data = response.read()
        buffer[: len(data)] = data
        self._position += len(data)
        return len(data)


@cache
def directory(url: str) -> Mapping[str, zipfile.ZipInfo]:
    """Read the central directory of a remote archive."""
    with zipfile.ZipFile(io.BufferedReader(RemoteFile(url), 1 << 20)) as archive:
        return {info.filename: info for info in archive.infolist() if not info.is_dir()}


def inflate_member(url: str, info: zipfile.ZipInfo) -> Iterator[bytes]:
    """Stream one deflated member and verify its CRC-32."""
    if info.compress_type != zipfile.ZIP_DEFLATED:
        raise DomainError(f"{info.filename}: unsupported compression {info.compress_type}")
    header = b"".join(stream(url, info.header_offset, _LOCAL_HEADER))
    name_length, extra_length = struct.unpack("<HH", header[26:30])
    start = info.header_offset + _LOCAL_HEADER + name_length + extra_length
    inflater, crc = zlib.decompressobj(-zlib.MAX_WBITS), 0
    for chunk in stream(url, start, info.compress_size):
        data = inflater.decompress(chunk)
        crc = zlib.crc32(data, crc)
        yield data
    tail = inflater.flush()
    if zlib.crc32(tail, crc) != info.CRC:
        raise IntegrityError(f"{info.filename}: CRC-32 mismatch")
    yield tail


class ZipMemberSource:
    """Resolves host addresses to archive members, then streams only those members."""

    def __init__(
        self,
        dataset: str,
        archives: Mapping[str, tuple[str, Sequence[str]]],
        cache_dir: Path,
        skipped: Collection[tuple[str, str]] = (),
    ) -> None:
        self._dataset, self._archives, self._cache = dataset, archives, cache_dir
        self._skipped = frozenset(skipped)

    def captures(self) -> Sequence[Capture]:
        """Return one capture per member that belongs to a configured host."""
        return [
            Capture(self._dataset, day, member, url)
            for day, (url, hosts) in self._archives.items()
            for host in hosts
            for member in self._members(url, host)
            if (day, member) not in self._skipped
        ]

    def fetch(self, capture: Capture) -> Path:
        """Download, verify and store the header-only member."""
        target = self._cache / f"{capture.slug}.pcap"
        if not target.exists():
            info = directory(capture.origin)[capture.name]
            write_header_only(inflate_member(capture.origin, info), target)
        return target

    @staticmethod
    def _members(url: str, host: str) -> list[str]:
        found = [name for name in directory(url) if _belongs(name, host)]
        if not found:
            raise DomainError(f"no capture for host {host} in {url}")
        return sorted(found)


def _belongs(name: str, host: str) -> bool:
    _, separator, rest = name.partition(host)
    return bool(separator) and not rest[:1].isdigit() and not name.endswith(".lnk")
