"""Resumable HTTP byte streams."""

import http.client
import logging
import time
import urllib.error
import urllib.request
from collections.abc import Iterator

log = logging.getLogger(__name__)
_CHUNK = 1 << 20
_MAX_FAILURES = 8
_TIMEOUT_S = 60


def open_range(url: str, start: int, end: int) -> http.client.HTTPResponse:
    """Open an inclusive byte range of an HTTPS resource."""
    if not url.startswith("https://"):
        raise ValueError(f"only https sources are allowed: {url}")
    request = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end}"})  # noqa: S310
    response: http.client.HTTPResponse = urllib.request.urlopen(request, timeout=_TIMEOUT_S)  # noqa: S310
    if response.status != http.HTTPStatus.PARTIAL_CONTENT:
        raise OSError(f"server ignored the range request: HTTP {response.status}")
    return response


def content_length(url: str) -> int:
    """Return the size of a remote resource."""
    with open_range(url, 0, 0) as response:
        return int(response.headers["Content-Range"].rsplit("/", 1)[1])


def stream(url: str, start: int, size: int) -> Iterator[bytes]:
    """Yield exactly ``size`` bytes from ``start``, reconnecting after dropped connections."""
    position, stop, failures = start, start + size, 0
    while position < stop:
        try:
            with open_range(url, position, stop - 1) as response:
                while chunk := response.read(_CHUNK):
                    position += len(chunk)
                    failures = 0
                    yield chunk
        except (OSError, http.client.HTTPException, urllib.error.URLError) as error:
            failures += 1
            log.warning("stream interrupted at byte %d (%s), retry %d", position, error, failures)
            if failures > _MAX_FAILURES:
                raise
            time.sleep(min(2**failures, 60))
