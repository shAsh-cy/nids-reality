"""Store only packet headers while a capture streams past.

Truncation keeps each packet's original length, so payload-size features survive.
Evidence and the IPv4-only restriction are recorded in ADR 0003.
"""

import contextlib
import subprocess
from collections.abc import Iterable
from pathlib import Path

SNAPLEN = 128


def write_header_only(chunks: Iterable[bytes], target: Path) -> Path:
    """Pipe PCAP bytes through editcap and reordercap into ``target``."""
    target.parent.mkdir(parents=True, exist_ok=True)
    unordered = target.with_suffix(".unordered")
    ordered = target.with_suffix(".partial")
    command = ["editcap", "-F", "pcap", "-s", str(SNAPLEN), "-", str(unordered)]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        if process.stdin is None or process.stderr is None:
            raise RuntimeError("editcap pipes were not created")
        # A dead editcap breaks the pipe; its own message below says why.
        with contextlib.suppress(BrokenPipeError):
            for chunk in chunks:
                process.stdin.write(chunk)
            process.stdin.close()
        message = process.stderr.read().decode(errors="replace")
    if process.returncode != 0 or message.strip():  # damage can be reported with exit code 0
        raise RuntimeError(f"editcap failed: {message}")
    subprocess.run(["reordercap", str(unordered), str(ordered)], check=True, capture_output=True)  # noqa: S607
    unordered.unlink()
    return ordered.rename(target)
