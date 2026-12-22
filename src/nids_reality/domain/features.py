"""Names of the flow columns the study relies on."""

_DIRECTIONS = ("bidirectional", "src2dst", "dst2src")
_FLAGS = ("syn", "cwr", "ece", "urg", "ack", "psh", "rst", "fin")
_STATS = ("min", "mean", "stddev", "max")

IDENTIFIERS = (
    "src_ip", "dst_ip", "src_port", "dst_port",
    "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
)  # fmt: skip

FEATURES = (
    "protocol",
    *(f"{d}_{m}" for d in _DIRECTIONS for m in ("duration_ms", "packets", "bytes")),
    *(f"{d}_{s}_ps" for d in _DIRECTIONS for s in _STATS),
    *(f"{d}_{s}_piat_ms" for d in _DIRECTIONS for s in _STATS),
    *(f"{d}_{f}_packets" for d in _DIRECTIONS for f in _FLAGS),
)

PROVENANCE = ("dataset", "day", "capture")
LABELS = ("family", "attack", "attempted", "origin")
FLOW_COLUMNS = (*PROVENANCE, *IDENTIFIERS, *FEATURES)
