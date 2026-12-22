"""Turns a feature vector into one compact line of text."""

import numpy as np

from nids_reality.domain.samples import Samples

_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
_FLAGS = ("syn", "ack", "psh", "rst", "fin")

VISIBLE = (
    "protocol", "bidirectional_duration_ms", "src2dst_packets", "src2dst_bytes",
    "dst2src_packets", "dst2src_bytes", "bidirectional_mean_ps", "bidirectional_max_ps",
    "bidirectional_mean_piat_ms", *(f"bidirectional_{n}_packets" for n in _FLAGS),
)  # fmt: skip


def visible_only(samples: Samples) -> Samples:
    """Keep exactly the values, rounded as printed, that ``describe`` shows."""
    columns = [samples.feature_names.index(name) for name in VISIBLE]
    x = np.round(samples.x[:, columns])
    return Samples(x, samples.families, VISIBLE, samples.origins)


def describe(samples: Samples, row: int) -> str:
    """Summarise the behaviour a human analyst would look at first."""
    f = dict(zip(samples.feature_names, samples.x[row].tolist(), strict=True))
    protocol = _PROTOCOLS.get(int(f["protocol"]), f"IP protocol {int(f['protocol'])}")
    flags = " ".join(f"{n}={f[f'bidirectional_{n}_packets']:.0f}" for n in _FLAGS)
    return (
        f"{protocol}, {f['bidirectional_duration_ms'] / 1000:.3f} s, "
        f"client sent {f['src2dst_packets']:.0f} packets / {f['src2dst_bytes']:.0f} bytes, "
        f"server sent {f['dst2src_packets']:.0f} packets / {f['dst2src_bytes']:.0f} bytes, "
        f"mean payload {f['bidirectional_mean_ps']:.0f} (max {f['bidirectional_max_ps']:.0f}), "
        f"mean gap {f['bidirectional_mean_piat_ms']:.0f} ms, flags {flags}"
    )
