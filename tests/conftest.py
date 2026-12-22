import numpy as np
import pandas as pd
import pytest

from nids_reality.domain.features import FEATURES
from nids_reality.domain.flow_table import FlowTable, LabelledFlowTable
from nids_reality.domain.samples import Samples


def make_frame(rows=4, **overrides):
    base = {name: np.zeros(rows, dtype=np.float32) for name in FEATURES}
    base |= {
        "dataset": "toy", "day": "2017-07-04", "capture": "c.pcap",
        "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
        "src_port": np.arange(rows) + 1000, "dst_port": 80,
        "bidirectional_first_seen_ms": np.arange(rows) * 1000,
        "bidirectional_last_seen_ms": np.arange(rows) * 1000 + 10,
    }  # fmt: skip
    return pd.DataFrame(base | overrides, index=range(rows))


def make_labelled(families, **overrides):
    rows = len(families)
    overrides.setdefault("src2dst_bytes", np.arange(rows, dtype=np.float32))
    frame = make_frame(rows, **overrides)
    return LabelledFlowTable(
        frame.assign(family=families, attack="", attempted=False, origin=families)
    )


def make_samples(counts, shift=5.0, seed=0, features=4):
    rng = np.random.default_rng(seed)
    families = np.repeat(list(counts), list(counts.values())).astype(str)
    x = rng.normal(size=(len(families), features)) + shift * (families != "benign")[:, None]
    order = rng.permutation(len(families))
    names = tuple(f"f{i}" for i in range(features))
    return Samples(x[order].astype(np.float32), families[order], names, families[order])


@pytest.fixture
def flows():
    return FlowTable(make_frame())
