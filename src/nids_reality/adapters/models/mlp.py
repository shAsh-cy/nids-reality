"""A small multilayer perceptron."""

import numpy as np
import torch
from torch import nn

from nids_reality.domain.evaluation import Scores
from nids_reality.domain.flow_table import FloatArray
from nids_reality.domain.samples import Samples

_BATCH = 2048
_LEARNING_RATE = 1e-3
_THREADS = 4


def _squash(x: FloatArray) -> FloatArray:
    return np.asarray(np.sign(x) * np.log1p(np.abs(x)), dtype=np.float32)


class MlpDetector:
    """Two hidden layers over log-scaled, standardised features."""

    def __init__(self, seed: int, width: int = 128, epochs: int = 8) -> None:
        self._seed, self._width, self._epochs = seed, width, epochs
        self._network: nn.Module = nn.Identity()
        self._mean = np.zeros(1, dtype=np.float32)
        self._scale = np.ones(1, dtype=np.float32)

    def fit(self, train: Samples) -> None:
        """Train with Adam on a class-balanced loss."""
        torch.set_num_threads(_THREADS)
        torch.manual_seed(self._seed)
        squashed = _squash(train.x)
        self._mean, self._scale = squashed.mean(axis=0), squashed.std(axis=0) + 1e-6
        x = torch.from_numpy(self._prepare(train.x))
        y = torch.from_numpy(train.y.astype(np.float32))
        self._network = self._build(x.shape[1])
        loss = nn.BCEWithLogitsLoss(pos_weight=(1 - y).sum() / y.sum())
        optimiser = torch.optim.Adam(self._network.parameters(), lr=_LEARNING_RATE)
        for _ in range(self._epochs):
            for batch in torch.split(torch.randperm(len(x)), _BATCH):
                optimiser.zero_grad()
                loss(self._network(x[batch]).squeeze(1), y[batch]).backward()
                optimiser.step()

    def score(self, samples: Samples) -> Scores:
        """Return the attack logit of each flow."""
        with torch.no_grad():
            chunks = torch.split(torch.from_numpy(self._prepare(samples.x)), 1 << 16)
            logits = torch.cat([self._network(c).squeeze(1) for c in chunks])
        return np.asarray(logits.numpy(), dtype=np.float64)

    def _prepare(self, x: FloatArray) -> FloatArray:
        return np.asarray(np.clip((_squash(x) - self._mean) / self._scale, -10, 10), np.float32)

    def _build(self, inputs: int) -> nn.Module:
        return nn.Sequential(
            nn.Linear(inputs, self._width), nn.ReLU(),
            nn.Linear(self._width, self._width // 2), nn.ReLU(),
            nn.Linear(self._width // 2, 1),
        )  # fmt: skip
