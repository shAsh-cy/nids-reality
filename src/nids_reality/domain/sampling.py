"""Seeded sampling helpers."""

import numpy as np

from nids_reality.domain.samples import Samples


def cap(samples: Samples, limit: int, rng: np.random.Generator, floor: int = 2000) -> Samples:
    """Shrink to about ``limit`` rows, keeping up to ``floor`` rows of every family.

    Families above the floor are thinned at one common rate, so their mix is preserved.
    """
    if len(samples) <= limit:
        return samples
    names, counts = np.unique(samples.families, return_counts=True)
    large = counts > floor
    budget = max(limit - int(counts[~large].sum()), 0)
    rate = min(budget / max(int(counts[large].sum()), 1), 1.0)
    chosen = []
    for name, count in zip(names, counts, strict=True):
        rows = np.flatnonzero(samples.families == name)
        size = count if count <= floor else max(floor, int(count * rate))
        chosen.append(rng.choice(rows, size=size, replace=False))
    return samples.take(np.sort(np.concatenate(chosen)))


def partition(
    samples: Samples, fractions: tuple[float, float], rng: np.random.Generator
) -> tuple[Samples, Samples, Samples]:
    """Split into train, validation and test, stratified by family."""
    parts: tuple[list[np.ndarray], ...] = ([], [], [])
    for name in np.unique(samples.families):
        rows = rng.permutation(np.flatnonzero(samples.families == name))
        first = int(len(rows) * fractions[0])
        second = first + int(len(rows) * fractions[1])
        for part, chunk in zip(parts, np.split(rows, [first, second]), strict=True):
            part.append(chunk)
    train, validation, test = (samples.take(np.sort(np.concatenate(p))) for p in parts)
    return train, validation, test
