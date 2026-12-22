"""Name → builder registries, so new parts are added without editing old ones."""

from collections.abc import Callable, Sequence


class Registry[T]:
    """Holds named builders of one kind of component."""

    def __init__(self, kind: str) -> None:
        self._kind = kind
        self._builders: dict[str, Callable[..., T]] = {}

    def register(self, name: str, builder: Callable[..., T]) -> None:
        """Add a builder under a unique name."""
        if name in self._builders:
            raise ValueError(f"{self._kind} {name!r} is already registered")
        self._builders[name] = builder

    def get(self, name: str) -> Callable[..., T]:
        """Return a builder."""
        try:
            return self._builders[name]
        except KeyError:
            raise KeyError(f"unknown {self._kind} {name!r}; known: {self.names()}") from None

    def names(self) -> Sequence[str]:
        """List registered names."""
        return sorted(self._builders)
