"""Domain-level exceptions."""


class DomainError(ValueError):
    """An invariant of the study was violated."""


class UnknownAttackError(DomainError):
    """A native attack name has no entry in the taxonomy."""


class IntegrityError(DomainError):
    """Downloaded bytes do not match their pinned checksum."""
