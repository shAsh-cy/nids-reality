"""One attack-family vocabulary shared by every dataset."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from nids_reality.domain.errors import UnknownAttackError


class AttackFamily(StrEnum):
    """Harmonised attack families."""

    BENIGN = "benign"
    BRUTE_FORCE = "brute_force"
    DOS = "dos"
    DDOS = "ddos"
    PORT_SCAN = "port_scan"
    WEB_ATTACK = "web_attack"
    BOTNET = "botnet"
    INFILTRATION = "infiltration"
    EXPLOIT = "exploit"


@dataclass(frozen=True)
class AttackTaxonomy:
    """Maps dataset-specific attack names onto families, refusing to guess."""

    mapping: Mapping[str, AttackFamily]

    def family_of(self, attack: str) -> AttackFamily:
        """Return the family of a native attack name."""
        try:
            return self.mapping[attack]
        except KeyError:
            raise UnknownAttackError(f"attack {attack!r} is not in the taxonomy") from None
